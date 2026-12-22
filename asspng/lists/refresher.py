# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep the lists of a running proxy and the database in step, and their snapshot file.

The database is the source of truth. It is read as a whole at first and once a day, and for its
changes in between; a JSON snapshot stands in when it is unreachable and nothing has been
loaded yet. What the mail path noted is written in batches. Failures are logged by exception
type only: the message of a database error can quote a listed address.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from asspng.db.lists import ListRepository
from asspng.domains.index import write_snapshot
from asspng.lists.index import ListIndex
from asspng.lists.live import Lists
from asspng.lists.model import Changes, ListEntry, ListName

log = logging.getLogger(__name__)

EVENT_LISTS_CHANGED = "lists-changed"
WRITE_FAILED = "lists_write_failed"
SKIPPED = "lists_skipped"
FLUSH_S = 5.0  # how long one flush goes on writing, and the last one may take
_RELOAD_S = 86400.0
_AUTO_SNAPSHOT_S = 600.0
_SNAPSHOT_VERSION = 1


class ListRefresher:
    """``on_db_down(seconds)`` hears every failed read, ``publish()`` tells the other instances
    of new entries. ``count(event)`` hears ``WRITE_FAILED`` for every flush that failed and
    ``SKIPPED`` for every change that the table cannot take."""

    def __init__(self, repo: ListRepository, lists: Lists, snapshot: Path,
                 on_db_down: Callable[[float], None], publish: Callable[[], Awaitable[None]],
                 count: Callable[[str], None] = lambda event: None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._repo = repo
        self._lists = lists
        self._snapshot = snapshot
        self._on_db_down = on_db_down
        self._publish = publish
        self._count = count
        self._clock = clock
        # Reads and writes take turns: what a full load did not see is still unwritten, and
        # ``Lists.replace`` puts it back.
        self._lock = asyncio.Lock()
        self._refresh_waits = False  # a refresh waits for the lock
        self._cursor: datetime | None = None  # of the last read; None: nothing loaded yet
        self._loaded_at = 0.0
        self._down_since: float | None = None
        self._save_at: float | None = None  # when the snapshot is due; None: it is current
        self._saved_at = 0.0
        self._flushing: asyncio.Task[None] | None = None
        self._write_failed = False

    # --- from the database ------------------------------------------------------------------

    async def refresh(self) -> None:
        """Bring the index up to date. Never raises.

        While one call reads, one more waits for its turn. Any further call returns at once: the
        read of the waiting one begins after it and serves it too. So a write waits for two
        reads at most, however fast events come."""
        if self._refresh_waits:
            return
        self._refresh_waits = True
        try:
            await self._lock.acquire()
        finally:  # also when cancelled: the mark left behind would stop every later refresh
            self._refresh_waits = False
        try:
            await self._refresh_once()
        except Exception as exc:  # noqa: BLE001 - refresh must never raise
            log.warning("list refresh failed unexpectedly: %s", type(exc).__name__)
        finally:
            self._lock.release()

    async def on_event(self, msg: str) -> None:
        if msg == EVENT_LISTS_CHANGED:
            await self.refresh()

    async def _refresh_once(self) -> None:
        try:
            if self._cursor is None or self._clock() - self._loaded_at >= _RELOAD_S:
                await self._load()
            else:
                await self._load_changes(self._cursor)
        except Exception as exc:  # noqa: BLE001
            log.warning("loading the lists from the database failed: %s", type(exc).__name__)
            await self._on_failure()
            return
        self._down_since = None
        await self._save_if_due()

    async def _load(self) -> None:
        """Read everything. This does not show deletions, and ``Lists.replace`` puts the
        unwritten entries back: the deletions since the oldest unwritten message are read along
        and applied before the new index answers anybody."""
        since = self._lists.unwritten_since()
        index, changes = await asyncio.to_thread(self._read_all, since)
        self._lists.replace(index, "db")
        self._lists.change(changes)
        self._cursor = changes.cursor
        self._loaded_at = self._save_at = self._clock()

    def _read_all(self, since: float) -> tuple[ListIndex, Changes]:
        loaded = self._repo.load()
        return _index_of(loaded.entries), self._read_changes(min(loaded.cursor, _utc(since)))

    async def _load_changes(self, since: datetime) -> None:
        changes = await asyncio.to_thread(self._read_changes, since)
        known = self._lists.index.get
        keys = [*changes.removed, *(entry.key for entry in changes.entries)]
        before = [known(key) for key in keys]
        self._lists.change(changes)
        self._cursor = changes.cursor
        if keys:
            urgent = any(_is_urgent(old, known(key)) for key, old in zip(keys, before))
            due = self._clock() if urgent else self._saved_at + _AUTO_SNAPSHOT_S
            self._save_at = due if self._save_at is None else min(self._save_at, due)

    def _read_changes(self, since: datetime) -> Changes:
        changes = self._repo.changes(since)
        usable = _index_of(changes.entries)
        return replace(changes, entries=[entry for entry in changes.entries
                                         if usable.get(entry.key) is not None])

    async def _on_failure(self) -> None:
        now = self._clock()
        if self._down_since is None:
            self._down_since = now
        if self._lists.origin == "none":
            await use_list_snapshot(self._lists, self._snapshot)
        try:
            self._on_db_down(now - self._down_since)
        except Exception as exc:  # noqa: BLE001
            log.warning("on_db_down callback failed: %s", type(exc).__name__)

    async def _save_if_due(self) -> None:
        """Save the snapshot: at once after an urgent change, for the others at most every 10
        minutes."""
        if self._save_at is None or self._clock() < self._save_at:
            return
        entries = self._lists.index.entries()
        try:
            await asyncio.to_thread(save_list_snapshot, self._snapshot, entries)
        except Exception as exc:  # noqa: BLE001 - it stays due for the next refresh
            log.warning("saving the list snapshot failed: %s", type(exc).__name__)
            return
        self._save_at = None
        self._saved_at = self._clock()

    # --- to the database --------------------------------------------------------------------

    async def flush(self) -> None:
        """Write what waits: batch by batch, until nothing is left or ``FLUSH_S`` have passed.
        Never raises. Overlapping calls share one run. It is a task of its own, because a write
        in its thread cannot be cancelled: a cancelled caller leaves it to settle its batch."""
        if self._flushing is None or self._flushing.done():
            self._flushing = asyncio.create_task(self._flush())
        await asyncio.shield(self._flushing)

    async def _flush(self) -> None:
        try:
            if await self._write_batches():
                await self._publish()
        except Exception as exc:  # noqa: BLE001 - flush must never raise
            log.warning("telling the other instances about list entries failed: %s",
                        type(exc).__name__)

    async def _write_batches(self) -> int:
        """The number of entries created or extended."""
        started = self._clock()
        changed = 0
        while self._clock() - started < FLUSH_S and (batch := self._lists.take()) is not None:
            async with self._lock:
                skipped = self._repo.skipped
                try:
                    changed += await asyncio.to_thread(self._repo.write, batch)
                except Exception as exc:  # noqa: BLE001 - repeated at the next flush
                    self._lists.give_back(batch)
                    self._report_failed_write(exc)
                    break
                self._lists.written(batch)
                self._write_failed = False
                self._report_skipped(self._repo.skipped - skipped)
        return changed

    def _report_skipped(self, number: int) -> None:
        if number:
            log.warning("left out %d list changes that the database cannot store", number)
        for _ in range(number):
            self._count(SKIPPED)

    def _report_failed_write(self, exc: Exception) -> None:
        self._count(WRITE_FAILED)
        level = logging.DEBUG if self._write_failed else logging.WARNING  # once per outage
        self._write_failed = True
        log.log(level, "writing list changes to the database failed: %s; they are kept and "
                "written later", type(exc).__name__)

    async def purge(self) -> None:
        """Remove expired entries and old deletions from the database."""
        count = await asyncio.to_thread(self._repo.purge)
        if count:
            log.info("removed %d expired or deleted list entries from the database", count)

    async def close(self) -> None:
        """The last flush, at most ``FLUSH_S`` long; what it does not write stays unwritten.
        The caller has stopped everything else that uses the refresher."""
        try:
            async with asyncio.timeout(FLUSH_S):
                await self.flush()  # perhaps one that was already near its limit
                await self.flush()
        except TimeoutError:
            pass
        if self._flushing is not None:
            self._flushing.cancel()
            await asyncio.wait({self._flushing})


def _index_of(entries: Iterable[ListEntry]) -> ListIndex:
    """An index of the entries it can take. A stored network that is none, edited by hand, must
    not cost all lists (ruling P10)."""
    index = ListIndex()
    skipped = 0
    for entry in entries:
        try:
            index.put(entry)
        except ValueError:
            skipped += 1
    if skipped:
        log.warning("skipped %d list entries with an invalid network", skipped)
    return index


def _is_urgent(old: ListEntry | None, new: ListEntry | None) -> bool:
    """Whether the snapshot must show this change of an entry now: a removal, or anything done
    to a manual entry. Two reads overlap, so a change can come twice; then nothing differs."""
    return old != new and (new is None or not new.auto or (old is not None and not old.auto))


def _utc(at: float) -> datetime:
    """A Unix time in the form the database's clock has."""
    return datetime.fromtimestamp(at, UTC).replace(tzinfo=None)


# --- the snapshot file ---------------------------------------------------------------------


async def use_list_snapshot(lists: Lists, path: Path) -> None:
    """Fill the lists from the snapshot; without a usable one they stay as they are."""
    entries = await asyncio.to_thread(load_list_snapshot, path)
    if entries is None:
        log.warning("no lists: neither the database nor the snapshot %s can be read", path)
        return
    lists.replace(await asyncio.to_thread(_index_of, entries), "snapshot")
    log.info("lists loaded from the snapshot (%d entries)", len(lists.index))


def save_list_snapshot(path: Path, entries: Sequence[ListEntry]) -> None:
    """Write the snapshot atomically, mode 0640. It is written entry by entry: one call of the
    JSON encoder for all of them would hold up the event loop from this thread too."""
    def write(file: TextIO) -> None:
        file.writelines(_snapshot_text(entries))
    write_snapshot(path, write)


def _snapshot_text(entries: Sequence[ListEntry]) -> Iterator[str]:
    yield f'{{"version": {_SNAPSHOT_VERSION}, "entries": ['
    separator = "\n"
    for entry in entries:
        yield separator + json.dumps({
            "list": entry.list, "pattern": entry.pattern, "scope": entry.scope,
            "auto": entry.auto, "expires_at": entry.expires_at})
        separator = ",\n"
    yield "\n]}\n"


def load_list_snapshot(path: Path) -> list[ListEntry] | None:
    """The entries of the snapshot, or None when it is missing, unreadable or corrupt. A single
    entry that makes no sense is skipped."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != _SNAPSHOT_VERSION \
            or isinstance(data.get("version"), bool) or not isinstance(data.get("entries"), list):
        return None
    shared: dict[str, str] = {}
    entries = [entry for item in data["entries"]
               if (entry := _snapshot_entry(item, shared)) is not None]
    skipped = len(data["entries"]) - len(entries)
    if skipped:
        log.warning("skipped %d list entries of the snapshot that cannot be read", skipped)
    return entries


def _snapshot_entry(item: object, shared: dict[str, str]) -> ListEntry | None:
    """``shared`` gives equal strings one copy, as ``ListRepository.load`` does."""
    match item:
        case {"list": str(name), "pattern": str(pattern), "scope": str(scope),
              "auto": bool(auto), "expires_at": float() | int() | None as expires_at
              } if name in ListName:
            return ListEntry(ListName(name), shared.setdefault(pattern, pattern),
                             shared.setdefault(scope, scope), auto, expires_at)
    return None
