# SPDX-License-Identifier: GPL-3.0-or-later
"""The lists of a running proxy: the current index and the changes the database does not have yet.

The mail path calls ``note_sent`` and ``note_hit``; ``asspng/lists/refresher.py`` moves the
changes to the database and the database's entries to the index. Everything here runs on the
event loop and does no I/O.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Sequence
from itertools import islice

from asspng.lists.index import ListIndex
from asspng.lists.model import (
    MAX_PATTERN,
    MAX_SCOPE,
    Batch,
    Changes,
    EntryKey,
    ListEntry,
    ListName,
    Sent,
)

DROPPED_HITS = "lists_dropped_hits"
DROPPED_ENTRIES = "lists_dropped_entries"
_DAY = 86400.0
_BATCH = 1000  # a full queue takes seconds to write: one batch must not (ruling P5)


class Lists:
    """``index`` answers the checks; ``origin`` says where it came from: "db", "snapshot" or
    "none".

    An automatic entry is in the index as soon as its message was sent, and *unwritten* until
    the database has it: first it waits, then it is in a batch that ``take`` handed out. Hit
    counters are unwritten in the same way. At most ``capacity`` changes are unwritten; one that
    is dropped is reported to ``on_drop`` as ``DROPPED_HITS`` or ``DROPPED_ENTRIES``.
    """

    def __init__(self, *, clock: Callable[[], float] = time.time, capacity: int = 20_000,
                 on_drop: Callable[[str], None] = lambda event: None) -> None:
        self.index = ListIndex()
        self.origin = "none"
        self._clock = clock
        self._capacity = capacity
        self._on_drop = on_drop
        self._sent: dict[tuple[str, str], Sent] = {}
        self._hits: dict[EntryKey, tuple[int, float]] = {}
        self._taken: list[Batch] = []

    # --- the mail path ----------------------------------------------------------------------

    def note_sent(self, scope: str, addresses: Sequence[str], days: int) -> None:
        """Trust the recipients of a message, in ``scope``, for ``days`` from now.

        An entry is renewed only when that moves its expiry by a day or more. An address the
        table cannot hold is skipped (ruling P8)."""
        if len(scope) > MAX_SCOPE:
            return
        now = self._clock()
        sent = Sent(now, now + days * _DAY)
        for address in addresses:
            if len(address) > MAX_PATTERN or not self._extends(address, scope, sent, _DAY):
                continue
            if (scope, address) in self._sent or self._make_room():
                self._sent[scope, address] = sent
                self.index.put(_entry(address, scope, sent))

    def note_hit(self, entry: ListEntry) -> None:
        """Count a message that this entry decided about."""
        count, _ = self._hits.get(entry.key, (0, 0.0))
        if not count and self.unwritten() >= self._capacity:
            self._on_drop(DROPPED_HITS)
            return
        self._hits[entry.key] = (count + 1, self._clock())

    def _extends(self, address: str, scope: str, sent: Sent, least: float) -> bool:
        """Whether the message moves the expiry by ``least`` seconds, or there is no live entry.
        A manual entry stands as it is."""
        current = self.index.get((ListName.WHITELIST, address, scope))
        if current is None or not current.live(sent.at):
            return True
        return (current.auto and current.expires_at is not None
                and sent.expires_at - current.expires_at >= least)

    def _make_room(self) -> bool:
        """Room for one more entry, if need be in the place of a hit counter."""
        if self.unwritten() < self._capacity:
            return True
        if not self._hits:
            self._on_drop(DROPPED_ENTRIES)
            return False
        self._hits.popitem()
        self._on_drop(DROPPED_HITS)
        return True

    # --- to the database --------------------------------------------------------------------

    def take(self) -> Batch | None:
        """What to write next, or None. The caller passes the batch to ``written`` or to
        ``give_back``."""
        if not self._sent and not self._hits:
            return None
        sent = dict(islice(self._sent.items(), _BATCH))
        hits = dict(islice(self._hits.items(), _BATCH - len(sent)))
        for written in sent:
            del self._sent[written]
        for counted in hits:
            del self._hits[counted]
        batch = Batch(sent, hits)
        self._taken.append(batch)
        return batch

    def written(self, batch: Batch) -> None:
        self._taken.remove(batch)

    def give_back(self, batch: Batch) -> None:
        """The batch was not written: queue it again, behind what waits already. Only when more
        than one batch waits do others get their turn before it fails again; a shorter queue is
        one batch, and new entries fail with it."""
        self._taken.remove(batch)
        for address, sent in batch.sent.items():
            newer = self._sent.get(address, sent)
            self._sent[address] = Sent(max(sent.at, newer.at),
                                       max(sent.expires_at, newer.expires_at))
        for key, (count, last) in batch.hits.items():
            more, later = self._hits.get(key, (0, last))
            self._hits[key] = (count + more, max(last, later))

    def unwritten(self) -> int:
        """The number of changes the database does not have yet."""
        return (len(self._sent) + len(self._hits)
                + sum(len(batch.sent) + len(batch.hits) for batch in self._taken))

    def unwritten_since(self) -> float:
        """The time of the oldest unwritten message, or now: no message that is unwritten at a
        later moment is older."""
        return min((sent.at for _, sent in self._unwritten_entries()), default=self._clock())

    def _unwritten_entries(self) -> Iterator[tuple[tuple[str, str], Sent]]:
        for batch in self._taken:
            yield from batch.sent.items()
        yield from self._sent.items()

    # --- from the database ------------------------------------------------------------------

    def replace(self, index: ListIndex, origin: str) -> None:
        """Use a newly loaded index, completed with the unwritten entries."""
        self.index = index
        self.origin = origin
        for (scope, address), sent in self._unwritten_entries():
            if self._extends(address, scope, sent, 0):
                index.put(_entry(address, scope, sent))

    def change(self, changes: Changes) -> None:
        """Apply what changed in the database. Of a deletion and an unwritten message to the same
        address the later one counts, as it will when the message is written."""
        for key, deleted_at in changes.removed.items():
            self.index.drop(key)
            name, address, scope = key
            sent = self._last_sent(scope, address) if name is ListName.WHITELIST else None
            # In whole seconds, as ListRepository.write compares them.
            if sent is not None and (deleted_at is None or int(sent.at) > deleted_at):
                self.index.put(_entry(address, scope, sent))
        for entry in changes.entries:
            self.index.put(entry)

    def _last_sent(self, scope: str, address: str) -> Sent | None:
        for queue in (self._sent, *(batch.sent for batch in reversed(self._taken))):
            if (scope, address) in queue:
                return queue[scope, address]
        return None


def _entry(address: str, scope: str, sent: Sent) -> ListEntry:
    return ListEntry(ListName.WHITELIST, address, scope, auto=True, expires_at=sent.expires_at)
