# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio
import json
import logging
import os
import stat
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest

from asspng.db.lists import ListRepository
from asspng.lists import refresher as refresher_mod
from asspng.lists.live import Lists
from asspng.lists.model import Batch, Changes, EntryKey, ListEntry, ListName, Loaded
from asspng.lists.refresher import (
    EVENT_LISTS_CHANGED,
    ListRefresher,
    load_list_snapshot,
    save_list_snapshot,
)
from tests.conftest import FakeClock

DAY = 86400.0
JANO = "user:jano@example.sk"
PARTNER = "partner@firma.sk"
KEY = (ListName.WHITELIST, PARTNER, JANO)
BLACK = ListEntry(ListName.BLACKLIST, "@spam.example", "server")
WHITE = ListEntry(ListName.WHITELIST, "@firma.sk", "domain:example.sk")
BAD = ListEntry(ListName.BLACKLISTIP, "203.0.113.0/240", "server")
SECRET = "mysql://user:secret@db partner@firma.sk"


def auto(pattern: str, expires_at: float = 2e9) -> ListEntry:
    return ListEntry(ListName.WHITELIST, pattern, JANO, auto=True, expires_at=expires_at)


def at(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, UTC).replace(tzinfo=None)


class FakeRepo:
    """Records the calls; ``gate``, when set, holds a call until the test releases it."""

    def __init__(self, *entries: ListEntry) -> None:
        self.entries = list(entries)
        self.changed: list[ListEntry] = []
        self.removed: dict[EntryKey, float | None] = {}
        self.delay = 0.0
        self.calls: list[str] = []
        self.since: list[datetime] = []
        self.batches: list[Batch] = []
        self.cursor = at(1_800_000_000)
        self.fail = False
        self.result = 1
        self.skipped = 0
        self.in_main_thread: set[bool] = set()
        self.gates: dict[str, threading.Event] = {}
        self.on_write: Callable[[], None] = lambda: None

    def _call(self, name: str) -> None:
        self.calls.append(name)
        self.in_main_thread.add(threading.current_thread() is threading.main_thread())
        time.sleep(self.delay)
        if name in self.gates:
            assert self.gates[name].wait(5)
        if self.fail:
            raise RuntimeError(SECRET)

    def load(self) -> Loaded:
        entries = list(self.entries)
        self._call("load")
        return Loaded(entries, self.cursor)

    def changes(self, since: datetime) -> Changes:
        self._call("changes")
        self.since.append(since)
        self.cursor += timedelta(seconds=60)
        return Changes(list(self.changed), dict(self.removed), self.cursor)

    def write(self, batch: Batch) -> int:
        self._call("write")
        self.batches.append(batch)
        self.on_write()
        return self.result

    def purge(self) -> int:
        self._call("purge")
        return 0


class Setup:
    def __init__(self, path: Path, *entries: ListEntry) -> None:
        self.path = path
        self.clock = FakeClock()
        self.wall = FakeClock(1_800_000_000.0)
        self.repo = FakeRepo(*entries)
        self.lists = Lists(clock=self.wall.now)
        self.down: list[float] = []
        self.published = 0
        self.events: list[str] = []
        self.refresher = self.new_refresher(self.down.append)

    def new_refresher(self, on_db_down: Callable[[float], None]) -> ListRefresher:
        return ListRefresher(cast(ListRepository, self.repo), self.lists, self.path, on_db_down,
                             self.publish, self.events.append, clock=self.clock.now)

    async def publish(self) -> None:
        self.published += 1

    def patterns(self) -> set[str]:
        return {entry.pattern for entry in self.lists.index.entries()}


@pytest.fixture
def env(tmp_path: Path) -> Setup:
    return Setup(tmp_path / "lists.json", BLACK, WHITE)


async def reached(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not condition():
            await asyncio.sleep(0.005)


# --- refresh -----------------------------------------------------------------------------------


async def test_a_full_load_first_then_only_the_changes(env: Setup) -> None:
    await env.refresher.refresh()
    assert (env.lists.origin, env.patterns()) == ("db", {"@spam.example", "@firma.sk"})
    assert env.repo.calls == ["load", "changes"]
    env.repo.calls.clear()
    env.repo.since.clear()
    cursor = env.repo.cursor
    env.repo.changed, env.repo.removed = [auto(PARTNER)], {WHITE.key: 1.0}
    await env.refresher.refresh()
    assert env.patterns() == {"@spam.example", PARTNER}
    env.repo.changed, env.repo.removed = [], {}
    await env.refresher.refresh()
    assert env.patterns() == {"@spam.example", PARTNER}
    assert env.repo.calls == ["changes", "changes"]
    assert env.repo.since == [cursor, cursor + timedelta(seconds=60)]


async def test_a_full_load_again_after_a_day(env: Setup) -> None:
    """Expired entries that were purged leave the memory this way: no change tells of them."""
    await env.refresher.refresh()
    env.repo.entries = [BLACK]
    env.clock.advance(DAY - 1)
    await env.refresher.refresh()
    assert env.patterns() == {"@spam.example", "@firma.sk"}
    env.clock.advance(1)
    await env.refresher.refresh()
    assert env.repo.calls == ["load", "changes"] + ["changes"] + ["load", "changes"]
    assert env.patterns() == {"@spam.example"}
    await env.refresher.refresh()
    assert env.repo.calls[5:] == ["changes"]


async def test_a_failed_load_at_start_uses_the_snapshot(env: Setup) -> None:
    save_list_snapshot(env.path, [BLACK])
    env.repo.fail = True
    await env.refresher.refresh()
    assert (env.lists.origin, env.lists.index.entries()) == ("snapshot", [BLACK])
    env.repo.fail = False
    await env.refresher.refresh()
    assert env.repo.calls == ["load", "load", "changes"]
    assert (env.lists.origin, env.patterns()) == ("db", {"@spam.example", "@firma.sk"})


async def test_a_failed_load_without_a_snapshot_leaves_empty_lists(env: Setup) -> None:
    env.repo.fail = True
    await env.refresher.refresh()
    assert (env.lists.origin, len(env.lists.index)) == ("none", 0)


async def test_the_snapshot_is_read_once(env: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    save_list_snapshot(env.path, [BLACK])
    env.repo.fail = True
    await env.refresher.refresh()
    index = env.lists.index
    await env.refresher.refresh()
    assert env.lists.index is index


async def test_a_failure_after_a_load_keeps_the_index(env: Setup) -> None:
    await env.refresher.refresh()
    index = env.lists.index
    save_list_snapshot(env.path, [])
    env.repo.fail = True
    for seconds in (60, DAY):  # the incremental read, then the daily full load
        env.clock.advance(seconds)
        await env.refresher.refresh()
        assert (env.lists.origin, env.lists.index) == ("db", index)
    assert env.repo.calls == ["load", "changes"] + ["changes"] + ["load"]


async def test_the_time_the_database_is_down_is_reported(env: Setup) -> None:
    env.repo.fail = True
    await env.refresher.refresh()
    env.clock.advance(400)
    await env.refresher.refresh()
    env.repo.fail = False
    await env.refresher.refresh()
    env.clock.advance(60)
    env.repo.fail = True
    await env.refresher.refresh()
    assert env.down == [0.0, 400.0, 0.0]


async def test_a_failing_callback_does_not_stop_the_refresh(env: Setup) -> None:
    def broken(seconds: float) -> None:
        raise ValueError("alert broke")

    env.repo.fail = True
    await env.new_refresher(broken).refresh()


async def test_overlapping_refreshes_coalesce(env: Setup) -> None:
    await asyncio.gather(*(env.refresher.refresh() for _ in range(5)))
    assert env.repo.calls == ["load", "changes"] + ["changes"]


async def test_a_stream_of_events_does_not_hold_up_a_flush(env: Setup) -> None:
    """Events that come faster than reads, for a while: the write waits for the read that runs
    and for one more, not for a read per event."""
    await env.refresher.refresh()
    env.repo.delay = 0.03
    tasks: list[asyncio.Task[None]] = []

    async def events() -> None:
        while True:
            tasks.append(asyncio.create_task(env.refresher.on_event("lists-changed")))
            await asyncio.sleep(0.01)
    sender = asyncio.create_task(events())
    try:
        await asyncio.sleep(0.6)
        env.lists.note_sent(JANO, [PARTNER], 365)
        env.repo.calls.clear()
        async with asyncio.timeout(10):
            await env.refresher.flush()
    finally:
        sender.cancel()
        for task in tasks:
            task.cancel()
        await asyncio.gather(sender, *tasks, return_exceptions=True)
    assert env.repo.calls.index("write") <= 2
    assert env.lists.unwritten() == 0


async def test_one_waiting_refresh_serves_the_later_calls(env: Setup) -> None:
    """They return at once: its read begins after them and shows what they were called for."""
    env.repo.gates["load"] = threading.Event()
    reading = asyncio.create_task(env.refresher.refresh())
    await reached(lambda: env.repo.calls == ["load"])
    waiting = asyncio.create_task(env.refresher.refresh())
    await asyncio.sleep(0)
    env.repo.changed = [auto(PARTNER)]
    async with asyncio.timeout(1):
        for _ in range(3):
            await env.refresher.refresh()  # for example the periodic one
    assert env.repo.calls == ["load"]
    env.repo.gates["load"].set()
    await asyncio.gather(reading, waiting)
    assert env.repo.calls == ["load", "changes"] + ["changes"]
    assert PARTNER in env.patterns()


async def test_a_cancelled_wait_does_not_stop_the_refreshing(env: Setup) -> None:
    env.repo.gates["load"] = threading.Event()
    reading = asyncio.create_task(env.refresher.refresh())
    await reached(lambda: env.repo.calls == ["load"])
    waiting = asyncio.create_task(env.refresher.refresh())
    await asyncio.sleep(0)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    env.repo.gates["load"].set()
    await reading
    env.repo.calls.clear()
    await env.refresher.refresh()
    assert env.repo.calls == ["changes"]


async def test_a_cancelled_read_does_not_stop_the_refreshing(env: Setup) -> None:
    env.repo.gates["load"] = threading.Event()
    reading = asyncio.create_task(env.refresher.refresh())
    await reached(lambda: env.repo.calls == ["load"])
    reading.cancel()
    with pytest.raises(asyncio.CancelledError):
        await reading
    env.repo.gates["load"].set()
    async with asyncio.timeout(5):
        await env.refresher.refresh()
    assert env.lists.origin == "db"


async def test_only_the_event_of_the_lists_refreshes(env: Setup) -> None:
    await env.refresher.on_event("domains-changed")
    assert env.repo.calls == []
    assert EVENT_LISTS_CHANGED == "lists-changed"
    await env.refresher.on_event("lists-changed")
    assert env.repo.calls == ["load", "changes"]


async def test_database_work_and_index_builds_leave_the_event_loop(
        env: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    built: set[bool] = set()
    real = refresher_mod.ListIndex

    def recording() -> object:
        built.add(threading.current_thread() is threading.main_thread())
        return real()
    monkeypatch.setattr(refresher_mod, "ListIndex", recording)
    save_list_snapshot(env.path, [BLACK])
    env.repo.fail = True
    await env.refresher.refresh()  # the index of the snapshot
    env.repo.fail = False
    await env.refresher.refresh()
    await env.refresher.refresh()
    env.lists.note_sent(JANO, [PARTNER], 365)
    await env.refresher.flush()
    await env.refresher.purge()
    assert env.repo.calls == ["load", "load", "changes", "changes", "write", "purge"]
    assert (env.repo.in_main_thread, built) == ({False}, {False})


async def test_an_entry_the_index_cannot_take_is_skipped(
        env: Setup, caplog: pytest.LogCaptureFixture) -> None:
    """Ruling P10: one bad row must not cost all lists."""
    env.repo.entries = [BLACK, BAD, WHITE]
    await env.refresher.refresh()
    assert (env.lists.origin, env.patterns()) == ("db", {"@spam.example", "@firma.sk"})
    assert "skipped 1 list entries" in caplog.text
    caplog.clear()
    env.repo.changed = [BAD, auto(PARTNER), BAD]
    await env.refresher.refresh()
    assert PARTNER in env.patterns()
    assert "skipped 2 list entries" in caplog.text
    assert "203.0.113" not in caplog.text
    assert env.down == []


async def test_an_entry_deleted_while_its_renewal_waits_stays_deleted(env: Setup) -> None:
    """A full load does not show deletions, and the renewal is put back into the new index: the
    deletions since the oldest waiting message are read before that index is used."""
    sent_at = env.wall.now()
    env.lists.note_sent(JANO, [PARTNER, "other@firma.sk"], 365)
    env.repo.cursor = at(sent_at + 3600)
    env.repo.removed = {KEY: sent_at + 1800}  # by another instance
    env.repo.gates["changes"] = threading.Event()
    refreshing = asyncio.create_task(env.refresher.refresh())
    await reached(lambda: env.repo.calls == ["load", "changes"])
    assert env.lists.origin == "none"  # the new index is not in use yet
    env.repo.gates["changes"].set()
    await refreshing
    assert env.repo.since == [at(sent_at)]
    assert env.patterns() == {"@spam.example", "@firma.sk", "other@firma.sk"}


async def test_a_deleted_entry_does_not_come_back_when_a_read_fails(env: Setup) -> None:
    """The daily load succeeds, the read of the deletions does not: the old index stays."""
    await env.refresher.refresh()
    sent_at = env.wall.now()
    env.lists.note_sent(JANO, [PARTNER], 365)
    env.repo.removed = {KEY: sent_at + 1}
    await env.refresher.refresh()
    assert PARTNER not in env.patterns()
    env.clock.advance(DAY)
    index, load = env.lists.index, env.repo.load

    def load_then_fail() -> Loaded:
        loaded = load()
        env.repo.fail = True
        return loaded
    env.repo.load = load_then_fail  # type: ignore[method-assign]
    await env.refresher.refresh()
    assert env.lists.index is index and PARTNER not in env.patterns()
    env.repo.fail, env.repo.load = False, load  # type: ignore[method-assign]
    env.repo.since.clear()
    await env.refresher.refresh()
    assert env.repo.calls[-2:] == ["load", "changes"]
    assert env.repo.since == [at(sent_at)]
    assert env.lists.index is not index and PARTNER not in env.patterns()


@pytest.mark.parametrize("older_waits", [False, True])
@pytest.mark.parametrize("deleted_after, stays", [(-5, True), (5, False)])
async def test_a_message_sent_during_a_full_load(
        env: Setup, older_waits: bool, deleted_after: int, stays: bool) -> None:
    """Its entry survives the new index and an older deletion, but not a later one."""
    started_at = env.wall.now()
    if older_waits:
        env.lists.note_sent(JANO, ["other@firma.sk"], 365)
        env.wall.advance(60)
    env.repo.cursor = at(env.wall.now() + 3600)
    env.repo.gates["load"] = threading.Event()
    refreshing = asyncio.create_task(env.refresher.refresh())
    await reached(lambda: env.repo.calls == ["load"])
    env.wall.advance(20)
    env.lists.note_sent(JANO, [PARTNER], 365)
    env.repo.removed = {KEY: env.wall.now() + deleted_after}
    env.repo.gates["load"].set()
    await refreshing
    assert env.repo.since == [at(started_at)]
    assert env.lists.origin == "db"
    assert (PARTNER in env.patterns()) is stays


async def test_an_entry_written_during_a_full_load_is_kept(env: Setup) -> None:
    """The load read the table before the write: until the load is done, the entry must count as
    unwritten, or it would be missing in the new index."""
    env.repo.gates["load"] = threading.Event()
    env.lists.note_sent(JANO, [PARTNER], 365)
    refreshing = asyncio.create_task(env.refresher.refresh())
    await reached(lambda: env.repo.calls == ["load"])
    flushing = asyncio.create_task(env.refresher.flush())
    await asyncio.sleep(0.05)
    env.repo.gates["load"].set()
    await asyncio.gather(refreshing, flushing)
    assert env.repo.calls == ["load", "changes", "write"]
    assert PARTNER in env.patterns()


async def test_refresh_failures_are_logged_by_type_only(
        env: Setup, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    env.repo.fail = True
    env.lists.note_sent(JANO, [PARTNER], 365)
    await env.refresher.refresh()
    await env.refresher.flush()
    assert caplog.text.count("RuntimeError") == 2
    assert "secret" not in caplog.text and PARTNER not in caplog.text


# --- flush -------------------------------------------------------------------------------------


async def test_flush_writes_and_publishes(env: Setup) -> None:
    await env.refresher.flush()
    assert (env.repo.calls, env.published) == ([], 0)  # nothing waits
    env.lists.note_sent(JANO, [PARTNER], 365)
    await env.refresher.flush()
    assert [list(batch.sent) for batch in env.repo.batches] == [[(JANO, PARTNER)]]
    assert env.published == 1
    assert env.lists.unwritten() == 0


async def test_flush_publishes_only_new_or_extended_entries(env: Setup) -> None:
    env.repo.result = 0
    env.lists.note_hit(BLACK)
    await env.refresher.flush()
    assert (env.repo.calls, env.published) == (["write"], 0)


async def test_a_failed_batch_is_written_at_the_next_flush(env: Setup) -> None:
    """Ruling P9: also after a deadlock the whole batch is rolled back."""
    env.lists.note_sent(JANO, [PARTNER], 365)
    env.repo.fail = True
    await env.refresher.flush()
    assert (env.repo.calls, env.repo.batches, env.published) == (["write"], [], 0)
    assert env.lists.unwritten() == 1
    env.repo.fail = False
    await env.refresher.flush()
    assert [list(batch.sent) for batch in env.repo.batches] == [[(JANO, PARTNER)]]
    assert (env.lists.unwritten(), env.published) == (0, 1)


async def test_an_outage_is_logged_once_by_the_flushes(
        env: Setup, caplog: pytest.LogCaptureFixture) -> None:
    """They run every 5 s; the refresh reports the outage every minute."""
    env.lists.note_sent(JANO, [PARTNER], 365)
    for fail in (True, True, False, True):
        env.repo.fail = fail
        env.lists.note_hit(BLACK)
        await env.refresher.flush()
    assert caplog.text.count("writing list changes") == 2


async def test_every_failed_flush_is_counted(env: Setup) -> None:
    """The log says it once; the counter goes on, so a lasting failure shows in health."""
    env.lists.note_sent(JANO, [PARTNER], 365)
    env.repo.fail = True
    for _ in range(3):
        await env.refresher.flush()
    assert env.events == ["lists_write_failed"] * 3
    env.repo.fail = False
    await env.refresher.flush()
    assert env.events == ["lists_write_failed"] * 3


async def test_values_the_table_cannot_take_are_counted(
        env: Setup, caplog: pytest.LogCaptureFixture) -> None:
    def skip_two() -> None:
        env.repo.skipped += 2
    env.repo.on_write = skip_two
    env.lists.note_sent(JANO, [PARTNER], 365)
    await env.refresher.flush()
    assert env.events == ["lists_skipped"] * 2
    assert "left out 2 list changes" in caplog.text and PARTNER not in caplog.text
    assert env.lists.unwritten() == 0


async def test_flush_writes_batches_until_the_queue_is_empty(env: Setup) -> None:
    """Ruling P5."""
    env.lists.note_sent(JANO, [f"p{i}@firma.sk" for i in range(2500)], 365)
    await env.refresher.flush()
    assert [len(batch.sent) for batch in env.repo.batches] == [1000, 1000, 500]
    assert env.published == 1


async def test_flush_stops_after_five_seconds(env: Setup) -> None:
    env.repo.on_write = lambda: env.clock.advance(2.5)
    env.lists.note_sent(JANO, [f"p{i}@firma.sk" for i in range(2500)], 365)
    await env.refresher.flush()
    assert (len(env.repo.batches), env.published) == (2, 1)
    await env.refresher.flush()
    assert (len(env.repo.batches), env.published) == (3, 2)


async def test_flush_survives_a_failing_publish(
        env: Setup, caplog: pytest.LogCaptureFixture) -> None:
    async def broken() -> None:
        raise ConnectionError(SECRET)
    env.publish = broken  # type: ignore[method-assign]
    env.lists.note_sent(JANO, [PARTNER], 365)
    await env.new_refresher(env.down.append).flush()
    assert env.lists.unwritten() == 0
    assert "ConnectionError" in caplog.text and "secret" not in caplog.text


async def test_a_cancelled_flush_still_settles_its_batch(env: Setup) -> None:
    """Shutdown cancels the loops. The write goes on in its thread; given up, its batch would be
    lost or, written again, count its hits twice."""
    env.repo.gates["write"] = threading.Event()
    env.lists.note_hit(BLACK)
    flushing = asyncio.create_task(env.refresher.flush())
    await reached(lambda: env.repo.calls == ["write"])
    flushing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await flushing
    env.lists.note_sent(JANO, [PARTNER], 365)
    closing = asyncio.create_task(env.refresher.close())
    await asyncio.sleep(0.05)
    env.repo.gates["write"].set()
    await closing
    assert [(len(batch.sent), len(batch.hits)) for batch in env.repo.batches] == [(0, 1), (1, 0)]
    assert env.lists.unwritten() == 0


async def test_close_goes_on_after_a_flush_that_reached_its_limit(env: Setup) -> None:
    env.repo.gates["write"] = threading.Event()
    env.repo.on_write = lambda: env.clock.advance(10)
    env.lists.note_hit(BLACK)
    flushing = asyncio.create_task(env.refresher.flush())
    await reached(lambda: env.repo.calls == ["write"])
    env.lists.note_sent(JANO, [PARTNER], 365)
    closing = asyncio.create_task(env.refresher.close())
    await asyncio.sleep(0)
    env.repo.gates["write"].set()
    await asyncio.gather(flushing, closing)
    assert (len(env.repo.batches), env.lists.unwritten()) == (2, 0)


async def test_close_does_not_wait_longer_than_its_limit(
        env: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(refresher_mod, "FLUSH_S", 0.1)
    env.repo.gates["write"] = threading.Event()
    env.lists.note_sent(JANO, [PARTNER], 365)
    try:
        async with asyncio.timeout(2):
            await env.refresher.close()
        assert env.lists.unwritten() == 1
    finally:
        env.repo.gates["write"].set()


# --- the snapshot ------------------------------------------------------------------------------


ENTRIES = [BLACK, WHITE, auto("josé@firma.sk", 1_900_000_000.0),
           ListEntry(ListName.BLACKLISTIP, "2001:db8::/32", "server", expires_at=1_900_000_000.5)]


def test_snapshot_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "lists.json"
    old_umask = os.umask(0o077)
    try:
        save_list_snapshot(path, ENTRIES)
    finally:
        os.umask(old_umask)
    assert load_list_snapshot(path) == ENTRIES
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    json.loads(path.read_text(encoding="utf-8"))
    save_list_snapshot(path, [])
    assert load_list_snapshot(path) == []
    assert [file.name for file in tmp_path.iterdir()] == ["lists.json"]


@pytest.mark.parametrize("content", [
    "", "{", "[]", "null", '{"version": 1}', '{"version": 2, "entries": []}',
    '{"version": true, "entries": []}', '{"version": 1, "entries": {}}', "\x00\xff",
])
def test_a_corrupt_snapshot_is_none(tmp_path: Path, content: str) -> None:
    path = tmp_path / "lists.json"
    path.write_text(content, encoding="latin-1")
    assert load_list_snapshot(path) is None


def test_a_truncated_or_missing_snapshot_is_none(tmp_path: Path) -> None:
    path = tmp_path / "lists.json"
    assert load_list_snapshot(path) is None
    save_list_snapshot(path, ENTRIES)
    data = path.read_bytes()
    for size in range(len(data) - 3):
        path.write_bytes(data[:size])
        assert load_list_snapshot(path) is None


async def test_a_bad_snapshot_row_is_skipped(
        env: Setup, caplog: pytest.LogCaptureFixture) -> None:
    """Ruling P10, also for a list that only a newer version knows."""
    save_list_snapshot(env.path, [BLACK, BAD, WHITE])
    data = json.loads(env.path.read_text(encoding="utf-8"))
    good = data["entries"][0]
    data["entries"] += [{**good, "list": "bulkblock"}, {**good, "pattern": 5}, "text", {},
                        {**good, "expires_at": "soon"}, {**good, "auto": None}]
    env.path.write_text(json.dumps(data), encoding="utf-8")
    env.repo.fail = True
    await env.refresher.refresh()
    assert env.lists.origin == "snapshot"
    assert env.lists.index.entries() == [BLACK, WHITE]
    assert "skipped 6 list entries" in caplog.text  # unreadable
    assert "skipped 1 list entries" in caplog.text  # no network


def test_a_failed_save_keeps_the_old_snapshot(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: object) -> None:
        raise OSError("disk full")
    path = tmp_path / "lists.json"
    save_list_snapshot(path, [BLACK])
    monkeypatch.setattr("os.fsync", broken)
    with pytest.raises(OSError):
        save_list_snapshot(path, ENTRIES)
    assert load_list_snapshot(path) == [BLACK]
    assert [file.name for file in tmp_path.iterdir()] == ["lists.json"]


def saved(env: Setup) -> set[str] | None:
    """What the snapshot written since the last call holds, if any."""
    entries = load_list_snapshot(env.path)
    env.path.unlink(missing_ok=True)
    return None if entries is None else {entry.pattern for entry in entries}


async def test_manual_changes_are_saved_at_once(env: Setup) -> None:
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", "@firma.sk"}
    await env.refresher.refresh()
    assert saved(env) is None  # nothing changed
    manual = ListEntry(ListName.BLACKLIST, "@more.example", "server")
    env.repo.changed = [manual]
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", "@firma.sk", "@more.example"}
    await env.refresher.refresh()  # the overlap shows the same change again
    assert saved(env) is None
    env.repo.changed, env.repo.removed = [], {manual.key: 1.0}
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", "@firma.sk"}


async def test_a_deleted_automatic_entry_leaves_the_snapshot_at_once(env: Setup) -> None:
    """A restart without the database would trust the address again, and erasing a mailbox's
    entries would leave them in the file."""
    env.repo.entries = [BLACK, auto(PARTNER)]
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", PARTNER}
    env.clock.advance(60)
    env.repo.removed = {KEY: 1.0}
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example"}
    await env.refresher.refresh()  # the overlap shows the same deletion again
    assert saved(env) is None


async def test_a_deletion_that_removes_nothing_is_not_saved(env: Setup) -> None:
    """A newer message trusts the address again; the overlap repeats the deletion."""
    await env.refresher.refresh()
    saved(env)
    env.lists.note_sent(JANO, [PARTNER], 365)
    env.repo.removed = {KEY: env.wall.now() - 5}
    for _ in range(2):
        await env.refresher.refresh()
        assert PARTNER in env.patterns()
        assert saved(env) is None


async def test_automatic_changes_are_saved_every_ten_minutes(env: Setup) -> None:
    await env.refresher.refresh()
    saved(env)
    env.clock.advance(300)
    env.repo.changed = [auto("a@firma.sk")]
    await env.refresher.refresh()
    assert saved(env) is None
    env.clock.advance(299)
    env.repo.changed = [auto("b@firma.sk")]
    await env.refresher.refresh()
    assert saved(env) is None
    env.clock.advance(1)
    env.repo.changed = []
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", "@firma.sk", "a@firma.sk", "b@firma.sk"}
    env.clock.advance(600)
    await env.refresher.refresh()
    assert saved(env) is None


async def test_a_manual_change_saves_the_automatic_ones_too(env: Setup) -> None:
    await env.refresher.refresh()
    saved(env)
    env.repo.changed = [auto("a@firma.sk")]
    await env.refresher.refresh()
    env.repo.changed, env.repo.removed = [], {WHITE.key: 1.0}
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", "a@firma.sk"}


async def test_a_failed_save_is_repeated(env: Setup, monkeypatch: pytest.MonkeyPatch,
                                         caplog: pytest.LogCaptureFixture) -> None:
    def broken(*args: object) -> None:
        raise OSError(SECRET)
    await env.refresher.refresh()
    saved(env)
    with monkeypatch.context() as patch:
        patch.setattr(refresher_mod, "save_list_snapshot", broken)
        env.repo.changed, env.repo.removed = [], {WHITE.key: 1.0}
        await env.refresher.refresh()
    assert (env.lists.origin, saved(env)) == ("db", None)
    assert "OSError" in caplog.text and "secret" not in caplog.text
    env.repo.changed, env.repo.removed = [auto(PARTNER)], {}  # does not put it off
    await env.refresher.refresh()
    assert saved(env) == {"@spam.example", PARTNER}


async def test_no_snapshot_is_written_without_the_database(env: Setup) -> None:
    env.repo.fail = True
    env.lists.note_sent(JANO, [PARTNER], 365)
    await env.refresher.refresh()
    assert saved(env) is None
