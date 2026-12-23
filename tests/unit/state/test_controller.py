# SPDX-License-Identifier: GPL-3.0-or-later
import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from asspng.checks import statewait
from asspng.checks.statewait import ask_state
from asspng.state import MemoryStore, StateError, StateStore, StateTypeError
from asspng.state.controller import StateController, StateMode
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_engine import Env

N, D, T = StateMode.NORMAL, StateMode.DEGRADED, StateMode.TEMPFAIL


class FlakyStore(MemoryStore):
    """A working ``MemoryStore`` that raises ``error`` from every operation while set."""

    def __init__(self, clock: FakeClock) -> None:
        super().__init__(max_entries=1000, clock=clock.now)
        self.error: BaseException | None = None
        self.calls = 0

    def _hit(self) -> None:
        self.calls += 1
        if self.error is not None:
            raise self.error

    async def incr_window(self, key: str, window_s: int) -> int:
        self._hit()
        return await super().incr_window(key, window_s)

    async def incr(self, key: str, ttl_s: int | None) -> int:
        self._hit()
        return await super().incr(key, ttl_s)

    async def get(self, key: str) -> str | None:
        self._hit()
        return await super().get(key)

    async def get_hash(self, key: str) -> dict[str, str]:
        self._hit()
        return await super().get_hash(key)

    async def find_hashes(self, keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
        self._hit()
        return await super().find_hashes(keys)

    async def set_hash(self, key: str, values: Mapping[str, str], ttl_s: int | None) -> None:
        self._hit()
        await super().set_hash(key, values, ttl_s)

    async def update_hash(self, key: str, *, add: Mapping[str, int], values: Mapping[str, str],
                          defaults: Mapping[str, str], ttl_s: int | None,
                          max_fields: int | None = None) -> dict[str, int]:
        self._hit()
        return await super().update_hash(key, add=add, values=values, defaults=defaults,
                                         ttl_s=ttl_s, max_fields=max_fields)

    async def delete(self, *keys: str) -> int:
        self._hit()
        return await super().delete(*keys)

    async def keys(self, pattern: str) -> list[str]:
        self._hit()
        return await super().keys(pattern)

    async def ttl(self, key: str) -> int | None:
        self._hit()
        return await super().ttl(key)

    async def ping(self) -> None:
        self._hit()

    async def publish(self, channel: str, message: str) -> None:
        self._hit()


@dataclass
class Rig:
    ctl: StateController
    primary: FlakyStore
    fallback: FlakyStore
    changes: list[tuple[StateMode, StateMode, str]] = field(default_factory=list)

    def primary_down(self, error: BaseException | None = None) -> None:
        self.primary.error = error if error is not None else StateError("redis down")

    async def degrade(self) -> None:
        self.primary_down()
        for _ in range(3):
            await self.ctl.incr("n", None)
        assert self.ctl.mode is D


def make(clock: FakeClock, **kwargs: Any) -> Rig:
    primary, fallback = FlakyStore(clock), FlakyStore(clock)
    changes: list[tuple[StateMode, StateMode, str]] = []
    ctl = StateController(
        primary,
        fallback,
        clock=clock.now,
        on_change=lambda old, new, reason: changes.append((old, new, reason)),
        **kwargs,
    )
    return Rig(ctl, primary, fallback, changes)


# One call of every StateStore protocol method.
CALLS: dict[str, Callable[[StateStore], Awaitable[object]]] = {
    "incr_window": lambda s: s.incr_window("k", 60),
    "incr": lambda s: s.incr("k", 60),
    "get": lambda s: s.get("k"),
    "get_hash": lambda s: s.get_hash("h"),
    "find_hashes": lambda s: s.find_hashes(["h", "u"]),
    "set_hash": lambda s: s.set_hash("h", {"a": "1"}, 60),
    "update_hash": lambda s: s.update_hash("u", add={"n": 1}, values={}, defaults={}, ttl_s=60),
    "delete": lambda s: s.delete("k", "h"),
    "keys": lambda s: s.keys("*"),
    "ttl": lambda s: s.ttl("k"),
    "ping": lambda s: s.ping(),
    "publish": lambda s: s.publish("events", "hello"),
}


async def test_single_failure_stays_normal_uses_fallback(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.fallback.incr("k", None)  # the fallback already holds k=1
    rig.primary_down()
    assert await rig.ctl.incr("k", None) == 2
    assert rig.ctl.mode is N
    assert rig.changes == []
    rig.primary.error = None
    assert await rig.ctl.get("k") is None  # healthy again: answered by primary
    assert rig.ctl.mode is N


async def test_any_exception_from_primary_is_a_failure(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.primary_down(ConnectionResetError("boom"))
    assert await rig.ctl.incr("k", None) == 1
    rig.primary_down(RuntimeError("bug"))
    await rig.ctl.incr("k", None)
    assert rig.ctl.mode is N
    rig.primary_down(OSError("unreachable"))
    assert await rig.ctl.incr("k", None) == 3
    assert rig.ctl.mode is D


async def test_three_failures_degrade(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.primary_down()
    assert await rig.ctl.incr("k", None) == 1
    assert await rig.ctl.incr("k", None) == 2
    assert rig.ctl.mode is N
    assert await rig.ctl.incr("k", None) == 3  # the switching operation is still answered
    assert rig.ctl.mode is D
    assert rig.changes == [(N, D, "3 consecutive redis failures")]
    rig.primary.error = None
    primary_calls = rig.primary.calls
    assert await rig.ctl.incr("k", None) == 4  # DEGRADED: primary is not used any more
    assert rig.primary.calls == primary_calls


async def test_failures_to_degrade_is_configurable(fake_clock: FakeClock) -> None:
    rig = make(fake_clock, failures_to_degrade=5)
    rig.primary_down()
    for _ in range(4):
        await rig.ctl.incr("k", None)
    assert rig.ctl.mode is N
    await rig.ctl.incr("k", None)
    assert rig.changes == [(N, D, "5 consecutive redis failures")]


async def test_two_seconds_degrade(fake_clock: FakeClock) -> None:
    rig = make(fake_clock, failures_to_degrade=100)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    fake_clock.advance(1.5)
    await rig.ctl.incr("k", None)
    assert rig.ctl.mode is N
    fake_clock.advance(0.5)
    assert await rig.ctl.incr("k", None) == 3
    assert rig.ctl.mode is D
    assert rig.changes == [(N, D, "redis unreachable for 2.0s")]


async def test_success_resets_failure_count_and_time(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    await rig.ctl.incr("k", None)
    rig.primary.error = None
    await rig.ctl.get("k")
    fake_clock.advance(10)
    rig.primary_down()
    await rig.ctl.incr("k", None)  # 1st failure again, and the 2 s window starts anew
    await rig.ctl.incr("k", None)
    assert rig.ctl.mode is N
    assert rig.changes == []


async def test_strict_goes_tempfail(fake_clock: FakeClock) -> None:
    rig = make(fake_clock, strict=True)
    rig.primary_down()
    assert await rig.ctl.incr("k", None) == 1
    assert await rig.ctl.incr("k", None) == 2
    with pytest.raises(StateError, match="TEMPFAIL"):
        await rig.ctl.incr("k", None)
    assert rig.ctl.mode is T
    assert rig.changes == [(N, T, "3 consecutive redis failures")]
    assert await rig.fallback.get("k") == "2"  # the switching operation was not applied


async def test_strict_time_limit_goes_tempfail(fake_clock: FakeClock) -> None:
    rig = make(fake_clock, strict=True, unreachable_s=1.0)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    fake_clock.advance(1.0)
    with pytest.raises(StateError):
        await rig.ctl.incr("k", None)
    assert rig.changes == [(N, T, "redis unreachable for 1.0s")]


async def test_fallback_error_tempfail(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    rig.fallback.error = MemoryError()
    with pytest.raises(StateError, match="TEMPFAIL"):
        await rig.ctl.get("n")
    assert rig.ctl.mode is T
    assert rig.changes[-1] == (D, T, "fallback store failed")


async def test_fallback_error_in_normal_tempfails(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.primary_down()
    rig.fallback.error = StateError("memory broken")
    with pytest.raises(StateError, match="TEMPFAIL"):
        await rig.ctl.incr("k", None)
    assert rig.ctl.mode is T
    assert rig.changes == [(N, T, "fallback store failed")]


async def test_type_error_from_primary_is_not_a_failure(
    fake_clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    rig = make(fake_clock)
    await rig.primary.set_hash("secret-key", {"a": "1"}, None)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    await rig.ctl.incr("k", None)  # 2 failures so far
    rig.primary.error = None
    caplog.clear()  # drop the WARNINGs of the 2 failures
    with caplog.at_level(logging.ERROR, logger="asspng.state.controller"):
        for _ in range(3):
            with pytest.raises(StateTypeError):
                await rig.ctl.get("secret-key")  # propagates: not answered by fallback
    assert rig.ctl.mode is N
    assert rig.fallback.calls == 2
    assert [r.levelno for r in caplog.records] == [logging.ERROR] * 3
    assert "get" in caplog.records[0].getMessage()
    assert "StateTypeError" in caplog.records[0].getMessage()
    assert all("secret-key" not in r.getMessage() for r in caplog.records)
    rig.primary_down()
    await rig.ctl.incr("k", None)  # the count was not reset: this is the 3rd failure
    assert rig.changes == [(N, D, "3 consecutive redis failures")]


async def test_type_error_from_fallback_when_degraded_is_not_tempfail(
    fake_clock: FakeClock,
) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    await rig.ctl.set_hash("h", {"a": "1"}, None)
    with pytest.raises(StateTypeError):
        await rig.ctl.get("h")
    assert rig.ctl.mode is D
    assert rig.changes == [(N, D, "3 consecutive redis failures")]
    assert await rig.ctl.get_hash("h") == {"a": "1"}  # still served from memory


async def test_type_error_from_fallback_in_normal_is_not_tempfail(
    fake_clock: FakeClock,
) -> None:
    rig = make(fake_clock)
    await rig.fallback.set_hash("h", {"a": "1"}, None)
    rig.primary_down()
    with pytest.raises(StateTypeError):
        await rig.ctl.get("h")
    assert rig.ctl.mode is N
    assert rig.changes == []


@pytest.mark.parametrize("name", list(CALLS))
async def test_tempfail_raises_without_touching_stores(fake_clock: FakeClock, name: str) -> None:
    rig = make(fake_clock)
    rig.ctl.force_tempfail("test")
    with pytest.raises(StateError, match=r"^state unavailable \(TEMPFAIL\)$"):
        await CALLS[name](rig.ctl)
    assert (rig.primary.calls, rig.fallback.calls) == (0, 0)


@pytest.mark.parametrize("name", list(CALLS))
async def test_every_method_falls_back_on_primary_failure(
    fake_clock: FakeClock, name: str
) -> None:
    rig = make(fake_clock)
    rig.primary_down()
    await CALLS[name](rig.ctl)
    assert (rig.primary.calls, rig.fallback.calls) == (1, 1)


@pytest.mark.parametrize("name", list(CALLS))
async def test_every_method_uses_only_fallback_when_degraded(
    fake_clock: FakeClock, name: str
) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    rig.primary.error = None
    before = (rig.primary.calls, rig.fallback.calls)
    await CALLS[name](rig.ctl)
    assert (rig.primary.calls, rig.fallback.calls) == (before[0], before[1] + 1)


async def test_methods_pass_arguments_and_results_through(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    ctl = rig.ctl
    assert await ctl.incr_window("w", 30) == 1
    assert await ctl.incr("c", None) == 1
    assert await ctl.get("c") == "1"
    await ctl.set_hash("h", {"a": "1"}, 60)
    assert await ctl.get_hash("h") == {"a": "1"}
    assert await ctl.ttl("w") == 30
    assert sorted(await ctl.keys("*")) == ["c", "h", "w"]
    assert await ctl.delete("c", "h", "missing") == 2
    await ctl.ping()
    await ctl.publish("events", "x")
    assert sorted(await rig.primary.keys("*")) == ["w"]
    assert rig.fallback.calls == 0


async def test_find_hashes_of_the_primary_is_complete(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.ctl.set_hash("h", {"a": "1"}, None)
    assert await rig.ctl.find_hashes(["h", "missing"]) == ([{"a": "1"}, {}], True)
    assert rig.fallback.calls == 0


async def test_find_hashes_of_a_failing_primary_is_incomplete(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.fallback.set_hash("h", {"a": "2"}, None)
    rig.primary_down()
    for _ in range(2):
        assert await rig.ctl.find_hashes(["h", "missing"]) == ([{"a": "2"}, {}], False)
    assert rig.ctl.mode is N
    # It counts as a failure like any operation, and the switching call is answered.
    assert await rig.ctl.find_hashes(["h"]) == ([{"a": "2"}], False)
    assert rig.changes == [(N, D, "3 consecutive redis failures")]


async def test_find_hashes_when_degraded_and_after_recovery(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    rig.primary.error = None
    await rig.ctl.set_hash("h", {"a": "1"}, None)  # written while degraded
    assert await rig.ctl.find_hashes(["h", "missing"]) == ([{"a": "1"}, {}], False)
    await rig.ctl.probe()
    assert await rig.ctl.find_hashes(["h"]) == ([{}], True)


async def test_find_hashes_success_resets_the_failure_count(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    await rig.ctl.incr("k", None)
    rig.primary.error = None
    await rig.ctl.find_hashes(["h"])
    rig.primary_down()
    await rig.ctl.incr("k", None)
    await rig.ctl.incr("k", None)
    assert rig.ctl.mode is N


async def test_find_hashes_type_error_passes_through(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.ctl.incr("c", None)
    with pytest.raises(StateTypeError):
        await rig.ctl.find_hashes(["c"])
    assert rig.ctl.mode is N
    assert rig.fallback.calls == 0


async def test_find_hashes_that_was_waiting_when_another_call_degraded(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make(fake_clock)
    await rig.fallback.set_hash("h", {"a": "2"}, None)
    gate = asyncio.Event()

    async def slow_failing_find(keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
        await gate.wait()
        raise StateError("redis timeout")

    monkeypatch.setattr(rig.primary, "find_hashes", slow_failing_find)
    task = asyncio.create_task(rig.ctl.find_hashes(["h"]))
    await asyncio.sleep(0)  # the operation now waits on primary
    await rig.degrade()
    gate.set()
    assert await task == ([{"a": "2"}], False)
    assert rig.changes == [(N, D, "3 consecutive redis failures")]


@pytest.mark.parametrize("mode", [N, D, T])
async def test_find_hashes_of_no_keys_asks_no_store(
    fake_clock: FakeClock, mode: StateMode
) -> None:
    rig = make(fake_clock)
    if mode is D:
        await rig.degrade()
    elif mode is T:
        rig.ctl.force_tempfail("test")
    before = (rig.primary.calls, rig.fallback.calls)
    assert await rig.ctl.find_hashes([]) == ([], True)
    assert (rig.primary.calls, rig.fallback.calls) == before


async def test_find_hashes_of_no_keys_keeps_the_failure_count(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    await rig.ctl.incr("k", None)
    await rig.ctl.find_hashes([])
    await rig.ctl.incr("k", None)
    assert rig.ctl.mode is D


async def test_max_fields_reaches_both_stores(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)

    async def write(name: str) -> None:
        await rig.ctl.update_hash("h", add={}, values={name: "1"}, defaults={}, ttl_s=60,
                                  max_fields=1)

    await write("a")
    await write("b")
    assert await rig.primary.get_hash("h") == {"a": "1"}
    await rig.degrade()
    await write("c")
    await write("d")
    assert await rig.fallback.get_hash("h") == {"c": "1"}


async def test_in_flight_failure_does_not_leave_tempfail(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make(fake_clock, failures_to_degrade=1)
    gate = asyncio.Event()

    async def slow_failing_incr(key: str, ttl_s: int | None) -> int:
        await gate.wait()
        raise StateError("redis timeout")

    monkeypatch.setattr(rig.primary, "incr", slow_failing_incr)
    task = asyncio.create_task(rig.ctl.incr("k", None))
    await asyncio.sleep(0)  # the operation now waits on primary
    rig.ctl.force_tempfail("memory soft limit reached")
    gate.set()
    with pytest.raises(StateError, match="TEMPFAIL"):
        await task
    assert rig.ctl.mode is T
    assert rig.changes == [(N, T, "memory soft limit reached")]
    assert rig.fallback.calls == 0


# --- a primary that hangs: the caller gives up before the store reports a timeout -------------


async def hang(key: str) -> str | None:
    await asyncio.Event().wait()
    return None


class HangingRig:
    """A controller whose primary never answers a ``get``. ``steady`` is its monotonic clock;
    its wall clock is the fixture ``fake_clock``."""

    def __init__(self, clock: FakeClock, monkeypatch: pytest.MonkeyPatch, boot: float = 100.0,
                 **kwargs: Any) -> None:
        self.steady = FakeClock(boot)
        self.rig = make(clock, monotonic=self.steady.now, **kwargs)
        self.ctl, self.changes = self.rig.ctl, self.rig.changes
        monkeypatch.setattr(self.rig.primary, "get", hang)

    async def started(self) -> asyncio.Task[str | None]:
        """An operation that waits for its store."""
        task = asyncio.ensure_future(self.ctl.get("secret-key"))
        await asyncio.sleep(0)
        assert not task.done()
        return task

    async def cancelled(self, after_s: float, task: asyncio.Task[str | None] | None = None
                        ) -> None:
        """An operation that its caller cancels after ``after_s``; the caller sees that."""
        task = task or await self.started()
        self.steady.advance(after_s)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.parametrize("after_s", [0.5, 1.0])
async def test_a_primary_that_hangs_degrades(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, after_s: float
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch)
    await hanging.cancelled(after_s)
    await hanging.cancelled(after_s)
    assert hanging.ctl.mode is N
    await hanging.cancelled(after_s)
    assert hanging.changes == [(N, D, "3 consecutive redis failures")]
    assert hanging.rig.fallback.calls == 0  # nobody waits for an answer any more
    assert await hanging.ctl.incr("k", None) == 1  # the next one is answered by the fallback
    assert (hanging.rig.primary.calls, hanging.rig.fallback.calls) == (0, 1)


async def test_a_primary_that_hangs_tempfails_when_strict(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch, strict=True)
    for _ in range(3):
        await hanging.cancelled(1.0)
    assert hanging.changes == [(N, T, "3 consecutive redis failures")]
    with pytest.raises(StateError, match="TEMPFAIL"):
        await hanging.ctl.get("k")


async def test_a_primary_that_hangs_is_unreachable_since_its_first_failure(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch)
    await hanging.cancelled(1.0)
    fake_clock.advance(2.0)
    await hanging.cancelled(1.0)
    assert hanging.changes == [(N, D, "redis unreachable for 2.0s")]


async def test_an_operation_cancelled_soon_is_not_a_failure(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The client went away, for example: that says nothing about the store. The time is a
    monotonic clock's: a step of the wall clock is not the store's."""
    hanging = HangingRig(fake_clock, monkeypatch)
    for _ in range(3):
        task = await hanging.started()
        fake_clock.advance(3600)
        await hanging.cancelled(0.49, task)
    assert hanging.changes == [] and caplog.records == []
    assert hanging.rig.fallback.calls == 0
    await hanging.cancelled(0.5)
    await hanging.cancelled(0.5)
    assert hanging.ctl.mode is N  # they left no count behind, either


async def test_an_operation_cancelled_soon_keeps_the_failure_count(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch)
    for after_s in (0.5, 0.5, 0.1):
        await hanging.cancelled(after_s)
    assert hanging.ctl.mode is N
    await hanging.cancelled(0.5)
    assert hanging.ctl.mode is D


async def test_a_success_resets_the_count_of_a_primary_that_hangs(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch)
    for _ in range(2):
        await hanging.cancelled(0.5)
        await hanging.cancelled(0.5)
        await hanging.ctl.incr("k", None)
    assert hanging.changes == []


@pytest.mark.parametrize("starts", [(0.0, 0.0, 0.0), (0.0, 0.1, 0.4)],
                         ids=["at once", "some 100 ms apart"])
@pytest.mark.parametrize("together", [True, False], ids=["one end", "an end each"])
async def test_operations_that_hang_side_by_side_are_one_failure(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    starts: tuple[float, ...], together: bool
) -> None:
    """Ruling F10a. They report one event: a single reply that is late for all of them must not
    switch to the empty memory. Each waits for a second, or all are cancelled together."""
    hanging = HangingRig(fake_clock, monkeypatch)
    tasks, now = [], 0.0
    for start in starts:
        hanging.steady.advance(start - now)
        tasks.append(await hanging.started())
        now = start
    for start, task in zip(starts, tasks):
        end = 1.0 + (starts[-1] if together else start)
        await hanging.cancelled(end - now, task)
        now = end
    assert hanging.changes == []
    assert [r.getMessage() for r in caplog.records] == [
        "redis state operation failed (CancelledError)"]
    await hanging.cancelled(1.0)
    assert hanging.ctl.mode is N  # two failures
    await hanging.cancelled(1.0)
    assert hanging.changes == [(N, D, "3 consecutive redis failures")]


@pytest.mark.parametrize("settings, waits, reason", [
    ({}, 3, "3 consecutive redis failures"),
    ({"failures_to_degrade": 5}, 3, "redis unreachable for 2.0s"),
    ({"failures_to_degrade": 5, "unreachable_s": 60.0}, 5, "5 consecutive redis failures"),
], ids=["count", "time", "count alone"])
async def test_a_busy_server_leaves_a_primary_that_hangs(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any],
    waits: int, reason: str
) -> None:
    """A new operation starts every quarter of a second, and each gives up after a second: they
    always overlap, but the hang still counts once in every wait."""
    hanging = HangingRig(fake_clock, monkeypatch, **settings)
    running: list[asyncio.Task[str | None]] = []
    quarters = 0
    while hanging.ctl.mode is N and quarters < 100:
        if len(running) == 4:
            await hanging.cancelled(0.0, running.pop(0))
        if hanging.ctl.mode is N:
            running.append(await hanging.started())
            quarters += 1
            hanging.steady.advance(0.25)
            fake_clock.advance(0.25)
    assert hanging.changes == [(N, D, reason)]
    assert quarters == 4 * waits
    for task in running:  # they waited since before the switch
        await hanging.cancelled(0.25, task)
    assert len(hanging.changes) == 1


@pytest.mark.parametrize("boot", [-1e6, 0.0, 1e9])
async def test_the_first_hang_counts_on_any_monotonic_clock(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, boot: float
) -> None:
    """Such a clock may start anywhere."""
    hanging = HangingRig(fake_clock, monkeypatch, boot, failures_to_degrade=1)
    await hanging.cancelled(0.5)
    assert hanging.ctl.mode is D


async def test_errors_and_hanging_operations_count_together(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch)
    await hanging.cancelled(0.5)
    hanging.rig.primary_down()
    await hanging.ctl.incr("k", None)
    assert hanging.ctl.mode is N
    await hanging.cancelled(0.5)
    assert hanging.changes == [(N, D, "3 consecutive redis failures")]


async def test_an_operation_cancelled_in_degraded_counts_nothing(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Neither one of the fallback nor one that waited for the primary since before."""
    hanging = HangingRig(fake_clock, monkeypatch)
    monkeypatch.setattr(hanging.rig.fallback, "get", hang)
    before = await hanging.started()
    await hanging.rig.degrade()
    caplog.clear()
    await hanging.cancelled(10.0)
    assert caplog.records == []
    await hanging.cancelled(10.0, before)
    assert hanging.changes == [(N, D, "3 consecutive redis failures")]
    hanging.rig.primary.error = None
    await hanging.ctl.probe()
    await hanging.cancelled(0.5)
    await hanging.cancelled(0.5)
    assert hanging.ctl.mode is N  # so only these two count


async def test_the_log_of_a_primary_that_hangs_names_no_key(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    hanging = HangingRig(fake_clock, monkeypatch)
    with caplog.at_level(logging.WARNING, logger="asspng.state.controller"):
        await hanging.cancelled(0.5)
    assert [r.getMessage() for r in caplog.records] == [
        "redis state operation failed (CancelledError)"]


async def test_messages_do_not_wait_for_a_primary_that_hangs_for_ever(
    fake_clock: FakeClock, etc_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ruling F10, on the real clocks. The check gives up before ``redis.op_timeout_ms`` ends
    the operation, so the primary never reports a failure itself."""
    monkeypatch.setattr(statewait, "STATE_WAIT_S", 0.6)
    rig = make(fake_clock)
    monkeypatch.setattr(rig.primary, "get", hang)
    await rig.fallback.incr("k", None)
    for _ in range(3):
        assert rig.ctl.mode is N
        assert await ask_state(Env(etc_dir).ctx, "trust", rig.ctl.get("k")) is None
    assert rig.changes == [(N, D, "3 consecutive redis failures")]
    started = time.monotonic()
    assert await ask_state(Env(etc_dir).ctx, "trust", rig.ctl.get("k")) == "1"
    assert time.monotonic() - started < scaled(0.3)


async def test_probe_recovers_and_clears(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    assert await rig.fallback.get("n") == "3"
    rig.primary.error = None
    await rig.ctl.probe()
    assert rig.ctl.mode is N
    assert rig.changes[-1] == (D, N, "redis recovered")
    assert await rig.fallback.get("n") is None  # memory state is discarded
    assert await rig.ctl.incr("n", None) == 1  # answered by primary again
    rig.primary_down()
    await rig.ctl.incr("n", None)
    await rig.ctl.incr("n", None)
    assert rig.ctl.mode is N  # failure counters were reset on recovery


async def test_probe_recovers_from_tempfail(fake_clock: FakeClock) -> None:
    rig = make(fake_clock, strict=True)
    rig.primary_down()
    await rig.ctl.incr("k", None)
    rig.primary.error = None
    rig.ctl.force_tempfail("memory soft limit reached")
    await rig.ctl.probe()
    assert rig.ctl.mode is N
    assert rig.changes == [(N, T, "memory soft limit reached"), (T, N, "redis recovered")]
    assert await rig.fallback.get("k") is None


async def test_probe_failure_stays_silent(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    changes = list(rig.changes)
    await rig.ctl.probe()
    await rig.ctl.probe()
    assert rig.ctl.mode is D
    assert rig.changes == changes
    assert await rig.fallback.get("n") == "3"  # memory state kept


async def test_concurrent_probes_recover_once(
    fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    rig.primary.error = None
    gates = [asyncio.Event(), asyncio.Event()]
    waiting = list(gates)

    async def gated_ping() -> None:
        await waiting.pop(0).wait()

    monkeypatch.setattr(rig.primary, "ping", gated_ping)
    first = asyncio.create_task(rig.ctl.probe())
    second = asyncio.create_task(rig.ctl.probe())
    await asyncio.sleep(0)  # both probes now wait for their ping
    gates[0].set()
    await first
    rig.primary_down()
    await rig.ctl.incr("k", None)  # NORMAL again: this failure is answered by fallback
    gates[1].set()
    await second  # must not clear fallback or notify a second time
    assert rig.changes[1:] == [(D, N, "redis recovered")]
    assert await rig.fallback.get("k") == "1"


async def test_probe_in_normal_does_nothing(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.fallback.incr("k", None)
    await rig.ctl.probe()
    assert rig.primary.calls == 0
    assert await rig.fallback.get("k") == "1"
    assert rig.changes == []


async def test_force_tempfail(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    rig.ctl.force_tempfail("operator request")
    rig.ctl.force_tempfail("again")  # already TEMPFAIL: no-op
    assert rig.ctl.mode is T
    assert rig.changes == [(N, T, "operator request")]

    rig = make(fake_clock)
    await rig.degrade()
    rig.ctl.force_tempfail("memory soft limit reached")
    assert rig.changes[-1] == (D, T, "memory soft limit reached")


async def test_on_change_called_with_reason(fake_clock: FakeClock) -> None:
    rig = make(fake_clock)
    await rig.degrade()
    rig.fallback.error = StateError("memory broken")
    with pytest.raises(StateError):
        await rig.ctl.get("n")
    with pytest.raises(StateError):  # TEMPFAIL again: no further change
        await rig.ctl.get("n")
    rig.primary.error = None
    await rig.ctl.probe()
    await rig.ctl.probe()  # NORMAL already: no further change
    assert rig.changes == [
        (N, D, "3 consecutive redis failures"),
        (D, T, "fallback store failed"),
        (T, N, "redis recovered"),
    ]


async def test_on_change_error_is_logged_and_ignored(
    fake_clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    primary, fallback = FlakyStore(fake_clock), FlakyStore(fake_clock)

    def broken(old: StateMode, new: StateMode, reason: str) -> None:
        raise RuntimeError("callback bug")

    ctl = StateController(
        primary, fallback, failures_to_degrade=1, clock=fake_clock.now, on_change=broken
    )
    primary.error = StateError("redis down")
    with caplog.at_level(logging.ERROR, logger="asspng.state.controller"):
        assert await ctl.incr("k", None) == 1
    assert ctl.mode is D
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert caplog.records[0].exc_info is not None


async def test_watchers_see_transitions_until_unwatched(
    fake_clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    """A session's debug tap watches the mode (spec 8.11); a failing watcher is logged and
    stops neither on_change nor the other watchers."""
    rig = make(fake_clock)
    seen: list[tuple[StateMode, StateMode, str]] = []

    def broken(old: StateMode, new: StateMode, reason: str) -> None:
        raise RuntimeError("watcher bug")

    unwatch = rig.ctl.watch(lambda old, new, reason: seen.append((old, new, reason)))
    unwatch_broken = rig.ctl.watch(broken)
    with caplog.at_level(logging.ERROR, logger="asspng.state.controller"):
        rig.ctl.force_tempfail("operator request")
    assert seen == rig.changes == [(N, T, "operator request")]
    assert len(caplog.records) == 1
    unwatch()
    unwatch_broken()
    unwatch()  # idempotent
    await rig.ctl.probe()
    assert rig.changes[-1] == (T, N, "redis recovered")
    assert seen == [(N, T, "operator request")]


async def test_primary_failure_log_names_the_underlying_error(
    fake_clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    # "StateError" alone hid that the failures under load were timeouts.
    rig = make(fake_clock)
    error = StateError("redis incr failed: TimeoutError")
    error.__cause__ = TimeoutError()
    rig.primary_down(error)
    with caplog.at_level(logging.WARNING, logger="asspng.state.controller"):
        await rig.ctl.incr("n", None)
    assert "redis state operation failed (StateError: TimeoutError)" in caplog.text
