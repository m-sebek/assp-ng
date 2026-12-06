# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R36: the process-wide loop-lag monitor and the LATE rule. A heartbeat on the event
loop every 50 ms records each stall (it ran more than 50 ms after its schedule) as an
interval in a bounded ring; ``stalled_between`` gives the stalled seconds of a window. An
outcome decided by a timer is LATE when the timer fired at least 100 ms after its deadline
or the window held at least 100 ms of stall."""
from __future__ import annotations

import asyncio
import logging
import time

import pytest

from asspng.net import looplag
from asspng.net.looplag import LATE_S, LoopLag, late


async def test_a_stall_is_recorded_with_its_interval() -> None:
    lag = LoopLag()
    lag.start()
    try:
        await asyncio.sleep(0.12)
        before = time.monotonic()
        time.sleep(0.4)  # the loop is blocked
        after = time.monotonic()
        await asyncio.sleep(0.12)
        stalled = lag.stalled_between(before - 0.1, after + 0.1)
        blocked = after - before  # time.sleep may overshoot on a busy host
        # the stall is recorded from the previous beat (50 ms) to the beat after it
        assert blocked - 0.1 <= stalled <= blocked + 0.1, (blocked, stalled)
        assert lag.stalled_between(after + 1, after + 2) == 0.0
        assert lag.stalled_between(before, before + 0.1) <= 0.1 + 1e-9
    finally:
        await lag.stop()


async def test_an_on_time_loop_records_nothing() -> None:
    lag = LoopLag()
    lag.start()
    try:
        started = time.monotonic()
        await asyncio.sleep(0.3)
        assert lag.stalled_between(started, time.monotonic()) == 0.0
    finally:
        await lag.stop()


async def test_a_long_stall_warns_once_and_counts(caplog: pytest.LogCaptureFixture) -> None:
    counted: list[float] = []
    lag = LoopLag(on_stall=counted.append)
    lag.start()
    try:
        await asyncio.sleep(0.08)
        with caplog.at_level(logging.WARNING, logger="asspng.net.looplag"):
            time.sleep(0.3)
            await asyncio.sleep(0.12)
        time.sleep(0.12)  # below 250 ms: recorded, not warned
        await asyncio.sleep(0.12)
        assert len(counted) == 1 and counted[0] >= 0.25
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1 and "event loop stalled" in warnings[0].getMessage()
    finally:
        await lag.stop()


def test_the_ring_keeps_the_last_256_stalls() -> None:
    lag = LoopLag()
    for n in range(300):
        lag.record(float(n), n + 0.5)
    assert lag.stalled_between(0.0, 44.0) == 0.0  # the oldest are gone
    assert lag.stalled_between(44.0, 300.0) == pytest.approx(256 * 0.5)


def test_the_late_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    lag = LoopLag()
    monkeypatch.setattr(looplag, "LOOP_LAG", lag)
    assert LATE_S == 0.1
    assert not late(10.0, 13.0, now=13.05)  # on time, no stall
    assert late(10.0, 13.0, now=13.1)  # the timer fired 100 ms after its deadline
    lag.record(11.0, 11.12)
    assert late(10.0, 13.0, now=13.0)  # 120 ms of stall inside the window
    assert not late(12.0, 13.0, now=13.0)  # that stall was before this window


async def test_a_stall_in_progress_counts_before_the_heartbeat_runs() -> None:
    """Review R36 C1: after a stall the resolver's task can run before the heartbeat in the
    same loop iteration, so a stall the heartbeat has not recorded yet must count: the beat
    that is overdue marks the stall in progress."""
    lag = LoopLag()
    lag.start()
    try:
        await asyncio.sleep(0.12)
        seen: list[float] = []
        before = time.monotonic()

        def stall_then_ask() -> None:
            time.sleep(0.3)
            seen.append(lag.stalled_between(before, time.monotonic()))
        asyncio.get_running_loop().call_soon(stall_then_ask)
        await asyncio.sleep(0.12)
        assert 0.25 <= seen[0] <= 0.4, seen
    finally:
        await lag.stop()


async def test_a_stall_is_recorded_from_the_previous_beat() -> None:
    """Review R36 N3: the stall may begin right after the previous beat ran, up to 50 ms
    before the late beat's schedule; the recorded interval starts at the previous beat (a
    150 ms sleep was recorded as 0.101 s)."""
    lag = LoopLag()
    lag.start()
    try:
        await asyncio.sleep(0.12)
        before = time.monotonic()
        time.sleep(0.15)
        after = time.monotonic()
        await asyncio.sleep(0.12)
        assert lag.stalled_between(before - 0.1, after + 0.1) >= 0.15
    finally:
        await lag.stop()
