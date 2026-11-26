# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33, part 3: per-network admission to the shared check thread pool. A client
network may hold at most ``per_network`` running jobs; its further jobs wait behind its own,
never in front of other networks' jobs (round robin). A job that could not finish in time
because it waited for its own network's share is self-inflicted (``ShareTimeout``); one
delayed by other networks keeps the plain timeout."""
from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from asspng.checks.pool import CheckPool, PoolBusy, ShareTimeout, Ticket, default_share


class Gate:
    """Blocking jobs that end when the test opens their gate; records the start order."""

    def __init__(self) -> None:
        self.started: list[str] = []
        self.events: dict[str, threading.Event] = {}
        self.lock = threading.Lock()

    def job(self, name: str) -> Callable[[], str]:
        event = self.events.setdefault(name, threading.Event())

        def run() -> str:
            with self.lock:
                self.started.append(name)
            event.wait(10)
            return name
        return run

    def open(self, name: str) -> None:
        self.events[name].set()

    def open_all(self) -> None:
        for event in self.events.values():
            event.set()


@pytest.fixture
def gate() -> Iterator[Gate]:
    g = Gate()
    yield g
    g.open_all()


async def until(condition: Callable[[], bool], timeout_s: float = 2.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        await asyncio.sleep(0.005)


def test_the_default_share_is_a_quarter_of_the_threads() -> None:
    assert [default_share(n) for n in (1, 3, 4, 8, 9, 32)] == [1, 1, 1, 2, 2, 8]
    assert CheckPool(8, 4).per_network == 2
    assert CheckPool(8, 4, per_network=3).per_network == 3


async def test_a_network_holds_at_most_its_share(gate: Gate) -> None:
    pool = CheckPool(4, 8, per_network=1)
    try:
        a = [asyncio.ensure_future(pool.run(gate.job(f"a{n}"), timeout_s=5, net="A"))
             for n in range(3)]
        b = asyncio.ensure_future(pool.run(gate.job("b"), timeout_s=5, net="B"))
        await until(lambda: len(gate.started) == 2)
        await asyncio.sleep(0.05)
        assert sorted(gate.started) == ["a0", "b"]  # A's others wait, B does not
        gate.open("a0")
        await until(lambda: len(gate.started) == 3)
        assert gate.started[-1] == "a1"
        gate.open_all()
        assert await asyncio.gather(*a, b) == ["a0", "a1", "a2", "b"]
    finally:
        pool.close()


async def test_networks_take_turns(gate: Gate) -> None:
    """Round robin: with one thread, an attacking network's queue never delays another
    network's job by more than the job running now."""
    pool = CheckPool(1, 16, per_network=1)
    try:
        jobs = [asyncio.ensure_future(pool.run(gate.job(name), timeout_s=5, net=name[0]))
                for name in ("a0", "a1", "a2", "a3", "b0", "b1", "c0")]
        await until(lambda: gate.started == ["a0"])
        for _ in range(6):
            running = gate.started[-1]
            gate.open(running)
            await until(lambda: gate.started[-1] != running or len(gate.started) == 7)
        gate.open_all()
        await asyncio.gather(*jobs)
        assert gate.started == ["a0", "b0", "c0", "a1", "b1", "a2", "a3"]
    finally:
        pool.close()


async def test_waiting_for_its_own_network_is_self_inflicted(gate: Gate) -> None:
    pool = CheckPool(4, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5, net="A"))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        started = time.monotonic()
        with pytest.raises(ShareTimeout):
            await pool.run(gate.job("late"), timeout_s=0.2, net="A", ticket=ticket)
        assert time.monotonic() - started < 0.4
        assert ticket.done and ticket.started is None and ticket.own_wait >= 0.19
        assert "late" not in gate.started  # withdrawn: it never runs
        gate.open("hold")
        assert await holder == "hold"
    finally:
        pool.close()


async def test_waiting_for_other_networks_keeps_the_plain_timeout(gate: Gate) -> None:
    pool = CheckPool(1, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5, net="B"))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        with pytest.raises(TimeoutError) as info:
            await pool.run(gate.job("late"), timeout_s=0.2, net="A", ticket=ticket)
        assert not isinstance(info.value, ShareTimeout)
        assert ticket.done and ticket.own_wait == 0.0
        gate.open("hold")
        await holder
    finally:
        pool.close()


async def test_a_job_that_started_too_late_is_self_inflicted(gate: Gate) -> None:
    """A network's own job that ends just before the next one's deadline must not turn the
    next one into a plain timeout: what counts is the time it waited for its network."""
    pool = CheckPool(4, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5, net="A"))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        late = asyncio.ensure_future(pool.run(gate.job("late"), timeout_s=0.3, net="A",
                                              ticket=ticket))
        await asyncio.sleep(0.25)
        gate.open("hold")  # the share frees with 0.05 s left: "late" starts and overruns
        with pytest.raises(ShareTimeout):
            await late
        assert ticket.started is not None and ticket.own_wait >= 0.2
        assert not ticket.done  # still running in its thread, still A's
        gate.open("late")
        await until(lambda: ticket.done)
        await holder
    finally:
        pool.close()


async def test_an_abandoned_job_keeps_its_networks_share(gate: Gate) -> None:
    """A job abandoned by a timeout counts until its function returns: a network's hanging
    jobs (SPF whose DNS hangs) fill its own share, not the pool."""
    pool = CheckPool(4, 8, per_network=1)
    try:
        hang = Ticket()
        with pytest.raises(TimeoutError) as info:
            await pool.run(gate.job("hang"), timeout_s=0.05, net="A", ticket=hang)
        assert not isinstance(info.value, ShareTimeout)  # A held nothing before
        with pytest.raises(ShareTimeout):
            await pool.run(gate.job("next"), timeout_s=0.1, net="A")
        assert await pool.run(lambda: "other", timeout_s=1, net="B") == "other"
        assert not hang.done
        gate.open("hang")
        await until(lambda: hang.done)
        assert await pool.run(lambda: "again", timeout_s=1, net="A") == "again"
        assert gate.started == ["hang"]
    finally:
        pool.close()


async def test_a_cancelled_job_that_waited_never_runs(gate: Gate) -> None:
    pool = CheckPool(1, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5, net="B"))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        waiting = asyncio.ensure_future(pool.run(gate.job("gone"), timeout_s=5, net="A",
                                                 ticket=ticket))
        await asyncio.sleep(0.05)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        assert ticket.done
        gate.open("hold")
        await holder
        assert await pool.run(lambda: "next", timeout_s=1, net="A") == "next"
        assert gate.started == ["hold"]
    finally:
        pool.close()


async def test_a_full_pool_is_busy(gate: Gate) -> None:
    overflows: list[int] = []
    pool = CheckPool(1, 1, on_overflow=lambda: overflows.append(1), per_network=1)
    try:
        first = asyncio.ensure_future(pool.run(gate.job("a"), timeout_s=5, net="A"))
        second = asyncio.ensure_future(pool.run(gate.job("b"), timeout_s=5, net="B"))
        await until(lambda: gate.started == ["a"])
        ticket = Ticket()
        with pytest.raises(PoolBusy):
            await pool.run(gate.job("c"), timeout_s=5, net="C", ticket=ticket)
        assert overflows == [1] and pool.overflows == 1 and ticket.done
        gate.open_all()
        assert await asyncio.gather(first, second) == ["a", "b"]
    finally:
        pool.close()


async def test_a_failing_job_frees_its_share() -> None:
    pool = CheckPool(2, 2, per_network=1)

    def fail() -> None:
        raise ValueError("boom")
    try:
        with pytest.raises(ValueError):
            await pool.run(fail, timeout_s=1, net="A")
        assert await pool.run(lambda: 1, timeout_s=1, net="A") == 1
    finally:
        pool.close()


async def test_a_closed_pool_refuses_jobs() -> None:
    pool = CheckPool(2, 2)
    pool.close()
    ticket = Ticket()
    with pytest.raises(RuntimeError):
        await pool.run(lambda: 1, timeout_s=1, net="A", ticket=ticket)
    assert ticket.done
