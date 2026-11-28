# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33, part 3: per-network admission to the shared check thread pool. A client
network may hold at most ``per_network`` running jobs; its further jobs wait behind its own,
never in front of other networks' jobs (round robin). Ruling R34: the scheduler only decides
who waits; a job that could not finish in time times out the same way whoever's load held it
back (the check then counts it as not evaluated)."""
from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from asspng.checks.pool import CheckPool, PoolBusy, Ticket, default_share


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


async def test_a_networks_cheapest_waiting_job_goes_first(gate: Gate) -> None:
    """Ruling R34 (review B4): within one network the waiting jobs are served by their
    ``cost`` (the DKIM pool gives the message size), the cheapest first, equal costs in
    arrival order; jobs without a cost keep their arrival order."""
    pool = CheckPool(1, 16, per_network=1)
    try:
        jobs = [asyncio.ensure_future(pool.run(gate.job(name), timeout_s=5, net="A",
                                               cost=cost))
                for name, cost in (("run", 9), ("big", 50), ("small", 1), ("mid1", 10),
                                   ("tiny", 0), ("mid2", 10))]
        await until(lambda: gate.started == ["run"])
        for _ in range(5):
            running = gate.started[-1]
            gate.open(running)
            await until(lambda: gate.started[-1] != running or len(gate.started) == 6)
        gate.open_all()
        await asyncio.gather(*jobs)
        assert gate.started == ["run", "tiny", "small", "mid1", "mid2", "big"]
    finally:
        pool.close()


async def test_a_job_that_waited_half_its_time_goes_ahead_of_younger_ones(
        gate: Gate) -> None:
    """Review N3: smallest first had no aging, so a stream of a network's smaller jobs could
    starve its large one past its deadline. A job that has waited half of its time moves
    ahead of every younger job of its network."""
    pool = CheckPool(1, 16, per_network=1)
    try:
        running = asyncio.ensure_future(pool.run(gate.job("run"), timeout_s=5, net="A"))
        await until(lambda: gate.started == ["run"])
        big = asyncio.ensure_future(pool.run(gate.job("big"), timeout_s=1.0, net="A",
                                             cost=100))
        small = [asyncio.ensure_future(pool.run(gate.job(f"small{n}"), timeout_s=5,
                                                net="A", cost=1)) for n in range(3)]
        await asyncio.sleep(0.6)  # "big" has waited more than half of its 1 s
        gate.open("run")
        await until(lambda: len(gate.started) == 2)
        assert gate.started == ["run", "big"]
        gate.open_all()
        await asyncio.gather(running, big, *small)
        assert gate.started[2:] == ["small0", "small1", "small2"]
    finally:
        pool.close()


async def test_costs_never_reorder_the_networks(gate: Gate) -> None:
    """Across networks the round robin stays: a cheap job of A does not pass B's turn."""
    pool = CheckPool(1, 16, per_network=1)
    try:
        jobs = [asyncio.ensure_future(pool.run(gate.job(name), timeout_s=5, net=name[0],
                                               cost=cost))
                for name, cost in (("a0", 5), ("a1", 9), ("b0", 100), ("a2", 1))]
        await until(lambda: gate.started == ["a0"])
        for _ in range(3):
            running = gate.started[-1]
            gate.open(running)
            await until(lambda: gate.started[-1] != running or len(gate.started) == 4)
        gate.open_all()
        await asyncio.gather(*jobs)
        assert gate.started == ["a0", "b0", "a2", "a1"]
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


@pytest.mark.parametrize("holder_net", ["A", "B"], ids=["own-network", "other-network"])
async def test_a_job_held_back_times_out_whoever_holds_the_threads(
        gate: Gate, holder_net: str) -> None:
    """R33 called a job held back by its own network "self-inflicted" (``ShareTimeout``);
    ruling R34 removed that outcome: both are the same plain timeout, and the job that never
    started never runs."""
    pool = CheckPool(4 if holder_net == "A" else 1, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5,
                                                net=holder_net))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        started = time.monotonic()
        with pytest.raises(TimeoutError) as info:
            await pool.run(gate.job("late"), timeout_s=0.2, net="A", ticket=ticket)
        assert type(info.value) is TimeoutError
        assert time.monotonic() - started < 0.4
        assert ticket.done and ticket.started is None
        assert not hasattr(ticket, "own_wait")
        assert "late" not in gate.started  # withdrawn: it never runs
        gate.open("hold")
        assert await holder == "hold"
    finally:
        pool.close()


async def test_a_job_that_started_too_late_times_out_and_keeps_its_place(gate: Gate) -> None:
    pool = CheckPool(4, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5, net="A"))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        late = asyncio.ensure_future(pool.run(gate.job("late"), timeout_s=0.3, net="A",
                                              ticket=ticket))
        await asyncio.sleep(0.25)
        gate.open("hold")  # the share frees with 0.05 s left: "late" starts and overruns
        with pytest.raises(TimeoutError):
            await late
        assert ticket.started is not None
        assert not ticket.done  # still running in its thread, still A's
        gate.open("late")
        await until(lambda: ticket.done)
        await holder
    finally:
        pool.close()


async def test_a_job_that_gets_no_thread_within_its_start_time_is_withdrawn(
        gate: Gate) -> None:
    """``start_s``: a job must start within that time (ruling R34's SPF lane: then pyspf has
    its own full time); one that started keeps waiting up to ``timeout_s``."""
    pool = CheckPool(1, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(pool.run(gate.job("hold"), timeout_s=5, net="B"))
        await until(lambda: gate.started == ["hold"])
        ticket = Ticket()
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            await pool.run(gate.job("late"), timeout_s=5, start_s=0.1, net="A",
                           ticket=ticket)
        assert time.monotonic() - started < 0.3
        assert ticket.done and ticket.started is None and "late" not in gate.started
        gate.open("hold")
        await holder
        slow = Ticket()
        run = asyncio.ensure_future(pool.run(gate.job("slow"), timeout_s=5, start_s=0.1,
                                             net="A", ticket=slow))
        await asyncio.sleep(0.3)  # started at once, still running after its start time
        assert slow.started is not None and not run.done()
        gate.open("slow")
        assert await run == "slow"
    finally:
        pool.close()


async def test_an_abandoned_job_keeps_its_networks_share(gate: Gate) -> None:
    """A job abandoned by a timeout counts until its function returns: a network's hanging
    jobs (SPF whose DNS hangs) fill its own share, not the pool."""
    pool = CheckPool(4, 8, per_network=1)
    try:
        hang = Ticket()
        with pytest.raises(TimeoutError):
            await pool.run(gate.job("hang"), timeout_s=0.05, net="A", ticket=hang)
        with pytest.raises(TimeoutError):  # A's share is still held by "hang"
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
