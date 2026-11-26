# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded thread pool for blocking check work (pyspf, the message parse, regex searches; the
DKIM pool drives its worker processes from one too), with per-network admission (ruling R33).

At most ``threads + queue`` jobs may be unfinished at once. A job counts from submission
until its function returns in its thread, so a job abandoned by a timeout keeps its place.
Submissions beyond the bound raise ``PoolBusy`` at once.

Each job belongs to a client network (``net``: the relay origin's network for relay sessions,
else the session's). A network may hold at most ``per_network`` running jobs; its further
jobs wait behind its own, never in front of other networks' jobs. When a thread frees, it
goes to the first network that may start a job: first the networks that run none and were
not served since their jobs began to wait, in the order they began, then the others, least
recently served first. So an attacking network's backlog delays another network's job by
at most the jobs running when it arrives.

A job that waited for its own network's share for more than half of its time and did not
finish in time is self-inflicted: ``run`` raises ``ShareTimeout`` (a ``TimeoutError``), and the
check counts it against the message as "no evidence" instead of the neutral temperror it
keeps for a job delayed by other networks' load.
"""
from __future__ import annotations

import asyncio
import collections
import concurrent.futures
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

T = TypeVar("T")

log = logging.getLogger(__name__)


class PoolBusy(Exception):
    """All worker threads are busy and the queue is full."""


class ShareTimeout(TimeoutError):
    """The job did not finish in time, having waited for more than half of that time while
    its own network held its whole share of the pool (ruling R33: self-inflicted)."""


def default_share(threads: int) -> int:
    """The running jobs a network may hold when no share is configured: a quarter of the
    threads, at least one."""
    return max(1, threads // 4)


class Ticket:
    """A job's admission record, kept up to date by the pool. ``started`` is the
    ``time.monotonic`` it got a thread (None: it never did); ``own_wait`` the seconds it
    waited while its network held its whole share; ``done`` whether it no longer counts for
    its network (its function returned, or it never ran)."""

    def __init__(self) -> None:
        self.net = ""
        self.submitted = 0.0
        self.started: float | None = None
        self.own_wait = 0.0
        self.done = True

    def self_inflicted(self, deadline: float) -> bool:
        """Whether a job that did not finish by ``deadline`` was held back by its own
        network: it waited for its network's share for more than half of its time."""
        return self.own_wait > max(0.0, deadline - self.submitted) / 2


@dataclass(eq=False)
class _Job:
    ticket: Ticket
    fn: Callable[..., Any]
    args: tuple[object, ...]
    future: concurrent.futures.Future[Any]
    full_mark: float = 0.0  # the network's full-time clock at submission


@dataclass(eq=False)
class _Net:
    running: int = 0
    waiting: collections.deque[_Job] = field(default_factory=collections.deque)
    full_since: float | None = None  # its share has been full since then
    full_total: float = 0.0  # seconds its share was full before that

    def full_clock(self, now: float) -> float:
        """The seconds this network's share has been full so far."""
        return self.full_total + (now - self.full_since if self.full_since is not None else 0.0)


class _Admission:
    """The scheduler, thread-safe: which job gets the next free thread."""

    def __init__(self, slots: int, share: int, limit: int,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.Lock()
        self._free = slots
        self._share = share
        self._limit = limit
        self._clock = clock
        self._unfinished = 0
        self._nets: dict[str, _Net] = {}
        # Networks with waiting jobs: those that run none and were not served since they
        # began to wait, in the order they began, then the others, least recently served
        # first.
        self._fresh: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._served: collections.OrderedDict[str, None] = collections.OrderedDict()

    def submit(self, job: _Job, key: str) -> list[_Job] | None:
        """Admit ``job`` for network ``key``; None when the pool is full. Returns the jobs
        to start now."""
        with self._lock:
            if self._unfinished >= self._limit:
                return None
            self._unfinished += 1
            now = self._clock()
            net = self._nets.setdefault(key, _Net())
            ticket = job.ticket
            ticket.net, ticket.submitted, ticket.started = key, now, None
            ticket.own_wait, ticket.done = 0.0, False
            job.full_mark = net.full_clock(now)
            net.waiting.append(job)
            if key not in self._fresh and key not in self._served:
                # a network running jobs was served: it queues behind the others
                (self._served if net.running else self._fresh)[key] = None
            return self._dispatch(now)

    def finish(self, job: _Job) -> list[_Job]:
        """``job``'s function returned; the jobs to start now."""
        with self._lock:
            now = self._clock()
            key = job.ticket.net
            net = self._nets[key]
            self._running(net, -1, now)
            self._free += 1
            self._unfinished -= 1
            job.ticket.done = True
            self._forget(key, net)
            return self._dispatch(now)

    def withdraw(self, job: _Job) -> bool:
        """Take a job that has not started out of its queue (its caller gave up); False
        when it has started already."""
        with self._lock:
            ticket = job.ticket
            if ticket.started is not None or ticket.done:
                return False
            key = ticket.net
            net = self._nets[key]
            net.waiting.remove(job)
            ticket.own_wait = net.full_clock(self._clock()) - job.full_mark
            ticket.done = True
            self._unfinished -= 1
            if not net.waiting:
                self._fresh.pop(key, None)
                self._served.pop(key, None)
            self._forget(key, net)
            return True

    def _dispatch(self, now: float) -> list[_Job]:
        started: list[_Job] = []
        while self._free > 0:
            key = self._next()
            if key is None:
                break
            net = self._nets[key]
            job = net.waiting.popleft()
            self._fresh.pop(key, None)
            self._served.pop(key, None)
            if net.waiting:
                self._served[key] = None  # served: behind the others
            job.ticket.own_wait = net.full_clock(now) - job.full_mark
            job.ticket.started = now
            self._running(net, 1, now)
            self._free -= 1
            started.append(job)
        return started

    def _next(self) -> str | None:
        """The network whose turn it is: the first in order that may start a job."""
        for order in (self._fresh, self._served):
            for key in order:
                if self._nets[key].running < self._share:
                    return key
        return None

    def _running(self, net: _Net, delta: int, now: float) -> None:
        was_full = net.running >= self._share
        net.running += delta
        full = net.running >= self._share
        if full and not was_full:
            net.full_since = now
        elif was_full and not full and net.full_since is not None:
            net.full_total += now - net.full_since
            net.full_since = None

    def _forget(self, key: str, net: _Net) -> None:
        if net.running == 0 and not net.waiting:
            del self._nets[key]


class CheckPool:
    """``threads`` worker threads behind the admission above; ``per_network`` running jobs
    per network (default ``default_share(threads)``). ``on_overflow`` hears of every job
    refused because the pool is full."""

    def __init__(
        self,
        threads: int,
        queue: int,
        on_overflow: Callable[[], None] = lambda: None,
        name: str = "asspng-check",
        per_network: int | None = None,
    ) -> None:
        threads = max(1, threads)
        self.per_network = per_network if per_network else default_share(threads)
        self._admission = _Admission(threads, self.per_network, threads + queue)
        self._on_overflow = on_overflow
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=threads, thread_name_prefix=name
        )
        self.overflows = 0

    async def run(self, fn: Callable[..., T], *args: object, timeout_s: float, net: str = "",
                  ticket: Ticket | None = None) -> T:
        """``fn(*args)`` in a thread for network ``net``, waiting at most ``timeout_s``.
        Raises ``PoolBusy`` when the pool is full, ``ShareTimeout`` or ``TimeoutError`` when
        the job did not finish in time (a job that did not start then never runs; one that
        did runs on and keeps its place). ``ticket``, when given, is kept up to date."""
        ticket = ticket if ticket is not None else Ticket()
        future: concurrent.futures.Future[T] = concurrent.futures.Future()
        job = _Job(ticket, fn, args, future)
        start = self._admission.submit(job, net)
        if start is None:
            self.overflows += 1
            try:
                self._on_overflow()
            except Exception:
                log.exception("pool overflow callback failed")
            raise PoolBusy("check pool is full")
        self._start(start)
        try:
            return await asyncio.wait_for(asyncio.wrap_future(future), timeout_s)
        except TimeoutError:
            self._admission.withdraw(job)
            if ticket.self_inflicted(ticket.submitted + timeout_s):
                raise ShareTimeout("the network's share of the check pool was full") from None
            raise
        except asyncio.CancelledError:
            self._admission.withdraw(job)
            raise

    def _start(self, jobs: list[_Job]) -> None:
        for job in jobs:
            try:
                self._executor.submit(self._call, job)
            except RuntimeError as exc:  # shut down: the job never runs
                if not job.future.done():
                    job.future.set_exception(exc)
                self._start(self._admission.finish(job))

    def _call(self, job: _Job) -> None:
        try:
            if job.future.set_running_or_notify_cancel():
                try:
                    result = job.fn(*job.args)
                except BaseException as exc:
                    job.future.set_exception(exc)
                else:
                    job.future.set_result(result)
        finally:
            self._start(self._admission.finish(job))

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
