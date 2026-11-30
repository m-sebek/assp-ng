# SPDX-License-Identifier: GPL-3.0-or-later
"""The process-wide event-loop lag monitor and the LATE rule (ruling R36).

A heartbeat task on the event loop wakes every ``INTERVAL_S``. When it runs more than an
interval after its schedule the loop was blocked: the interval from the previous beat (the
stall may have begun right after it, review R36 N3) to its run is recorded as a stall in a
bounded ring (the last ``RING`` stalls), on the monotonic clock. A beat that is overdue and
has not run yet marks a stall in progress, which ``stalled_between`` counts too: after a
stall another task can run before the heartbeat in the same loop iteration (review R36 C1).
A stall of ``WARN_S`` or more logs one warning and is reported to ``on_stall`` (a health
counter).

An outcome decided by a timer (the resolver's lifetime, a check's own wait) is LATE when the
timer fired at least ``LATE_S`` after its deadline, or ``stalled_between`` its start and its
deadline is at least ``LATE_S``. Since ruling R37a LATE is a diagnostic (the maillog field
``late``, the health counter ``dns_late``), and only an end-of-DATA check's own wait for its
job turns it into "not evaluated"; a LATE DNS answer is read like an error.
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import logging
import time
from collections.abc import Callable

log = logging.getLogger(__name__)

INTERVAL_S = 0.05
RING = 256
WARN_S = 0.25
LATE_S = 0.1
_EPSILON = 1e-9  # float sums of the monotonic clock: 13.1 - 13.0 < 0.1


class LoopLag:
    """The heartbeat and its ring of stalls (see the module text)."""

    def __init__(self, on_stall: Callable[[float], None] | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.on_stall = on_stall
        self._clock = clock
        self._stalls: collections.deque[tuple[float, float]] = collections.deque(maxlen=RING)
        self._task: asyncio.Task[None] | None = None
        self._last: float | None = None  # when the running heartbeat last ran
        self._due: float | None = None  # when it is to run next

    def start(self) -> None:
        """Run the heartbeat on the running loop (again, when it ran on another one)."""
        loop = asyncio.get_running_loop()
        task = self._task
        if task is not None and not task.done() and task.get_loop() is loop:
            return
        self._task = loop.create_task(self._beat(), name="asspng-loop-lag")

    async def stop(self) -> None:
        task, self._task = self._task, None
        self._last = self._due = None
        if task is None or task.done():
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    def record(self, start: float, end: float) -> None:
        """Record a stall from ``start`` to ``end`` (``time.monotonic``)."""
        self._stalls.append((start, end))
        seconds = end - start
        if seconds < WARN_S:
            return
        log.warning("the event loop stalled for %d ms", round(seconds * 1000))
        if self.on_stall is not None:
            try:
                self.on_stall(seconds)
            except Exception:
                log.exception("the loop stall callback failed")

    def stalled_between(self, t0: float, t1: float) -> float:
        """The seconds of stall that overlap the window from ``t0`` to ``t1``: the recorded
        ones and a stall still in progress (the heartbeat overdue by more than an interval)."""
        total = sum(max(0.0, min(end, t1) - max(start, t0)) for start, end in self._stalls)
        last, due = self._last, self._due
        if last is not None and due is not None:
            now = self._clock()
            if now - due > INTERVAL_S:
                total += max(0.0, min(now, t1) - max(last, t0))
        return total

    async def _beat(self) -> None:
        last = self._clock()
        while True:
            self._last, self._due = last, last + INTERVAL_S
            await asyncio.sleep(INTERVAL_S)
            now = self._clock()
            if now - (last + INTERVAL_S) > INTERVAL_S:  # more than an interval overdue
                self.record(last, now)  # from the previous beat: the stall's earliest start
            last = now


LOOP_LAG = LoopLag()  # the process's monitor: started by the service (and the test harness)


def stalled(start: float, end: float) -> bool:
    """Whether the window from ``start`` to ``end`` held at least ``LATE_S`` of event-loop
    stall (recorded or in progress): LATE for an outcome whose own end time says nothing
    about the loop (dnspython raises its lifetime timeout after its own backoff)."""
    return LOOP_LAG.stalled_between(start, end) >= LATE_S - _EPSILON


def late(start: float, deadline: float, now: float | None = None) -> bool:
    """Whether an outcome decided by a timer that ran from ``start`` to ``deadline`` (and
    fired ``now``) is LATE: it fired at least ``LATE_S`` after its deadline, or the window
    held at least ``LATE_S`` of event-loop stall."""
    fired = time.monotonic() if now is None else now
    return (fired - deadline >= LATE_S - _EPSILON
            or LOOP_LAG.stalled_between(start, deadline) >= LATE_S - _EPSILON)
