# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded thread pool for blocking check work (pyspf, the message parse, regex searches; the
DKIM pool drives its worker processes from one too).

At most ``threads + queue`` jobs may be unfinished at once. A job counts from
submission until its function returns in its thread, so a job abandoned by a
timeout keeps its slot. Submissions beyond the bound raise ``PoolBusy`` at once.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import threading
from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")

log = logging.getLogger(__name__)


class PoolBusy(Exception):
    """All worker threads are busy and the queue is full."""


class CheckPool:
    def __init__(
        self,
        threads: int,
        queue: int,
        on_overflow: Callable[[], None] = lambda: None,
        name: str = "asspng-check",
    ) -> None:
        self._limit = threads + queue
        self._on_overflow = on_overflow
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=threads, thread_name_prefix=name
        )
        self._lock = threading.Lock()
        self._pending = 0
        self.overflows = 0

    def _release(self, _future: object) -> None:
        with self._lock:
            self._pending -= 1

    async def run(self, fn: Callable[..., T], *args: object, timeout_s: float) -> T:
        with self._lock:
            if self._pending >= self._limit:
                full = True
            else:
                full = False
                self._pending += 1
        if full:
            self.overflows += 1
            try:
                self._on_overflow()
            except Exception:
                log.exception("pool overflow callback failed")
            raise PoolBusy("check pool is full")
        try:
            future = self._executor.submit(fn, *args)
        except BaseException:
            self._release(None)
            raise
        future.add_done_callback(self._release)
        return await asyncio.wait_for(asyncio.wrap_future(future), timeout_s)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
