# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded thread pool for blocking check work."""
from __future__ import annotations

import asyncio
import threading
import time

import pytest

from asspng.checks.pool import CheckPool, PoolBusy


def _blocker(started: threading.Event, release: threading.Event) -> str:
    started.set()
    release.wait(5)
    return "done"


async def test_runs_in_a_thread_and_returns() -> None:
    pool = CheckPool(1, 1)
    try:
        name = await pool.run(lambda: threading.current_thread().name, timeout_s=1)
        assert name.startswith("asspng-check")
        assert await pool.run(lambda a, b: a + b, 2, 3, timeout_s=1) == 5
    finally:
        pool.close()


async def test_exception_propagates() -> None:
    pool = CheckPool(1, 1)
    try:
        def boom() -> None:
            raise ValueError("bad")

        with pytest.raises(ValueError, match="bad"):
            await pool.run(boom, timeout_s=1)
    finally:
        pool.close()


async def test_timeout_raises_and_the_slot_stays_used_until_the_thread_ends() -> None:
    pool = CheckPool(1, 0)
    started, release = threading.Event(), threading.Event()
    try:
        with pytest.raises(TimeoutError):
            await pool.run(_blocker, started, release, timeout_s=0.05)
        assert started.is_set()
        with pytest.raises(PoolBusy):
            await pool.run(lambda: 1, timeout_s=1)
        release.set()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                assert await pool.run(lambda: 1, timeout_s=1) == 1
                break
            except PoolBusy:
                await asyncio.sleep(0.01)
        else:
            pytest.fail("slot never freed")
    finally:
        release.set()
        pool.close()


async def test_full_pool_overflows_instead_of_queueing() -> None:
    calls: list[int] = []
    pool = CheckPool(1, 1, on_overflow=lambda: calls.append(1))
    started, release = threading.Event(), threading.Event()
    try:
        t1 = asyncio.ensure_future(pool.run(_blocker, started, release, timeout_s=3))
        t2 = asyncio.ensure_future(pool.run(_blocker, started, release, timeout_s=3))
        await asyncio.sleep(0.05)
        t0 = time.monotonic()
        with pytest.raises(PoolBusy):
            await pool.run(lambda: 1, timeout_s=3)
        assert time.monotonic() - t0 < 0.5
        assert pool.overflows == 1
        assert calls == [1]
        release.set()
        assert await t1 == "done"
        assert await t2 == "done"
    finally:
        release.set()
        pool.close()


async def test_overflow_callback_errors_do_not_break_run() -> None:
    def bad() -> None:
        raise RuntimeError("x")

    pool = CheckPool(1, 0, on_overflow=bad)
    started, release = threading.Event(), threading.Event()
    try:
        t1 = asyncio.ensure_future(pool.run(_blocker, started, release, timeout_s=3))
        await asyncio.sleep(0.05)
        with pytest.raises(PoolBusy):
            await pool.run(lambda: 1, timeout_s=1)
        assert pool.overflows == 1
        release.set()
        await t1
    finally:
        release.set()
        pool.close()


async def test_event_loop_stays_responsive() -> None:
    pool = CheckPool(1, 1)
    started, release = threading.Event(), threading.Event()
    try:
        task = asyncio.ensure_future(pool.run(_blocker, started, release, timeout_s=3))
        await asyncio.sleep(0.02)
        t0 = time.monotonic()
        await asyncio.sleep(0.01)
        assert time.monotonic() - t0 < 0.2
        release.set()
        assert await task == "done"
    finally:
        release.set()
        pool.close()
