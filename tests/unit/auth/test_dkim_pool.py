# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R31, part 1: DKIM verification in a pool of worker processes. The protocol,
admission and deadlines run against thread workers (the in-process executor); what the
ruling names runs against real worker processes, which look keys up in a static table (no
test queries real DNS, also in a worker)."""
from __future__ import annotations

import asyncio
import base64
import io
import os
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

import dkim  # type: ignore[import-untyped]
import pytest

import asspng.auth.dkim
from asspng.auth.dkim import verify_dkim
from asspng.auth.dkim_pool import DkimPool
from asspng.auth.results import DkimSignature
from asspng.checks.base import WAIT_MARGIN_S
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from tests.support.dkim_keys import rsa_key, sign
from tests.support.dkim_workers import alive, process_pool, thread_pool

MSG = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: hi\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nHello world\r\n")
ROOT = Path(__file__).resolve().parents[3]


@lru_cache(maxsize=None)
def key() -> tuple[bytes, bytes]:
    return rsa_key(1024)


def table(**selectors: bytes | float) -> dict[str, bytes | float]:
    """Key records (or hang times) of selectors of example.com."""
    return {f"{selector}._domainkey.example.com": value for selector, value in selectors.items()}


def signed_by(*selectors: str, message: bytes = MSG) -> bytes:
    for selector in reversed(selectors):  # sign prepends: the first selector ends on top
        message = sign(message, "example.com", selector, key()[0])
    return message


async def verify(pool: DkimPool, message: bytes | Any, timeout_s: float = 5.0,
                 **kwargs: Any) -> list[DkimSignature] | None:
    reader = io.BytesIO(message) if isinstance(message, bytes) else message
    return await pool.verify(reader, max_signatures=kwargs.pop("max_signatures", 5),
                             max_body_variants=kwargs.pop("max_body_variants", 2),
                             timeout_s=timeout_s, **kwargs)


async def wait_until(condition: Callable[[], bool], timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < deadline, "condition not reached in time"
        await asyncio.sleep(0.02)


@pytest.fixture
async def threads() -> AsyncIterator[DkimPool]:
    pool = thread_pool(2, 4)
    yield pool
    pool.close()


def keys_everywhere(monkeypatch: pytest.MonkeyPatch, **slow: float) -> None:
    """Thread workers look keys up through ``txt_lookup``: every selector has the test key,
    the ``slow`` ones only after that many seconds (ignoring the lookup's lifetime)."""
    def lookup(name: bytes, timeout: float = 5) -> bytes | None:
        selector = name.split(b".", 1)[0].decode()
        if selector in slow:
            time.sleep(slow[selector])
        return key()[1]
    monkeypatch.setattr(asspng.auth.dkim, "txt_lookup", lookup)


# --- the protocol, with thread workers --------------------------------------------------


async def test_the_pool_gives_verify_dkims_results(threads: DkimPool,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    keys_everywhere(monkeypatch)
    message = signed_by("a", "b", message=sign(MSG, "other.example", "c", key()[0]))
    altered = message.replace(b"Hello", b"Jello")

    def rank(domain: str) -> int:
        return 0 if domain == "other.example" else 1
    for msg in (message, altered, MSG, b"\x00 garbage"):
        expected = verify_dkim(msg, max_signatures=2, timeout_s=5.0, priority=rank)
        assert await verify(threads, msg, max_signatures=2, priority=rank) == expected
    assert [s.selector for s in expected] == []  # garbage: no signatures
    assert (await verify(threads, message, max_signatures=2, priority=rank) or [])[0] == (
        DkimSignature("other.example", "c", "pass"))


async def test_results_found_before_the_deadline_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """The worker reports each result as soon as it is known; a job that overruns its
    deadline keeps them, the rest are temperror, and the pool serves the next job."""
    keys_everywhere(monkeypatch, slow=2.0)
    pool = thread_pool(1, 2)
    try:
        started = time.monotonic()
        found = await verify(pool, signed_by("fast", "slow"), timeout_s=0.5)
        assert time.monotonic() - started < 0.9
        assert found == [DkimSignature("example.com", "fast", "pass"),
                         DkimSignature("example.com", "slow", "temperror")]
        assert await verify(pool, signed_by("fast")) == [
            DkimSignature("example.com", "fast", "pass")]
    finally:
        pool.close()


async def test_a_full_pool_is_not_evaluated(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def blocked(name: bytes, timeout: float = 5) -> bytes:
        release.wait(5)
        return key()[1]
    monkeypatch.setattr(asspng.auth.dkim, "txt_lookup", blocked)
    overflows: list[int] = []
    pool = thread_pool(1, 0, on_overflow=lambda: overflows.append(1))
    first = asyncio.ensure_future(verify(pool, signed_by("a"), timeout_s=5.0))
    await asyncio.sleep(0.1)  # the only worker is busy and nothing may wait
    try:
        reader = io.BytesIO(signed_by("a"))
        assert await verify(pool, reader) is None
        assert reader.closed and overflows == [1]
    finally:
        release.set()
        await first
        pool.close()


async def test_an_unreadable_message_is_not_evaluated(threads: DkimPool) -> None:
    class Broken(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            raise OSError("disk error")
    reader = Broken(signed_by("a"))
    assert await verify(threads, reader) is None
    assert reader.closed
    assert await verify(threads, MSG) == []  # the worker still serves


async def test_a_job_past_its_deadline_is_not_evaluated(threads: DkimPool) -> None:
    reader = io.BytesIO(signed_by("a"))
    assert await verify(threads, reader, deadline=time.monotonic() - 1) is None
    assert reader.closed


async def test_the_wait_ends_one_margin_after_the_jobs_deadline(threads: DkimPool) -> None:
    """Re-review M1: by default the job ends two margins and the wait one margin before the
    budget, so the job's results beat the engine's timeout."""
    seen: dict[str, float] = {}
    drivers = threads._drivers
    real_run = drivers.run

    async def spy(fn: Any, *args: Any, timeout_s: float) -> Any:
        seen["wait"] = timeout_s
        seen["deadline"] = args[-2]
        return await real_run(fn, *args, timeout_s=timeout_s)
    drivers.run = spy  # type: ignore[method-assign]
    started = time.monotonic()
    await verify(threads, MSG, timeout_s=1.0)
    assert 1.0 - WAIT_MARGIN_S - 0.05 <= seen["wait"] <= 1.0 - WAIT_MARGIN_S + 0.001
    assert abs(seen["deadline"] - (started + 1.0 - 2 * WAIT_MARGIN_S)) < 0.05


# --- real worker processes ---------------------------------------------------------------


async def test_a_signature_verifies_in_a_worker_process() -> None:
    """The proxy's own key lookup finds no key in tests (tests/conftest.py): the pass comes
    from the worker process and its table."""
    pool = process_pool(table(sel=key()[1]))
    try:
        assert await verify(pool, signed_by("sel")) == [
            DkimSignature("example.com", "sel", "pass")]
        assert await verify(pool, signed_by("nokey")) == [
            DkimSignature("example.com", "nokey", "permerror")]
        [pid] = pool.pids()
        assert pid != os.getpid() and alive(pid)
    finally:
        pool.close()


def padded(domain: bytes = b"example.com", run: int = 128 * 1024) -> bytes:
    """A forged signature whose h= carries a ``run``-byte run of folding whitespace: dkimpy's
    h= split is quadratic in it (ruling R29)."""
    lines = b"".join(b"\r\n" + b" " * 900 for _ in range(run // 902))
    return (b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + domain
            + b"; s=sel; h=from" + lines + b"x; bh=AAAA; b=AAAA\r\n")


async def test_the_bounds_and_the_linear_canonicalisation_hold_in_a_worker() -> None:
    """R29 and R30 apply in the worker's own import of asspng.auth.dkim: an over-bound
    signature (40 s in dkimpy) and a relaxed body with a 1 MiB blank run (about half an hour
    in dkimpy) take well under 2 s."""
    body = MSG.replace(b"Hello world", b"x" + b" " * (1024 * 1024) + b"y")
    message = padded() + dkim.sign(body, b"sel", b"example.com", key()[0],
                                   canonicalize=(b"relaxed", b"relaxed")) + body
    pool = process_pool(table(sel=key()[1]))
    try:
        started = time.monotonic()
        found = await verify(pool, message, timeout_s=20.0)
        assert time.monotonic() - started < 2.0
        assert [s.result for s in found or []] == ["permerror", "pass"]
    finally:
        pool.close()


async def test_a_job_that_never_ends_is_killed_and_the_next_succeeds() -> None:
    """A key lookup that never returns (it ignores its lifetime) keeps the worker busy: the
    worker is killed at the job's deadline, the result found before counts, a new worker
    takes its place and the next job succeeds."""
    pool = process_pool(table(sel=key()[1], hang=3600.0))
    try:
        [first] = pool.pids()
        started = time.monotonic()
        found = await verify(pool, signed_by("sel", "hang"), timeout_s=0.5)
        assert time.monotonic() - started < 1.0
        assert found == [DkimSignature("example.com", "sel", "pass"),
                         DkimSignature("example.com", "hang", "temperror")]
        await wait_until(lambda: not alive(first))
        assert await verify(pool, signed_by("sel")) == [
            DkimSignature("example.com", "sel", "pass")]
        assert len(pool.pids()) == 1 and pool.pids() != [first]  # replaced, not shrunk
    finally:
        pool.close()


@lru_cache(maxsize=1)
def big_message() -> bytes:
    """About 50 MiB (under the default max_message_size), with a relaxed signature of
    example.com by selector sel: lines of base64, as an attachment has."""
    block = b"".join(base64.b64encode(os.urandom(57)) + b"\r\n" for _ in range(800))
    head = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: big\r\n"
            b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\n")
    body = block * ((50 * 1024 * 1024 - 64 * 1024) // len(block))
    return dkim.sign(head + body, b"sel", b"example.com", key()[0],  # type: ignore[no-any-return]
                     canonicalize=(b"relaxed", b"relaxed")) + head + body


async def test_the_event_loop_does_not_stall_while_a_50_mib_message_is_verified(
        tmp_path: Path) -> None:
    """Ruling R31's measured requirement: the event loop never stalls more than 50 ms while
    a 50 MiB message is verified (dkimpy in a thread froze it for seconds)."""
    message = big_message()
    buffer = MessageBuffer(BufferBudget(1_000_000), tmp_path, 1_000_000, len(message))
    buffer.write(message)
    assert buffer.spooled
    pool = process_pool(table(sel=key()[1]))
    loop = asyncio.get_running_loop()
    lags: list[float] = []
    done = asyncio.Event()

    async def ticker() -> None:
        while not done.is_set():
            before = loop.time()
            await asyncio.sleep(0.005)
            lags.append(loop.time() - before - 0.005)
    try:
        ticking = asyncio.ensure_future(ticker())
        await asyncio.sleep(0.05)
        found = await verify(pool, buffer.open_reader(), timeout_s=60.0)
        done.set()
        await ticking
    finally:
        pool.close()
        buffer.close()
    assert found == [DkimSignature("example.com", "sel", "pass")]
    assert len(lags) > 20 and max(lags) < 0.05, max(lags)


async def test_close_leaves_no_worker_process() -> None:
    pool = process_pool(table(sel=key()[1]), processes=2)
    pids = pool.pids()
    assert len(pids) == 2 and all(alive(pid) for pid in pids)
    assert await verify(pool, signed_by("sel")) is not None
    pool.close()
    await wait_until(lambda: not any(alive(pid) for pid in pids))


async def test_closing_during_a_job_ends_it_quietly() -> None:
    """At shutdown the pool stops a worker that is busy with a job; the job's driver thread
    then ends it as well. Both stop the same worker: the job still returns what was found."""
    pool = process_pool(table(sel=key()[1], hang=3600.0))
    job = asyncio.ensure_future(verify(pool, signed_by("sel", "hang"), timeout_s=30.0))
    await asyncio.sleep(0.5)  # the worker hangs in the second key lookup
    pids = pool.pids()
    started = time.monotonic()
    await asyncio.to_thread(pool.close)
    assert time.monotonic() - started < 3.0
    assert await job == [DkimSignature("example.com", "sel", "pass"),
                         DkimSignature("example.com", "hang", "temperror")]
    await wait_until(lambda: not any(alive(pid) for pid in pids))


ORPHAN_SCRIPT = """
import os, sys
from asspng.auth.dkim_pool import DkimPool

def descendants(pid):
    found = []
    for task in os.listdir(f"/proc/{pid}/task"):
        with open(f"/proc/{pid}/task/{task}/children") as f:
            for child in f.read().split():
                found += [int(child)] + descendants(int(child))
    return found

pool = DkimPool(2, 1, dns_table={})
pool.start()
print(" ".join(str(pid) for pid in descendants(os.getpid())), flush=True)
if sys.argv[1] == "close":
    pool.close()
os._exit(0)
"""


@pytest.mark.parametrize("close", ["close", "crash"])
async def test_no_process_outlives_the_proxy(close: str) -> None:
    """Every process the pool brought (the workers, multiprocessing's fork server and its
    resource tracker) ends with the proxy, whether it closed the pool or died without."""
    done = subprocess.run([sys.executable, "-c", ORPHAN_SCRIPT, close], cwd=ROOT,
                          capture_output=True, text=True, timeout=30,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert done.returncode == 0, done.stderr
    pids = [int(pid) for pid in done.stdout.split()]
    assert len(pids) >= 3  # two workers, the fork server (and its resource tracker)
    await wait_until(lambda: not any(alive(pid) for pid in pids))
