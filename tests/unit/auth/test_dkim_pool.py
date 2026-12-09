# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R31, part 1: DKIM verification in a pool of worker processes. The protocol,
admission and deadlines run against thread workers (the in-process executor); what the
ruling names runs against real worker processes. Since ruling R33 the jobs carry their key
records: no worker does DNS."""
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
import dkim.canonicalization  # type: ignore[import-untyped]
import pytest

import asspng.auth.dkim
import asspng.auth.dkim_pool
from asspng.auth.dkim import verify_dkim
from asspng.auth.dkim_pool import DkimPool
from asspng.auth.results import DkimSignature
from asspng.checks.base import WAIT_MARGIN_S
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from tests.support.dkim_keys import rsa_key, sign
from tests.support.dkim_workers import (
    alive,
    process_pool,
    slow_verification,
    thread_pool,
    verify_message,
)

MSG = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: hi\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nHello world\r\n")
ROOT = Path(__file__).resolve().parents[3]


@lru_cache(maxsize=None)
def key() -> tuple[bytes, bytes]:
    return rsa_key(1024)


def records(*selectors: str, domain: str = "example.com") -> dict[str, bytes | None]:
    """The test key at each selector of ``domain``."""
    return {f"{selector}._domainkey.{domain}": key()[1] for selector in selectors}


EVERY_KEY = {**records("a", "b", "fast", "slow", "sel"), **records("c", domain="other.example")}


def signed_by(*selectors: str, message: bytes = MSG) -> bytes:
    for selector in reversed(selectors):  # sign prepends: the first selector ends on top
        message = sign(message, "example.com", selector, key()[0])
    return message


async def verify(pool: DkimPool, message: bytes | Any, timeout_s: float = 5.0,
                 keys: dict[str, bytes | None] | None = None,
                 **kwargs: Any) -> list[DkimSignature] | None:
    return await verify_message(pool, message, EVERY_KEY if keys is None else keys,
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


def lookup_all(name: bytes, timeout: float = 5) -> bytes | None:
    return key()[1]


# --- the protocol, with thread workers --------------------------------------------------


async def test_the_pool_gives_verify_dkims_results(threads: DkimPool) -> None:
    message = signed_by("a", "b", message=sign(MSG, "other.example", "c", key()[0]))
    altered = message.replace(b"Hello", b"Jello")

    def rank(domain: str) -> int:
        return 0 if domain == "other.example" else 1
    for msg in (message, altered, MSG, b"\x00 garbage"):
        expected = verify_dkim(msg, max_signatures=2, timeout_s=5.0, priority=rank,
                               dnsfunc=lookup_all)
        found = await verify(threads, msg, max_signatures=2, priority=rank)
        assert found == expected
    assert [s.selector for s in expected] == []  # garbage: no signatures
    assert (await verify(threads, message, max_signatures=2, priority=rank) or [])[0] == (
        DkimSignature("other.example", "c", "pass"))


async def test_the_key_table_decides_the_lookup(threads: DkimPool) -> None:
    """A record verifies, no record is permerror, a name the proxy could not resolve in
    time (left out of the table) is temperror."""
    found = await verify(threads, signed_by("a", "nokey", "b"), keys=records("a"),
                         unanswered=("b._domainkey.example.com",))
    assert found == [DkimSignature("example.com", "a", "pass"),
                     DkimSignature("example.com", "nokey", "permerror"),
                     DkimSignature("example.com", "b", "temperror")]


async def test_results_found_before_the_deadline_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """The worker reports each result as soon as it is known; a job that overruns its
    deadline keeps them, the rest are temperror, and the pool serves the next job."""
    slow_verification(monkeypatch, 2.0, b"s=slow;")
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
    real = asspng.auth.dkim._verify_one

    def blocked(d: Any, idx: int, dnsfunc: Any, deadline: float) -> str:
        release.wait(5)
        return real(d, idx, dnsfunc, deadline)  # type: ignore[no-any-return]
    monkeypatch.setattr(asspng.auth.dkim, "_verify_one", blocked)
    overflows: list[int] = []
    pool = thread_pool(1, 0, on_overflow=lambda: overflows.append(1))
    first = asyncio.ensure_future(verify(pool, signed_by("a"), timeout_s=5.0))
    await asyncio.sleep(0.1)  # the only worker is busy and nothing may wait
    try:
        reader = io.BytesIO(signed_by("a"))
        assert await verify(pool, reader, data=signed_by("a")) is None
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
    assert await verify(threads, reader, data=signed_by("a")) is None
    assert reader.closed
    assert await verify(threads, MSG) == []  # the worker still serves


async def test_a_job_past_its_deadline_is_not_evaluated(threads: DkimPool) -> None:
    reader = io.BytesIO(signed_by("a"))
    assert await verify(threads, reader, data=signed_by("a"),
                        deadline=time.monotonic() - 1) is None
    assert reader.closed


async def test_the_wait_ends_one_margin_after_the_jobs_deadline(threads: DkimPool) -> None:
    """Re-review M1: by default the job ends two margins and the wait one margin before the
    budget, so the job's results beat the engine's timeout."""
    seen: dict[str, float] = {}
    drivers = threads._drivers
    real_run = drivers.run

    async def spy(fn: Any, *args: Any, timeout_s: float, **kwargs: Any) -> Any:
        seen["wait"] = timeout_s
        seen["deadline"] = args[5]
        return await real_run(fn, *args, timeout_s=timeout_s, **kwargs)
    drivers.run = spy  # type: ignore[method-assign]
    started = time.monotonic()
    await verify(threads, signed_by("a"), timeout_s=1.0)
    assert 1.0 - WAIT_MARGIN_S - 0.05 <= seen["wait"] <= 1.0 - WAIT_MARGIN_S + 0.001
    assert abs(seen["deadline"] - (started + 1.0 - 2 * WAIT_MARGIN_S)) < 0.05


# --- per-network admission (ruling R33) -------------------------------------------------


async def test_a_networks_next_job_waits_behind_its_own_not_others(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """At most ``per_network`` (1) job of a network in the workers: A's second job waits
    although a worker is free; B's job does not wait for A's."""
    slow_verification(monkeypatch, 0.6, b"s=slow;")
    pool = thread_pool(2, 8, per_network=1)
    try:
        started = time.monotonic()
        first = asyncio.ensure_future(verify(pool, signed_by("slow"), net="A"))
        await asyncio.sleep(0.05)
        second = asyncio.ensure_future(verify(pool, signed_by("fast"), net="A"))
        other = asyncio.ensure_future(verify(pool, signed_by("fast"), net="B"))
        assert await other == [DkimSignature("example.com", "fast", "pass")]
        assert time.monotonic() - started < 0.4  # B ran next to A's first job
        assert await second == [DkimSignature("example.com", "fast", "pass")]
        assert time.monotonic() - started >= 0.6  # A's second waited for A's first
        await first
    finally:
        pool.close()


async def test_a_networks_smallest_message_is_verified_first(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R34 (review B4): a network's waiting DKIM jobs go by message size, the
    smallest first: a small genuine message is not cut behind its network's large ones."""
    slow_verification(monkeypatch, 0.5, b"s=slow;")
    pool = thread_pool(1, 8, per_network=1)
    started: list[float] = []
    try:
        padding = b"x" * 200_000 + b"\r\n"
        large = [asyncio.ensure_future(verify(pool, signed_by("slow", message=MSG + padding),
                                              net="A", timeout_s=5.0)) for _ in range(3)]
        await asyncio.sleep(0.1)
        began = time.monotonic()
        small = await verify(pool, signed_by("fast"), net="A", timeout_s=1.2)
        started.append(time.monotonic() - began)
        assert small == [DkimSignature("example.com", "fast", "pass")]
        assert started[0] < 0.9  # after the running job only, not after all three
        await asyncio.gather(*large)
    finally:
        pool.close()


@pytest.mark.parametrize("holder", ["A", "B"], ids=["own-network", "other-network"])
async def test_a_job_held_back_past_its_deadline_is_not_evaluated(
        monkeypatch: pytest.MonkeyPatch, holder: str) -> None:
    """R33 counted a job held back by its own network as "self-inflicted" (every signature
    permerror); ruling R34 removed that outcome: whoever's load held it back, a job that
    could not start before its deadline is not evaluated (None), and the check tempfails
    the message instead of reading it as evidence."""
    slow_verification(monkeypatch, 1.5, b"s=slow;")
    pool = thread_pool(2 if holder == "A" else 1, 8, per_network=1)
    try:
        first = asyncio.ensure_future(verify(pool, signed_by("slow"), net=holder,
                                             timeout_s=5.0))
        await asyncio.sleep(0.05)
        reported: set[int] = set()
        assert await verify(pool, signed_by("a", "b"), net="A", timeout_s=0.5,
                            reported=reported) is None
        assert reported == set()
        await first
    finally:
        pool.close()


async def test_a_job_started_too_late_tells_which_signatures_were_cut(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A's own job ends just before the next one's deadline: the next one gets a worker with
    too little time left and is cut. Its signatures are temperror, and ``reported`` says
    the worker gave none of them a result (the check decides by their rank, ruling R34)."""
    slow_verification(monkeypatch, 0.36, b"s=slow;")
    pool = thread_pool(2, 8, per_network=1)
    try:
        holder = asyncio.ensure_future(verify(pool, signed_by("slow"), net="A", timeout_s=5.0))
        await asyncio.sleep(0.01)
        reported: set[int] = set()
        found = await verify(pool, signed_by("slow"), net="A", timeout_s=0.5,
                             reported=reported)
        assert found == [DkimSignature("example.com", "slow", "temperror")]
        assert reported == set()
        await holder
    finally:
        pool.close()


async def test_the_reported_positions_are_those_the_worker_answered(
        monkeypatch: pytest.MonkeyPatch) -> None:
    slow_verification(monkeypatch, 5.0, b"s=slow;")
    pool = thread_pool(1, 8)
    try:
        reported: set[int] = set()
        found = await verify(pool, signed_by("fast", "slow"), timeout_s=0.6,
                             reported=reported)
        assert found == [DkimSignature("example.com", "fast", "pass"),
                         DkimSignature("example.com", "slow", "temperror")]
        assert reported == {0}
        reported.clear()
        assert await verify(pool, signed_by("fast"), reported=reported) == [
            DkimSignature("example.com", "fast", "pass")]
        assert reported == {0}
    finally:
        pool.close()


async def test_a_worker_that_fails_leaves_its_job_not_evaluated(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A worker that dies under a job for another reason than the job's deadline (here it is
    killed from outside) leaves the job not evaluated (ruling R34), and is replaced."""
    release = threading.Event()
    slow_verification(monkeypatch, 5.0, b"s=slow;", release)
    pool = thread_pool(1, 8)
    try:
        job = asyncio.ensure_future(verify(pool, signed_by("fast", "slow"), timeout_s=5.0))
        await asyncio.sleep(0.3)  # "fast" is reported, "slow" is being verified
        worker = pool._slots[0].worker
        assert worker is not None
        worker.kill()
        assert await job is None
        release.set()
        assert await verify(pool, signed_by("fast")) == [
            DkimSignature("example.com", "fast", "pass")]
    finally:
        release.set()
        pool.close()


class LateKillTimer:
    """A kill timer whose thread had passed its ``finished`` check when the driver cancelled
    it: its kill lands ``delay`` seconds after ``cancel()`` (review M3 of R39)."""

    delay = 0.05

    def __init__(self, interval: float, function: Callable[[], None]) -> None:
        self.function = function
        self.daemon = True
        self.ident: int | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.ident = 1

    def cancel(self) -> None:
        def late() -> None:
            time.sleep(self.delay)
            self.function()
        self._thread = threading.Thread(target=late, daemon=True)
        self._thread.start()

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)


async def test_a_kill_that_lands_late_never_reaches_the_next_job(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Review M3 of R39: a kill timer that fired just as its job ended killed the worker
    after the slot had gone to the next job, which then failed (not evaluated). The driver
    waits for the timer's thread before it gives the slot back."""
    slow_verification(monkeypatch, 0.3, b"s=slow;")
    monkeypatch.setattr(asspng.auth.dkim_pool.threading, "Timer", LateKillTimer)
    pool = thread_pool(1, 2)
    try:
        assert await verify(pool, signed_by("fast")) == [
            DkimSignature("example.com", "fast", "pass")]
        assert await verify(pool, signed_by("slow")) == [
            DkimSignature("example.com", "slow", "pass")]
    finally:
        pool.close()


class UnstartableTimer(threading.Timer):
    def start(self) -> None:
        raise RuntimeError("can't start new thread")


async def test_a_kill_timer_that_cannot_start_leaves_the_job_not_evaluated(
        monkeypatch: pytest.MonkeyPatch, threads: DkimPool) -> None:
    """Review M4 of R39: the timer started outside the job's ``try``, so a thread that could
    not start escaped as an exception; it is a failed job (not evaluated)."""
    monkeypatch.setattr(asspng.auth.dkim_pool.threading, "Timer", UnstartableTimer)
    assert await verify(threads, signed_by("a")) is None


# --- real worker processes ---------------------------------------------------------------


async def test_a_signature_verifies_in_a_worker_process() -> None:
    """The key comes with the job: the worker process verifies with it and does no DNS."""
    pool = process_pool()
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
    pool = process_pool()
    try:
        started = time.monotonic()
        found = await verify(pool, message, timeout_s=20.0)
        assert time.monotonic() - started < 2.0
        assert [s.result for s in found or []] == ["permerror", "pass"]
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


SPACED = b" x" * 38 + b"\r\n"  # one blank every two bytes: the slowest relaxed body


@lru_cache(maxsize=1)
def big_with_a_quick_signature() -> bytes:
    """About 50 MiB of one-letter words with two relaxed signatures: ``quick`` on top, whose
    ``l=`` covers the first ten lines (it verifies at once), and ``sel`` over the whole body
    (its body hash takes seconds). The body is its own relaxed canonical form, so it is
    signed without dkimpy canonicalising 50 MiB here (gigabytes in dkimpy)."""
    head = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: slow\r\n"
            b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\n")
    body = SPACED * ((50 * 1024 * 1024 - 64 * 1024) // len(SPACED))
    relaxed = dkim.canonicalization.Relaxed
    canonicalize = relaxed.__dict__["canonicalize_body"]
    relaxed.canonicalize_body = staticmethod(lambda data: data)
    try:
        whole: bytes = dkim.sign(head + body, b"sel", b"example.com", key()[0],
                                 canonicalize=(b"relaxed", b"relaxed"))
        quick: bytes = dkim.sign(head + SPACED * 10, b"quick", b"example.com", key()[0],
                                 canonicalize=(b"relaxed", b"relaxed"), length=True)
    finally:
        relaxed.canonicalize_body = canonicalize
    return quick + whole + head + body


async def test_a_job_that_overruns_is_killed_and_the_next_succeeds() -> None:
    """A job still busy at its deadline (here the body hash of 50 MiB) keeps its worker
    busy: the worker is killed at the job's deadline, the result found before counts, a new
    worker takes its place and the next job succeeds."""
    message = big_with_a_quick_signature()
    pool = process_pool()
    try:
        [first] = pool.pids()
        started = time.monotonic()
        found = await verify(pool, message, timeout_s=0.4, keys=records("quick", "sel"))
        assert time.monotonic() - started < 1.0
        assert found == [DkimSignature("example.com", "quick", "pass"),
                         DkimSignature("example.com", "sel", "temperror")]
        await wait_until(lambda: not alive(first))
        assert await verify(pool, signed_by("sel")) == [
            DkimSignature("example.com", "sel", "pass")]
        assert len(pool.pids()) == 1 and pool.pids() != [first]  # replaced, not shrunk
    finally:
        pool.close()


async def test_the_event_loop_does_not_stall_while_a_50_mib_message_is_verified(
        tmp_path: Path) -> None:
    """Ruling R31's measured requirement: the event loop never stalls more than 50 ms while
    a 50 MiB message is verified (dkimpy in a thread froze it for seconds)."""
    message = big_message()
    buffer = MessageBuffer(BufferBudget(1_000_000), tmp_path, 1_000_000, len(message))
    buffer.write(message)
    assert buffer.spooled
    pool = process_pool()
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
        found = await verify(pool, buffer.open_reader(), timeout_s=60.0, data=message)
        done.set()
        await ticking
    finally:
        pool.close()
        buffer.close()
    assert found == [DkimSignature("example.com", "sel", "pass")]
    assert len(lags) > 20 and max(lags) < 0.05, max(lags)


async def test_close_leaves_no_worker_process() -> None:
    pool = process_pool(processes=2)
    pids = pool.pids()
    assert len(pids) == 2 and all(alive(pid) for pid in pids)
    assert await verify(pool, signed_by("sel")) is not None
    pool.close()
    await wait_until(lambda: not any(alive(pid) for pid in pids))


async def test_closing_during_a_job_ends_it_quietly() -> None:
    """At shutdown the pool stops a worker that is busy with a job; the job's driver thread
    then ends it as well. Both stop the same worker, quickly; the job was not evaluated
    (ruling R34: its message is tempfailed, not checked on part of its signatures)."""
    message = big_with_a_quick_signature()
    pool = process_pool()
    job = asyncio.ensure_future(verify(pool, message, timeout_s=30.0,
                                       keys=records("quick", "sel")))
    await asyncio.sleep(0.5)  # the worker hashes the 50 MiB body of the second signature
    pids = pool.pids()
    started = time.monotonic()
    await asyncio.to_thread(pool.close)
    assert time.monotonic() - started < 3.0
    assert await job is None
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

pool = DkimPool(2, 1)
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
