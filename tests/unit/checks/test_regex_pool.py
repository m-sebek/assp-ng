# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R39: the regex content searches run in a pool of worker processes. The protocol,
the library versions, the admission and the deadline run against thread workers (the
in-process executor); what the ruling names runs against real worker processes."""
from __future__ import annotations

import asyncio
import gc
import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from asspng.checks.pool import PoolBusy, Ticket
from asspng.checks.regex_pool import RegexPool, _Progress, _ProtocolError
from asspng.checks.regexfile import RegexFile, RegexHits, RegexLibrary
from tests.support.dkim_workers import alive
from tests.support.regex_workers import (
    ThreadWorker,
    fake_rule,
    library,
    lines,
    process_pool,
    search,
    thread_pool,
)
from tests.support.timing import scaled

ROOT = Path(__file__).resolve().parents[3]
SHIPPED = ROOT / "asspng" / "data" / "regex"
SLOW = "(a|aa)+$"  # exponential on a run of "a" that does not end the text
SLOW_TEXT = "aaaaab " + "a" * 40 + "b"


class Overruns:
    """A rule that takes ``seconds`` whatever its timeout and then raises TimeoutError, as
    python3-regex does in a worker starved of CPU (it counts its timeout in CPU time)."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        time.sleep(self.seconds)
        raise TimeoutError


class Blocks:
    """A rule that matches nothing once ``release`` is set (at most ``seconds``)."""

    def __init__(self, release: threading.Event, seconds: float = 5.0) -> None:
        self.release = release
        self.seconds = seconds

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        self.release.wait(self.seconds)


class CompilesSlowly:
    """A rule whose compile in a thread worker takes ``compile_s``; it matches nothing."""

    def __init__(self, compile_s: float) -> None:
        self.compile_s = compile_s

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        return None


def reference(regex_library: RegexLibrary, plan: Sequence[tuple[str, tuple[str, ...]]],
              max_hits: int) -> list[list[int]]:
    """What the in-process search found per file before ruling R39 (``_search_files``): the
    distinct rules hit in any of the file's texts, in the order found, at most
    ``max_hits``."""
    found = []
    for name, texts in plan:
        rules: dict[int, Any] = {}
        for text in texts:
            for rule in regex_library.get(name).search(text, timeout_s=10,
                                                       max_hits=max_hits).rules:
                rules.setdefault(rule.line, rule)
        found.append([line for line in list(rules)[:max_hits]])
    return found


@pytest.fixture
async def threads() -> AsyncIterator[RegexPool]:
    pool = thread_pool(2, 4)
    yield pool
    pool.close()


def worker_of(pool: RegexPool, index: int = 0) -> ThreadWorker:
    worker = pool._slots[index].worker
    assert isinstance(worker, ThreadWorker)
    return worker


async def held(pool: RegexPool, release: threading.Event, nets: int = 1) -> list[Any]:
    """Jobs that keep ``nets`` of ``pool``'s slots busy until ``release`` is set."""
    blocking = RegexLibrary({"black": RegexFile("black", (fake_rule(Blocks(release), 1),))})
    jobs = [asyncio.ensure_future(search(pool, blocking, [("black", ("x",))], budget_s=10,
                                         net=f"192.0.2.{n}/32"))
            for n in range(nets)]
    await asyncio.sleep(0.1)
    return jobs


# --- the protocol, with thread workers --------------------------------------------------


async def test_a_job_finds_what_the_in_process_search_finds(threads: RegexPool) -> None:
    """Per file the distinct rules hit in any of its texts, in the order found, at most
    ``max_hits``; files and texts in plan order."""
    lib = library(black="viagra\ncasino=>2\n^bad@\nfree\n", sender="@spam\\.example$\n^bad@\n",
                  charsets="^koi8-r$\n^gb2312$\n")
    plan = [("black", ("free viagra", "the casino is free", "bad@example.org")),
            ("sender", ("x@spam.example", "bad@spam.example")),
            ("charsets", ("utf-8", "GB2312", "koi8-r")),
            ("subject", ("no such file",))]
    for max_hits in (1, 2, 3, 10):
        job = await search(threads, lib, plan, max_hits=max_hits)
        assert lines(job) == reference(lib, plan, max_hits)
        assert not job.cut and job.failure is None and not job.waited_out
        assert job.began is not None
        assert all(not hits.timed_out for hits in job.files)
    job = await search(threads, lib, plan, max_hits=10)
    assert lines(job) == [[1, 4, 2, 3], [1, 2], [2, 1], []]
    assert job.files[0].weight == 5.0  # the proxy's own rules, with their weights


async def test_a_file_reaching_its_own_deadline_keeps_its_hits(threads: RegexPool) -> None:
    lib = library(bomb=f"aaaaab\n{SLOW}\n", suspicious="aaaaab\n")
    job = await search(threads, lib, [("bomb", (SLOW_TEXT,)), ("suspicious", (SLOW_TEXT,))],
                       timeout_s=0.1)
    assert lines(job) == [[1], [1]]
    assert job.files[0].timed_out and job.files[0].timeout_line == 2
    assert not job.files[1].timed_out
    assert not job.cut  # its own deadline, not the job's


async def test_a_file_the_jobs_deadline_ends_is_cut(threads: RegexPool) -> None:
    """The job's deadline ends the file it is in and every later file. (python3-regex
    counts its timeout in process CPU time, which other threads of the test process can
    advance: a later file may get a sliver of time, which its first rule, slow too, uses.)"""
    lib = library(bomb=f"aaaaab\n{SLOW}\n", suspicious=f"{SLOW}\naaaaab\n")
    started = time.monotonic()
    job = await search(threads, lib, [("bomb", (SLOW_TEXT,)), ("suspicious", (SLOW_TEXT,))],
                       timeout_s=5.0, budget_s=0.4)
    assert time.monotonic() - started < 0.4
    assert lines(job) == [[1], []]
    assert job.files[0].timed_out and job.files[0].timeout_line == 2
    assert job.files[1].timed_out  # the job's deadline had passed when it began
    assert job.cut


async def test_the_sources_go_to_a_worker_once_per_version() -> None:
    """A worker gets a library's sources only when it does not hold that version; it holds
    the last two (a reload's old and new rules), and its results follow the version."""
    pool = thread_pool(1, 2)
    try:
        worker = worker_of(pool)
        old, new, third = library(black="foo\n"), library(black="bar\n"), library(black="x\n")
        same = library(black="foo\n")  # loaded again (a reload): the same version
        assert same.version == old.version != new.version
        plan = [("black", ("foo bar",))]
        assert lines(await search(pool, old, plan)) == [[1]]
        assert lines(await search(pool, same, plan)) == [[1]]
        assert worker.sent == ["load", "job", "job"]
        worker.sent.clear()
        assert lines(await search(pool, new, plan)) == [[1]]  # "bar" on line 1
        assert lines(await search(pool, library(black="nothing\nfoo\n"), plan)) == [[2]]
        assert worker.sent == ["load", "job", "load", "job"]
        worker.sent.clear()
        await search(pool, third, plan)
        await search(pool, third, plan)
        await search(pool, old, plan)  # evicted by the two before
        assert worker.sent == ["load", "job", "job", "load", "job"]
    finally:
        pool.close()


async def test_start_sends_the_library_to_every_worker() -> None:
    lib = library(black="foo\n")
    pool = RegexPool(2, 2, worker=ThreadWorker)
    try:
        pool.start(lib)
        assert [worker_of(pool, n).sent for n in (0, 1)] == [["load"], ["load"]]
        job = await search(pool, lib, [("black", ("foo",))])
        assert lines(job) == [[1]]
        assert "load" not in worker_of(pool, 0).sent[1:] + worker_of(pool, 1).sent[1:]
    finally:
        pool.close()


async def test_a_worker_killed_at_the_deadline_keeps_what_it_reported() -> None:
    """A worker still in a search at the job's deadline (python3-regex overran its timeout)
    is killed: the hits it reported count, the file it was in times out on the line it was
    on and is cut, so is every later file; a new worker, sent the library at once, serves
    the next job."""
    pool = thread_pool(1, 2)
    try:
        first = worker_of(pool)
        lib = RegexLibrary({
            "black": RegexFile("black", (*library(black="aaaaab\n").get("black").rules,
                                         fake_rule(Overruns(1.0), 2))),
            "suspicious": library(suspicious="b\n").get("suspicious")})
        started = time.monotonic()
        job = await search(pool, lib, [("black", (SLOW_TEXT,)), ("suspicious", (SLOW_TEXT,))],
                           budget_s=0.4, timeout_s=5.0)
        assert time.monotonic() - started < 0.38
        assert lines(job) == [[1], []]
        assert job.files[0] == RegexHits(job.files[0].rules, True, 2)
        assert job.files[1] == RegexHits((), True)
        # (read when the job returned, or when the wait for it ended while the driver
        # thread replaced the worker: the same reports either way)
        assert job.cut and job.began is not None and job.failure is None
        second = worker_of(pool)
        assert second is not first and second.sent == ["load"]
        assert lines(await search(pool, lib, [("suspicious", ("b",))])) == [[1]]
        assert second.sent == ["load", "job"]
    finally:
        pool.close()


async def test_a_worker_that_fails_leaves_its_job_not_evaluated() -> None:
    """A worker that dies under a job for another reason than the job's deadline (here it
    is killed from outside) fails its job (ruling R34: not evaluated), and is replaced."""
    release = threading.Event()
    pool = thread_pool(1, 2)
    try:
        lib = RegexLibrary({"black": RegexFile("black", (
            *library(black="x\n").get("black").rules, fake_rule(Blocks(release), 2)))})
        job = asyncio.ensure_future(search(pool, lib, [("black", ("x",))]))
        await asyncio.sleep(0.2)
        worker_of(pool).kill()
        found = await job
        assert found.failure == "the regex worker process failed"
        assert lines(found) == [[1]]
        release.set()
        assert lines(await search(pool, library(black="x\n"), [("black", ("x",))])) == [[1]]
    finally:
        release.set()
        pool.close()


async def test_a_full_pool_raises_pool_busy() -> None:
    release = threading.Event()
    overflows: list[int] = []
    pool = thread_pool(1, 0, on_overflow=lambda: overflows.append(1))
    try:
        jobs = await held(pool, release)
        with pytest.raises(PoolBusy):
            await search(pool, library(black="x\n"), [("black", ("x",))])
        assert overflows == [1]
    finally:
        release.set()
        await asyncio.gather(*jobs, return_exceptions=True)
        pool.close()


async def test_a_job_that_gets_no_worker_in_time_never_began() -> None:
    release = threading.Event()
    pool = thread_pool(1, 2)
    try:
        jobs = await held(pool, release)
        ticket = Ticket()
        job = await search(pool, library(black="x\n"), [("black", ("x",))], budget_s=0.3,
                           ticket=ticket)
        assert job.began is None and job.waited_out and ticket.started is None
    finally:
        release.set()
        await asyncio.gather(*jobs, return_exceptions=True)
        pool.close()


async def test_a_job_past_its_deadline_never_begins(threads: RegexPool) -> None:
    job = await threads.search(library(black="x\n"), [("black", ("x",))], timeout_s=1.0,
                               max_hits=3, deadline=time.monotonic() - 1, wait_s=1.0)
    assert job.began is None and job.failure is None and not job.waited_out
    assert job.cut and all(hits.timed_out for hits in job.files)


async def test_a_worker_still_compiling_at_the_deadline_never_began(threads: RegexPool) -> None:
    lib = RegexLibrary({"black": RegexFile("black", (fake_rule(CompilesSlowly(1.0), 1),))})
    job = await search(threads, lib, [("black", ("x",))], budget_s=0.4)
    assert job.began is None and job.failure is None


async def test_the_wait_ending_first_gives_what_was_reported(threads: RegexPool) -> None:
    """When the wait for the job ends before the job (the proxy's driver thread is late),
    the job reads as it was reported by then: the file it is in times out on its line and
    counts as cut when the job's deadline would have cut it."""
    release = threading.Event()
    lib = RegexLibrary({"black": RegexFile("black", (
        *library(black="x\n").get("black").rules, fake_rule(Blocks(release), 2)))})
    try:
        job = await threads.search(lib, [("black", ("x",)), ("black", ("x",))], timeout_s=5.0,
                                   max_hits=3, deadline=time.monotonic() + 2.0, wait_s=0.3)
        assert job.waited_out and job.began is not None
        assert job.files == (RegexHits(job.files[0].rules, True, 2), RegexHits((), True))
        assert lines(job) == [[1], []] and job.cut
    finally:
        release.set()


async def test_a_networks_next_job_waits_behind_its_own_not_others() -> None:
    release = threading.Event()
    pool = thread_pool(2, 8, per_network=1)
    try:
        lib = RegexLibrary({"black": RegexFile("black", (fake_rule(Blocks(release), 1),))})
        first = asyncio.ensure_future(search(pool, lib, [("black", ("x",))], net="A"))
        await asyncio.sleep(0.05)
        plain = library(black="x\n")
        own = asyncio.ensure_future(search(pool, plain, [("black", ("x",))], net="A"))
        other = await search(pool, plain, [("black", ("x",))], net="B")
        assert lines(other) == [[1]] and not own.done()
        release.set()
        assert lines(await own) == [[1]]
        await first
    finally:
        release.set()
        pool.close()


# --- fix round 1 (r39-review.md): compiles, completeness, the driver's own failures -----


def slow_compiling(compile_s: float) -> RegexLibrary:
    """A library whose compile in a thread worker takes ``compile_s``; its rule on line 1
    hits "x" (as a real rule would once compiled)."""
    [rule] = library(black="x\n").get("black").rules
    return RegexLibrary({"black": RegexFile("black", (
        rule, fake_rule(CompilesSlowly(compile_s), 2)))})


async def test_a_compile_longer_than_the_jobs_window_does_not_lock_the_slot() -> None:
    """Review I1 (probe ``livelock.py``): a library whose compile took longer than a job's
    window was never compiled under load: each job's deadline killed the compiling worker,
    its successor compiled again and the next job killed it too, so every regex job was "no
    worker in time" (451) as long as jobs came. A compiling worker is never killed for a
    job's deadline (ruling R39b): once its compile is done, jobs begin again."""
    lib = slow_compiling(1.2)
    pool = thread_pool(1, 8, library=lib)
    try:
        first = worker_of(pool)
        began = never = failed = 0
        started = time.monotonic()

        async def client() -> None:
            nonlocal began, never, failed
            while time.monotonic() - started < 3.0:
                job = await search(pool, lib, [("black", ("x",))], budget_s=1.0)
                if job.failure:
                    failed += 1
                elif job.began is None:
                    never += 1
                else:
                    began += 1
        await asyncio.gather(client(), client())
        assert failed == 0 and never >= 1 and began >= 2, (began, never, failed)
        assert worker_of(pool) is first  # compiled once, never killed
    finally:
        pool.close()


async def test_a_job_whose_deadline_passed_while_its_worker_compiled_never_began() -> None:
    """The job is "no worker in time"; the worker skips it once compiled, survives, and the
    next job finds it ready."""
    lib = slow_compiling(0.6)
    pool = thread_pool(1, 2)
    try:
        first = worker_of(pool)
        job = await search(pool, lib, [("black", ("x",))], budget_s=0.4)
        assert job.began is None and job.failure is None
        started = time.monotonic()
        job = await search(pool, lib, [("black", ("x",))], budget_s=2.0)
        assert lines(job) == [[1]] and job.began is not None
        assert time.monotonic() - started < 0.5  # it waited for the compile only
        assert worker_of(pool) is first and first.sent == ["load", "job", "job"]
    finally:
        pool.close()


async def test_a_worker_that_never_finishes_its_compile_is_replaced(
        caplog: pytest.LogCaptureFixture) -> None:
    """A compile past the pool's compile bound (10 s; 0.5 s here) cannot hold a slot for
    ever: the worker is replaced and the failure logged."""
    lib = slow_compiling(3.0)
    pool = RegexPool(1, 2, worker=ThreadWorker, compile_limit_s=0.5)
    pool.start()
    try:
        first = worker_of(pool)
        with caplog.at_level(logging.WARNING, logger="asspng.checks"):
            job = await search(pool, lib, [("black", ("x",))], budget_s=0.3)
            assert job.began is None
            await wait_until(lambda: worker_of(pool) is not first, 3.0)
        assert any("did not compile the rules within 0.5 s" in m for m in caplog.messages)
    finally:
        pool.close()


async def test_a_reload_gives_idle_workers_the_new_rules_at_once() -> None:
    """Ruling R39b: at a reload with changed rules every idle worker gets the new version
    at once (a load without a job), a busy one right after its job, so the first job after
    a reload does not pay the compile."""
    release = threading.Event()
    old, new = library(black="foo\n"), library(black="bar\n")
    pool = thread_pool(2, 4, library=old)
    try:
        busy_job = asyncio.ensure_future(search(pool, RegexLibrary({"black": RegexFile(
            "black", (fake_rule(Blocks(release), 1),))}), [("black", ("x",))], budget_s=5.0))
        await asyncio.sleep(0.1)
        idle, busy = sorted((worker_of(pool, n) for n in (0, 1)), key=lambda w: len(w.sent))
        assert (idle.sent, busy.sent) == (["load"], ["load", "load", "job"])
        await asyncio.to_thread(pool.prime, new)
        assert idle.sent == ["load", "load"]  # at once
        assert busy.sent == ["load", "load", "job"]  # its slot is busy
        release.set()
        await busy_job
        assert busy.sent == ["load", "load", "job", "load"]  # right after its job
        for _ in range(2):
            assert lines(await search(pool, new, [("black", ("bar",))])) == [[1]]
        assert idle.sent[2:] + busy.sent[4:] == ["job", "job"]  # no load: both hold it
    finally:
        release.set()
        pool.close()


async def test_a_job_read_before_its_reports_ended_is_not_complete(threads: RegexPool) -> None:
    """Review M2: the driver marks the report stream complete when it has read all of it;
    a job read when the wait ended first, with reports still unread, is not complete."""
    release = threading.Event()
    lib = RegexLibrary({"black": RegexFile("black", (
        *library(black="x\n").get("black").rules, fake_rule(Blocks(release), 2)))})
    try:
        job = await threads.search(lib, [("black", ("x",))], timeout_s=5.0, max_hits=3,
                                   deadline=time.monotonic() + 2.0, wait_s=0.3)
        assert job.waited_out and not job.complete
    finally:
        release.set()
    done = await search(threads, library(black="x\n"), [("black", ("x",))])
    assert done.complete and not done.waited_out


async def test_an_unexpected_error_in_the_driver_fails_the_job(
        threads: RegexPool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review M4: an exception in the driver (a thread that cannot start, a bug) fails the
    job (not evaluated); it never escapes to the check, whose engine reads an exception as
    "no hit"."""
    import asspng.checks.regex_pool as regex_pool

    def broken(self: object, line: object) -> None:
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(regex_pool._Progress, "watch", broken)
    job = await search(threads, library(black="x\n"), [("black", ("x",))])
    assert job.failure is not None and job.began is None


async def test_a_closed_pipe_is_never_read_through_a_reused_descriptor() -> None:
    """Review M5: the driver read a raw descriptor taken once; when ``close()`` closed the
    pipe under it and the descriptor number was reused, the driver read another file's data
    (here a forged end of the job). It reads through the Connection now: a closed pipe fails
    the job."""
    import socket
    first, second = threading.Event(), threading.Event()
    lib = RegexLibrary({
        "black": RegexFile("black", (fake_rule(Blocks(first), 1),)),
        "bomb": RegexFile("bomb", (fake_rule(Blocks(second), 1),))})
    pool = thread_pool(1, 2)
    foreign = socket.socketpair()
    fd = -1
    try:
        worker = worker_of(pool)
        job = asyncio.ensure_future(search(pool, lib, [("black", ("x",)), ("bomb", ("x",))],
                                           budget_s=3.0))
        await asyncio.sleep(0.2)  # the driver waits for file 0's end
        fd = worker.conn.fileno()
        worker.conn.close()  # as close() at shutdown does
        os.dup2(foreign[0].fileno(), fd)  # another file gets the descriptor number
        foreign[1].sendall(b"S 1 1e12\nF 1 0 0 0\nD\n")
        first.set()  # file 0 ends: the worker writes F 0 and S 1 on its own pipe
        found = await job
        assert found.failure is not None, found
    finally:
        first.set()
        second.set()
        if fd >= 0:
            os.close(fd)
        foreign[0].close()
        foreign[1].close()
        pool.close()


def test_a_snapshot_keeps_the_cut_of_a_finished_file() -> None:
    """Review I1 of the overrun round, in the new design: a file the job's deadline cut stays
    cut in the job's result, also when the job is read before its end."""
    lib = library(black="x\ny\n", bomb="z\n")
    progress = _Progress(lib, [("black", ("x",)), ("bomb", ("z",))], 3, 10.0)
    for record in (b"B 1.0", b"S 0 20.0", b"H 0 1", b"F 0 1 2 1"):
        assert not progress.feed(record)
    job = progress.result(waited_out=True)
    assert job.cut and job.began == 1.0 and lines(job) == [[1], []]
    assert job.files[0] == RegexHits(job.files[0].rules, True, 2)
    for record in (b"S 1 5.0", b"H 1 1"):
        progress.feed(record)
    assert lines(progress.result()) == [[1], [1]]
    assert progress.feed(b"F 1 0 0 0") is False and progress.feed(b"D") is True
    done = progress.result()
    assert done.cut and not done.files[1].timed_out


def test_a_file_in_progress_is_cut_only_by_the_jobs_deadline() -> None:
    lib = library(black="x\n")
    progress = _Progress(lib, [("black", ("x",))], 3, 10.0)
    progress.feed(b"B 1.0")
    progress.feed(b"S 0 5.0")  # its own deadline comes before the job's
    assert not progress.result().cut and progress.result().files[0].timed_out


@pytest.mark.parametrize("records", [
    [b"S 0 1.0", b"S 0 1.0"], [b"H 0 1"], [b"S 0 1.0", b"H 0 9"], [b"S 1 1.0"],
    [b"F 0 0 0 0"], [b"D"], [b"Q"], [b"S x"], [b"\xff"]])
def test_a_report_the_job_cannot_hold_is_a_protocol_error(records: list[bytes]) -> None:
    progress = _Progress(library(black="x\n"), [("black", ("x",))], 3, 10.0)
    with pytest.raises(_ProtocolError):
        for record in records:
            progress.feed(record)


# --- real worker processes ---------------------------------------------------------------


@lru_cache(maxsize=1)
def shipped() -> RegexLibrary:
    lib, errors = RegexLibrary.load(SHIPPED)
    assert errors == []
    return lib


@lru_cache(maxsize=1)
def vocabulary() -> list[str]:
    """Words of the shipped rules, so generated texts hit some of them, and plain words."""
    words = {"quality rolex", "viagra", "koi8-r", "gb2312", "windows-1251", "x-mailer",
             "the", "invoice", "meeting", "@", ".", "!", "$", "100%", "free", "\n"}
    for name, rules in shipped().sources():
        for _, source, _ in rules:
            words.update(re.findall(r"[a-z]{4,}", source.lower())[:3])
    return sorted(words)


def content_plan(header: str, body: str, subject: str, senders: tuple[str, ...],
                 charsets: tuple[str, ...]) -> list[tuple[str, tuple[str, ...]]]:
    """The plans of regex_black, regex_bomb and regex_header together."""
    text = (header + "\n" + body,)
    return [("black", text), ("bomb", text), ("suspicious", text), ("charsets", charsets),
            ("header", (header,)), ("subject", (subject,)), ("sender", senders)]


def test_a_search_in_a_worker_equals_the_in_process_search() -> None:
    """Property: for the shipped files and generated texts the worker process finds per file
    exactly what the in-process ``RegexFile.search`` finds (each file with a budget no text
    here exhausts)."""
    pool = process_pool(1, 2, library=shipped())
    words = st.lists(st.sampled_from(vocabulary()), max_size=80).map(" ".join)
    noise = st.text(max_size=40)

    @settings(max_examples=60, deadline=None,
              suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
    @given(header=words, body=st.one_of(words, noise), subject=words,
           senders=st.lists(st.sampled_from(["bad@spam.example", "a@b.example", "x@y.ru",
                                             "info@mailer.example"]), max_size=3),
           charsets=st.lists(st.sampled_from(vocabulary()[:40] + ["koi8-r", "utf-8"]),
                             max_size=3),
           max_hits=st.integers(1, 6))
    def check(header: str, body: str, subject: str, senders: list[str], charsets: list[str],
              max_hits: int) -> None:
        plan = content_plan(header, body, subject, tuple(senders), tuple(charsets))
        job = asyncio.run(search(pool, shipped(), plan, timeout_s=10.0, budget_s=30.0,
                                 max_hits=max_hits))
        assert job.failure is None and not job.cut
        assert lines(job) == reference(shipped(), plan, max_hits)
        assert [hits.weight for hits in job.files] == [
            sum(shipped().get(name).rule_at(line).weight for line in found)
            for (name, _), found in zip(plan, lines(job))]

    try:
        check()
    finally:
        pool.close()


async def test_a_worker_process_finds_the_rules_of_a_large_body() -> None:
    body = ("invoice meeting report please find attached regards " * 1300)[:65536]
    plan = content_plan("Subject: hi", body + "\nbuy quality rolex\n", "hi", (), ())
    pool = process_pool(1, 2, library=shipped())
    try:
        job = await search(pool, shipped(), plan, timeout_s=0.25, budget_s=1.0)
    finally:
        pool.close()
    assert lines(job) == reference(shipped(), plan, 3)
    assert lines(job)[1] == [402]  # bomb.txt: "quality rolex"


def catastrophic() -> RegexLibrary:
    """black.txt hits on line 1 and is slow on line 2 over ``SLOW_TEXT``; suspicious.txt is
    slow on line 1 (so a sliver of time left after black.txt finds nothing) and hits "b" on
    line 2."""
    return library(black=f"aaaaab\n{SLOW}\n", suspicious=f"{SLOW}\nb\n")


async def test_a_catastrophic_rule_is_cut_at_the_jobs_deadline() -> None:
    """In a worker process python3-regex ends the rule at the job's deadline: the hit found
    before counts, the rest is cut, and the same worker serves the next job."""
    pool = process_pool()
    try:
        [pid] = pool.pids()
        started = time.monotonic()
        job = await search(pool, catastrophic(), [("black", (SLOW_TEXT,)),
                                                  ("suspicious", (SLOW_TEXT,))],
                           timeout_s=5.0, budget_s=0.5)
        assert time.monotonic() - started < 0.5
        assert lines(job) == [[1], []] and job.cut and job.files[0].timeout_line == 2
        job = await search(pool, catastrophic(), [("suspicious", ("b",))])
        assert lines(job) == [[2]] and pool.pids() == [pid]
    finally:
        pool.close()


async def test_a_worker_process_overrunning_the_deadline_is_killed() -> None:
    """A worker that cannot end its search in time (stopped here, as a worker starved of CPU
    whose python3-regex timeout, counted in CPU time, runs late) is killed at the job's
    deadline: the hit it reported counts, the rule it was on is named, the rest is cut, and
    a new worker serves the next job."""
    pool = process_pool()
    try:
        [pid] = pool.pids()
        job = asyncio.ensure_future(search(pool, catastrophic(), [
            ("black", (SLOW_TEXT,)), ("suspicious", (SLOW_TEXT,))], timeout_s=5.0,
            budget_s=0.8))
        await asyncio.sleep(0.3)  # line 1 hit, line 2 is being searched
        os.kill(pid, signal.SIGSTOP)
        started = time.monotonic()
        found = await job
        assert time.monotonic() - started < 0.6
        assert lines(found) == [[1], []] and found.cut and found.failure is None
        assert found.files[0] == RegexHits(found.files[0].rules, True, 2)
        await wait_until(lambda: not alive(pid))
        job2 = await search(pool, catastrophic(), [("suspicious", ("b",))])
        assert lines(job2) == [[2]]
        [new] = pool.pids()
        assert new != pid
    finally:
        pool.close()


async def test_a_reload_changes_the_rules_the_worker_process_uses() -> None:
    pool = process_pool()
    try:
        plan = [("black", ("cheap pills and a casino",))]
        before = library(black="pills\n")
        after = library(black="# reloaded\ncasino\npills=>2\n")
        assert lines(await search(pool, before, plan)) == [[1]]
        job = await search(pool, after, plan)
        assert lines(job) == [[2, 3]] and job.files[0].weight == 3.0
        assert lines(await search(pool, before, plan)) == [[1]]  # an older session's
    finally:
        pool.close()


async def test_a_full_process_pool_raises_pool_busy() -> None:
    pool = process_pool(1, 0)
    try:
        slow = asyncio.ensure_future(search(pool, catastrophic(), [("black", (SLOW_TEXT,))],
                                            timeout_s=1.0, budget_s=2.0))
        await asyncio.sleep(0.2)
        with pytest.raises(PoolBusy):
            await search(pool, catastrophic(), [("suspicious", ("b",))])
        assert lines(await slow) == [[1]]
    finally:
        pool.close()


async def wait_until(condition: Callable[[], bool], timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < deadline, "condition not reached in time"
        await asyncio.sleep(0.02)


async def test_close_leaves_no_worker_process() -> None:
    pool = process_pool(processes=2)
    pids = pool.pids()
    assert len(pids) == 2 and all(alive(pid) for pid in pids)
    assert lines(await search(pool, catastrophic(), [("suspicious", ("b",))])) == [[2]]
    pool.close()
    await wait_until(lambda: not any(alive(pid) for pid in pids))


async def test_closing_during_a_job_fails_it_quietly() -> None:
    pool = process_pool()
    job = asyncio.ensure_future(search(pool, catastrophic(), [("black", (SLOW_TEXT,))],
                                       timeout_s=20.0, budget_s=30.0))
    await asyncio.sleep(0.3)
    pids = pool.pids()
    started = time.monotonic()
    await asyncio.to_thread(pool.close)
    assert time.monotonic() - started < 3.0
    assert (await job).failure is not None
    await wait_until(lambda: not any(alive(pid) for pid in pids))


ORPHAN_SCRIPT = """
import os, pathlib, sys
from asspng.checks.regex_pool import RegexPool
from asspng.checks.regexfile import RegexLibrary

def descendants(pid):
    found = []
    for task in os.listdir(f"/proc/{pid}/task"):
        with open(f"/proc/{pid}/task/{task}/children") as f:
            for child in f.read().split():
                found += [int(child)] + descendants(int(child))
    return found

pool = RegexPool(2, 1)
pool.start(RegexLibrary.load(pathlib.Path(sys.argv[2]))[0])
print(" ".join(str(pid) for pid in descendants(os.getpid())), flush=True)
if sys.argv[1] == "close":
    pool.close()
os._exit(0)
"""


@pytest.mark.parametrize("close", ["close", "crash"])
async def test_no_regex_worker_outlives_the_proxy(close: str) -> None:
    """Every process the pool brought (the workers, multiprocessing's fork server and its
    resource tracker) ends with the proxy, whether it closed the pool or died without."""
    done = subprocess.run([sys.executable, "-c", ORPHAN_SCRIPT, close, str(SHIPPED)],
                          cwd=ROOT, capture_output=True, text=True, timeout=30,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert done.returncode == 0, done.stderr
    pids = [int(pid) for pid in done.stdout.split()]
    assert len(pids) >= 3  # two workers, the fork server (and its resource tracker)
    await wait_until(lambda: not any(alive(pid) for pid in pids))


async def test_eight_jobs_at_once_do_not_stall_the_event_loop() -> None:
    """The proxy's side of a job (admission, pickling the texts in a driver thread, reading
    the reports) never holds the event loop: with eight jobs of the shipped bomb, suspicious
    and black files over 64 KiB at once, the loop's longest gap stays small. In the proxy's
    threads the searches held it up to 58 ms (with the GIL held per rule) or starved."""
    body = ("invoice meeting report please find attached regards " * 1300)[:65536]
    plan = content_plan("Subject: hi", body, "hi", (), ())[:3]
    pool = process_pool(4, 8, per_network=8, library=shipped())
    loop = asyncio.get_running_loop()
    lags: list[float] = []
    done = asyncio.Event()

    async def ticker() -> None:
        while not done.is_set():
            before = loop.time()
            await asyncio.sleep(0.002)
            lags.append(loop.time() - before - 0.002)
    try:
        await search(pool, shipped(), plan)  # every worker compiled: warm
        gc.collect()  # a full collection of the test process is not the pool's
        ticking = asyncio.ensure_future(ticker())
        await asyncio.sleep(0.05)
        for _ in range(3):
            jobs = await asyncio.gather(*(search(pool, shipped(), plan, timeout_s=0.25)
                                          for _ in range(8)))
            assert all(job.failure is None and not job.cut for job in jobs)
        done.set()
        await ticking
    finally:
        pool.close()
    lags.sort()
    assert len(lags) > 20, lags
    # measured: at most about 1 ms (one 35 ms outlier in 30 runs of the whole module, the
    # host's or the collector's); the threads' GIL hand-off made it 58 ms
    assert lags[int(len(lags) * 0.99)] < scaled(0.01) and lags[-1] < scaled(0.05), lags[-5:]


async def test_a_worker_process_past_its_compile_bound_is_logged_as_such(
        caplog: pytest.LogCaptureFixture) -> None:
    """Re-check of fix round 1 (R2): a real worker killed at the compile bound had not read
    the job sent to it, so the pipe was reset, and the log said "failed
    (ConnectionResetError)" instead of the line the installation guide names."""
    big = library(black="\n".join(f"w{n}q" for n in range(30000)) + "\n")
    pool = process_pool(1, 2, compile_limit_s=0.3)
    try:
        [pid] = pool.pids()
        with caplog.at_level(logging.INFO, logger="asspng.checks"):
            job = await search(pool, big, [("black", ("w1q",))], budget_s=0.2)
            assert job.began is None
            await wait_until(lambda: not alive(pid), 5.0)
            await wait_until(lambda: any("regex worker" in m for m in caplog.messages), 5.0)
        assert any("did not compile the rules within 0.3 s" in m for m in caplog.messages), \
            caplog.messages
        assert not any("ConnectionResetError" in m for m in caplog.messages)
    finally:
        pool.close()
