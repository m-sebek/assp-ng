# SPDX-License-Identifier: GPL-3.0-or-later
"""The regex content checks: weights, caps, modes, files, reasons and timeouts. Their jobs
run in the regex worker pool (ruling R39): thread workers here (the in-process executor of
``tests.support.regex_workers``), real worker processes where the ruling's measurements are
checked."""
from __future__ import annotations

import asyncio
import contextlib
import ctypes
import logging
import random
import threading
import time
from collections.abc import AsyncIterator, Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

import pytest

from asspng.checks.base import NEUTRAL, Check, CheckContext, Mode, Phase, Unevaluated
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.message import ParsedMessage
from asspng.checks.pool import CheckPool
from asspng.checks.regex_pool import RegexPool
from asspng.checks.regexchecks import RegexBlackCheck, RegexBombCheck, RegexHeaderCheck
from asspng.checks.regexfile import RegexFile, RegexLibrary, Rule
from asspng.checks.registry import default_checks
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.support.regex_workers import ThreadWorker, fake_rule, process_pool, thread_pool
from tests.unit.checks.test_dnsbl import DnsblEnv, make

SLOW = "(a|aa)+$"  # exponential on a run of "a" that does not end the text
SLOW_BODY = "a" * 40 + "b"


SHIPPED = Path(__file__).resolve().parents[3] / "asspng" / "data" / "regex"


@pytest.fixture
def pool() -> Iterator[RegexPool]:
    pool = thread_pool(2, 4)
    yield pool
    pool.close()


class Blocks:
    """A rule that matches nothing once ``release`` is set (at most ``seconds``)."""

    def __init__(self, release: threading.Event, seconds: float = 5.0) -> None:
        self.release = release
        self.seconds = seconds

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        self.release.wait(self.seconds)


@contextlib.asynccontextmanager
async def busy(queue: int) -> AsyncIterator[tuple[RegexPool, threading.Event]]:
    """A regex pool of one worker that another network's job keeps busy until the event is
    set (at the latest when the block ends)."""
    pool = thread_pool(1, queue)
    release = threading.Event()
    blocking = RegexLibrary({"black": RegexFile("black", (fake_rule(Blocks(release), 1),))})
    blocker = asyncio.ensure_future(pool.search(
        blocking, [("black", ("x",))], timeout_s=10.0, max_hits=1,
        deadline=time.monotonic() + 10, wait_s=10.0, net="203.0.113.0/24"))
    await asyncio.sleep(0.05)
    try:
        yield pool, release
    finally:
        release.set()
        await blocker
        pool.close()


def library(**files: str) -> RegexLibrary:
    return RegexLibrary({name: RegexFile.parse(name, text)[0] for name, text in files.items()})


def env(etc_dir: Path, clock: FakeClock, pool: RegexPool, regex: RegexLibrary,
        policy: dict[str, object] | None = None, **system: object) -> DnsblEnv:
    e = make(etc_dir, clock, policy=policy, **system)
    e.txn.message = cast(Any, object())  # parsed() only needs it to be set
    assert e.ctx.services is not None
    e.ctx.services.regex = regex
    e.ctx.services.regex_pool = pool
    return e


def message(e: DnsblEnv, *, header: str = "Subject: hi", body: str = "", subject: str = "hi",
            charsets: tuple[str, ...] = (), from_addresses: tuple[str, ...] = (),
            sender: str | None = None) -> None:
    e.txn.parsed = ParsedMessage(
        fields=(), subject=subject, from_addresses=from_addresses, from_fields=1,
        received=(), body_text=body, charsets=charsets, header_text=header)
    if sender is not None:
        local, _, domain = sender.partition("@")
        e.txn.mail_from = Address(local, domain)


def test_attributes_and_registry_order() -> None:
    for check, name, phase in ((RegexBlackCheck(), "regex_black", Phase.BODY),
                               (RegexBombCheck(), "regex_bomb", Phase.BODY),
                               (RegexHeaderCheck(), "regex_header", Phase.HEADER)):
        assert check.name == name and check.phases == {phase}
        assert check.exempt == {"trusted", "authenticated"}
    names = [c.name for c in default_checks(cast(Any, None), cast(Any, None))]
    assert names.index("tls_bonus") < names.index("regex_header") < names.index("ptr")
    assert names[-3:-1] == ["regex_black", "regex_bomb"]


async def test_black_hit_blocks_at_weight_one(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(black="# c\nviagra\n"))
    message(e, body="cheap VIAGRA here")
    res = await RegexBlackCheck().run(e.ctx, Phase.BODY)
    assert res.hit and not res.score_only and res.reply is None  # the engine's 550 default
    assert (res.msg_score, res.ip_score, res.skip_ip_score) == (40, 40, False)
    assert res.reason == "black.txt:2"
    assert "viagra" not in res.reason.lower()


async def test_black_below_one_only_scores(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(black="viagra=>0.5\n"))
    message(e, body="viagra")
    res = await RegexBlackCheck().run(e.ctx, Phase.BODY)
    assert res.hit and res.score_only and (res.msg_score, res.ip_score) == (20, 20)


async def test_score_mode_never_marks_score_only(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="winner=>0.5\n"))
    message(e, body="winner")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.hit and not res.score_only and res.msg_score == 10


async def test_mode_is_read_from_the_recipient_policy(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="winner=>0.5\n"),
            policy={"checks.regex_bomb.mode": Mode.BLOCK.value})
    message(e, body="winner")
    assert (await RegexBombCheck().run(e.ctx, Phase.BODY)).score_only


@pytest.mark.parametrize("weight, noted", [("0.5", False), ("1", True)])
@pytest.mark.parametrize("check, file", [
    (RegexBlackCheck(), "black"), (RegexBombCheck(), "bomb"), (RegexHeaderCheck(), "subject")],
    ids=["black", "bomb", "header"])
async def test_mode_test_notes_only_what_block_would_reject(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool, caplog: pytest.LogCaptureFixture,
        check: Check, file: str, weight: str, noted: bool) -> None:
    """Ruling F15."""
    caplog.set_level(logging.INFO, "asspng.checks")
    [phase] = check.phases
    for mode in (Mode.TEST, Mode.BLOCK):
        e = env(etc_dir, fake_clock, pool, library(**{file: f"winner=>{weight}\n"}),
                policy={f"checks.{check.name}.mode": mode.value,
                        f"checks.{check.name}.ip_score": 0})
        message(e, body="winner", subject="winner")

        async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
            raise AssertionError("an IP score")

        def fail(name: str, exc: BaseException) -> None:
            raise AssertionError(f"{name} failed") from exc
        caplog.clear()
        decision = await CheckEngine([check], sink, fail, fail).run_phase(phase, e.ctx)
        assert (decision.outcome is Outcome.REJECT) is (noted and mode is Mode.BLOCK)
        if mode is Mode.TEST:
            note = f"{check.name}: {file}.txt:1"
            assert e.txn.would_reject == ([note] if noted else [])
            assert e.txn.reasons == [] and e.txn.score == 0
            assert caplog.messages == [f"s=s1 would {'reject' if noted else 'score'}: {note}"]


async def test_weights_sum_and_message_score_is_capped(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="aaa=>2\nbbb=>2.5\n", suspicious="ccc=>1\n"))
    message(e, body="aaa bbb ccc")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.msg_score == 70  # 5.5 x 20 = 110, capped by regex.max_score
    assert res.ip_score == 110  # the IP score is not capped
    assert res.reason == "bomb.txt:1,2; suspicious.txt:1"


async def test_max_hits_limits_each_file(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="a1\na2\na3\na4\n", suspicious="b1\nb2\n"),
            **{"regex.max_hits": 2})
    message(e, body="a1 a2 a3 a4 b1 b2")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.reason == "bomb.txt:1,2; suspicious.txt:1,2"
    assert res.msg_score == 70  # 4 x 20 = 80, capped


async def test_negative_weight_is_a_bonus(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="newsletter=>-0.5\n"))
    message(e, body="our newsletter")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert not res.hit and res.bonus == -10 and res.reason == "bomb.txt:1"


async def test_weights_cancelling_out_are_neutral(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="aaa=>1\nbbb=>-1\n"))
    message(e, body="aaa bbb")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert not res.hit and res.bonus == 0


async def test_tiny_weight_rounding_to_zero_is_neutral(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    # a 0 msg_score would make the engine fall back to the setting (20): it must not get one
    e = env(etc_dir, fake_clock, pool, library(bomb="aaa=>0.02\n"))
    message(e, body="aaa")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert not res.hit and res.bonus == 0 and res.msg_score == 0
    e = env(etc_dir, fake_clock, pool, library(bomb="aaa=>-0.02\n"))
    message(e, body="aaa")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert not res.hit and res.bonus == 0


async def test_ip_score_rounding_to_zero_skips_the_ip_score(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(bomb="aaa=>0.4\n"),
            policy={"checks.regex_bomb.ip_score": 1})
    message(e, body="aaa")
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.hit and res.msg_score == 8 and res.ip_score == 0 and res.skip_ip_score


async def test_no_hit_and_empty_files_are_neutral(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(black="viagra\n"))
    message(e, body="hello")
    assert not (await RegexBlackCheck().run(e.ctx, Phase.BODY)).hit
    e = env(etc_dir, fake_clock, pool, RegexLibrary.empty())
    message(e, body="viagra")
    assert not (await RegexBlackCheck().run(e.ctx, Phase.BODY)).hit


async def test_black_searches_header_and_body(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(black="X-Spam-Tool\nbodyword\n"))
    message(e, header="Subject: x\nX-Spam-Tool: yes", body="")
    assert (await RegexBlackCheck().run(e.ctx, Phase.BODY)).reason == "black.txt:1"
    message(e, header="Subject: x", body="a bodyword")
    assert (await RegexBlackCheck().run(e.ctx, Phase.BODY)).reason == "black.txt:2"


async def test_charsets_file_is_searched_per_charset(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(charsets="^koi8-r$\n^gb2312$\n"))
    message(e, charsets=("utf-8", "KOI8-R", "gb2312"))
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.hit and res.reason == "charsets.txt:1,2" and res.msg_score == 40
    message(e, charsets=("utf-8",))
    assert not (await RegexBombCheck().run(e.ctx, Phase.BODY)).hit


async def test_header_check_files(etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(
        header="X-Mailer: bulk\n", subject="free money\n", sender="@spam\\.example$\n"))
    message(e, header="X-Mailer: Bulk 1.0", subject="FREE MONEY now",
            from_addresses=("a@good.example",), sender="b@good.example")
    res = await RegexHeaderCheck().run(e.ctx, Phase.HEADER)
    assert res.hit and res.reason == "header.txt:1; subject.txt:1" and res.msg_score == 40
    assert not res.score_only


async def test_sender_file_covers_envelope_sender_and_from(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    e = env(etc_dir, fake_clock, pool, library(sender="@spam\\.example$\n^bad@\n"))
    message(e, from_addresses=("a@good.example",), sender="x@spam.example")
    assert (await RegexHeaderCheck().run(e.ctx, Phase.HEADER)).reason == "sender.txt:1"
    message(e, from_addresses=("bad@good.example",), sender="x@good.example")
    assert (await RegexHeaderCheck().run(e.ctx, Phase.HEADER)).reason == "sender.txt:2"
    # a rule hit by both texts counts once; a null sender is skipped
    message(e, from_addresses=("a@spam.example", "b@spam.example"), sender="c@spam.example")
    res = await RegexHeaderCheck().run(e.ctx, Phase.HEADER)
    assert res.reason == "sender.txt:1" and res.msg_score == 20
    e.txn.mail_from = None
    message(e, from_addresses=("a@good.example",))
    assert not (await RegexHeaderCheck().run(e.ctx, Phase.HEADER)).hit


async def test_timeout_in_one_file_keeps_the_other_hits(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool,
        caplog: pytest.LogCaptureFixture) -> None:
    e = env(etc_dir, fake_clock, pool, library(
        bomb=f"aaaaab\n{SLOW}\n", suspicious="aaaaab\n"), **{"regex.search_timeout_ms": 100})
    message(e, body=SLOW_BODY)
    with caplog.at_level(logging.WARNING, logger="asspng.checks.regexchecks"):
        res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.hit and res.reason == "bomb.txt:1; suspicious.txt:1"  # hits before the timeout
    assert e.health == ["regex_timeout"]  # once, for bomb.txt only
    line = [r.getMessage() for r in caplog.records if "timeout" in r.getMessage()]
    assert line == ["s=s1 regex timeout in bomb.txt line 2"]
    assert "aaaa" not in line[0]


async def test_a_queued_job_that_never_gets_a_worker_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """A job that never gets a worker within the check's budget (it was a timeout, neutral):
    ruling R34, not evaluated."""
    async with busy(1) as (pool, _):
        e = env(etc_dir, fake_clock, pool, library(black="x\n"),
                policy={"checks.regex_black.timeout_ms": 200})
        message(e, body="x")
        with pytest.raises(Unevaluated, match="no worker in time") as info:
            await RegexBlackCheck().run(e.ctx, Phase.BODY)
        assert info.value.field == "content"


async def test_a_full_pool_is_not_evaluated(etc_dir: Path, fake_clock: FakeClock) -> None:
    async with busy(0) as (pool, _):
        e = env(etc_dir, fake_clock, pool, library(black="x\n"))
        message(e, body="x")
        with pytest.raises(Unevaluated, match="pool is full"):
            await RegexBlackCheck().run(e.ctx, Phase.BODY)


async def test_a_job_that_waited_and_was_cut_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    """The job got its worker late and the job's deadline cut a rule file before that
    file's own deadline: the time it waited is what was missing (ruling R34). The same cut
    in a job that started at once depends on the content: its hits count (next test)."""
    async with busy(2) as (pool, release):
        e = env(etc_dir, fake_clock, pool, library(black=f"aaaaab\n{SLOW}\n"),
                policy={"checks.regex_black.timeout_ms": 400},
                **{"regex.search_timeout_ms": 1500})
        message(e, body=SLOW_BODY)
        check = asyncio.ensure_future(RegexBlackCheck().run(e.ctx, Phase.BODY))
        await asyncio.sleep(0.15)
        release.set()  # the job starts 0.15 s late and its deadline cuts black.txt
        # On a busy host the late job may also have got its worker only after the wait
        # ended ("no worker in time"): not evaluated as well, never NEUTRAL.
        with pytest.raises(Unevaluated, match="started too late|no worker in time"):
            await check


@pytest.mark.parametrize(("held_s", "rule", "why"), [
    (0.0, "viagra", ""), (0.5, "viagra", ""), (0.75, SLOW, "too late|no worker in time"),
    (0.91, "viagra", "no worker in time")], ids=["0.0", "0.5", "0.75", "0.91"])
async def test_a_parse_held_back_by_our_resources_never_scores_the_regex_check_clean(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch,
        held_s: float, rule: str, why: str) -> None:
    """Review N1 (probe ``test_probe_regex_cut.py``): regex_header shares its budget with
    the parse it starts. Its network's held share delayed the parse to 0.91 s, the regex job
    then started at once with its deadline already passed, every file was cut without a hit
    and, since the job itself had not waited, the check was NEUTRAL (scored clean). Now a
    job that starts with less than one rule file's budget before its deadline is not
    evaluated, and since ruling R39 a job whose deadline passed before it could be sent to a
    worker never begins ("no worker in time"); with the share held 0 or 0.5 s the rule still
    hits.

    The share is held from the moment the check asks for the parse, when its budget of 1 s
    already runs. So after 0.75 s less than a rule file's 0.25 s are left before the job's
    deadline (0.9 s), and after 0.91 s nothing is. A busy host only makes everything later,
    which changes neither."""
    import asspng.checks.regexchecks as regexchecks
    from asspng.checks.relay import admission_net
    pool = CheckPool(8, 64, per_network=2)
    workers = thread_pool(2, 4)
    release = threading.Event()
    loop = asyncio.get_running_loop()
    try:
        e = env(etc_dir, fake_clock, workers, library(header=f"{rule}\n"))
        net = admission_net(e.ctx)
        msg = ParsedMessage(fields=(), subject="hi", from_addresses=(), from_fields=1,
                            received=(), body_text="", charsets=(),
                            header_text="Subject: cheap viagra " + SLOW_BODY)
        holders = [asyncio.ensure_future(pool.run(release.wait, 30, timeout_s=30, net=net))
                   for _ in range(2)]
        await asyncio.sleep(0)  # both have the network's share

        async def parsed_in_pool(ctx: object, budget_s: float) -> ParsedMessage:
            asked_at = loop.time()
            loop.call_later(held_s, release.set)
            # The real parse gives up after 0.95 s, which is "not evaluated" as well.
            found = await pool.run(lambda: msg, timeout_s=30, net=net)
            assert loop.time() - asked_at > held_s - 0.001
            return found
        monkeypatch.setattr(regexchecks, "parsed", parsed_in_pool)
        if not why:
            result = await RegexHeaderCheck().run(e.ctx, Phase.HEADER)
            assert result.hit and result.msg_score == 20
        else:
            with pytest.raises(Unevaluated, match=why):
                await RegexHeaderCheck().run(e.ctx, Phase.HEADER)
        await asyncio.gather(*holders)
    finally:
        release.set()
        pool.close()
        workers.close()


async def test_a_check_without_rules_needs_no_parse(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    full = CheckPool(1, 0)
    release = threading.Event()
    blocker = asyncio.ensure_future(full.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        e = env(etc_dir, fake_clock, cast(Any, None), library(header="x\n"))
        assert e.ctx.services is not None
        e.ctx.services.pool = full
        e.txn.parsed = None  # the parse would find the pool full
        for check in (RegexBlackCheck(), RegexBombCheck()):
            assert await check.run(e.ctx, Phase.BODY) == NEUTRAL
    finally:
        release.set()
        await blocker
        full.close()


class WallClockSlow:
    """A rule that needs ``seconds`` for every search (by default its whole timeout) and
    raises TimeoutError when its timeout is shorter, as a slow or catastrophic pattern does,
    but on the wall clock. A real slow pattern under CPU load overran its timeout by 0.2-0.5 s
    (python3-regex counts it so), which these budget tests are not about; time.sleep wakes
    up on time on a loaded host too."""

    def __init__(self, seconds: float | None = None) -> None:
        self.seconds = seconds

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        needed = timeout if self.seconds is None else self.seconds
        time.sleep(min(needed, timeout))
        if needed >= timeout:
            raise TimeoutError


def with_slow_rule(name: str, first: str, slow: object) -> RegexLibrary:
    """``name`` with the real rule ``first`` on line 1 and ``slow`` on line 2."""
    [rule] = library(**{name: first + "\n"}).get(name).rules
    return RegexLibrary({name: RegexFile(name, (rule, fake_rule(slow, 2, rule.weight)))})


async def test_a_search_longer_than_the_check_returns_its_hits_in_time(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool,
        caplog: pytest.LogCaptureFixture) -> None:
    """Review I8: the job ends a margin before the check's budget with the hits found so far
    (they were all lost to the pool timeout before)."""
    e = env(etc_dir, fake_clock, pool, with_slow_rule("black", "aaaaab", WallClockSlow()),
            policy={"checks.regex_black.timeout_ms": 300}, **{"regex.search_timeout_ms": 1500})
    message(e, body=SLOW_BODY)
    started = time.monotonic()
    with caplog.at_level(logging.WARNING, logger="asspng.checks.regexchecks"):
        res = await RegexBlackCheck().run(e.ctx, Phase.BODY)
    assert time.monotonic() - started < 0.3
    assert res.hit and res.reason == "black.txt:1" and res.msg_score == 40
    assert e.health == ["regex_timeout"]
    assert any("regex timeout in black.txt line 2" in m for m in caplog.messages)


class Overrunning:
    """A rule that returns ``late`` seconds after its timeout and then raises TimeoutError,
    as python3-regex did on a host with two CPU-bound processes per CPU (0.2-0.5 s late): it
    counts its timeout in CPU time, so a worker starved of CPU overruns."""

    def __init__(self, late: float) -> None:
        self.late = late

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        time.sleep(timeout + self.late)
        raise TimeoutError


async def test_a_worker_killed_at_the_deadline_keeps_the_hits_found_so_far(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool,
        caplog: pytest.LogCaptureFixture) -> None:
    """A rule file cut by its deadline returned after the wait for its job had ended (a
    loaded host): that was a 451, then (the overrun round) the hits found by the end of the
    wait. Ruling R39: the worker still searching at the job's deadline is killed and its job
    is the cut it is: the hits it reported count, the file times out on the rule it was on."""
    e = env(etc_dir, fake_clock, pool, with_slow_rule("black", "aaaaab", Overrunning(0.4)),
            policy={"checks.regex_black.timeout_ms": 300}, **{"regex.search_timeout_ms": 1500})
    message(e, body=SLOW_BODY)
    started = time.monotonic()
    with caplog.at_level(logging.INFO, logger="asspng.checks"):
        res = await RegexBlackCheck().run(e.ctx, Phase.BODY)
    assert time.monotonic() - started < 0.3
    assert res.hit and res.reason == "black.txt:1" and res.msg_score == 40
    assert e.health == ["regex_timeout"]  # regex_overrun is gone with the overrun path
    assert any("regex timeout in black.txt line 2" in m for m in caplog.messages)
    assert any("overran its job's deadline and was replaced" in m for m in caplog.messages)


async def test_the_files_after_a_killed_search_count_as_cut(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    """The file the worker was killed in keeps its hits; the files it never reached have
    none, as when a job returns at its deadline."""
    [hit] = library(bomb="aaaaab\n").get("bomb").rules
    bomb = RegexFile("bomb", (hit, fake_rule(Overrunning(0.4), 2, hit.weight)))
    regex = RegexLibrary({"bomb": bomb, "suspicious": library(suspicious="b\n").get("suspicious")})
    e = env(etc_dir, fake_clock, pool, regex, policy={"checks.regex_bomb.timeout_ms": 300},
            **{"regex.search_timeout_ms": 1500})
    message(e, body=SLOW_BODY)
    res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    assert res.hit and res.reason == "bomb.txt:1"  # suspicious.txt's "b" was never searched
    assert e.health.count("regex_timeout") == 2


async def test_a_late_job_killed_at_its_deadline_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """A job that waited for its worker and was then killed at its deadline keeps the rule
    of review N1: the time it waited was missing, so it is not evaluated."""
    async with busy(2) as (pool, release):
        e = env(etc_dir, fake_clock, pool, with_slow_rule("black", "aaaaab", Overrunning(0.4)),
                policy={"checks.regex_black.timeout_ms": 400},
                **{"regex.search_timeout_ms": 1500})
        message(e, body=SLOW_BODY)
        check = asyncio.ensure_future(RegexBlackCheck().run(e.ctx, Phase.BODY))
        await asyncio.sleep(0.15)
        release.set()
        with pytest.raises(Unevaluated, match="started too late"):
            await check


class EndsAt:
    """A rule whose search ends with TimeoutError at the ``time.monotonic`` time ``at``, as a
    cut python3-regex search that returns late on a loaded host."""

    def __init__(self) -> None:
        self.at = 0.0

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        time.sleep(max(0.0, self.at - time.monotonic()))
        raise TimeoutError


@pytest.mark.parametrize("loop_busy_s", [0.0, 0.03])
async def test_a_late_job_whose_result_comes_after_the_wait_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, loop_busy_s: float) -> None:
    """Review I1 (probe P2): the job waited 0.15 s for its worker, its deadline cut
    black.txt, and the cut search would return 10 ms after the wait ended while the event
    loop was 30 ms busy: still review N1 (the worker is killed at the deadline now)."""
    async with busy(2) as (pool, release):
        rule = EndsAt()
        [hit] = library(black="aaaaab\n").get("black").rules
        regex = RegexLibrary({"black": RegexFile("black", (
            fake_rule(rule, 1), Rule(hit.pattern, hit.weight, 2)))})
        e = env(etc_dir, fake_clock, pool, regex,
                policy={"checks.regex_black.timeout_ms": 400},
                **{"regex.search_timeout_ms": 1500})
        message(e, body=SLOW_BODY)
        loop = asyncio.get_running_loop()
        wait_end = time.monotonic() + 0.4 - 0.05
        rule.at = wait_end + (0.01 if loop_busy_s else 0.3)
        check = asyncio.ensure_future(RegexBlackCheck().run(e.ctx, Phase.BODY))
        loop.call_later(0.15, release.set)  # the job waits 0.15 s for its worker
        if loop_busy_s:
            loop.call_at(wait_end - 0.005, time.sleep, loop_busy_s)
        with pytest.raises(Unevaluated, match="started too late"):
            await check


class Sleeps:
    """A rule that takes ``seconds`` without the GIL and matches nothing."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        time.sleep(self.seconds)


_hold_gil = ctypes.PyDLL(None).usleep  # a call through PyDLL keeps the GIL: a loop stall


@pytest.mark.parametrize("stall_us", [0, 320_000, 360_000],
                         ids=["no-stall", "ends-before-the-wait", "ends-after-the-wait"])
async def test_a_stall_in_the_jobs_window_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, stall_us: int) -> None:
    """Review I2 (probe P3): a GIL-holding event-loop stall from 10 ms on held the job back
    until its deadline cut suspicious.txt, whose rule would hit. Ending before the wait for
    the job ended it was NEUTRAL (older than the overrun path), ending after it NEUTRAL by
    the overrun path. Both are our lateness (ruling R36): not evaluated. (A thread worker
    needs the GIL as the pool threads did; a worker process would search on, and a complete
    result is evidence.)"""
    from asspng.net.looplag import LOOP_LAG
    pool = thread_pool(2, 4)
    LOOP_LAG.start()
    [hit] = library(suspicious="b\n").get("suspicious").rules
    regex = RegexLibrary({"bomb": RegexFile("bomb", (fake_rule(Sleeps(0.05), 1),)),
                          "suspicious": RegexFile("suspicious", (hit,))})
    e = env(etc_dir, fake_clock, pool, regex, policy={"checks.regex_bomb.timeout_ms": 400})
    message(e, body=SLOW_BODY)
    loop = asyncio.get_running_loop()
    try:
        await asyncio.sleep(0.12)  # the heartbeat runs
        check = asyncio.ensure_future(RegexBombCheck().run(e.ctx, Phase.BODY))
        if stall_us:
            loop.call_later(0.01, _hold_gil, stall_us)
        if not stall_us:
            res = await check
            assert res.hit and res.msg_score == 20
        else:
            # On a busy host the stall may also begin before the worker does ("no worker in
            # time"): not evaluated as well, never NEUTRAL.
            with pytest.raises(Unevaluated, match="late|stalled|no worker in time") as caught:
                await check
            if "no worker" not in str(caught.value):
                assert e.txn.log.get("late") == "regex_bomb"
    finally:
        await LOOP_LAG.stop()
        pool.close()


class CompilesSlowly:
    """A rule whose compile in a thread worker takes ``compile_s``; it matches nothing."""

    def __init__(self, compile_s: float) -> None:
        self.compile_s = compile_s

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        return None


async def test_a_job_whose_search_never_began_got_no_worker_in_time(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    """Review M1, in the new design: a job handed to a worker that had not begun its search
    when the deadline came (here it still compiled the rules) found nothing; it is "no
    worker in time", not a job with every file cut."""
    regex = RegexLibrary({"black": RegexFile("black", (fake_rule(CompilesSlowly(1.0), 1),))})
    e = env(etc_dir, fake_clock, pool, regex, policy={"checks.regex_black.timeout_ms": 200})
    message(e, body="x")
    with pytest.raises(Unevaluated, match="no worker in time"):
        await RegexBlackCheck().run(e.ctx, Phase.BODY)


async def test_a_worker_that_fails_leaves_the_check_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    """A worker that dies under a job for another reason than the job's deadline (killed
    from outside, a crash) gives no evidence: not evaluated (ruling R34)."""
    release = threading.Event()
    [hit] = library(black="x\n").get("black").rules
    regex = RegexLibrary({"black": RegexFile("black", (hit, fake_rule(Blocks(release), 2)))})
    e = env(etc_dir, fake_clock, pool, regex)
    message(e, body="x")
    check = asyncio.ensure_future(RegexBlackCheck().run(e.ctx, Phase.BODY))
    try:
        await asyncio.sleep(0.2)
        for slot in pool._slots:
            if slot.worker is not None:
                slot.worker.kill()
        with pytest.raises(Unevaluated, match="regex worker process failed"):
            await check
    finally:
        release.set()


class Unkillable(ThreadWorker):
    """A thread worker the driver's kill does not end: the driver thread then cannot read
    the job's reports to their end, as a driver late for the GIL cannot."""

    def kill(self) -> None:
        pass


async def test_a_job_whose_reports_the_driver_did_not_read_in_time_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """Review M2: when the wait for the job ended before the proxy's driver thread had read
    the worker's reports to their end, the job was judged on what the driver had read, as
    content (here a hit). An incomplete report stream is the proxy's own lateness: not
    evaluated, noted late (ruling R36)."""
    release = threading.Event()
    pool = RegexPool(1, 2, worker=Unkillable)
    pool.start()
    [hit] = library(black="x\n").get("black").rules
    regex = RegexLibrary({"black": RegexFile("black", (hit, fake_rule(Blocks(release), 2)))})
    e = env(etc_dir, fake_clock, pool, regex, policy={"checks.regex_black.timeout_ms": 400},
            **{"regex.search_timeout_ms": 1500})
    message(e, body="x")
    try:
        with pytest.raises(Unevaluated, match="late"):
            await RegexBlackCheck().run(e.ctx, Phase.BODY)
        assert e.txn.log.get("late") == "regex_black"
    finally:
        release.set()
        pool.close()


def _python_busy(stop: threading.Event) -> None:
    while not stop.is_set():
        sum(i * i for i in range(2000))


@lru_cache(maxsize=1)
def busy_body() -> str:
    rng = random.Random(1)
    words = ("the quick brown fox jumps over lazy dog invoice meeting report please find "
             "attached regards thanks project update schedule tomorrow office customer order "
             "delivery").split()
    return " ".join(rng.choice(words) for _ in range(11000))[:65536] + "\nbuy quality rolex\n"


@pytest.fixture
async def processes() -> AsyncIterator[RegexPool]:
    pool = process_pool(4, 8, library=RegexLibrary.load(SHIPPED)[0])
    yield pool
    pool.close()


@pytest.mark.parametrize("busy_thread", [False, True], ids=["idle", "python-busy-thread"])
async def test_a_busy_proxy_thread_does_not_cut_the_bomb_file(
        etc_dir: Path, fake_clock: FakeClock, processes: RegexPool, busy_thread: bool) -> None:
    """Ruling R39: in a thread of the proxy each rule re-took the GIL after its search and
    waited for the switch interval while another thread ran Python code, so the shipped
    bomb.txt (731 rules) over a 64 KiB body took 14.6 s instead of 35 ms and its 250 ms
    deadline cut it after about 20 rules: "quality rolex" (bomb.txt:402) was NEUTRAL. In a
    worker process it is found within the default budget, busy thread or not."""
    e = env(etc_dir, fake_clock, processes, RegexLibrary.load(SHIPPED)[0])
    message(e, body=busy_body())
    stop = threading.Event()
    thread = threading.Thread(target=_python_busy, args=(stop,))
    if busy_thread:
        thread.start()
    try:
        res = await RegexBombCheck().run(e.ctx, Phase.BODY)
    finally:
        stop.set()
        if busy_thread:
            thread.join()
    assert res.hit and res.reason == "bomb.txt:402" and res.msg_score == 20, (res, e.health)
    assert e.health == []  # no file reached its deadline


async def test_one_budget_per_file_over_all_its_texts(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool,
        caplog: pytest.LogCaptureFixture) -> None:
    """Review I8 (spec 4.10, "250 ms per file and message"): the From: addresses share
    sender.txt's one 250 ms budget. Each address here takes 0.15 s, under the budget of one
    search, so with a budget per text the six would take 0.75 s."""
    e = env(etc_dir, fake_clock, pool, with_slow_rule("sender", "^bad@", WallClockSlow(0.15)))
    addresses = ("bad@example.org", *(f"a{n}b@example.org" for n in range(5)))
    message(e, from_addresses=addresses)
    started = time.monotonic()
    with caplog.at_level(logging.WARNING, logger="asspng.checks.regexchecks"):
        res = await RegexHeaderCheck().run(e.ctx, Phase.HEADER)
    took = time.monotonic() - started
    assert took < 0.45  # one budget of 250 ms
    assert res.hit and res.reason == "sender.txt:1"  # the hit found before the deadline
    assert e.health == ["regex_timeout"]


@pytest.mark.parametrize("head", [b"Subject : FREE MONEY now\r\n",
                                  b"X-Foo : bar\r\nSubject: FREE MONEY now\r\n"])
async def test_subject_rules_see_a_subject_behind_an_obsolete_field_name(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, head: bytes) -> None:
    """Review I1: ``subject.txt`` searched an empty subject when the header held a field
    with blanks before its colon; the real parse now gives it the subject."""
    import io

    from asspng.checks.message import parse_message
    e = env(etc_dir, fake_clock, pool, library(subject="free money\n"))
    e.txn.parsed = parse_message(io.BytesIO(b"From: a@b.example\r\n" + head + b"\r\nhi\r\n"),
                                 1000)
    res = await RegexHeaderCheck().run(e.ctx, Phase.HEADER)
    assert res.hit and res.reason == "subject.txt:1"


async def test_body_rules_see_a_base64_body_behind_an_obsolete_field_name(
        etc_dir: Path, fake_clock: FakeClock, pool: RegexPool) -> None:
    import base64
    import io

    from asspng.checks.message import parse_message
    part = base64.b64encode(b"Buy cheap viagra now").decode()
    raw = (b"X-Foo : bar\r\nFrom: a@b.example\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"
           b"\r\n" + part.encode() + b"\r\n")
    e = env(etc_dir, fake_clock, pool, library(black="viagra\n"))
    e.txn.parsed = parse_message(io.BytesIO(raw), 1000)
    res = await RegexBlackCheck().run(e.ctx, Phase.BODY)
    assert res.hit and res.reason == "black.txt:1"
