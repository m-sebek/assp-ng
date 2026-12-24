# SPDX-License-Identifier: GPL-3.0-or-later
"""SameSubject and mail loop checks."""
from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import logging
import time
from pathlib import Path
from typing import Any, cast

import pytest

from asspng.checks.base import NEUTRAL, Phase, Unevaluated, check_budget
from asspng.checks.content import MailLoopCheck, MimeLimitsCheck, SameSubjectCheck
from asspng.checks.message import ParsedMessage, normalize_subject
from asspng.checks.penalty_box import PenaltyBox
from asspng.checks.regexfile import RegexFile, RegexLibrary
from asspng.checks.registry import default_checks
from asspng.smtp.replies import Reply
from asspng.state.base import StateError
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import DnsblEnv, make

SHIPPED = Path(__file__).resolve().parents[3] / "asspng" / "data" / "regex"
LOOP = "from a by mx.proxy.test with SMTP; Thu, 1 Jan 2026 00:00:00 +0000"
LOOP_REPLY = Reply.of(554, "5.4.6 Routing loop detected")


def env(etc_dir: Path, clock: FakeClock, **system: object) -> DnsblEnv:
    e = make(etc_dir, clock, **system)
    e.txn.message = cast(Any, object())  # parsed() only needs it to be set
    assert e.ctx.services is not None
    e.ctx.services.regex = RegexLibrary.load(SHIPPED)[0]
    return e


def message(e: DnsblEnv, subject: str = "Hello 1", fields: tuple[str, ...] = ("Subject",),
            received: tuple[str, ...] = ()) -> None:
    e.txn.parsed = ParsedMessage(
        fields=tuple((name, "x") for name in fields), subject=subject, from_addresses=(),
        from_fields=0, received=received, body_text="", charsets=(), header_text="")


async def run_ss(e: DnsblEnv, subject: str, fields: tuple[str, ...] = ("Subject",)) -> Any:
    message(e, subject, fields)
    return await SameSubjectCheck().run(e.ctx, Phase.HEADER)


async def run_loop(e: DnsblEnv, received: tuple[str, ...]) -> Any:
    """The mail loop check over a header block with these ``Received`` values; it reads
    them from the header block itself, never from the pooled parse (ruling R34)."""
    e.txn.parsed = None
    e.txn.header = b"Subject: hi\r\n" + b"".join(
        b"Received: " + value.encode() + b"\r\n" for value in received)
    return await MailLoopCheck().run(e.ctx, Phase.HEADER)


def test_attributes() -> None:
    c = SameSubjectCheck()
    assert c.name == "same_subject" and c.phases == {Phase.HEADER}
    assert c.exempt == {"trusted", "authenticated"}
    m = MailLoopCheck()
    assert m.name == "mail_loop" and m.phases == {Phase.HEADER} and m.exempt == frozenset()


async def test_sixth_hits_and_mark_outlives_window(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    for n in range(1, 6):
        assert not (await run_ss(e, f"Special offer {n}")).hit
    sixth = await run_ss(e, "Special offer 6")
    assert sixth.hit and sixth.reason == "same subject seen 6 times"
    fake_clock.advance(3700)
    seventh = await run_ss(e, "Special offer 7")
    assert seventh.hit and seventh.reason == "same subject marked as repeated"
    assert "ffer" not in seventh.reason


async def test_mark_state_and_ttl(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    for _ in range(6):
        await run_ss(e, "Buy now")
    digest = hashlib.sha256(normalize_subject("Buy now").encode()).hexdigest()
    assert await e.store.get_hash(f"ssmark:{digest}") == {"m": "1"}
    fake_clock.advance(360 * 86400 - 10)
    assert (await run_ss(e, "Buy now")).hit  # refreshes the TTL
    fake_clock.advance(100 * 86400)
    assert (await run_ss(e, "Buy now")).hit


async def test_marked_path_does_not_count(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    for _ in range(7):
        await run_ss(e, "Same")
    digest = hashlib.sha256(b"same").hexdigest()
    assert await e.store.get(f"ss:{digest}") == "6"


async def test_window_expires_without_mark(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    for _ in range(5):
        await run_ss(e, "Slow")
    fake_clock.advance(3700)
    assert not (await run_ss(e, "Slow")).hit


async def test_digits_and_prefixes_normalise_alike(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    subjects = ["Order 1", "RE: order 22", "Fwd: Order 333", "order 4444", "ORDER 5", "Order 6"]
    results = [await run_ss(e, s) for s in subjects]
    assert [r.hit for r in results] == [False] * 5 + [True]


async def test_custom_limit(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, **{"same_subject.limit": 1})
    assert not (await run_ss(e, "A")).hit
    assert (await run_ss(e, "A")).hit


async def test_skip_by_subject_and_field_name(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    for _ in range(8):
        assert not (await run_ss(e, "Mail delivery failed: returning message")).hit
    for _ in range(8):
        assert not (await run_ss(e, "Weekly digest", ("Subject", "List-Unsubscribe"))).hit
    digest = hashlib.sha256(b"weekly digest").hexdigest()
    assert await e.store.get(f"ss:{digest}") is None


SLOW_SKIP = "(a|aa)+$\n"  # exponential on a run of "a" that does not end the text
SLOW_TEXT = "a" * 40 + "b"


@pytest.mark.parametrize("count", [40, 26_000])
async def test_skip_file_is_searched_twice_whatever_the_field_count(
        etc_dir: Path, fake_clock: FakeClock, count: int) -> None:
    """Review I5 (Task 23): one search over the subject and one over the distinct field names,
    each with its own 50 ms deadline, instead of one search (and deadline) per field name."""
    e = env(etc_dir, fake_clock)
    assert e.ctx.services is not None
    skip, errors = RegexFile.parse("same-subject-skip", SLOW_SKIP)
    assert not errors
    assert skip.search(SLOW_TEXT, timeout_s=0.05, max_hits=1).timed_out  # slow enough
    e.ctx.services.regex = RegexLibrary({"same-subject-skip": skip})
    names = tuple(f"{SLOW_TEXT}{n}" for n in range(count))
    started = time.perf_counter()
    assert not (await run_ss(e, SLOW_TEXT, ("Subject", *names))).hit
    # About 2 x 50 ms here (0.3 s on a fully loaded host); a deadline per field name would
    # take 40 x 50 ms = 2 s at the smaller count and over 20 minutes at the larger one.
    assert time.perf_counter() - started < 1.0


async def test_skip_rule_matches_one_field_name_among_many(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    names = ("Received", "From", "To", "List-Unsubscribe", "Subject", "Date")
    for _ in range(8):
        assert not (await run_ss(e, "Weekly news", names)).hit


async def test_empty_subject_skipped(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    for subject in ("", "   ", "Re: "):
        for _ in range(7):
            assert not (await run_ss(e, subject)).hit


async def test_an_affected_transaction_is_not_counted(etc_dir: Path,
                                                      fake_clock: FakeClock) -> None:
    """Review N6: a transaction that will be answered 451 (an affected check before
    same_subject in HEADER) is retried; counting it would count the message once per
    attempt and mark a recurring legitimate subject. It is not counted."""
    e = env(etc_dir, fake_clock)
    e.txn.affected.append("spf")
    for _ in range(10):
        assert not (await run_ss(e, "Your monthly statement")).hit
    e.txn.affected.clear()
    for _ in range(5):
        assert not (await run_ss(e, "Your monthly statement")).hit
    assert (await run_ss(e, "Your monthly statement")).hit  # the sixth counted one


async def test_loop_by_own_count(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    assert not (await run_loop(e, (LOOP,) * 9)).hit
    r = await run_loop(e, (LOOP,) * 10)
    assert r.hit and r.reason == "mail loop: 10 Received fields name this host"
    assert r.reply == LOOP_REPLY


async def test_loop_by_total(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    foreign = "from a by other.example with SMTP; x"
    assert not (await run_loop(e, (foreign,) * 100)).hit
    r = await run_loop(e, (foreign,) * 101)
    assert r.hit and r.reason == "mail loop: 101 Received fields"
    assert r.reply == LOOP_REPLY


async def test_loop_hostname_matching(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    mixed = ("from a BY MX.Proxy.Test. with SMTP", "from a by mx.proxy.test (Postfix) id 1")
    assert (await run_loop(e, mixed * 5)).hit
    assert not (await run_loop(e, ("from a by mx.proxy.test.evil with SMTP",) * 10)).hit
    assert not (await run_loop(e, ("from a by x.mx.proxy.test with SMTP",) * 10)).hit
    assert not (await run_loop(e, ("from mx.proxy.test with SMTP",) * 10)).hit


async def test_loop_needs_no_thread(etc_dir: Path, fake_clock: FakeClock) -> None:
    """The check runs for every session (trusted and authenticated too): read on the
    event loop, it never waits for the check pool, so it is never "not evaluated"."""
    e = env(etc_dir, fake_clock)
    assert e.ctx.services is not None
    e.ctx.services.pool = cast(Any, None)  # any use of the pool would fail
    folded = b"Received: from a\r\n\tby mx.proxy.test with SMTP; x\r\n"
    e.txn.parsed, e.txn.header = None, b"Subject: hi\r\n" + folded * 10
    r = await MailLoopCheck().run(e.ctx, Phase.HEADER)
    assert r.hit and r.reason == "mail loop: 10 Received fields name this host"


async def test_loop_max_own_setting(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, **{"mail_loop.max_own": 2})
    assert not (await run_loop(e, (LOOP,))).hit
    assert (await run_loop(e, (LOOP, LOOP))).hit


async def test_mime_limits(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    check = MimeLimitsCheck()
    assert check.name == "mime_limits" and check.phases == {Phase.BODY}
    assert check.exempt == {"trusted", "authenticated"}
    message(e)
    assert await check.run(e.ctx, Phase.BODY) == NEUTRAL
    assert e.txn.parsed is not None
    e.txn.parsed = dataclasses.replace(e.txn.parsed, exceeded="more than 100 levels")
    result = await check.run(e.ctx, Phase.BODY)
    assert result.hit and result.reason == "more than 100 levels"
    assert result.reply == Reply.of(554, "5.6.0 Message structure is too complex")


async def test_mime_limits_needs_the_parse(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without it nobody can say whether the message passes a limit: not evaluated."""
    async def no_parse(ctx: object, budget_s: float) -> ParsedMessage:
        raise Unevaluated("the check pool is full", "content")

    monkeypatch.setattr("asspng.checks.content.parsed", no_parse)
    with pytest.raises(Unevaluated):
        await MimeLimitsCheck().run(env(etc_dir, fake_clock).ctx, Phase.BODY)


def test_registry_order(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    box = PenaltyBox(e.store, threshold=50, score_cap=100, score_ttl_s=3600,
                     ladder_s=[60], history_s=3600, clock=e.ctx.clock)
    assert e.ctx.services is not None
    names = [c.name for c in default_checks(box, e.ctx.services)]
    assert names.index("mail_loop") < names.index("helo_format")
    assert names[-5:] == ["same_subject", "mime_limits", "regex_black", "regex_bomb",
                          "backscatter"]
    assert names.index("rwl") < names.index("same_subject")


async def test_same_subject_sees_a_subject_with_blanks_before_its_colon(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """Review I1: ``Subject : x`` hid the subject from the pooled parse, so the message was
    never counted. The real parse now gives the subject: the sixth one hits."""
    import io

    from asspng.checks.message import parse_message
    e = env(etc_dir, fake_clock)
    raw = b"From: a@b.example\r\nSubject : Cheap pills 1\r\n\r\nhi\r\n"
    results = []
    for _ in range(6):
        e.txn.parsed = parse_message(io.BytesIO(raw), 1000)
        results.append(await SameSubjectCheck().run(e.ctx, Phase.HEADER))
    assert [r.hit for r in results] == [False] * 5 + [True]


# --- review N5: the state store is not sender evidence ------------------------------------


class SlowStore:
    """A state store double whose calls take ``delay_s`` each, or raise ``StateError``."""

    def __init__(self, delay_s: float = 0.0, fail: bool = False) -> None:
        self.delay_s = delay_s
        self.fail = fail
        self.calls: list[str] = []

    async def _call(self, op: str) -> None:
        self.calls.append(op)
        await asyncio.sleep(self.delay_s)
        if self.fail:
            raise StateError(f"redis {op} failed: ConnectionError")

    async def get_hash(self, key: str) -> dict[str, str]:
        await self._call("get_hash")
        return {}

    async def incr_window(self, key: str, window_s: int) -> int:
        await self._call("incr_window")
        return 1


@pytest.mark.parametrize("store", ["slow", "failed"])
async def test_a_slow_or_failed_store_is_neutral_never_unevaluated(
        etc_dir: Path, fake_clock: FakeClock, store: str,
        caplog: pytest.LogCaptureFixture) -> None:
    """Two state calls of 600 ms each (under ``redis.op_timeout_ms``, so the store neither
    fails nor degrades) ran past the 1 s budget: the engine ended the check, which since
    R35 is not evaluated, a 451 for all mail. The check bounds its state calls itself, a
    margin before the engine's budget: a slow or failed store is neutral, logged and
    counted."""
    e = env(etc_dir, fake_clock)
    double = SlowStore(0.6) if store == "slow" else SlowStore(fail=True)
    e.ctx.state = cast(Any, double)
    events: list[str] = []
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, health=events.append)
    message(e, "Special offer 1")
    budget_s = check_budget(e.ctx, "same_subject")
    with caplog.at_level(logging.INFO, logger="asspng.checks.content"):
        result = await asyncio.wait_for(SameSubjectCheck().run(e.ctx, Phase.HEADER), budget_s)
    assert result == NEUTRAL
    assert events == ["same_subject_state"]
    assert any("state store" in r.getMessage() for r in caplog.records)


async def test_a_state_wait_that_ended_late_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """Ruling R36: the check's own wait for the store ended LATE (an event-loop stall
    covered it): the proxy's lateness, not the store's, so not evaluated."""
    from asspng.net import looplag
    saved, looplag.LOOP_LAG = looplag.LOOP_LAG, looplag.LoopLag()
    try:
        e = env(etc_dir, fake_clock)
        e.ctx.state = cast(Any, SlowStore(5.0))
        message(e, "Special offer 1")
        asyncio.get_running_loop().call_later(0.5, time.sleep, 0.8)  # across the deadline
        with pytest.raises(Unevaluated, match="late"):
            await SameSubjectCheck().run(e.ctx, Phase.HEADER)
    finally:
        looplag.LOOP_LAG = saved


async def test_a_parse_that_leaves_the_store_no_time_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review R36 N2: when the parse used the budget, a store timeout is the proxy's own
    budget, not a slow store: with less than ``STORE_FLOOR_S`` left after the parse it is
    not evaluated."""
    from asspng.checks import content
    e = env(etc_dir, fake_clock)
    e.ctx.state = cast(Any, SlowStore(0.5))
    parsed_message = ParsedMessage(fields=(("Subject", "x"),), subject="Special offer 1",
                                   from_addresses=(), from_fields=0, received=(),
                                   body_text="", charsets=(), header_text="")

    async def slow_parse(ctx: object, budget_s: float) -> ParsedMessage:
        await asyncio.sleep(budget_s - 0.1)  # ends 50 ms before the store's deadline
        return parsed_message
    monkeypatch.setattr(content, "parsed", slow_parse)
    with pytest.raises(Unevaluated, match="no time"):
        await SameSubjectCheck().run(e.ctx, Phase.HEADER)
    assert content.STORE_FLOOR_S == 0.1
