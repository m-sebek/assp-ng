# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounces and automatic replies to mail that was never sent (lists design, spec 8.3). Every
message goes through the engine; the messages are parsed as the proxy parses them."""
from __future__ import annotations

import asyncio
import dataclasses
import io
import logging
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NamedTuple, cast

import pytest

from asspng.checks import backscatter
from asspng.checks.backscatter import BackscatterCheck
from asspng.checks.base import CheckContext, Phase, Unevaluated
from asspng.checks.engine import R_UNCHECKED, CheckEngine
from asspng.checks.message import ParsedMessage, parse_message
from asspng.checks.registry import default_checks
from asspng.replies.sent import remember
from asspng.replies.tokens import GRACE_S, TOKEN_FIELD, TokenKey, TokenKeys, Tokens, day_of
from asspng.smtp.address import parse_path
from asspng.smtp.headers import split_header
from asspng.smtp.replies import Reply
from asspng.state.base import StateError
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_dnsbl import make

NOW = 1_797_933_700.0  # 2026-12-22
TODAY = day_of(NOW)
JANO, EVA = "jano@example.org", "eva@example.org"
SRS = "SRS0=abcd=XY=partner.example=eva@example.org"
KEYS = TokenKeys((TokenKey("k1", 0, bytes(range(32))),))
ID = "1@example.org"
REJECTED = Reply.of(550, "5.7.1 This answers a message that was not sent from here")
MARK = "backscatter: it answers a message that was not sent from here"
MODES = pytest.mark.parametrize("mode", ["score", "block"])


def token(mailbox: str = JANO, day: int = TODAY) -> str:
    return KEYS.sign(mailbox, day)


def returned(*fields: str) -> str:
    """The header of a message that comes back."""
    return "\r\n".join(["From: jano@example.org", "Subject: offer", *fields, ""])


def with_token(mailbox: str = JANO, day: int = TODAY) -> str:
    return returned(f"{TOKEN_FIELD}: {token(mailbox, day)}")


def bounce(original: str = "", *fields: str, text: str = "It could not be delivered.",
           kind: str = "message/rfc822-headers") -> bytes:
    """A delivery report, with ``original`` as the header of the message that comes back."""
    parts = [f"Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n"]
    if original:
        parts.append(f"Content-Type: {kind}\r\n\r\n{original}\r\n")
    return "".join([
        "From: MAILER-DAEMON@mx.example\r\nSubject: Undelivered mail\r\n",
        *(f"{field}\r\n" for field in fields),
        "Content-Type: multipart/report; boundary=B\r\n\r\n",
        *(f"--B\r\n{part}" for part in parts), "--B--\r\n"]).encode("utf-8", "surrogateescape")


FORGED = bounce(returned("Message-ID: <0@forged.example>"))
REFERS = f"In-Reply-To: <{ID}>"
VACATION = "Auto-Submitted: auto-replied"


class Verdict(NamedTuple):
    reply: Reply | None
    points: list[tuple[str, int]]
    marks: list[str]
    field: str | None  # the maillog field


VALID = Verdict(None, [], [], "valid")
NEUTRAL = Verdict(None, [], [], "neutral")
NOT_CONCERNED = Verdict(None, [], [], None)
UNKNOWN = Verdict(None, [("backscatter: nothing to judge", 10)], [], "unknown")


def missing(what: str, mode: str = "score") -> Verdict:
    if mode == "block" and what == "returned headers":
        return Verdict(REJECTED, [], [], "missing")
    return Verdict(None, [(f"backscatter: {what} without a proof", 20)], [MARK], "missing")


def in_grace(what: str) -> Verdict:
    return Verdict(None, [(f"backscatter: {what} without a proof (grace period)", 10)], [],
                   "missing")


class Incoming:
    """A message on its way in, at the end of its data."""

    def __init__(self, etc_dir: Path, raw: bytes | ParsedMessage = FORGED, *rcpts: str,
                 sender: str = "", keys: TokenKeys = KEYS, since: float = 0.0,
                 **policy: object) -> None:
        env = make(etc_dir, FakeClock(NOW), policy={
            f"checks.backscatter.{name}": value for name, value in policy.items()})
        self.ctx, self.txn, self.store, self.health = env.ctx, env.txn, env.store, env.health
        assert env.ctx.services is not None
        env.ctx.services = dataclasses.replace(env.ctx.services, tokens=Tokens(keys, since))
        self.txn.mail_from = parse_path(f"<{sender}>")
        self.txn.recipients = [address for address in (
            parse_path(f"<{rcpt}>") for rcpt in rcpts or (JANO,)) if address is not None]
        self.txn.message = cast(Any, object())  # parsed() only needs it to be set
        self.txn.header = b"Subject: x\r\n"
        if isinstance(raw, bytes):
            self.txn.header = split_header(raw)[0]
            raw = parse_message(io.BytesIO(raw), 256 * 1024)
        self.txn.parsed = raw
        self.asked: list[int] = []  # how many ids each question to the store named
        self.ip_scores: list[int] = []  # what was added to the client network
        self.failed: list[tuple[str, BaseException]] = []

    async def judged(self) -> Verdict:
        find = self.store.find_hashes

        async def find_hashes(keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
            self.asked.append(len(keys))
            return await find(keys)
        self.store.find_hashes = find_hashes  # type: ignore[method-assign]

        async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
            self.ip_scores.append(score)
        engine = CheckEngine([BackscatterCheck()], sink,
                             lambda name, exc: self.failed.append((name, exc)),
                             lambda name, exc: self.failed.append((name, exc)))
        decision = await engine.run_phase(Phase.BODY, self.ctx)
        assert self.failed == []
        assert self.txn.warn is bool(self.txn.marks)
        return Verdict(decision.reply, self.txn.reasons, self.txn.marks,
                       self.txn.log.get("backscatter"))

    def hangs(self) -> None:
        async def find_hashes(keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
            await asyncio.Event().wait()
            raise AssertionError
        self.store.find_hashes = find_hashes  # type: ignore[method-assign]

    def lacks_the_rest(self) -> None:
        """The store answers from its fallback memory."""
        find = self.store.find_hashes

        async def find_hashes(keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
            return (await find(keys))[0], False
        self.store.find_hashes = find_hashes  # type: ignore[method-assign]


async def judge(etc_dir: Path, raw: bytes, *rcpts: str, sent: str = "", **kwargs: Any) -> Verdict:
    """The verdict on ``raw`` for ``rcpts``; ``sent`` is who sent the message ``ID``."""
    message = Incoming(etc_dir, raw, *rcpts, **kwargs)
    if sent:
        await remember(message.store, ID, sent, [], 90)
    return await message.judged()


def test_attributes() -> None:
    check = BackscatterCheck()
    assert check.name == check.maillog_field == "backscatter" and check.phases == {Phase.BODY}
    assert check.exempt == {"trusted", "authenticated"}
    names = [c.name for c in default_checks(cast(Any, None), cast(Any, None))]
    assert names[-1] == "backscatter"


# --- the table of spec 8.3 --------------------------------------------------------------------


@MODES
async def test_without_a_key_nothing_is_judged(etc_dir: Path, mode: str) -> None:
    assert await judge(etc_dir, FORGED, keys=TokenKeys(), mode=mode) == NEUTRAL
    message = Incoming(etc_dir, bounce("", REFERS), keys=TokenKeys(), mode=mode)
    message.txn.message = message.txn.parsed = None  # nor parsed
    assert await message.judged() == NEUTRAL
    assert message.asked == []


@MODES
async def test_a_bounce_to_an_srs_address_is_not_judged(etc_dir: Path, mode: str) -> None:
    """This server only forwarded the message, so it never had our token (Review Focus 2)."""
    message = Incoming(etc_dir, FORGED, SRS, mode=mode)
    message.txn.message = message.txn.parsed = None  # nor parsed
    assert await message.judged() == NEUTRAL
    for rcpts in ((SRS, JANO), (JANO, SRS)):  # with jano, his proof decides
        assert await judge(etc_dir, FORGED, *rcpts, mode=mode) == missing(
            "returned headers", mode)
        assert await judge(etc_dir, bounce(with_token()), *rcpts, mode=mode) == VALID


@MODES
async def test_a_token_in_the_returned_headers_is_a_proof(etc_dir: Path, mode: str) -> None:
    for kind in ("message/rfc822", "text/rfc822-headers"):
        message = Incoming(etc_dir, bounce(with_token(), REFERS, kind=kind), mode=mode)
        assert await message.judged() == VALID
        assert message.asked == []  # nobody needs to know


@MODES
async def test_returned_headers_without_a_proof(etc_dir: Path, mode: str) -> None:
    message = Incoming(etc_dir, mode=mode)
    assert await message.judged() == missing("returned headers", mode)
    assert message.asked == [1]  # the Message-ID
    message = Incoming(etc_dir, bounce(returned()), mode=mode)
    assert await message.judged() == missing("returned headers", mode)
    assert message.asked == []  # nothing to ask for


@MODES
async def test_references_without_a_proof(etc_dir: Path, mode: str) -> None:
    for field in (REFERS, f"References: <0@x> <{ID}>", f"Original-Message-ID: <{ID}>"):
        assert await judge(etc_dir, bounce("", field), mode=mode) == missing("references", mode)


@MODES
async def test_references_while_redis_is_down(etc_dir: Path, mode: str) -> None:
    message = Incoming(etc_dir, bounce("", REFERS), mode=mode)
    message.lacks_the_rest()
    assert await message.judged() == NEUTRAL
    message = Incoming(etc_dir, bounce("", REFERS), mode=mode)
    await remember(message.store, ID, JANO, [], 90)  # sent since Redis is down
    message.lacks_the_rest()
    assert await message.judged() == VALID


@MODES
async def test_nothing_to_judge(etc_dir: Path, mode: str) -> None:
    for field in ("X-Other: 1", "In-Reply-To: your mail", "References: <>"):
        message = Incoming(etc_dir, bounce("", field), mode=mode)
        assert await message.judged() == UNKNOWN
        assert message.asked == []


@MODES
async def test_the_grace_period(etc_dir: Path, mode: str) -> None:
    """Older messages have no token."""
    since = NOW - GRACE_S + 1
    assert await judge(etc_dir, FORGED, mode=mode, since=since) == in_grace("returned headers")
    refers = bounce("", REFERS)
    assert await judge(etc_dir, refers, mode=mode, since=since) == in_grace("references")
    assert await judge(etc_dir, refers, sent=JANO, mode=mode, since=since) == VALID
    assert await judge(etc_dir, bounce(), mode=mode, since=since) == UNKNOWN
    assert await judge(etc_dir, FORGED, mode=mode, since=since - 1) == missing(
        "returned headers", mode)


@MODES
async def test_returned_headers_while_redis_is_down(etc_dir: Path, mode: str) -> None:
    """An outage never refuses a bounce (ruling F16): the Message-ID may be a proof that the
    store does not show now."""
    for raw in (FORGED, bounce(returned(), REFERS)):
        message = Incoming(etc_dir, raw, mode=mode)
        message.lacks_the_rest()
        assert await message.judged() == missing("returned headers")
        message = Incoming(etc_dir, raw, mode=mode, since=NOW)
        message.lacks_the_rest()
        assert await message.judged() == in_grace("returned headers")
    # without an id the store has no part in it
    message = Incoming(etc_dir, bounce(returned()), mode=mode)
    message.lacks_the_rest()
    assert await message.judged() == missing("returned headers", mode)
    assert message.asked == []


@pytest.mark.parametrize("mode", ["score", "block", "monitor", "test"])
@pytest.mark.parametrize("raw, answers, since, field, counts", [
    (FORGED, True, 0.0, "missing", True), (bounce(returned()), True, 0.0, "missing", True),
    (FORGED, False, 0.0, "missing", False), (FORGED, True, NOW, "missing", False),
    (bounce(returned()), True, NOW, "missing", False),
    (bounce("", REFERS), True, 0.0, "missing", False),
    (bounce("", REFERS), False, 0.0, "neutral", False),
    (bounce("", REFERS), True, NOW, "missing", False),
    (bounce(), True, 0.0, "unknown", False), (bounce(with_token()), True, 0.0, "valid", False)],
    ids=["returned headers", "returned headers without an id", "returned headers, outage",
         "returned headers, grace", "returned headers without an id, grace", "references",
         "references, outage", "references, grace", "nothing to judge", "proof"])
async def test_only_what_can_be_refused_counts_against_the_server(
        etc_dir: Path, raw: bytes, answers: bool, since: float, field: str, counts: bool,
        mode: str) -> None:
    """Ruling F17: a server that sends genuine bounces must not be locked out for the others."""
    message = Incoming(etc_dir, raw, mode=mode, since=since, ip_score=30)
    if not answers:
        message.lacks_the_rest()
    assert (await message.judged()).field == field
    assert message.ip_scores == ([30] if counts else [])


# --- which messages ---------------------------------------------------------------------------


async def test_normal_mail_is_not_even_parsed(etc_dir: Path) -> None:
    for field in ("X-Other: 1", "Auto-Submitted: auto-generated", "Precedence: bulk"):
        message = Incoming(etc_dir, bounce(returned(), REFERS, field), sender="x@firma.example")
        message.txn.message = message.txn.parsed = None
        assert await message.judged() == NOT_CONCERNED
        assert message.txn.log == {} and message.asked == []


@pytest.mark.parametrize("field", [
    VACATION, "X-Autoreply: yes", "X-Autorespond: 1", "Precedence: auto_reply"])
async def test_an_automatic_reply_is_judged_whoever_sends_it(etc_dir: Path, field: str) -> None:
    raw = bounce("", field, REFERS)
    assert await judge(etc_dir, raw, sender="x@firma.example") == missing("references")
    assert await judge(etc_dir, raw, sender="x@firma.example", sent=JANO) == VALID


@MODES
async def test_an_automatic_reply_that_returns_a_header(etc_dir: Path, mode: str) -> None:
    """It is judged as a bounce is, also when the header is that of another message (ruling
    F12): an answer that attaches ours has our token."""
    settings: dict[str, Any] = {"mode": mode, "sender": "x@firma.example"}
    forged = bounce(returned(f"Message-ID: <{ID}>"), VACATION)
    assert await judge(etc_dir, forged, **settings) == missing("returned headers", mode)
    assert await judge(etc_dir, forged, sent=JANO, **settings) == VALID
    assert await judge(etc_dir, bounce(with_token(), VACATION), **settings) == VALID


async def test_a_parse_that_is_not_evaluated(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def parsed(ctx: CheckContext, budget_s: float) -> ParsedMessage:
        raise Unevaluated("the check pool is full", "content")
    monkeypatch.setattr(backscatter, "parsed", parsed)
    message = Incoming(etc_dir)
    assert await message.judged() == Verdict(R_UNCHECKED, [], [], None)
    assert message.txn.log == {"content": "unevaluated"}


# --- proofs -----------------------------------------------------------------------------------


@pytest.mark.parametrize("mailbox, day", [
    (EVA, TODAY), (JANO, TODAY - 15), (JANO, TODAY + 2)],
    ids=["for eva", "expired", "of a later day"])
async def test_a_token_that_proves_nothing(etc_dir: Path, mailbox: str, day: int) -> None:
    assert await judge(etc_dir, bounce(with_token(mailbox, day))) == missing("returned headers")


async def test_every_recipient_needs_a_proof(etc_dir: Path) -> None:
    raw = bounce(with_token())
    for rcpts in ((JANO, EVA), (EVA, JANO)):
        assert await judge(etc_dir, raw, *rcpts) == missing("returned headers")
    both = bounce(returned(REFERS), text=f"{token(EVA)}\r\n{token()}")
    assert await judge(etc_dir, both, JANO, EVA) == VALID
    # one by his token and one by what is remembered
    raw = bounce(with_token(), REFERS)
    for rcpts in ((JANO, EVA), (EVA, JANO), (EVA, SRS, "Jano@Example.ORG", EVA)):
        message = Incoming(etc_dir, raw, *rcpts)
        await remember(message.store, ID, EVA, [], 90)
        assert await message.judged() == VALID
        assert message.asked == [1]  # once


async def test_a_token_quoted_in_plain_text(etc_dir: Path) -> None:
    quoted = f"> Subject: offer\r\n> {TOKEN_FIELD}: {token()}\r\n"
    assert await judge(etc_dir, bounce(text=quoted)) == VALID
    # the first 64 KiB are searched
    end = 65536 - len(token())
    assert await judge(etc_dir, bounce(text=" " * end + token())) == VALID
    assert await judge(etc_dir, bounce(text=" " * (end + 1) + token())) == UNKNOWN


async def test_look_alikes_in_one_place_do_not_hide_a_token_in_another(etc_dir: Path) -> None:
    others = " ".join(f"v1.k1.{day}.{'A' * 26}" for day in range(60))
    assert await judge(etc_dir, bounce(returned(f"X-Other: {others}"), text=token())) == VALID


@pytest.mark.parametrize("raw", [
    bounce("", VACATION, REFERS), bounce("", f"Original-Message-ID: <{ID}>"),
    bounce(returned(f"message-id: <{ID}>")),
    bounce(returned("Message-ID: <0@x>") + "\r\n--B\r\nContent-Type: message/rfc822\r\n\r\n"
           + returned(f"Message-ID:\r\n <{ID}>")),
    bounce(f"Reporting-UA: x\r\nOriginal-Message-ID: <{ID}>\r\n",
           kind="message/disposition-notification")],
    ids=["vacation", "header", "returned header", "second returned header", "read receipt"])
async def test_a_remembered_message_is_a_proof(etc_dir: Path, raw: bytes) -> None:
    assert await judge(etc_dir, raw, sent=JANO) == VALID
    [(_, points)] = (await judge(etc_dir, raw, sent=EVA)).points
    assert points == 20


async def test_only_the_end_of_a_long_field_is_read(etc_dir: Path) -> None:
    """The same 16 KiB as of References:."""
    for longer, known in ((0, True), (1, False)):
        value = f"<{ID}>".ljust(16 * 1024 + longer, "x")
        assert await judge(etc_dir, bounce("", f"Original-Message-ID: {value}"), sent=JANO) == (
            VALID if known else UNKNOWN)
        assert await judge(etc_dir, bounce(returned(f"Message-ID: {value}")), sent=JANO) == (
            VALID if known else missing("returned headers"))


async def test_the_mailbox_in_a_batv_address(etc_dir: Path) -> None:
    """An MTA behind the proxy may add the tag after the proxy signed for the plain sender
    (ruling F13)."""
    tagged = "prvs=1234abcdef=Jano@example.org"
    refers = bounce("", REFERS)
    for signer in (JANO, tagged.lower()):
        assert await judge(etc_dir, bounce(with_token(signer)), tagged) == VALID
        assert await judge(etc_dir, refers, tagged, sent=signer) == VALID
    assert await judge(etc_dir, bounce(with_token(EVA)), tagged) == missing("returned headers")
    assert await judge(etc_dir, refers, tagged, sent=EVA) == missing("references")
    # not the other way round
    assert await judge(etc_dir, bounce(with_token(tagged.lower())), JANO) == missing(
        "returned headers")


async def test_a_reload_replaces_the_keys(etc_dir: Path) -> None:
    message = Incoming(etc_dir, bounce(with_token()))
    assert message.ctx.services is not None
    message.ctx.services.tokens = Tokens(TokenKeys((TokenKey("k2", 0, bytes(32)),)))
    assert await message.judged() == missing("returned headers")


# --- scores -----------------------------------------------------------------------------------


@MODES
async def test_nothing_to_judge_can_cost_nothing(etc_dir: Path, mode: str) -> None:
    """The engine would read 0 points as "use the setting"."""
    settings: dict[str, Any] = {"mode": mode, "score_unknown": 0}
    assert await judge(etc_dir, bounce(), **settings) == Verdict(None, [], [], "unknown")
    assert await judge(etc_dir, FORGED, since=NOW, **settings) == Verdict(
        None, [], [], "missing")
    assert await judge(etc_dir, FORGED, **settings) == missing("returned headers", mode)


async def test_the_scores_are_settings(etc_dir: Path) -> None:
    settings = {"msg_score": 33, "score_unknown": 7}
    assert (await judge(etc_dir, FORGED, **settings)).points[0][1] == 33
    assert (await judge(etc_dir, bounce(), **settings)).points[0][1] == 7
    assert (await judge(etc_dir, FORGED, since=NOW, **settings)).points[0][1] == 7


async def test_mode_test_notes_only_what_block_would_reject(etc_dir: Path) -> None:
    for raw, answers, notes in (
            (FORGED, True, ["backscatter: returned headers without a proof"]),
            (FORGED, False, []), (bounce("", REFERS), True, []), (bounce(), True, [])):
        message = Incoming(etc_dir, raw, mode="test")
        if not answers:
            message.lacks_the_rest()
        verdict = await message.judged()
        assert (verdict.reply, verdict.points, verdict.marks) == (None, [], [])
        assert message.txn.would_reject == notes


# --- trouble (spec 10, ruling F1) -------------------------------------------------------------


@pytest.mark.parametrize("error", [StateError(ID), ValueError(ID)])
async def test_a_store_that_fails(etc_dir: Path, error: Exception) -> None:
    async def find_hashes(keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
        raise error
    for raw, verdict in ((bounce("", REFERS), NEUTRAL),
                         (FORGED, missing("returned headers")),
                         (bounce(returned()), missing("returned headers", "block"))):
        message = Incoming(etc_dir, raw, mode="block")
        message.store.find_hashes = find_hashes  # type: ignore[method-assign]
        assert await message.judged() == verdict


@pytest.mark.parametrize("timeout_ms", [1000, 200])
@pytest.mark.parametrize("raw, verdict", [
    (bounce("", REFERS), NEUTRAL), (FORGED, missing("returned headers"))],
    ids=["references", "returned headers"])
async def test_a_store_that_hangs(
        etc_dir: Path, raw: bytes, verdict: Verdict, timeout_ms: int) -> None:
    """The check ends before the engine ends it: that would be a 451."""
    message = Incoming(etc_dir, raw, mode="block", timeout_ms=timeout_ms)
    message.hangs()
    started = time.monotonic()
    assert await message.judged() == verdict
    assert timeout_ms / 1000 - 0.1 <= time.monotonic() - started < 1.5


async def test_the_parse_and_the_store_share_the_time_of_the_check(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message = Incoming(etc_dir, bounce("", REFERS))
    message.hangs()
    budgets = []

    async def parsed(ctx: CheckContext, budget_s: float) -> ParsedMessage:
        budgets.append(budget_s)
        await asyncio.sleep(0.6)
        assert message.txn.parsed is not None
        return message.txn.parsed
    monkeypatch.setattr(backscatter, "parsed", parsed)
    assert await message.judged() == NEUTRAL
    assert budgets == [1.0]
    assert 0.25 <= message.txn.state_waited_s < 0.4


async def test_a_store_without_time_left_can_still_answer(etc_dir: Path) -> None:
    """The fallback memory answers without waiting."""
    message = Incoming(etc_dir, bounce("", REFERS), timeout_ms=40)
    message.txn.state_waited_s = 1.0
    await remember(message.store, ID, JANO, [], 90)
    assert await message.judged() == VALID


# --- strangers --------------------------------------------------------------------------------


async def test_text_that_is_not_utf8(etc_dir: Path) -> None:
    odd = "\udcff\udc80@example.org"  # bytes that are not UTF-8, as the header is decoded
    raw = bounce(returned("Subject: \udcff", f"Message-ID: <{odd}>"),
                 f"In-Reply-To: <{odd}>", f"Original-Message-ID: <{odd}>", text="\udcfe")
    message = Incoming(etc_dir, raw)
    assert await message.judged() == missing("returned headers")
    message = Incoming(etc_dir, bounce(returned(f"Message-ID: <{odd}>")))
    await remember(message.store, odd, JANO, [], 90)  # the same bytes on the way out
    assert await message.judged() == VALID
    # surrogates that stand for no byte, as utf-7 decodes them
    lone = "\ud800\udfff\ud800"
    parsed = parse_message(io.BytesIO(raw), 1000)
    message = Incoming(etc_dir, dataclasses.replace(
        parsed, body_text=f"{lone}{token()}", original_ids=(f"<{lone}@x>",)))
    assert await message.judged() == VALID
    message = Incoming(etc_dir, dataclasses.replace(
        parsed, returned=(), body_text=lone, original_ids=(f"<{lone}@x>",)))
    assert await message.judged() == missing("references")


async def test_odd_recipients_never_raise(etc_dir: Path) -> None:
    for rcpt in ("postmaster", "x@[192.0.2.1]", '"a b@c"@example.org', "prvs=1=@example.org",
                 "prvs=1=a@b_c.example"):
        assert await judge(etc_dir, FORGED, rcpt) == missing("returned headers")


async def test_a_hostile_message_is_judged_at_once(etc_dir: Path) -> None:
    """Thousands of look-alikes, full references and a hundred recipients. The attacker holds a
    genuine token of jano and writes to him under every spelling the MTA takes."""
    letters = str.maketrans("0189", "ABCD")
    fakes = [f"v1.k1.{TODAY - n % 14}.{f'{n:026d}'.translate(letters)}" for n in range(6000)]
    ids = " ".join(f"<{n}@x.example>" for n in range(12_000))
    # as many as are read, with the genuine one at the end
    found = [fakes[n:n + 50] for n in range(0, 250, 50)]
    found[-1][-1] = token()
    parsed = ParsedMessage(
        (), "", (), 0, (), " ".join(fakes[300:]), (), "",
        returned=tuple(f"X: {' '.join(some)} {' '.join(fakes[300:900])}\nMessage-ID: {ids[:30_000]}"
                       for some in found),
        original_ids=(ids[:998],) * 5)
    many = [f"prvs={n:04d}=jano@example.org" for n in range(99)]
    for rcpts in ([EVA], [*many, EVA]):
        message = Incoming(etc_dir, parsed, *rcpts, mode="block")
        message.txn.header = "\r\n".join([
            f"In-Reply-To: {ids[:80_000]}", f"References: {ids[:80_000]}",
            f"Original-Message-ID: {ids[:80_000]}", ""]).encode()
        allowed = scaled(0.15)
        started = time.perf_counter()
        assert await message.judged() == missing("returned headers", "block")
        assert time.perf_counter() - started < allowed
        assert len(message.asked) == 1 and message.asked[0] <= 40


async def test_nothing_shows_an_address_or_an_id(
        etc_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    lines: list[str] = []
    for raw in (FORGED, bounce("", REFERS), bounce(), bounce(with_token(EVA), REFERS)):
        for mode in ("score", "block", "monitor", "test"):
            for since, fails in ((0.0, False), (0.0, True), (NOW, False)):
                message = Incoming(etc_dir, raw, mode=mode, since=since)
                message.ctx.tap = lambda direction, text: lines.append(text)

                async def find_hashes(keys: Sequence[str]) -> Any:
                    raise StateError(f"{keys} {ID} {JANO}")
                if fails:
                    message.store.find_hashes = find_hashes  # type: ignore[method-assign]
                verdict = await message.judged()
                lines += [str(verdict), *message.txn.would_reject, str(message.txn.log)]
    lines += [record.getMessage() for record in caplog.records]
    assert "s=s1 backscatter: the state store failed: StateError" in lines
    for secret in ("example.org", "forged.example", "jano", "v1.k1", "sent:"):
        assert not [line for line in lines if secret in line]
