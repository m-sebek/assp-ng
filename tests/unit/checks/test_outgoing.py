# SPDX-License-Identifier: GPL-3.0-or-later
"""What an outbound message gets and leaves behind (lists design, spec 8.1). Every test changes
one thing in a message that jano, logged in, writes to a partner."""
from __future__ import annotations

import asyncio
import dataclasses
import logging
import re
import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from asspng.checks import statewait
from asspng.checks.outgoing import Outgoing, outgoing, remember_sent
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.replies.sent import find, mark
from asspng.replies.tokens import TokenKey, TokenKeys, Tokens, day_of
from asspng.smtp.address import Address, parse_path
from asspng.state.base import StateError
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_dnsbl import make

NOW = 1_797_933_700.0  # 2026-12-22
JANO, EVA = "jano@example.sk", "eva@example.sk"
PARTNER = "partner@firma.sk"
LITERAL = "[192.0.2.1]"
LOCAL = [DomainEntry("example.sk", True), DomainEntry("other.sk", False),
         DomainEntry(LITERAL, False)]
KEYS = TokenKeys((TokenKey("k1", 0, bytes(range(32))),))
ID = "Message-ID: <1@example.sk>\r\n"
OUT = Outgoing(JANO, "1@example.sk", False, "")
ADDED = re.compile(r"[0-9a-f]{32}@mx\.proxy\.test")


class Message:
    """A message that is about to go to the MTA."""

    def __init__(self, etc_dir: Path, *rcpts: str | Address, login: str | None = JANO,
                 sender: str | Address = JANO, header: str | bytes = ID,
                 keys: TokenKeys = KEYS, available: bool = True, **system: object) -> None:
        self.clock = FakeClock(NOW)
        env = make(etc_dir, self.clock, **system)
        self.ctx, self.session = env.ctx, env.session
        self.store, self.health = env.store, env.health
        assert env.ctx.services is not None
        domains = DomainIndex(LOCAL if available else [], available=available)
        self.services = self.ctx.services = dataclasses.replace(
            env.ctx.services, domains=lambda: domains, tokens=Tokens(keys))
        self.session.auth_user = login
        env.txn.mail_from = parse_path(f"<{sender}>") if isinstance(sender, str) else sender
        for rcpt in rcpts or (PARTNER,):
            address = parse_path(f"<{rcpt}>") if isinstance(rcpt, str) else rcpt
            assert address is not None
            env.txn.recipients.append(address)
        self.header = header.encode() if isinstance(header, str) else header

    def out(self) -> Outgoing | None:
        found = outgoing(self.ctx, self.header)
        assert self.health == []
        return found


# --- which messages ---------------------------------------------------------------------------


def test_what_a_user_sends_out(etc_dir: Path) -> None:
    out = Message(etc_dir).out()
    assert out == Outgoing(JANO, "1@example.sk", False, KEYS.sign(JANO, day_of(NOW)))
    assert out.token


def test_a_trusted_network_needs_no_login(etc_dir: Path) -> None:
    message = Message(etc_dir, login=None)
    assert message.out() is None
    for name in ("exempt", "relay", "vouched"):
        setattr(message.session, name, True)
        assert message.out() is None
    message.session.trusted = True
    assert message.out() is not None


@pytest.mark.parametrize("sender", [
    "", "postmaster", "jano@[192.0.2.1]", "jano@[203.0.113.7]", Address("jano", "example..sk")])
def test_the_sender_must_be_a_mailbox_in_a_domain(etc_dir: Path, sender: str | Address) -> None:
    assert Message(etc_dir, sender=sender).out() is None


@pytest.mark.parametrize("sender, key", [
    ('"Jano"@Example.SK', JANO), ("x@firma.sk", "x@firma.sk"),
    ("x@bücher.sk", "x@xn--bcher-kva.sk")])
def test_the_token_is_that_of_the_normalised_sender(
        etc_dir: Path, sender: str, key: str) -> None:
    out = Message(etc_dir, sender=sender).out()
    assert out is not None and out.sender == key
    assert KEYS.proves(out.token, key, day_of(NOW))


@pytest.mark.parametrize("rcpts, outbound", [
    ([PARTNER], True), ([EVA, PARTNER], True), (["x@sub.other.sk"], True),
    (["x@[203.0.113.7]"], True), ([Address("x", "a..b")], True),
    ([EVA], False), ([EVA, "x@Sub.Example.SK", "x@other.sk"], False),
    (["postmaster"], False), (["x@" + LITERAL], False)])
def test_one_recipient_must_be_external(
        etc_dir: Path, rcpts: Sequence[str | Address], outbound: bool) -> None:
    assert (Message(etc_dir, *rcpts).out() is not None) is outbound


def test_without_the_local_domains_every_recipient_is_external(etc_dir: Path) -> None:
    assert Message(etc_dir, EVA, available=False).out() is not None


# --- what it gets -----------------------------------------------------------------------------


def test_the_token_is_of_the_day_and_the_key_of_the_moment(etc_dir: Path) -> None:
    message = Message(etc_dir)
    message.clock.advance(86400.0)
    out = message.out()
    assert out is not None and out.token == KEYS.sign(JANO, day_of(NOW) + 1)
    other = TokenKeys((TokenKey("k2", 0, bytes(32)),))
    message.services.tokens = Tokens(other)  # as a reload does
    out = message.out()
    assert out is not None and out.token == other.sign(JANO, day_of(NOW) + 1)


@pytest.mark.parametrize("header, message_id", [
    ("message-id :\r\n <1@\r\n\texample.sk> (x)\r\n", "1@example.sk"),
    (f"{ID}Message-ID: <2@example.sk>\r\n", "1@example.sk"),
    ("Message-ID: 1@example.sk\r\n", ""), ("Message-ID:\r\n", ""), ("Message-ID: <>\r\n", "")])
def test_an_id_of_its_own_is_taken_as_it_is(
        etc_dir: Path, header: str, message_id: str) -> None:
    out = Message(etc_dir, header=f"From: {JANO}\r\n{header}").out()
    assert out is not None and (out.message_id, out.added) == (message_id, False)


@pytest.mark.parametrize("keys", [KEYS, TokenKeys()], ids=["key", "no key"])
@pytest.mark.parametrize("header", [
    "", f"From: {JANO}\r\n", " Message-ID: <1@x>\r\n", "Subject: x\r\n Message-ID: <1@x>\r\n",
    "Resent-Message-ID: <1@x>\r\n"])
def test_a_missing_id_is_made(etc_dir: Path, header: str, keys: TokenKeys) -> None:
    message = Message(etc_dir, header=header, keys=keys)
    first, second = message.out(), message.out()
    assert first is not None and second is not None
    assert first.added and ADDED.fullmatch(first.message_id)
    assert first.message_id != second.message_id
    assert bool(first.token) is bool(keys)


@pytest.mark.parametrize("header, resent", [
    ("", False), ("X-Resent-To: x\r\n", False), ("Resent-To: x@firma.sk\r\n", True),
    ("RESENT-date :\r\n x\r\n", True)])
@pytest.mark.parametrize("own_id", [ID, ""])
def test_a_resent_message_is_known_by_its_fields(
        etc_dir: Path, header: str, resent: bool, own_id: str) -> None:
    out = Message(etc_dir, header=own_id + header).out()
    assert out is not None and out.resent is resent
    assert out.token and out.added is (not own_id)


def test_a_full_header_costs_little(etc_dir: Path) -> None:
    for line in (b"Message-ID: " + b"<" * 250_000, b"Message-ID:\r\n" * 19_000,
                 b"Message-ID: <1\r\n" + b" x\r\n" * 60_000):
        message = Message(etc_dir, header=line + b"\r\n")
        started = time.perf_counter()
        assert message.out() is not None
        assert time.perf_counter() - started < scaled(0.1)


# --- what it leaves behind --------------------------------------------------------------------


async def test_the_sender_and_the_domains_are_remembered(etc_dir: Path) -> None:
    message = Message(etc_dir, **{"replies.days": 7})
    await remember_sent(message.ctx, OUT, [PARTNER, "x@firma.sk", '"a@b"@good.example'])
    sent = await find(message.store, ["1@example.sk"])
    assert sent.by(JANO) and sent.to(JANO, "firma.sk") and sent.to(JANO, "good.example")
    assert len(sent.found["1@example.sk"]) == 3
    assert await message.store.ttl(f"sent:{mark('1@example.sk')}") == 7 * 86400
    assert message.health == []


async def test_a_resent_message_is_remembered_for_its_sender_only(etc_dir: Path) -> None:
    """A stranger may have written it and chosen its id: who names the id proves nothing."""
    message = Message(etc_dir)
    await remember_sent(message.ctx, dataclasses.replace(OUT, resent=True), [PARTNER])
    sent = await find(message.store, ["1@example.sk"])
    assert sent.by(JANO) and not sent.to(JANO, "firma.sk")
    assert len(sent.found["1@example.sk"]) == 1 and message.health == []


async def test_without_an_id_nothing_is_remembered(etc_dir: Path) -> None:
    message = Message(etc_dir)
    await remember_sent(message.ctx, dataclasses.replace(OUT, message_id=""), [PARTNER])
    assert await message.store.keys("*") == [] and message.health == []


@pytest.mark.parametrize("error", [StateError(PARTNER), ValueError(PARTNER), None])
async def test_trouble_of_the_store_is_counted(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
        error: Exception | None) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(statewait, "STATE_WAIT_S", 0.05)

    async def update_hash(*args: object, **kwargs: object) -> None:
        if error is not None:
            raise error
        await asyncio.Event().wait()
    message = Message(etc_dir)
    monkeypatch.setattr(message.store, "update_hash", update_hash)
    async with asyncio.timeout(5):
        await remember_sent(message.ctx, OUT, [PARTNER])
    assert message.health == ["sent_state"]
    [record] = caplog.records
    name = "TimeoutError" if error is None else type(error).__name__
    assert record.getMessage() == f"s=s1 outgoing: the state store failed: {name}"


async def test_a_cancellation_is_passed_on(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked = asyncio.Event()

    async def update_hash(*args: object, **kwargs: object) -> None:
        asked.set()
        await asyncio.Event().wait()
    message = Message(etc_dir)
    monkeypatch.setattr(message.store, "update_hash", update_hash)
    task = asyncio.create_task(remember_sent(message.ctx, OUT, [PARTNER]))
    async with asyncio.timeout(5):
        await asked.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert message.health == []


# --- errors -----------------------------------------------------------------------------------


async def test_without_a_transaction_or_services_nothing_happens(etc_dir: Path) -> None:
    message = Message(etc_dir)
    message.ctx.services = None
    assert message.out() is None
    await remember_sent(message.ctx, OUT, [PARTNER])
    assert await message.store.keys("*") == []
    message.ctx.services, message.ctx.txn = message.services, None
    assert message.out() is None


async def test_an_error_is_logged_by_its_type_and_counted(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
        ) -> None:
    caplog.set_level(logging.DEBUG)
    message = Message(etc_dir)

    def fail(*args: object) -> None:
        raise RuntimeError(PARTNER)
    monkeypatch.setattr(message.services, "domains", fail)
    assert outgoing(message.ctx, message.header) is None
    monkeypatch.setattr(type(message.ctx.config), "get", fail)
    await remember_sent(message.ctx, OUT, [PARTNER])
    assert message.health == ["check_error", "check_error"]
    assert [(record.levelno, record.getMessage()) for record in caplog.records] == [
        (logging.WARNING, "s=s1 an outbound message gets nothing: RuntimeError"),
        (logging.WARNING, "s=s1 a sent message is not remembered: RuntimeError")]

    monkeypatch.setattr(message.services, "health", fail)  # not even then
    assert outgoing(message.ctx, message.header) is None
    await remember_sent(message.ctx, OUT, [PARTNER])
