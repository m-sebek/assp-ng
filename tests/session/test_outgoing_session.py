# SPDX-License-Identifier: GPL-3.0-or-later
"""Outbound mail in whole SMTP dialogues (lists design, spec 8.1): the token, the Message-ID and
what the state store remembers once the MTA accepted the message."""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import cast

import pytest

from asspng.domains.index import DomainIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.log.debug import RuleKind
from asspng.log.maillog import format_maillog
from asspng.proxy.backend import BackendClosed
from asspng.replies.sent import Sent, find, mark
from asspng.replies.tokens import TOKEN_FIELD, TokenKey, TokenKeys, Tokens, day_of
from asspng.smtp.headers import field_values, split_header
from asspng.smtp.replies import R_BACKEND_LOST, BackendProtocolError, Reply
from asspng.state.base import StateError
from asspng.tls.store import CertificateStore
from tests.session.conftest import (
    PUBLIC_PEER,
    FakeBackend,
    Proxy,
    StartProxy,
    record_debug_writes,
)
from tests.session.test_feed_session import (
    EVA,
    OTHER,
    HangsUp,
    local,
    log_in,
    submission,
    write,
)
from tests.session.test_session_data import split_id
from tests.session.test_session_envelope import USER, AuthBackend, write_layer
from tests.session.test_session_shutdown import stop_session
from tests.session.test_trust_session import QUEUED, mail
from tests.support.timing import scaled

GOOD = OTHER.partition("@")[2]
KEYS = TokenKeys((TokenKey("k1", 0, bytes(range(32))),))
TOKEN = TOKEN_FIELD.encode() + b": "
MESSAGE_ID = "1@example.org"
WITH_ID = mail(USER, f"Message-ID: <{MESSAGE_ID}>")
ADDED = re.compile(rb"Message-ID: <([0-9a-f]{32}@proxy\.test)>\r\n")
Start = Callable[..., Awaitable[Proxy]]


@pytest.fixture
def start(proxy_with: StartProxy, cert_store: CertificateStore, etc_dir: Path) -> Start:
    """A proxy with a token key. With ``trusted`` its client needs no login; with ``inbound``
    it is a stranger."""
    async def started(backend: FakeBackend | None = None, *, keys: TokenKeys = KEYS,
                      trusted: bool = False, inbound: bool = False, **kwargs: object) -> Proxy:
        if trusted:
            (etc_dir / "trusted-networks.txt").write_text("1.2.3.4\n", encoding="utf-8")
        if trusted or inbound:
            proxy = await proxy_with(backend or FakeBackend(), **{
                "peer": PUBLIC_PEER, "domains": local, "lists": Lists(), **kwargs})
        else:
            proxy = await submission(proxy_with, cert_store, backend, **kwargs)
        proxy.deps.services.tokens = Tokens(keys)
        return proxy
    return started


async def send(proxy: Proxy, rcpts: Sequence[str] = (OTHER,), message: bytes = WITH_ID,
               sender: str = USER, login: bool = True) -> Reply:
    """One message in a session of its own."""
    async with proxy.dialog() as c:
        if login:
            await log_in(c)
        else:
            await c.expect_banner()
            assert (await c.send("EHLO mail.sender.example")).code == 250
        reply = await write(c, rcpts, sender, message)
    await proxy.wait_sessions()
    return reply


def delivered(proxy: Proxy) -> bytes:
    """What the MTA got after ``X-ASSP-NG-ID``, without the end of data."""
    [wire] = cast(FakeBackend, proxy.fake).messages
    return split_id(wire)[2].removesuffix(b".\r\n")


def fields(message: bytes, name: str) -> list[str]:
    return field_values(split_header(message)[0], name)


async def remembered(proxy: Proxy, message_id: str = MESSAGE_ID) -> Sent:
    return await find(proxy.deps.state, [message_id])


# --- the token --------------------------------------------------------------------------------


@pytest.mark.parametrize("trusted", [False, True], ids=["login", "trusted network"])
async def test_an_outbound_message_gets_a_token(start: Start, trusted: bool) -> None:
    proxy = await start(trusted=trusted)
    today = day_of(time.time())
    assert await send(proxy, [EVA, OTHER], login=not trusted) == QUEUED
    rest = delivered(proxy)
    [value] = fields(rest, TOKEN_FIELD)
    assert KEYS.proves(value, USER, today) and not KEYS.proves(value, EVA, today)
    assert rest == TOKEN + value.encode() + b"\r\n" + WITH_ID


@pytest.mark.parametrize("case", ["local", "bounce", "stranger", "no key"])
async def test_no_token(start: Start, case: str) -> None:
    proxy = await start(inbound=case == "stranger", keys=TokenKeys() if case == "no key" else KEYS)
    rcpt = OTHER if case in ("bounce", "no key") else EVA
    assert await send(proxy, [rcpt], sender="" if case == "bounce" else USER,
                      login=case != "stranger") == QUEUED
    assert delivered(proxy) == WITH_ID


@pytest.mark.parametrize("trusted", [False, True], ids=["login", "trusted network"])
async def test_a_client_cannot_supply_a_token(start: Start, trusted: bool) -> None:
    forged = (TOKEN + b"v1.x.1.A\r\n\tfolded\r\nx-assp-ng-thread-token : 2\r\n"
              b"X-ASSP-NG-Score: -5\r\n")
    proxy = await start(trusted=trusted)
    assert await send(proxy, message=forged + WITH_ID, login=not trusted) == QUEUED
    rest = delivered(proxy)
    [value] = fields(rest, TOKEN_FIELD)
    assert KEYS.proves(value, USER, day_of(time.time()))
    assert rest == TOKEN + value.encode() + b"\r\n" + WITH_ID

    proxy = await start(trusted=trusted)  # to a colleague: removed all the same
    assert await send(proxy, [EVA], message=forged + WITH_ID, login=not trusted) == QUEUED
    assert delivered(proxy) == WITH_ID


async def test_a_foreign_token_stays(start: Start) -> None:
    """Review Focus 1: the correspondent's server runs ASSP-NG, too. Without its token the
    bounce of this message would be refused there."""
    foreign = b"x-assp-ng-Thread-Token :\r\n\tv1.abc.20809.MZFL44RB6OIXFSPMFQUXOAMEKI\r\n"
    proxy = await start(inbound=True)
    message = b"X-ASSP-NG-ID: 1\r\n" + foreign + b"X-ASSP-NG-Score: -5\r\n" + WITH_ID
    assert await send(proxy, [EVA], message, "x@good.example", login=False) == QUEUED
    assert delivered(proxy) == foreign + WITH_ID


async def test_a_token_is_not_shown_in_the_debug_log(start: Start) -> None:
    proxy = await start()
    proxy.deps.debug_rules.add(RuleKind.ALL, "", 600, True)
    texts = record_debug_writes(proxy)
    assert await send(proxy) == QUEUED
    [value] = fields(delivered(proxy), TOKEN_FIELD)
    assert f"P>M {TOKEN_FIELD}: <redacted>" in texts
    assert not [text for text in texts if value in text or value.rpartition(".")[2] in text]


async def test_a_folded_foreign_token_is_not_shown_in_the_debug_log(start: Start) -> None:
    """The name of the field stands in another line than its value, or than a part of it."""
    token = "v1.abc.20809.MZFL44RB6OIXFSPMFQUXOAMEKI"
    foreign = (f"{TOKEN_FIELD}:\r\n\t{token}\r\nSubject: folded\r\n too\r\n"
               f"{TOKEN_FIELD}: v1.abc.\r\n 20809.\r\n\tMZFL44RB6OIXFSPMFQUXOAMEKI\r\n").encode()
    proxy = await start(inbound=True)
    proxy.deps.debug_rules.add(RuleKind.ALL, "", 600, True)
    texts = record_debug_writes(proxy)
    assert await send(proxy, [EVA], foreign + WITH_ID, "x@good.example", login=False) == QUEUED
    assert delivered(proxy) == foreign + WITH_ID
    tapped = [text.removeprefix("P>M ") for text in texts if text.startswith("P>M ")]
    first = tapped.index(f"{TOKEN_FIELD}: <redacted>")
    assert tapped[first:first + 7] == [
        f"{TOKEN_FIELD}: <redacted>", " <redacted>", "Subject: folded", " too",
        f"{TOKEN_FIELD}: <redacted>", " <redacted>", " <redacted>"]
    assert not [text for text in texts if "20809" in text or "MZFL44" in text]


# --- the Message-ID ---------------------------------------------------------------------------


@pytest.mark.parametrize("message", [
    mail(USER), b"\r\nonly a body\r\n", b"Subject: no body\r\n",
    b" stray\r\nSubject: x\r\n\r\nMessage-ID: <1@x>\r\n"],
    ids=["plain", "no header", "no body", "stray line"])
@pytest.mark.parametrize("keys", [KEYS, TokenKeys()], ids=["key", "no key"])
async def test_a_missing_message_id_is_added(
        start: Start, message: bytes, keys: TokenKeys) -> None:
    proxy = await start(keys=keys)
    assert await send(proxy, message=message) == QUEUED
    rest = delivered(proxy)
    if keys:
        field, rest = rest.split(b"\r\n", 1)
        assert field.startswith(TOKEN)
    match = ADDED.match(rest)
    assert match is not None
    assert rest[match.end():] == message.removeprefix(b" stray\r\n")  # its body in full
    sent = await remembered(proxy, match.group(1).decode())
    assert sent.by(USER) and sent.to(USER, GOOD)


@pytest.mark.parametrize("field, message_id", [
    (b"Message-Id:\r\n <1@\r\n\texample.org>\r\n", MESSAGE_ID),
    (b"MESSAGE-ID : 1@example.org\r\n", ""), (b"Message-ID:\r\n", ""), (b"Message-ID: \r\n", "")],
    ids=["folded", "no brackets", "empty", "blank"])
async def test_a_message_id_is_never_changed(
        start: Start, field: bytes, message_id: str) -> None:
    message = field + mail(USER)
    proxy = await start(keys=TokenKeys())
    assert await send(proxy, message=message) == QUEUED
    assert delivered(proxy) == message
    assert len(fields(delivered(proxy), "Message-ID")) == 1
    assert len(await proxy.deps.state.keys("sent:*")) == (1 if message_id else 0)
    assert (await remembered(proxy)).by(USER) is bool(message_id)


@pytest.mark.parametrize("inbound", [True, False], ids=["inbound", "between users"])
async def test_other_mail_gets_no_message_id(start: Start, inbound: bool) -> None:
    proxy = await start(inbound=inbound)
    assert await send(proxy, [EVA], mail(USER), login=not inbound) == QUEUED
    assert delivered(proxy) == mail(USER)
    assert await proxy.deps.state.keys("sent:*") == []


# --- the memory -------------------------------------------------------------------------------


@pytest.mark.parametrize("keys", [KEYS, TokenKeys()], ids=["key", "no key"])
async def test_an_accepted_message_is_remembered(start: Start, keys: TokenKeys) -> None:
    proxy = await start(keys=keys)
    assert await send(proxy, [EVA, OTHER]) == QUEUED
    sent = await remembered(proxy)
    assert sent.by(USER) and sent.to(USER, GOOD)
    assert not sent.by(EVA) and not sent.to(USER, "example.org")


@pytest.mark.parametrize("backend, reply", [
    (AuthBackend(final_reply=Reply.of(450, "4.2.0 Later")), Reply.of(450, "4.2.0 Later")),
    (AuthBackend(final_reply=Reply.of(550, "5.7.1 No")), Reply.of(550, "5.7.1 No")),
    (AuthBackend(replies={"DATA": Reply.of(452, "4.3.1 Full")}), Reply.of(452, "4.3.1 Full")),
    (AuthBackend(errors={b"DATA": BackendClosed("gone")}), R_BACKEND_LOST)],
    ids=["450", "550", "no 354", "lost"])
async def test_a_message_that_the_mta_did_not_accept_is_not_remembered(
        start: Start, backend: FakeBackend, reply: Reply) -> None:
    proxy = await start(backend)
    assert await send(proxy) == reply
    assert await proxy.deps.state.keys("sent:*") == []


@pytest.mark.parametrize("case", ["web form", "automatic", "switched off", "redlisted"])
async def test_what_does_not_feed_the_whitelist_is_remembered_for_its_sender_only(
        start: Start, etc_dir: Path, case: str) -> None:
    lists = Lists()
    message = WITH_ID
    if case == "automatic":
        message = b"Auto-Submitted: auto-replied\r\n" + WITH_ID
    elif case == "switched off":
        write_layer(etc_dir, "domain.d", "example.org", "whitelist.auto = false\n")
    elif case == "redlisted":
        lists.index.put(ListEntry(ListName.REDLIST, OTHER, "server"))
    proxy = await start(trusted=case == "web form", lists=lists)
    assert await send(proxy, message=message, login=case != "web form") == QUEUED
    sent = await remembered(proxy)
    assert sent.by(USER) and not sent.to(USER, GOOD)


async def test_a_message_is_remembered_also_when_the_client_is_gone(start: Start) -> None:
    backend = HangsUp()
    proxy = await start(backend)
    async with proxy.dialog() as c:
        backend.dialog = c
        await log_in(c)
        with pytest.raises(BackendProtocolError):  # no reply reaches him
            await write(c, [OTHER], message=WITH_ID)
    await proxy.wait_sessions()
    assert (await remembered(proxy)).to(USER, GOOD)


# --- trouble ----------------------------------------------------------------------------------


@pytest.mark.parametrize("hangs", [True, False], ids=["hangs", "raises"])
async def test_a_hanging_store_does_not_hold_the_mail(
        start: Start, monkeypatch: pytest.MonkeyPatch, hangs: bool) -> None:
    async def update_hash(*args: object, **kwargs: object) -> None:
        if hangs:
            await asyncio.Event().wait()
        raise StateError("down")
    proxy = await start()
    monkeypatch.setattr(proxy.deps.state, "update_hash", update_hash)
    async with proxy.dialog() as c:
        await log_in(c)
        started = time.monotonic()
        assert await write(c, [OTHER], message=WITH_ID) == QUEUED
        took = time.monotonic() - started
        assert took < scaled(0.5) + (1.0 if hangs else 0.0)
        assert (await c.send("NOOP")).code == 250  # the session goes on
    assert proxy.health.events == ["accepted", "sent_state"]
    assert [record.result for record in proxy.maillog] == ["accepted"]


async def test_a_delivered_message_is_confirmed_when_the_service_stops(
        start: Start, monkeypatch: pytest.MonkeyPatch) -> None:
    """The session waits for the store when the shutdown ends it. The MTA has the message:
    without its 250 the client would send it again."""
    asked = asyncio.Event()

    async def update_hash(*args: object, **kwargs: object) -> None:
        asked.set()
        await asyncio.Event().wait()
    proxy = await start()
    monkeypatch.setattr(proxy.deps.state, "update_hash", update_hash)
    async with proxy.dialog() as c:
        await log_in(c)
        writing = asyncio.create_task(write(c, [OTHER], message=WITH_ID))
        async with asyncio.timeout(5):
            await asked.wait()
        await stop_session(proxy)
        assert await writing == QUEUED
        await c.expect_closed()  # and no 421 after it
    assert len(cast(FakeBackend, proxy.fake).messages) == 1
    assert [record.result for record in proxy.maillog] == ["accepted"]


async def test_an_error_changes_nothing_for_the_client(
        start: Start, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = await start()

    def broken() -> DomainIndex:
        raise RuntimeError("domains")
    monkeypatch.setattr(proxy.deps.services, "domains", broken)
    assert await send(proxy, message=mail(USER)) == QUEUED
    assert delivered(proxy) == mail(USER)
    assert proxy.health.events.count("check_error") == 2  # this and the whitelist


async def test_nothing_shows_what_was_remembered(
        start: Start, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, "asspng")
    proxy = await start()
    proxy.deps.debug_rules.add(RuleKind.ALL, "", 600, False)
    texts = record_debug_writes(proxy)
    assert await send(proxy) == QUEUED

    async def update_hash(key: str, **kwargs: object) -> None:
        raise StateError(f"{key} {USER} {OTHER} {MESSAGE_ID}")
    monkeypatch.setattr(proxy.deps.state, "update_hash", update_hash)
    assert await send(proxy) == QUEUED
    assert "outgoing: the state store failed: StateError" in caplog.text
    shown = [*(record.getMessage() for record in caplog.records), *texts,
             *map(format_maillog, proxy.maillog)]
    for secret in (MESSAGE_ID, mark(MESSAGE_ID), "v1.k1."):
        assert not [line for line in shown if secret in line]
    # The addresses stand where they stood before: in the envelope and in the maillog.
    assert USER not in caplog.text and OTHER not in caplog.text
    known = re.compile(r"C>P (MAIL|RCPT)|P>M (MAIL|RCPT)|\S+ \S+ s=")
    assert not [line for line in shown if (USER in line or OTHER in line)
                and not known.match(line)]
