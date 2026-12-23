# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounces and automatic replies in whole SMTP dialogues (lists design, spec 8.3)."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import cast

import pytest

from asspng.lists.live import Lists
from asspng.log.maillog import MaillogRecord, format_maillog
from asspng.replies.sent import remember
from asspng.replies.tokens import TOKEN_FIELD, Tokens
from asspng.smtp.headers import field_values, split_header
from asspng.smtp.replies import R_POLICY_SPLIT, Reply
from asspng.state.base import StateError
from asspng.tls.store import CertificateStore
from tests.session.conftest import PUBLIC_NET, PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.session.test_feed_session import EVA, OTHER, local, log_in, submission, write
from tests.session.test_outgoing_session import KEYS
from tests.session.test_session_data import split_id
from tests.session.test_session_envelope import OK, USER, write_layer
from tests.session.test_trust_session import (
    AUTH_CHECKS,
    PARTNER,
    QUEUED,
    TRUSTED,
    entry,
    mail,
    records,
    send,
    signed,
)
from tests.support.fake_dns import FakeDns

REJECTED = Reply.of(550, "5.7.1 This answers a message that was not sent from here")
MARK = "backscatter: it answers a message that was not sent from here"
BLOCK = {"checks.backscatter.mode": "block"}
REFERS = "In-Reply-To: <1@example.org>"
Start = Callable[..., Awaitable[Proxy]]


@pytest.fixture
def start(proxy_with: StartProxy) -> Start:
    """A proxy with a token key, whose client is a stranger."""
    async def started(*entries: str, layer: dict[str, object] | None = None,
                      **kwargs: object) -> Proxy:
        lists = Lists()
        for text in entries:
            lists.index.put(entry(text))
        proxy = await proxy_with(FakeBackend(), **{
            "peer": PUBLIC_PEER, "domains": local, "lists": lists, "default_layer": layer or {},
            **kwargs})
        proxy.deps.services.tokens = Tokens(KEYS)
        return proxy
    return started


def bounce(original: bytes, *fields: str, author: str = "MAILER-DAEMON@mx.example") -> bytes:
    """A delivery report that returns the header of ``original``."""
    head = mail(author, *fields, "Content-Type: multipart/report; boundary=B",
                subject="Undelivered mail").partition(b"\r\n\r\n")[0]
    return (head + b"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nNo such user here.\r\n"
            b"--B\r\nContent-Type: message/rfc822-headers\r\n\r\n" + split_header(original)[0]
            + b"\r\n--B--\r\n")


FORGED = bounce(mail(USER, "Message-ID: <0@forged.example>"))


def delivered(proxy: Proxy) -> bytes:
    [wire] = cast(FakeBackend, proxy.fake).messages
    return wire


def fields(message: bytes, name: str) -> list[str]:
    return field_values(split_header(message)[0], name)


def judged(record: MaillogRecord) -> tuple[str | None, int | None]:
    return record.extra.get("backscatter"), record.score


async def bounced(proxy: Proxy, message: bytes, rcpts: Sequence[str] = (USER,)
                  ) -> tuple[Reply, MaillogRecord]:
    reply, record = await send(proxy, "", message, rcpts)
    assert proxy.check_errors == [] and proxy.check_timeouts == []
    return reply, record


async def test_a_forged_bounce_is_delivered_with_a_warning(start: Start) -> None:
    proxy = await start()
    reply, record = await bounced(proxy, FORGED)
    assert reply == QUEUED and judged(record) == ("missing", 20)
    assert " score=20 backscatter=missing " in format_maillog(record)
    wire = delivered(proxy)
    assert fields(wire, "X-ASSP-NG-Warning") == [MARK]
    assert fields(wire, "X-ASSP-NG-Score") == ["20 (backscatter=20)"]


async def test_in_block_mode_a_forged_bounce_is_refused(start: Start) -> None:
    proxy = await start(layer=BLOCK)
    reply, record = await bounced(proxy, FORGED)
    assert reply == REJECTED and record.result == "rejected"
    assert record.extra["backscatter"] == "missing"
    assert cast(FakeBackend, proxy.fake).messages == []
    # references alone never reject
    reply, record = await bounced(proxy, mail("x@firma.example", REFERS))
    assert reply == QUEUED and judged(record) == ("missing", 20)


async def test_a_real_bounce_comes_back(
        start: Start, proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    """A user sends a message and the other server returns its header. The proxies share the
    keys and nothing else."""
    outbound = await submission(proxy_with, cert_store)
    outbound.deps.services.tokens = Tokens(KEYS)
    async with outbound.dialog() as c:
        await log_in(c)
        assert await write(c, [OTHER]) == QUEUED
    sent = split_id(delivered(outbound))[2]
    assert len(fields(sent, TOKEN_FIELD)) == 1
    for rcpt, verdict in ((USER, "valid"), (EVA, "missing")):
        proxy = await start(layer=BLOCK)
        reply, record = await bounced(proxy, bounce(sent), [rcpt])
        assert reply == (QUEUED if verdict == "valid" else REJECTED)
        assert record.extra["backscatter"] == verdict
        if verdict == "valid":
            assert record.score == 0
            assert fields(delivered(proxy), "X-ASSP-NG-Warning") == []


async def test_an_automatic_reply_to_a_remembered_message(start: Start) -> None:
    for sent_by, verdict in ((USER, ("valid", 0)), (EVA, ("missing", 20))):
        proxy = await start()
        await remember(proxy.deps.state, "1@example.org", sent_by, [], 90)
        message = mail(OTHER, REFERS, "Auto-Submitted: auto-replied")
        reply, record = await send(proxy, OTHER, message, [USER])
        assert (reply, judged(record)) == (QUEUED, verdict)


async def test_other_mail_has_no_field(start: Start) -> None:
    proxy = await start(layer=BLOCK)
    reply, record = await send(proxy, OTHER, FORGED, [USER])
    assert (reply, judged(record)) == (QUEUED, (None, 0))


async def test_recipients_with_different_modes_are_split(start: Start, etc_dir: Path) -> None:
    write_layer(etc_dir, "user.d", EVA, 'checks.backscatter.mode = "block"\n')
    proxy = await start()
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mx.example")).code == 250
        for rcpt, other, reply in ((USER, EVA, QUEUED), (EVA, USER, REJECTED)):
            assert await c.send("MAIL FROM:<>") == OK
            assert await c.send(f"RCPT TO:<{rcpt}>") == OK
            assert await c.send(f"RCPT TO:<{other}>") == R_POLICY_SPLIT
            assert (await c.send("DATA")).code == 354
            await c.send_raw(FORGED + b".\r\n")
            assert await c.reply() == reply


async def test_trust_does_not_cover_a_forged_bounce(start: Start) -> None:
    """The author is whitelisted and his signature is good, but nobody wrote to him."""
    proxy = await start(f"whitelist {PARTNER} user:{USER}", layer=AUTH_CHECKS,
                        dns=FakeDns(records()))
    message = signed(bounce(mail(USER), author=PARTNER))
    reply, record = await bounced(proxy, message)
    assert reply == QUEUED and record.extra["backscatter"] == "missing"
    assert (record.extra["trust"], record.extra["covered"]) == (TRUSTED, "dnsbl:100")
    wire = delivered(proxy)
    assert fields(wire, "X-ASSP-NG-Warning") == [MARK]
    assert fields(wire, "X-ASSP-NG-Score") == ["15 (dkim=-5; backscatter=20)"]  # no trust bonus


async def test_only_a_forged_bounce_counts_against_its_server(
        start: Start, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling F17: two bounces that only score must not refuse the server's next connection."""
    async def find_hashes(keys: Sequence[str]) -> None:
        raise StateError("down")
    layer = {**BLOCK, "checks.backscatter.ip_score": 30}
    nothing = mail("MAILER-DAEMON@mx.example", subject="Undelivered mail")
    for message, outage in ((FORGED, True), (mail("x@firma.example", REFERS), False),
                            (nothing, False)):
        proxy = await start(layer=layer)
        if outage:
            monkeypatch.setattr(proxy.deps.state, "find_hashes", find_hashes)
        for _ in range(3):
            assert (await bounced(proxy, message))[0] == QUEUED
        assert (await proxy.box.status(PUBLIC_NET)).score == 0
    proxy = await start(layer=layer)
    assert (await bounced(proxy, FORGED))[0] == REJECTED
    assert (await proxy.box.status(PUBLIC_NET)).score == 30


@pytest.mark.parametrize("timeout_ms", [1000, 300])
async def test_a_hanging_store_never_tempfails_or_refuses(
        start: Start, monkeypatch: pytest.MonkeyPatch, timeout_ms: int) -> None:
    """Rulings F1 and F16. The trust gate asks the store before the check does; both share a
    second. A bounce that names no message is refused: nobody needs the store for that."""
    async def find_hashes(keys: Sequence[str]) -> None:
        await asyncio.Event().wait()
    layer = {**BLOCK, "checks.backscatter.timeout_ms": timeout_ms}
    for message, outcome in ((mail("x@firma.example", REFERS), (QUEUED, "neutral")),
                             (FORGED, (QUEUED, "missing")),
                             (bounce(mail(USER), REFERS), (QUEUED, "missing")),
                             (bounce(mail(USER)), (REJECTED, "missing"))):
        proxy = await start(layer=layer)
        monkeypatch.setattr(proxy.deps.state, "find_hashes", find_hashes)
        started = time.monotonic()
        reply, record = await bounced(proxy, message)
        assert (reply, record.extra["backscatter"]) == outcome
        assert time.monotonic() - started < 2.0
        if outcome == (QUEUED, "missing"):
            assert record.score == 20
            assert fields(delivered(proxy), "X-ASSP-NG-Warning") == [MARK]
