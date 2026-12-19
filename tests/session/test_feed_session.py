# SPDX-License-Identifier: GPL-3.0-or-later
"""The automatic whitelist in whole SMTP dialogues (lists design, spec 7): whoever a logged-in
user writes to is trusted by that user, once the MTA accepted the message."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import cast

import pytest

from asspng.checks.base import Check, CheckResult, Phase
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.lists.live import Lists
from asspng.proxy.backend import BackendClosed
from asspng.proxy.buffer import MessageBuffer
from asspng.smtp.replies import (
    R_BACKEND_LOST,
    R_TEMPFAIL,
    R_TLS_READY,
    BackendProtocolError,
    Reply,
)
from asspng.tls.store import CertificateStore
from tests.session.conftest import PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.session.test_session_data import ContentCheck
from tests.session.test_session_envelope import (
    OK,
    OK_235,
    SUBMISSION,
    USER,
    AuthBackend,
    plain,
    write_layer,
)
from tests.session.test_trust_session import (
    AUTH_CHECKS,
    PARTNER,
    QUEUED,
    REJECTED,
    TRUSTED,
    mail,
    records,
    send,
    shown,
)
from tests.support.fake_dns import FakeDns
from tests.support.smtp_client import SmtpDialog, client_tls_context

EVA = "eva@example.org"
OTHER = "other@good.example"
FED = {(f"user:{USER}", PARTNER)}


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.org", False)])


def learned(lists: Lists) -> set[tuple[str, str]]:
    """(scope, address) of everything in the whitelist."""
    return {(entry.scope, entry.pattern) for entry in lists.index.entries()}


async def submission(proxy_with: StartProxy, cert_store: CertificateStore,
                     backend: FakeBackend | None = None, **kwargs: object) -> Proxy:
    return await proxy_with(backend or AuthBackend(), **{
        "listener": SUBMISSION, "tls": cert_store, "domains": local, "peer": PUBLIC_PEER,
        "lists": Lists(), **kwargs})


async def log_in(c: SmtpDialog) -> None:
    await c.expect_banner()
    assert (await c.send("EHLO laptop.example")).code == 250
    assert await c.send("STARTTLS") == R_TLS_READY
    await c.starttls(client_tls_context())
    assert (await c.send("EHLO laptop.example")).code == 250
    assert await c.send(f"AUTH PLAIN {plain()}") == OK_235


async def write(c: SmtpDialog, rcpts: Sequence[str] = (PARTNER,), sender: str = USER,
                message: bytes | None = None) -> Reply:
    """One message in an open session: the reply to its data."""
    assert await c.send(f"MAIL FROM:<{sender}>") == OK
    for rcpt in rcpts:
        assert await c.send(f"RCPT TO:<{rcpt}>") == OK
    reply = await c.send("DATA")
    assert reply.code == 354
    await c.send_raw((message or mail(sender)) + b".\r\n")
    return await c.reply()


async def test_a_partner_that_a_user_wrote_to_can_answer(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    """The partner's server is on a DNS blocklist; his answer is authenticated."""
    lists = Lists()

    async def answer(sender: str, rcpt: str) -> tuple[Reply, dict[str, str]]:
        # a proxy of its own each time: a refusal blocks the network
        inbound = await proxy_with(
            FakeBackend(), peer=PUBLIC_PEER, domains=local, lists=lists, dns=FakeDns(records()),
            default_layer=AUTH_CHECKS)
        reply, record = await send(inbound, sender, mail(PARTNER), [rcpt])
        assert inbound.check_errors == []
        return reply, shown(record)

    assert await answer(PARTNER, USER) == (REJECTED, {})
    outbound = await submission(proxy_with, cert_store, lists=lists)
    async with outbound.dialog() as c:
        await log_in(c)
        assert await write(c) == QUEUED
    assert learned(lists) == FED
    assert await answer(PARTNER, USER) == (
        QUEUED, {"trust": TRUSTED, "covered": "dnsbl:100"})
    assert await answer(PARTNER, EVA) == (REJECTED, {})  # she never wrote to him
    assert await answer("x@nospf.sk", USER) == (REJECTED, {"trust": "none(author:fail)"})


async def test_each_transaction_feeds_its_own_recipients(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    proxy = await submission(proxy_with, cert_store)
    lists = proxy.deps.services.lists
    async with proxy.dialog() as c:
        await log_in(c)
        assert await c.send(f"MAIL FROM:<{USER}>") == OK
        assert await c.send(f"RCPT TO:<{OTHER}>") == OK
        assert (await c.send("RSET")).code == 250  # he never got a message
        assert await write(c) == QUEUED
        assert learned(lists) == FED
        assert await write(c, [OTHER], sender=EVA) == QUEUED
        assert learned(lists) == FED | {(f"user:{EVA}", OTHER)}
        assert await write(c, [OTHER], sender="alice@firma.sk") == QUEUED  # not his domain
        assert len(lists.index) == 2


class Refusing(AuthBackend):
    """Knows no mailbox of ``OTHER``'s domain."""

    async def command(self, line: bytes, timeout_s: float) -> Reply:
        if line == f"RCPT TO:<{OTHER}>".encode():
            return Reply.of(550, "5.1.1 User unknown")
        return await super().command(line, timeout_s)


async def test_a_recipient_that_the_mta_refused_is_not_fed(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    proxy = await submission(proxy_with, cert_store, Refusing())
    async with proxy.dialog() as c:
        await log_in(c)
        assert await c.send(f"MAIL FROM:<{USER}>") == OK
        assert (await c.send(f"RCPT TO:<{OTHER}>")).code == 550
        assert await c.send(f"RCPT TO:<{PARTNER}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(mail(USER) + b".\r\n")
        assert await c.reply() == QUEUED
    assert learned(proxy.deps.services.lists) == FED


# --- messages that were not delivered ---------------------------------------------------------


@pytest.mark.parametrize("reply", [
    Reply.of(451, "4.3.0 Try again"), Reply.of(554, "5.7.1 Refused"),
    Reply.of(354, "Go on")], ids=["4xx", "5xx", "nonsense"])
async def test_a_message_that_the_mta_refuses_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore, reply: Reply) -> None:
    proxy = await submission(proxy_with, cert_store, AuthBackend(final_reply=reply))
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c) == reply
    assert learned(proxy.deps.services.lists) == set()


async def test_a_message_whose_data_the_mta_refuses_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    refused = Reply.of(452, "4.3.1 No space")
    proxy = await submission(proxy_with, cert_store, AuthBackend(replies={"DATA": refused}))
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c) == refused
    assert learned(proxy.deps.services.lists) == set()


async def test_a_message_lost_with_the_mta_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    proxy = await submission(proxy_with, cert_store,
                             AuthBackend(errors={b"DATA": BackendClosed("gone")}))
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c) == R_BACKEND_LOST
    assert learned(proxy.deps.services.lists) == set()


async def test_a_message_lost_in_the_spool_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore, monkeypatch: pytest.MonkeyPatch
        ) -> None:
    real = MessageBuffer.iter_chunks

    def broken(self: MessageBuffer, start: int = 0, chunk: int = 65536) -> Iterator[bytes]:
        if start > 0:  # the body, read while the MTA receives the message
            raise OSError("I/O error")
        return real(self, start, chunk)
    monkeypatch.setattr(MessageBuffer, "iter_chunks", broken)
    proxy = await submission(proxy_with, cert_store)
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c) == R_TEMPFAIL
    assert learned(proxy.deps.services.lists) == set()


@pytest.mark.parametrize("result, reply", [
    (CheckResult(True, reason="no", reply=REJECTED), REJECTED),
    (CheckResult(True, reason="no", reply=Reply.of(451, "4.7.1 Later"), temporary=True),
     Reply.of(451, "4.7.1 Later")),
    (CheckResult(True, reason="odd", mark="odd", msg_score=1, score_only=True), QUEUED)],
    ids=["refused", "tempfailed", "marked as suspicious"])
async def test_a_message_that_a_check_objects_to_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore, result: CheckResult, reply: Reply
        ) -> None:
    checks: list[Check] = [ContentCheck(result, Phase.BODY)]
    proxy = await submission(proxy_with, cert_store, checks=checks)
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c) == reply
    [record] = proxy.maillog
    assert (record.result == "accepted") is (reply == QUEUED)
    assert learned(proxy.deps.services.lists) == set()


async def test_a_message_that_only_test_mode_let_through_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore, etc_dir: Path) -> None:
    """Ruling P37. Test mode is a setting of the recipient, here of the partner's domain."""
    write_layer(etc_dir, "domain.d", "firma.sk", "testmode = true\n")
    check = ContentCheck(CheckResult(True, reason="no", reply=REJECTED), Phase.BODY)
    proxy = await submission(proxy_with, cert_store, checks=[check])
    lists = proxy.deps.services.lists
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c, [OTHER]) == REJECTED  # not in test mode
        assert await write(c) == QUEUED
        assert learned(lists) == set()
        check.result = None
        assert await write(c) == QUEUED  # a clean one of the same domain
        assert learned(lists) == FED
    assert [record.result for record in proxy.maillog] == [
        "rejected", "accepted-test", "accepted"]


REPORT = ["Content-Type: multipart/report; report-type=disposition-notification;",
          ' boundary="------------mdn080400050308060000000001"']
RECEIPT = "\r\n".join([  # what a mail client sends for its user when a sender asks for it
    "Message-ID: <5f1c4d1e-receipt@example.org>", "Date: Mon, 14 Dec 2026 10:05:00 +0100",
    "MIME-Version: 1.0", "User-Agent: Mozilla Thunderbird", f"From: Alice <{USER}>",
    f"To: {PARTNER}", "Subject: Return Receipt (displayed) - invoice",
    f"References: <1@{PARTNER.partition('@')[2]}>", *REPORT, "",
    "--------------mdn080400050308060000000001", "Content-Type: text/plain; charset=UTF-8", "",
    "This is a Return Receipt for the mail that you sent.", "",
    "--------------mdn080400050308060000000001",
    "Content-Type: message/disposition-notification; name=MDNPart2.txt", "",
    f"Final-Recipient: rfc822;{USER}", f"Original-Message-ID: <1@{PARTNER.partition('@')[2]}>",
    "Disposition: manual-action/MDN-sent-manually; displayed", "",
    "--------------mdn080400050308060000000001--", ""]).encode()


async def test_a_read_receipt_feeds_nothing(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    """Ruling P38: a spammer asks for it with ``Disposition-Notification-To:``, and the user's
    mail client sends it over the user's login. A user who passes one on writes himself."""
    proxy = await submission(proxy_with, cert_store)
    lists = proxy.deps.services.lists
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c, message=RECEIPT) == QUEUED
        assert learned(lists) == set()
        attached = mail(USER, "MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=b")
        attached += b"\r\n".join([b"--b", b"Content-Type: message/rfc822", b"", RECEIPT, b"--b",
                                  "\r\n".join([*REPORT, "", ""]).encode(), b"--b--", b""])
        assert await write(c, message=attached) == QUEUED
        assert learned(lists) == FED
    sent = cast(FakeBackend, proxy.fake).messages
    assert [message.count(b"multipart/report") for message in sent] == [1, 2]


# --- a client without a login -----------------------------------------------------------------


async def test_a_trusted_network_feeds_only_when_the_domain_allows_it(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    """A web site confirms the form that a visitor filled in, with a spammer's address."""
    (etc_dir / "trusted-networks.txt").write_text("1.2.3.4\n", encoding="utf-8")
    for allowed in (False, True):
        if allowed:
            write_layer(etc_dir, "domain.d", "example.org", "whitelist.auto_trusted = true\n")
        proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER, domains=local, lists=Lists())
        reply, record = await send(proxy, USER, mail(USER), [PARTNER])
        assert (reply, record.result) == (QUEUED, "accepted")
        assert learned(proxy.deps.services.lists) == (FED if allowed else set())


async def test_a_stranger_cannot_feed(proxy_with: StartProxy, etc_dir: Path) -> None:
    """He may claim a local sender, even a domain that trusts its network."""
    write_layer(etc_dir, "domain.d", "example.org", "whitelist.auto_trusted = true\n")
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER, domains=local, lists=Lists())
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.sender.example")).code == 250
        assert await write(c, [EVA]) == QUEUED
    assert learned(proxy.deps.services.lists) == set()


# --- what the client sees ---------------------------------------------------------------------


class HangsUp(AuthBackend):
    """Takes the message, and the client is gone before the reply."""

    dialog: SmtpDialog

    async def data(self, chunks: Iterable[bytes], timeout_354_s: float, timeout_final_s: float
                   ) -> Reply:
        reply = await super().data(chunks, timeout_354_s, timeout_final_s)
        self.dialog.writer.transport.abort()
        await asyncio.sleep(0.05)
        return reply


async def test_a_message_that_was_delivered_feeds_also_when_the_client_is_gone(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    backend = HangsUp()
    proxy = await submission(proxy_with, cert_store, backend)
    async with proxy.dialog() as c:
        backend.dialog = c
        await log_in(c)
        with pytest.raises(BackendProtocolError):  # no reply reaches him
            await write(c)
    await proxy.wait_sessions()
    assert [record.result for record in proxy.maillog] == ["accepted"]
    assert learned(proxy.deps.services.lists) == FED


async def test_an_error_changes_nothing_for_the_client(
        proxy_with: StartProxy, cert_store: CertificateStore, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, "asspng")
    proxy = await submission(proxy_with, cert_store)

    def fail(*args: object) -> None:
        raise ValueError(PARTNER)
    monkeypatch.setattr(proxy.deps.services.lists, "note_sent", fail)
    async with proxy.dialog() as c:
        await log_in(c)
        assert await write(c) == QUEUED
        assert await write(c) == QUEUED  # the session goes on
        assert (await c.send("QUIT")).code == 221
    await proxy.wait_sessions()
    assert [record.result for record in proxy.maillog] == ["accepted", "accepted"]
    assert proxy.health.events.count("check_error") == 2
    assert "auto-whitelist failed: ValueError" in caplog.text
    assert PARTNER not in caplog.text
    assert len(cast(FakeBackend, proxy.fake).messages) == 2
