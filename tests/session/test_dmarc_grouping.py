# SPDX-License-Identifier: GPL-3.0-or-later
"""DMARC in a session: the action is recipient-level, so it splits transactions; a
quarantine policy puts X-ASSP-NG-Warning into the delivered message."""
from __future__ import annotations

from pathlib import Path
from typing import cast

from asspng.domains.index import DomainEntry, DomainIndex
from asspng.smtp.replies import R_POLICY_SPLIT, Reply
from tests.session.conftest import PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.support.fake_dns import FakeDns
from tests.support.smtp_client import SmtpDialog

OK = Reply.of(250, "2.0.0 Ok")
QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
MESSAGE = (b"From: alice@remote.example\r\nTo: bob@example.com\r\nSubject: Hello\r\n\r\n"
           b"Hello Bob.\r\n")


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False)])


def user_layer(etc_dir: Path, mailbox: str, text: str) -> None:
    (etc_dir / "user.d").mkdir(exist_ok=True)
    (etc_dir / "user.d" / f"{mailbox}.toml").write_text(text, encoding="utf-8")


async def start(proxy_with: StartProxy, fake: FakeBackend, etc_dir: Path,
                record: str | None = None) -> Proxy:
    # the harness switches DMARC off in the default layer; the domain layer turns it on. DMARC
    # fails only on evidence, so SPF and DKIM are on (no SPF record and no signature).
    (etc_dir / "domain.d").mkdir(exist_ok=True)
    (etc_dir / "domain.d" / "example.com.toml").write_text(
        'checks.dmarc.mode = "score"\n', encoding="utf-8")
    proxy: Proxy = await proxy_with(
        fake, peer=PUBLIC_PEER, domains=local,
        default_layer={"checks.spf.mode": "score", "checks.dkim.mode": "score"})
    if record is not None:
        cast(FakeDns, proxy.deps.services.dns).set("_dmarc.remote.example", "TXT", [record])
    return proxy


async def test_recipients_with_different_dmarc_action_are_split(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    user_layer(etc_dir, "bob@example.com", 'dmarc.action = "policy"\n')
    fake = FakeBackend()
    proxy = await start(proxy_with, fake, etc_dir)
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO client.example")).code == 250
        assert await c.send("MAIL FROM:<alice@remote.example>") == OK
        assert await c.send("RCPT TO:<ann@example.com>") == OK
        assert await c.send("RCPT TO:<bob@example.com>") == R_POLICY_SPLIT


async def _deliver(c: SmtpDialog) -> Reply:
    await c.expect_banner()
    assert (await c.send("EHLO client.example")).code == 250
    assert await c.send("MAIL FROM:<alice@remote.example>") == OK
    assert await c.send("RCPT TO:<bob@example.com>") == OK
    assert (await c.send("DATA")).code == 354
    await c.send_raw(MESSAGE + b".\r\n")
    return await c.reply()


async def test_quarantine_policy_marks_the_delivered_message(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    user_layer(etc_dir, "bob@example.com", 'dmarc.action = "policy"\n')
    fake = FakeBackend()
    proxy = await start(proxy_with, fake, etc_dir, "v=DMARC1; p=quarantine")
    async with proxy.dialog() as c:
        assert await _deliver(c) == QUEUED
    await proxy.wait_sessions()
    assert b"X-ASSP-NG-Warning: DMARC quarantine policy of remote.example\r\n" in fake.messages[0]


async def test_reject_policy_is_a_550_at_the_end_of_data(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    user_layer(etc_dir, "bob@example.com", 'dmarc.action = "policy"\n')
    fake = FakeBackend()
    proxy = await start(proxy_with, fake, etc_dir, "v=DMARC1; p=reject")
    async with proxy.dialog() as c:
        assert await _deliver(c) == Reply.of(
            550, "5.7.1 DMARC policy of remote.example rejects this message")
    assert fake.messages == []


async def test_reject_policy_without_dkim_evidence_delivers(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    """Review C1: DKIM not evaluated (here off for the mailbox; likewise a busy pool or a
    timeout) makes DMARC a temperror, never a 550."""
    user_layer(etc_dir, "bob@example.com",
               'dmarc.action = "policy"\nchecks.dkim.mode = "off"\n')
    fake = FakeBackend()
    proxy = await start(proxy_with, fake, etc_dir, "v=DMARC1; p=reject")
    async with proxy.dialog() as c:
        assert await _deliver(c) == QUEUED
    await proxy.wait_sessions()
    assert len(fake.messages) == 1
    assert proxy.maillog[-1].extra["dmarc"] == "temperror(reject)"


async def test_score_action_does_not_reject(proxy_with: StartProxy, etc_dir: Path) -> None:
    fake = FakeBackend()
    proxy = await start(proxy_with, fake, etc_dir, "v=DMARC1; p=reject")
    async with proxy.dialog() as c:
        assert await _deliver(c) == QUEUED
