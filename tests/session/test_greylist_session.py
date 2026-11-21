# SPDX-License-Identifier: GPL-3.0-or-later
"""Greylisting in a session: the reply is per recipient (no 452 split), and a message rejected
as spam expires the passed key."""
from __future__ import annotations

import time
from pathlib import Path

from asspng.checks.base import CheckContext, CheckResult, Phase
from asspng.checks.greylist import greylist_key
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.net.ipnet import parse_ip
from asspng.smtp.replies import Reply
from tests.session.conftest import PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.support.smtp_client import SmtpDialog

OK = Reply.of(250, "2.0.0 Ok")
LATER = Reply.of(451, "4.7.1 Please try again later")
REJECT = Reply.of(550, "5.7.1 Rejected by the test check")
MESSAGE = (b"From: alice@remote.example\r\nTo: bob@example.com\r\nSubject: Hello\r\n\r\n"
           b"Hello Bob.\r\n")


class HeaderCheck:
    """A HEADER-phase check that always hits with ``result``; it borrows the settings of an
    existing check: session_limits (mode block) or regex_header (mode score)."""

    phases = frozenset({Phase.HEADER})
    exempt: frozenset[str] = frozenset()

    def __init__(self, result: CheckResult, name: str = "session_limits") -> None:
        self.result = result
        self.name = name

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        return self.result


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False)])


def layer(etc_dir: Path, kind: str, name: str, text: str) -> None:
    (etc_dir / kind).mkdir(exist_ok=True)
    (etc_dir / kind / f"{name}.toml").write_text(text, encoding="utf-8")


async def start(proxy_with: StartProxy, etc_dir: Path, fake: FakeBackend,
                domain: str = "", **kwargs: object) -> Proxy:
    # the harness switches greylisting off in the default layer; the domain layer turns it on
    layer(etc_dir, "domain.d", "example.com", 'checks.greylist.mode = "block"\n' + domain)
    return await proxy_with(fake, peer=PUBLIC_PEER, domains=local, **kwargs)


async def mail(c: SmtpDialog) -> None:
    await c.expect_banner()
    assert (await c.send("EHLO client.example")).code == 250
    assert await c.send("MAIL FROM:<alice@remote.example>") == OK


async def test_mixed_recipients_off_then_on(proxy_with: StartProxy, etc_dir: Path) -> None:
    layer(etc_dir, "user.d", "ann@example.com", 'checks.greylist.mode = "off"\n')
    proxy = await start(proxy_with, etc_dir, FakeBackend())
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<ann@example.com>") == OK
        assert await c.send("RCPT TO:<bob@example.com>") == LATER


async def test_mixed_recipients_on_then_off(proxy_with: StartProxy, etc_dir: Path) -> None:
    layer(etc_dir, "user.d", "ann@example.com", 'checks.greylist.mode = "off"\n')
    proxy = await start(proxy_with, etc_dir, FakeBackend())
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == LATER
        assert await c.send("RCPT TO:<ann@example.com>") == OK
        assert await c.send("RCPT TO:<carol@example.com>") == LATER


async def test_retry_after_the_embargo_is_accepted(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(proxy_with, etc_dir, FakeBackend())
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == LATER
    # the harness runs on the real clock: move the stored first attempt into the past
    store = proxy.deps.state
    (key,) = await store.keys("grey:*")
    await store.update_hash(key, add={}, values={"first": repr(time.time() - 400)},
                            defaults={}, ttl_s=3600)
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == OK


async def test_a_greylisted_session_logs_the_grey_field(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    # No message reached DATA, so the session record carries the transaction's grey= field;
    # also after RSET ended the transaction.
    proxy = await start(proxy_with, etc_dir, FakeBackend())
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == LATER
        assert (await c.send("QUIT")).code == 221
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == LATER
        assert (await c.send("RSET")).code == 250
        assert (await c.send("QUIT")).code == 221
    async with proxy.dialog() as c:  # no transaction: no grey= field
        await c.expect_banner()
        assert (await c.send("QUIT")).code == 221
    await proxy.wait_sessions()
    assert [(r.txn, r.result, r.extra) for r in proxy.maillog] == [
        (None, "quit", {"grey": "new"}), (None, "quit", {"grey": "early"}),
        (None, "quit", {})]


async def pass_key(proxy: Proxy) -> str:
    """Make the triplet of bob's mail a passed key."""
    key = greylist_key(parse_ip(PUBLIC_PEER[0]), "alice@remote.example", "bob@example.com",
                       24, 64)
    await proxy.deps.state.update_hash(
        key, add={}, values={"first": repr(time.time() - 400), "passed": "1"}, defaults={},
        ttl_s=3600)
    return key


async def send_message(c: SmtpDialog) -> Reply:
    await mail(c)
    assert await c.send("RCPT TO:<bob@example.com>") == OK
    assert (await c.send("DATA")).code == 354
    await c.send_raw(MESSAGE + b".\r\n")
    return await c.reply()


async def test_message_rejected_for_spam_expires_the_key(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(proxy_with, etc_dir, FakeBackend(),
                        checks=[HeaderCheck(CheckResult(True, reply=REJECT, reason="test"))])
    key = await pass_key(proxy)
    async with proxy.dialog() as c:
        assert await send_message(c) == REJECT
    assert await proxy.deps.state.get_hash(key) == {}


async def test_score_limit_rejection_expires_the_key(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(
        proxy_with, etc_dir, FakeBackend(),
        domain="scoring.limit = 5\nscoring.warn = 3\n",
        checks=[HeaderCheck(CheckResult(True, msg_score=9, reason="test"), "regex_header")])
    key = await pass_key(proxy)
    async with proxy.dialog() as c:
        assert (await send_message(c)).code == 554
    assert await proxy.deps.state.get_hash(key) == {}


async def test_tempfail_keeps_the_key(proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(
        proxy_with, etc_dir, FakeBackend(),
        checks=[HeaderCheck(CheckResult(True, temporary=True, reason="test"))])
    key = await pass_key(proxy)
    async with proxy.dialog() as c:
        assert (await send_message(c)).code == 451
    assert (await proxy.deps.state.get_hash(key)).get("passed") == "1"


async def test_delivered_message_keeps_the_key(proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(proxy_with, etc_dir, FakeBackend())
    key = await pass_key(proxy)
    async with proxy.dialog() as c:
        assert (await send_message(c)).code == 250
    assert (await proxy.deps.state.get_hash(key)).get("passed") == "1"


async def test_test_mode_does_not_expire_the_key(proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(
        proxy_with, etc_dir, FakeBackend(), domain="testmode = true\n",
        checks=[HeaderCheck(CheckResult(True, reply=REJECT, reason="test"))])
    key = await pass_key(proxy)
    async with proxy.dialog() as c:
        assert (await send_message(c)).code == 250
    assert (await proxy.deps.state.get_hash(key)).get("passed") == "1"


async def test_mta_rejection_keeps_the_key(proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(proxy_with, etc_dir, FakeBackend(
        final_reply=Reply.of(554, "5.7.1 MTA says no")))
    key = await pass_key(proxy)
    async with proxy.dialog() as c:
        assert (await send_message(c)).code == 554
    assert (await proxy.deps.state.get_hash(key)).get("passed") == "1"
