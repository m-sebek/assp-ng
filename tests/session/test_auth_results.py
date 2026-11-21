# SPDX-License-Identifier: GPL-3.0-or-later
"""The Authentication-Results field (spec 5.5) and the maillog fields (spec 5.6).

spf, dkim and dmarc are off in the harness (ruling R13), so a small test-only check stores
the results in ``txn.auth`` / ``txn.log`` the way the real checks do.
"""
from __future__ import annotations

from pathlib import Path

from asspng.auth.results import AuthResults, DkimSignature, DmarcResult, SpfResult
from asspng.checks.base import CheckContext, CheckResult, Phase
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.log.maillog import format_maillog
from asspng.smtp.replies import Reply
from tests.session.conftest import FakeBackend, Proxy, StartProxy
from tests.support.smtp_client import SmtpDialog

QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
OK = Reply.of(250, "2.0.0 Ok")
OWN = b"Authentication-Results: proxy.test; spf=pass smtp.mailfrom=alice@remote.example;"
MESSAGE = b"From: alice@remote.example\r\nSubject: hi\r\n\r\nbody\r\n"
FORGED = b"Authentication-Results: proxy.test; dkim=pass header.d=bank.example\r\n"


class Results:
    """A HEADER-phase check that records what the real SPF, DKIM and DMARC checks would."""

    name = "session_limits"
    phases = frozenset({Phase.HEADER})
    exempt: frozenset[str] = frozenset()

    def __init__(self, authenticated: bool = False) -> None:
        self.authenticated = authenticated

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        assert ctx.txn is not None
        ctx.txn.auth = AuthResults(
            SpfResult("pass", "remote.example", "mailfrom"),
            [DkimSignature("example.com", "sel", "pass")],
            DmarcResult("pass", "example.com", "reject"))
        ctx.txn.log.update(spf="pass", dkim="pass(example.com)", dmarc="pass(reject)",
                           dnsbl="zen.spamhaus.org,bl.spamcop.net", grey="passed")
        if self.authenticated:
            ctx.session.auth_user = "alice"
        return CheckResult(False)


def domains() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False)])


async def send(c: SmtpDialog, message: bytes) -> None:
    await c.expect_banner()
    assert (await c.send("EHLO client.example")).code == 250
    assert await c.send("MAIL FROM:<alice@remote.example>") == OK
    assert await c.send("RCPT TO:<bob@example.com>") == OK
    assert (await c.send("DATA")).code == 354
    await c.send_raw(message + b".\r\n")
    assert await c.reply() == QUEUED


async def deliver(proxy: Proxy, message: bytes) -> None:
    async with proxy.dialog() as c:
        await send(c, message)
    await proxy.wait_sessions()


async def test_accepted_mail_gets_the_field_after_the_own_fields(
        proxy_with: StartProxy) -> None:
    fake = FakeBackend()
    proxy = await proxy_with(fake, domains=domains, checks=[Results()])
    await deliver(proxy, MESSAGE)
    lines = fake.messages[0].split(b"\r\n")
    assert lines[0].startswith(b"X-ASSP-NG-ID: ")
    assert lines[1].startswith(OWN)
    assert b"dkim=pass header.d=example.com header.s=sel" in lines[1]
    assert b"dmarc=pass (p=reject) header.from=example.com" in lines[1]
    assert lines[2] == b"From: alice@remote.example"


async def test_a_forged_field_with_our_id_is_removed_and_a_foreign_one_kept(
        proxy_with: StartProxy) -> None:
    fake = FakeBackend()
    proxy = await proxy_with(fake, domains=domains, checks=[Results()])
    foreign = b"Authentication-Results: mx.other.example; spf=pass\r\n"
    await deliver(proxy, FORGED + foreign + MESSAGE)
    [wire] = fake.messages
    assert b"bank.example" not in wire
    assert foreign in wire
    assert wire.count(b"Authentication-Results: proxy.test;") == 1  # only ours


async def test_a_forged_field_with_undecodable_bytes_is_removed(
        proxy_with: StartProxy) -> None:
    fake = FakeBackend()
    proxy = await proxy_with(fake, domains=domains, checks=[Results()])
    forged = b"Authentication-Results: PROXY.test.; dkim=pass (\xff\xfe caf\xe9)\r\n"
    await deliver(proxy, forged + MESSAGE)
    [wire] = fake.messages
    assert b"\xff\xfe" not in wire
    assert wire.count(b"Authentication-Results:") == 1


async def test_a_trusted_session_gets_no_field_but_loses_the_forged_one(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    (etc_dir / "trusted-networks.txt").write_text("1.2.3.4\n", encoding="utf-8")
    fake = FakeBackend()
    proxy = await proxy_with(fake, peer=("1.2.3.4", 40000), domains=domains,
                             checks=[Results()])
    await deliver(proxy, FORGED + MESSAGE)
    assert b"Authentication-Results" not in fake.messages[0]


async def test_an_authenticated_session_gets_no_field_but_loses_the_forged_one(
        proxy_with: StartProxy) -> None:
    fake = FakeBackend()
    proxy = await proxy_with(fake, domains=domains, checks=[Results(authenticated=True)])
    await deliver(proxy, FORGED + MESSAGE)
    assert b"Authentication-Results" not in fake.messages[0]


async def test_a_relay_session_gets_the_field(proxy_with: StartProxy, etc_dir: Path) -> None:
    (etc_dir / "relay-networks.txt").write_text("1.2.3.0/24\n", encoding="utf-8")
    fake = FakeBackend()
    proxy = await proxy_with(fake, peer=("1.2.3.4", 40000), domains=domains,
                             checks=[Results()])
    await deliver(proxy, MESSAGE)
    assert proxy.sessions[0]._info.relay
    assert OWN in fake.messages[0]


async def test_no_results_means_no_field(proxy_with: StartProxy) -> None:
    fake = FakeBackend()
    proxy = await proxy_with(fake, domains=domains)
    await deliver(proxy, MESSAGE)
    assert b"Authentication-Results" not in fake.messages[0]


async def test_the_maillog_line_carries_the_check_summaries(proxy_with: StartProxy) -> None:
    fake = FakeBackend()
    proxy = await proxy_with(fake, domains=domains, checks=[Results()])
    await deliver(proxy, MESSAGE)
    [record] = proxy.maillog
    line = format_maillog(record)
    assert ("spf=pass dkim=pass(example.com) dmarc=pass(reject) "
            "dnsbl=zen.spamhaus.org,bl.spamcop.net grey=passed") in line
    assert line.index("score=") < line.index("spf=") < line.index("result=")
