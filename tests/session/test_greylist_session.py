# SPDX-License-Identifier: GPL-3.0-or-later
"""Greylisting in a session: the reply is per recipient (no 452 split), and a message rejected
as spam expires the passed key. What the lists change before DATA (lists design, spec 5.4):
greylisting, the blocks at connect and the IP score."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from asspng.checks.base import CheckContext, CheckResult, Phase
from asspng.checks.droplist import R_DROPLIST, DropList
from asspng.checks.greylist import greylist_key
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.lists.live import Lists
from asspng.net.ipnet import parse_ip
from asspng.smtp.replies import R_TOO_MANY_ERRORS, R_TRY_LATER, Reply
from tests.session.conftest import PUBLIC_NET, PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.session.test_relay_session import ORIGIN_NET, RELAYED
from tests.support.fake_dns import FakeDns
from tests.support.smtp_client import SmtpDialog
from tests.unit.checks.test_blacklist import entry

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


# --- the lists before DATA --------------------------------------------------------------------

WHITE = "whitelist alice@remote.example user:bob@example.com"
SPF_ON: dict[str, object] = {"checks.spf.mode": "score"}


def lists_of(*entries: str) -> Lists:
    lists = Lists()
    for text in entries:
        lists.index.put(entry(text))
    return lists


def spf_records(policy: str) -> FakeDns:
    return FakeDns({("remote.example", "TXT"): [f"v=spf1 {policy}"]})


async def test_a_listed_sender_skips_greylisting_for_its_recipient(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    proxy = await start(proxy_with, etc_dir, FakeBackend(), lists=lists_of(WHITE),
                        domain="checks.greylist.timeout_ms = 6000\n",  # a busy test host
                        dns=spf_records("ip4:1.2.3.4 -all"), default_layer=SPF_ON)
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<carol@example.com>") == LATER
        assert await c.send("RCPT TO:<bob@example.com>") == OK
        assert (await c.send("QUIT")).code == 221
    await proxy.wait_sessions()
    assert [r.extra.get("grey") for r in proxy.maillog] == ["listed"]
    assert len(await proxy.deps.state.keys("grey:*")) == 1  # carol's
    assert proxy.check_errors == [] and proxy.check_timeouts == []


@pytest.mark.parametrize("policy,layer", [
    ("-all", SPF_ON),  # a forged sender
    ("ip4:1.2.3.4 -all", {}),  # SPF is off: nothing proves the sender, and nothing asks
])
async def test_a_listed_sender_without_an_spf_pass_is_greylisted(
        proxy_with: StartProxy, etc_dir: Path, policy: str, layer: dict[str, object]) -> None:
    dns = spf_records(policy)
    proxy = await start(proxy_with, etc_dir, FakeBackend(), lists=lists_of(WHITE), dns=dns,
                        default_layer=layer)
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == LATER
    assert (("remote.example", "TXT") in dns.calls) is bool(layer)
    assert proxy.check_errors == [] and proxy.check_timeouts == []


async def test_each_message_of_a_session_needs_its_own_spf_pass(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    dns = spf_records("ip4:1.2.3.4 -all")
    dns.set("forged.example", "TXT", ["v=spf1 -all"])
    proxy = await start(proxy_with, etc_dir, FakeBackend(), dns=dns, default_layer=SPF_ON,
                        domain="checks.greylist.timeout_ms = 6000\n",  # a busy test host
                        lists=lists_of(WHITE, "whitelist eve@forged.example server"))
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO client.example")).code == 250
        for sender, reply in (("eve@forged.example", LATER), ("alice@remote.example", OK),
                              ("eve@forged.example", LATER)):
            assert await c.send(f"MAIL FROM:<{sender}>") == OK
            assert await c.send("RCPT TO:<bob@example.com>") == reply
            assert (await c.send("RSET")).code == 250
    assert proxy.check_errors == [] and proxy.check_timeouts == []


def drop_the_client(proxy: Proxy, tmp_path: Path) -> None:
    path = tmp_path / "drop.json"
    path.write_text('{"updated": "2026-12-01T00:00:00+00:00", "networks": ["1.2.3.0/24"]}')
    proxy.deps.services.droplist = DropList.load(path)


@pytest.mark.parametrize("text,vouched", [
    ("whitelistip 1.2.3.0/24 server", True),
    ("noprocessingip 1.2.3.4/32 server", True),
    ("whitelistip 1.2.3.0/24 domain:example.com", False),  # nobody's recipient is known yet
    ("nodelayip 1.2.3.0/24 server", False),
])
async def test_a_vouched_client_is_not_blocked_at_connect(
        proxy_with: StartProxy, etc_dir: Path, tmp_path: Path, text: str, vouched: bool
        ) -> None:
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER, lists=lists_of(text))
    drop_the_client(proxy, tmp_path)
    async with proxy.dialog() as c:
        assert (await c.reply()) == (proxy_banner(proxy) if vouched else R_DROPLIST)
    proxy.deps.services.droplist = DropList.empty()
    await proxy.box.block(PUBLIC_NET, 3600, "manual")
    async with proxy.dialog() as c:
        assert (await c.reply()) == (proxy_banner(proxy) if vouched else R_TRY_LATER)


def proxy_banner(proxy: Proxy) -> Reply:
    return Reply.of(220, f"{proxy.deps.config.get('hostname')} ESMTP")


async def test_a_vouched_client_keeps_the_connection_limits(
        proxy_with: StartProxy) -> None:
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER,
                             lists=lists_of("whitelistip 1.2.3.4/32 server"),
                             config={"limits.net.concurrent": 1})
    async with proxy.dialog() as first:
        await first.expect_banner()
        async with proxy.dialog() as second:
            assert (await second.reply()) == Reply.of(421, "4.7.0 Too many connections")


class ScoringCheck(HeaderCheck):
    """A check of messages whose hit adds an IP score at every trust level."""

    def __init__(self) -> None:
        super().__init__(CheckResult(True, msg_score=1, ip_score=7, reason="test"), "spamtrap")


@pytest.mark.parametrize("text,vouched", [
    ("whitelistip 1.2.3.4/32 server", True),
    ("whitelistip 1.2.3.4/32 domain:example.com", False),
])
async def test_vouched_client_never_scores(
        proxy_with: StartProxy, text: str, vouched: bool) -> None:
    proxy = await proxy_with(
        FakeBackend(), peer=PUBLIC_PEER, domains=local, lists=lists_of(text),
        checks=[ScoringCheck()], default_layer={"checks.spamtrap.mode": "score"},
        config={"abuse.protocol_error_ip_score": 10, "limits.session.protocol_errors": 1})
    async with proxy.dialog() as c:
        assert (await send_message(c)).code == 250
    await proxy.wait_sessions()
    assert (await proxy.box.status(PUBLIC_NET)).score == (0 if vouched else 7)
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert await c.send("NONSENSE") == R_TOO_MANY_ERRORS  # Session._penalize
    await proxy.wait_sessions()
    assert (await proxy.box.status(PUBLIC_NET)).score == (0 if vouched else 17)


async def test_a_client_is_vouched_for_from_the_start_of_its_session(
        proxy_with: StartProxy) -> None:
    lists = lists_of()
    proxy = await proxy_with(
        FakeBackend(), peer=PUBLIC_PEER, lists=lists,
        config={"abuse.protocol_error_ip_score": 10, "limits.session.protocol_errors": 1})
    white = entry("whitelistip 1.2.3.4/32 server")
    for score in (10, 10):  # added during the first session, removed during the second
        async with proxy.dialog() as c:
            await c.expect_banner()
            if lists.index.get(white.key) is None:
                lists.index.put(white)
            else:
                lists.index.drop(white.key)
            assert await c.send("NONSENSE") == R_TOO_MANY_ERRORS
        await proxy.wait_sessions()
        assert (await proxy.box.status(PUBLIC_NET)).score == score


@pytest.mark.parametrize("text,score", [
    ("whitelistip 8.8.4.0/24 server", 0),
    ("whitelistip 8.8.4.0/24 domain:example.com", 7),
    ("whitelistip 1.2.3.0/24 server", 7),  # the relay itself says nothing about the origin
])
async def test_a_vouched_origin_behind_a_relay_never_scores(
        proxy_with: StartProxy, etc_dir: Path, text: str, score: int) -> None:
    (etc_dir / "relay-networks.txt").write_text("1.2.3.0/24\n", encoding="utf-8")
    proxy = await proxy_with(
        FakeBackend(), peer=PUBLIC_PEER, domains=local, lists=lists_of(text),
        checks=[ScoringCheck()], default_layer={"checks.spamtrap.mode": "score"})
    async with proxy.dialog() as c:
        await mail(c)
        assert await c.send("RCPT TO:<bob@example.com>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(RELAYED + b".\r\n")
        assert (await c.reply()).code == 250
    await proxy.wait_sessions()
    assert (await proxy.box.status(ORIGIN_NET)).score == score
    assert (await proxy.box.status(PUBLIC_NET)).score == 0
