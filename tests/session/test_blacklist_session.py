# SPDX-License-Identifier: GPL-3.0-or-later
"""Blacklists in whole SMTP dialogues (lists design, spec 6). Every hit would add 50 points of
IP score if it could: the penalty box stays empty all the same."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import cast

from asspng.checks.blacklist import R_BLACKLISTED, R_BLACKLISTED_IP
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.log.maillog import MaillogRecord, format_maillog
from asspng.smtp.replies import Reply
from asspng.tls.store import CertificateStore
from tests.session.conftest import (
    PUBLIC_NET,
    PUBLIC_PEER,
    FakeBackend,
    Proxy,
    StartProxy,
    tap_spy,
)
from tests.session.test_relay_session import ORIGIN_NET, RELAYED
from tests.session.test_session_envelope import OK_235, SUBMISSIONS, USER, AuthBackend, plain

OK = Reply.of(250, "2.0.0 Ok")
QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
LATER = Reply.of(451, "4.7.1 Please try again later")
JANO, EVA, BOB = "jano@example.com", "eva@example.com", "bob@other.example"
SPAM = "x@spam.example"
IP_SCORES: dict[str, object] = {"checks.blacklist.ip_score": 50,
                                "checks.blacklistip.ip_score": 50}


def entry(text: str) -> ListEntry:
    name, pattern, scope = text.split()
    return ListEntry(ListName(name), pattern, scope)


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False), DomainEntry("other.example", False)])


async def start(proxy_with: StartProxy, *entries: str, backend: FakeBackend | None = None,
                layer: dict[str, object] | None = None, **kwargs: object) -> Proxy:
    lists = Lists()
    for text in entries:
        lists.index.put(entry(text))
    return await proxy_with(backend or FakeBackend(), **{"peer": PUBLIC_PEER, **kwargs},
                            domains=local, lists=lists,
                            default_layer={**IP_SCORES, **(layer or {})})


def message(author: str) -> bytes:
    return f"From: {author}\r\nTo: {JANO}\r\nSubject: offer\r\n\r\nHello\r\n".encode()


async def send(proxy: Proxy, sender: str, data: bytes, rcpts: Sequence[str]
               ) -> tuple[Reply, MaillogRecord]:
    """One message whose recipients are all accepted: the reply to its data and its record."""
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.sender.example")).code == 250
        assert await c.send(f"MAIL FROM:<{sender}>") == OK
        for rcpt in rcpts:
            assert await c.send(f"RCPT TO:<{rcpt}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(data + b".\r\n")
        reply = await c.reply(timeout=10.0)
    await proxy.wait_sessions()
    return reply, proxy.maillog[-1]


async def nothing_scored(proxy: Proxy, *nets: str) -> None:
    for net in nets or (PUBLIC_NET,):
        status = await proxy.box.status(net)
        assert (status.score, status.blocked_until) == (0, None), net
    assert proxy.check_errors == []


def delivered(proxy: Proxy) -> list[bytes]:
    return cast(FakeBackend, proxy.fake).messages


# --- the envelope ------------------------------------------------------------------------------


async def test_only_the_listed_recipient_is_refused(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, f"blacklist @spam.example user:{JANO}")
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.spam.example")).code == 250
        assert await c.send(f"MAIL FROM:<{SPAM}>") == OK
        assert await c.send(f"RCPT TO:<{JANO}>") == R_BLACKLISTED
        assert await c.send(f"RCPT TO:<{EVA}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message(SPAM) + b".\r\n")  # eva has no entry for the author either
        assert await c.reply() == QUEUED
    await proxy.wait_sessions()
    fake = cast(FakeBackend, proxy.fake)
    assert [line for line in fake.received if line.startswith(b"RCPT")] == [
        f"RCPT TO:<{EVA}>".encode()]
    [record] = proxy.maillog
    assert (record.rcpts, record.result) == ([EVA], "accepted")
    assert " refused=blacklist result=accepted " in format_maillog(record)
    [wire] = delivered(proxy)
    assert b"blacklist" not in wire
    await nothing_scored(proxy)


async def test_a_listed_sender_is_refused_before_greylisting(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, "blacklist @spam.example server",
                        layer={"checks.greylist.mode": "block"})
    for sender, reply in ((SPAM, R_BLACKLISTED), ("y@good.example", LATER)):
        async with proxy.dialog() as c:
            await c.expect_banner()
            assert (await c.send("EHLO mail.sender.example")).code == 250
            assert await c.send(f"MAIL FROM:<{sender}>") == OK
            assert await c.send(f"RCPT TO:<{JANO}>") == reply
        await proxy.wait_sessions()
    listed, greylisted = proxy.maillog  # the session records: no message was sent
    assert "grey" not in listed.extra and listed.extra["refused"] == "blacklist"
    assert " from=- rcpt=- size=- score=- refused=blacklist result=" in format_maillog(listed)
    assert "refused" not in greylisted.extra
    assert greylisted.extra["grey"] == "new"  # greylisting is on
    assert len(await proxy.deps.state.keys("grey:*")) == 1  # only the second sender's
    await nothing_scored(proxy)


async def test_each_check_that_refuses_a_recipient_is_named_once(
        proxy_with: StartProxy) -> None:
    trap = "trap@example.com"
    proxy = await start(proxy_with, f"blacklist @spam.example user:{JANO}",
                        f"blacklist @spam.example user:{EVA}",
                        config={"spamtrap.addresses": [trap]},
                        layer={"checks.spamtrap.mode": "block"})
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.spam.example")).code == 250
        assert await c.send(f"MAIL FROM:<{SPAM}>") == OK
        for rcpt in (JANO, trap, EVA):
            assert (await c.send(f"RCPT TO:<{rcpt}>")).code in (550, 554)
        assert (await c.send("QUIT")).code == 221
    await proxy.wait_sessions()
    [record] = proxy.maillog
    assert record.extra["refused"] == "blacklist,spamtrap"


async def test_a_refusal_that_is_only_noted_or_scored_is_not_named(
        proxy_with: StartProxy) -> None:
    for layer in ({"testmode": True}, {"checks.blacklist.mode": "score"}):
        proxy = await start(proxy_with, "blacklist @spam.example server", layer=layer)
        async with proxy.dialog() as c:
            await c.expect_banner()
            assert (await c.send("EHLO mail.spam.example")).code == 250
            assert await c.send(f"MAIL FROM:<{SPAM}>") == OK
            assert await c.send(f"RCPT TO:<{JANO}>") == OK
        await proxy.wait_sessions()
        assert "refused" not in proxy.maillog[-1].extra


async def test_a_message_refused_after_data_names_no_refused_recipient(
        proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, "blacklist @spam.example server")
    _, record = await send(proxy, "bounce@esp.example", message(SPAM), [JANO])
    assert record.result == "rejected" and "refused" not in record.extra


# --- the author ------------------------------------------------------------------------------


async def test_an_author_listed_by_every_recipient_is_refused_after_data(
        proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, f"blacklist @spam.example user:{JANO}",
                        f"blacklist {SPAM} user:{EVA}")
    reply, record = await send(proxy, "bounce@esp.example", message(SPAM), [JANO, EVA])
    assert (reply, record.result) == (R_BLACKLISTED, "rejected")
    assert delivered(proxy) == []
    await nothing_scored(proxy)


async def test_an_author_listed_by_one_of_two_recipients_only_scores(
        proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, f"blacklist @spam.example user:{JANO}")
    reply, record = await send(proxy, "bounce@esp.example", message(SPAM), [JANO, EVA])
    assert (reply, record.result) == (QUEUED, "accepted")
    [wire] = delivered(proxy)
    [score] = [line for line in wire.split(b"\r\n") if line.startswith(b"X-ASSP-NG-Score:")]
    assert b"blacklist=20" in score
    assert record.score is not None and record.score >= 20
    await nothing_scored(proxy)


# --- the client network -----------------------------------------------------------------------


async def test_a_listed_client_is_refused_at_connect(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, "blacklistip 1.2.3.0/24 server")
    async with proxy.dialog() as c:
        assert await c.reply() == R_BLACKLISTED_IP
    await proxy.wait_sessions()
    [record] = proxy.maillog
    assert record.result == "rejected"
    assert cast(FakeBackend, proxy.fake).events == []  # the MTA never heard of it
    await nothing_scored(proxy)


async def test_a_domain_in_block_mode_refuses_a_client_the_server_only_monitors(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    """Ruling P35: the connect only monitors (the default policy), RCPT refuses for the domain
    whose own policy blocks. With the default policy in block mode the connect is refused."""
    (etc_dir / "domain.d").mkdir()
    (etc_dir / "domain.d" / "example.com.toml").write_text(
        'checks.blacklistip.mode = "block"\n', encoding="utf-8")
    proxy = await start(proxy_with, "blacklistip 1.2.3.0/24 server",
                        layer={"checks.blacklistip.mode": "monitor"})
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.sender.example")).code == 250
        assert await c.send("MAIL FROM:<y@good.example>") == OK
        assert await c.send(f"RCPT TO:<{JANO}>") == R_BLACKLISTED_IP
        assert await c.send(f"RCPT TO:<{BOB}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message("y@good.example") + b".\r\n")
        assert await c.reply() == QUEUED
    await proxy.wait_sessions()
    [record] = proxy.maillog
    assert (record.rcpts, record.result) == ([BOB], "accepted")
    await nothing_scored(proxy)

    proxy = await start(proxy_with, "blacklistip 1.2.3.0/24 server")
    async with proxy.dialog() as c:
        assert await c.reply() == R_BLACKLISTED_IP
    await proxy.wait_sessions()


async def test_a_domain_exception_admits_the_client_for_its_recipients(
        proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, "blacklistip 1.2.3.0/24 server",
                        "whitelistip 1.2.3.4/32 domain:example.com")
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.sender.example")).code == 250
        assert await c.send("MAIL FROM:<y@good.example>") == OK
        assert await c.send(f"RCPT TO:<{JANO}>") == OK
        assert await c.send(f"RCPT TO:<{BOB}>") == R_BLACKLISTED_IP
        assert await c.send(f"RCPT TO:<{EVA}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message("y@good.example") + b".\r\n")
        assert await c.reply() == QUEUED
    await proxy.wait_sessions()
    [record] = proxy.maillog
    assert (record.rcpts, record.result) == ([JANO, EVA], "accepted")
    await nothing_scored(proxy)


async def test_a_listed_client_logs_in_on_the_submission_listener(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    fake = AuthBackend()
    proxy = await start(proxy_with, "blacklistip 1.2.3.0/24 server", backend=fake,
                        tls=cert_store, implicit_tls=True, listener=SUBMISSIONS)
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO client.example")).code == 250
        assert await c.send(f"AUTH PLAIN {plain()}") == OK_235
        assert await c.send(f"MAIL FROM:<{USER}>") == OK
        assert await c.send(f"RCPT TO:<{BOB}>") == OK
        assert await c.send("RCPT TO:<carol@remote.example>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message(USER) + b".\r\n")
        assert await c.reply() == QUEUED
    await proxy.wait_sessions()
    assert len(fake.messages) == 1
    await nothing_scored(proxy)


async def test_a_listed_network_behind_a_relay_is_refused_after_data(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    (etc_dir / "relay-networks.txt").write_text("1.2.3.0/24\n", encoding="utf-8")
    # The relay's own network is listed too: only the origin counts in a relay session.
    proxy = await start(proxy_with, "blacklistip 8.8.4.0/24 server",
                        "blacklistip 1.2.3.0/24 server")
    taps = tap_spy(proxy)
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO backup.example.com")).code == 250
        assert await c.send("MAIL FROM:<alice@remote.example>") == OK
        assert await c.send(f"RCPT TO:<{JANO}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(RELAYED + b".\r\n")
        assert await c.reply() == R_BLACKLISTED_IP
    await proxy.wait_sessions()
    assert "SES origin ip=8.8.4.4" in taps  # a relay session: its origin was read
    assert delivered(proxy) == [] and proxy.maillog[-1].result == "rejected"
    await nothing_scored(proxy, PUBLIC_NET, ORIGIN_NET)
