# SPDX-License-Identifier: GPL-3.0-or-later
"""Relay networks in a session (spec 5.4): the originating address comes from the buffered
header before the HEADER lookups start, and the relay itself never collects IP score."""
from __future__ import annotations

from pathlib import Path
from typing import cast

from asspng.domains.index import DomainEntry, DomainIndex
from asspng.smtp.replies import R_TOO_MANY_ERRORS, Reply
from tests.session.conftest import FakeBackend, Proxy, StartProxy, tap_spy
from tests.support.fake_dns import FakeDns
from tests.support.smtp_client import SmtpDialog

RELAY_PEER = ("1.2.3.4", 40000)
RELAY_NET = "1.2.3.4/32"
ORIGIN_NET = "8.8.4.4/32"
LISTING = ("4.4.8.8.bl.spamcop.net", "A")
OK = Reply.of(250, "2.0.0 Ok")
QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
REJECTED = Reply.of(554, "5.7.1 Rejected by policy")
# The relay's own hop (inside the relay networks) on top, then the origin's field, then a
# field the sender forged to name a clean address (ruling R25: never read).
RELAYED = (b"Received: from backup-in.example.com (backup-in.example.com [1.2.3.9])\r\n"
           b"\tby backup.example.com (Postfix) with ESMTP id 5DeF;\r\n"
           b"\tThu, 19 Nov 2026 10:00:01 +0100\r\n"
           b"Received: from mail.sender.example (mail.sender.example [8.8.4.4])\r\n"
           b"\tby backup-in.example.com (Postfix) with ESMTPS id 4AbC;\r\n"
           b"\tThu, 19 Nov 2026 10:00:00 +0100\r\n"
           b"Received: from good ([9.9.9.9]) by [1.2.3.4]\r\n"
           b"From: alice@remote.example\r\nSubject: hello\r\n\r\nbody\r\n")


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False)])


async def start(proxy_with: StartProxy, etc_dir: Path, fake: FakeBackend,
                **kwargs: object) -> Proxy:
    (etc_dir / "relay-networks.txt").write_text("# backup MX\n1.2.3.0/24\n", encoding="utf-8")
    proxy = await proxy_with(fake, peer=RELAY_PEER, domains=local, **kwargs)
    dns = cast(FakeDns, proxy.deps.services.dns)
    dns.set(*LISTING, ["127.0.0.2"])  # the origin is listed
    dns.set("4.3.2.1.bl.spamcop.net", "A", ["127.0.0.2"])  # and so is the relay
    return proxy


async def send(c: SmtpDialog, message: bytes) -> Reply:
    await c.expect_banner()
    assert (await c.send("EHLO backup.example.com")).code == 250
    assert await c.send("MAIL FROM:<alice@remote.example>") == OK
    assert await c.send("RCPT TO:<bob@example.com>") == OK
    assert (await c.send("DATA")).code == 354
    await c.send_raw(message + b".\r\n")
    return await c.reply()


async def test_the_origin_is_known_before_the_header_lookups(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake)
    taps = tap_spy(proxy)
    async with proxy.dialog() as c:
        assert await send(c, RELAYED) == REJECTED  # the origin's listing was found
    await proxy.wait_sessions()
    [session] = proxy.sessions
    assert session._info.relay and not session._info.trusted
    dns = cast(FakeDns, proxy.deps.services.dns)
    assert LISTING in dns.calls
    assert not any(name.startswith(("4.3.2.1.", "9.3.2.1.", "9.9.9.9."))
                   for name, _ in dns.calls)  # not the relay's hops, not the forged field
    assert proxy.resolver.lookups[-1].exploded == "8.8.4.4"  # the origin's PTR
    assert "SES origin ip=8.8.4.4" in taps
    assert (await proxy.box.status(ORIGIN_NET)).blocked_until is not None  # 100 IP score
    relay = await proxy.box.status(RELAY_NET)
    assert (relay.score, relay.blocked_until) == (0, None)
    assert fake.messages == [] and proxy.check_errors == []
    [record] = proxy.maillog
    assert record.result == "rejected"


async def test_a_ptr_name_ending_in_by_cannot_steer_the_origin(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake)
    taps = tap_spy(proxy)
    message = (b"Received: from [9.9.9.9] (mail.by [8.8.4.4])\r\n"
               b"\tby backup.example.com (Postfix) with ESMTP id 4AbC;\r\n"
               b"\tThu, 19 Nov 2026 10:00:00 +0100\r\n"
               b"Subject: hello\r\n\r\nbody\r\n")
    async with proxy.dialog() as c:
        assert await send(c, message) == REJECTED  # the real address's listing was found
    await proxy.wait_sessions()
    assert "SES origin ip=8.8.4.4" in taps
    dns = cast(FakeDns, proxy.deps.services.dns)
    assert not any(name.startswith("9.9.9.9.") for name, _ in dns.calls)


async def test_without_an_origin_the_ip_checks_are_skipped(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake)
    taps = tap_spy(proxy)
    async with proxy.dialog() as c:
        assert await send(c, b"Subject: hello\r\n\r\nbody\r\n") == QUEUED
    await proxy.wait_sessions()
    assert "SES origin ip=-" in taps
    assert cast(FakeDns, proxy.deps.services.dns).calls == []
    assert len(fake.messages) == 1 and proxy.check_errors == []


async def test_without_an_origin_a_local_sender_is_a_spoof_unless_dkim_covers_it(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    """Review I3 (Task 25 M2) made the missing SPF evidence neutral for local_spoof here.
    Ruling R38b (review R37 I1): the sender can make the origin unreadable (a HELO with
    " by "), so without an origin SPF is no evidence (``none``) and a local sender that no
    DKIM signature covers is a forged local sender."""
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake, default_layer={
        "checks.spf.mode": "score", "checks.dkim.mode": "score",
        "checks.local_spoof.mode": "score"})
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO backup.example.com")).code == 250
        assert await c.send("MAIL FROM:<carol@example.com>") == OK
        assert await c.send("RCPT TO:<bob@example.com>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(b"From: carol@example.com\r\nSubject: hello\r\n\r\nbody\r\n.\r\n")
        assert await c.reply() == QUEUED
    await proxy.wait_sessions()
    [wire] = fake.messages
    assert b"local_spoof=20" in wire and proxy.check_errors == []
    [record] = proxy.maillog
    assert record.extra["spf"] == "none" and record.extra["dkim"] == "none"


async def test_trusted_wins_over_relay(proxy_with: StartProxy, etc_dir: Path) -> None:
    (etc_dir / "trusted-networks.txt").write_text("1.2.3.4\n", encoding="utf-8")
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake)
    async with proxy.dialog() as c:
        assert await send(c, RELAYED) == QUEUED  # trusted: no checks at all
    await proxy.wait_sessions()
    [session] = proxy.sessions
    assert session._info.trusted and not session._info.relay


async def test_a_blocked_relay_network_is_still_served(proxy_with: StartProxy,
                                                       etc_dir: Path) -> None:
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake)
    await proxy.box.block(RELAY_NET, 3600, "manual")
    async with proxy.dialog() as c:
        assert await send(c, b"Subject: hello\r\n\r\nbody\r\n") == QUEUED


async def test_the_relay_collects_no_abuse_score(proxy_with: StartProxy,
                                                 etc_dir: Path) -> None:
    fake = FakeBackend()
    proxy = await start(proxy_with, etc_dir, fake, config={
        "abuse.relay_denied_ip_score": 4, "abuse.protocol_error_ip_score": 10,
        "limits.session.protocol_errors": 1})
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO backup.example.com")).code == 250
        assert await c.send("MAIL FROM:<a@remote.example>") == OK
        assert await c.send("RCPT TO:<eve@remote.example>") == R_TOO_MANY_ERRORS
        await c.expect_closed()
    await proxy.wait_sessions()
    assert (await proxy.box.status(RELAY_NET)).score == 0
