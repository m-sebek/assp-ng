# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R34: a message the proxy could not check because of its own resources is neither
accepted as if clean nor rejected: the end of DATA answers 451 4.3.0 and the sender retries
(Postfix's milter_default_action = tempfail). The review's routes through the whole proxy:

- B5: a parse held back while a content check is enabled (it was "nothing found");
- B1: one MAIL/RSET with hanging SPF before a p=reject spoof, at the default score action
  (R33's self-inflicted SPF "none" scored 0 and delivered it).

Monitor, test and off never tempfail, nor do exempt (trusted) sessions; a tempfailed message
adds no IP score, and the maillog names what was not evaluated."""
from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path

import pytest
import spf  # type: ignore[import-untyped]

from asspng.checks.pool import CheckPool
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.conftest import Proxy
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    LOCAL,
    OTHER,
    OTHER_PEER,
    QUEUED,
    RCPT,
    Start,
    envelope,
    greylist_round,
    layer,
    plain,
    records,
    start,
)
from tests.support.fake_dns import FakeDns

UNCHECKED = Reply.of(451, "4.3.0 Message could not be checked now, try again later")
REJECTED_BY_SCORE = 554
CONTENT = ("same_subject", "regex_header", "mime_limits", "regex_black", "regex_bomb")
SLOWSPF = "slowspf.attacker.example"


@contextlib.asynccontextmanager
async def held(pool: CheckPool) -> AsyncIterator[None]:
    """Every thread of ``pool`` busy with another network's job until the block ends."""
    gate = threading.Event()
    jobs = [asyncio.ensure_future(pool.run(gate.wait, 30, timeout_s=60,
                                           net=f"198.51.100.{n}/32"))
            for n in range(pool._executor._max_workers)]  # type: ignore[attr-defined]
    await asyncio.sleep(0.05)
    try:
        yield
    finally:
        gate.set()
        await asyncio.gather(*jobs, return_exceptions=True)


def threads(proxy: Proxy) -> CheckPool:
    services = proxy.deps.services
    assert services is not None
    return services.pool


async def send_held(proxy: Proxy, helo: str, sender: str, message: bytes) -> Reply:
    """The envelope first (its SPF job ends at once), then the message while every check
    thread is busy: the parse never gets one."""
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == Reply.of(250, "2.0.0 Ok")
        await asyncio.sleep(0.1)
        assert (await c.send("DATA")).code == 354
        async with held(threads(proxy)):
            await c.send_raw(message + b".\r\n")
            return await c.reply(timeout=30.0)


@pytest.mark.parametrize("content_mode", ["default", "monitor"])
async def test_a_held_back_parse_tempfails_the_message(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        content_mode: str) -> None:
    """Review B5: the parse could not get a thread, so the content checks had nothing to
    search and scored the message as clean. Now: not evaluated, 451 while a content check
    is in score or block mode; in monitor mode the message is delivered."""
    if content_mode == "monitor":
        # DMARC and local_spoof read the author from the parse too (until the single
        # author reader): monitor them as well
        layer(etc_dir, "user.d", RCPT, "".join(
            f'checks.{name}.mode = "monitor"\n'
            for name in (*CONTENT, "dmarc", "local_spoof")))
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"news@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    reply = await send_held(proxy, helo, sender, plain(sender, "Cheap offer"))
    await proxy.wait_sessions(timeout=30.0)
    record = proxy.maillog[-1]
    assert record.extra.get("content") == "unevaluated"
    if content_mode == "monitor":
        assert reply == QUEUED
        assert record.result == "accepted"
    else:
        assert reply == UNCHECKED
        assert record.result == "tempfailed"
        assert "unevaluated_regex_header" in proxy.health.events
    assert proxy.check_errors == []


async def test_a_trusted_session_is_never_tempfailed(
        start: Start, etc_dir: Path, fake_clock: FakeClock) -> None:  # noqa: F811
    """Exempt sessions run no check that needs the pool (the mail loop reads the header
    block on the event loop): never "not evaluated"."""
    (etc_dir / "trusted-networks.txt").write_text(f"{OTHER_PEER[0]}\n", encoding="utf-8")
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"news@{OTHER}"
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send(f"EHLO {helo}")).code == 250
        assert (await c.send(f"MAIL FROM:<{sender}>")).code == 250
        assert (await c.send(f"RCPT TO:<{RCPT}>")).code == 250
        assert (await c.send("DATA")).code == 354
        async with held(threads(proxy)):
            await c.send_raw(plain(sender) + b".\r\n")
            reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    assert reply == QUEUED
    assert "content" not in proxy.maillog[-1].extra


async def test_the_tempfailed_message_adds_no_ip_score(
        start: Start, etc_dir: Path, fake_clock: FakeClock) -> None:  # noqa: F811
    """Its retry is checked (and scored) again: the HELO format hit (IP score 10) of the
    tempfailed message is not added; the same message checked in full adds it."""
    proxy = await start(OTHER_PEER)
    helo, sender = "nodot", f"news@{OTHER}"  # helo_format: no dot, IP score 10
    await greylist_round(proxy, fake_clock, helo, sender)
    assert await send_held(proxy, helo, sender, plain(sender)) == UNCHECKED
    await proxy.wait_sessions(timeout=30.0)
    assert (await proxy.box.status(f"{OTHER_PEER[0]}/32")).score == 0
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(plain(sender) + b".\r\n")
        assert (await c.reply(timeout=30.0)) == QUEUED
    await proxy.wait_sessions(timeout=30.0)
    assert (await proxy.box.status(f"{OTHER_PEER[0]}/32")).score == 10


@pytest.fixture
def spf_hang(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[], None]]:
    """Call it after the proxy started (the harness hooks pyspf to its fake DNS): pyspf's
    lookups under ``SLOWSPF`` then hang until the end of the test, longer than any SPF
    budget here; the others keep the fake DNS."""
    release = threading.Event()

    def install() -> None:
        original = spf.DNSLookup

        def lookup(name: str, qtype: str, strict: bool = True, timeout: float = 20) -> object:
            if SLOWSPF in name:
                release.wait(60)
                raise spf.TempError("DNS timeout")
            return original(name, qtype, strict, timeout)
        monkeypatch.setattr(spf, "DNSLookup", lookup)
    yield install
    release.set()


@pytest.mark.parametrize("target", ["spoofed-bank", "forged-local-sender"])
async def test_mail_rset_before_a_spoof_never_delivers_it(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        spf_hang: Callable[[], None], target: str) -> None:
    """Review B1 at the default settings (dmarc.action = score) and production pool sizes:
    one MAIL whose SPF hangs, RSET, then the spoof. R33 answered the spoof's SPF "none"
    (score 0, delivered, X-ASSP-NG-Score 30). The previous job outlives the spoof's SPF
    budget here: SPF is not evaluated and the message is tempfailed."""
    dns = FakeDns({**records(), (LOCAL, "TXT"): ["v=spf1 -all"]})
    layer(etc_dir, "user.d", RCPT, "checks.spf.timeout_ms = 1500\n")
    proxy = await start(OTHER_PEER, dns=dns, config={"pool.threads": 8, "pool.queue": 64})
    spf_hang()
    helo = f"mx.{OTHER}"
    author = f"service@{BANK}" if target == "spoofed-bank" else f"carol@{LOCAL}"
    await greylist_round(proxy, fake_clock, helo, author)
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send(f"EHLO {helo}")).code == 250
        assert (await c.send(f"MAIL FROM:<x@{SLOWSPF}>")).code == 250
        assert (await c.send("RSET")).code == 250
        assert (await c.send(f"MAIL FROM:<{author}>")).code == 250
        assert (await c.send(f"RCPT TO:<{RCPT}>")).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(plain(author) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply == UNCHECKED, (reply, record.extra)
    assert record.extra["spf"] == "unevaluated" and record.result == "tempfailed"
    assert proxy.fake.messages == []  # type: ignore[attr-defined]
