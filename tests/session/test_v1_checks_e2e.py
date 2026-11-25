# SPDX-License-Identifier: GPL-3.0-or-later
"""End to end (spec 8): sessions with every check in its default mode, the shipped regex
files and one fake DNS for the core resolver, pyspf and dkimpy.

The harness keeps the DNS-dependent checks off (ruling R13); these tests set every
``checks.<name>.mode`` back to its registry default in their own default policy layer (and
the SYSTEM-level modes in their system values). Greylisting is therefore on: a test about
something else first goes through a greylist round on the fake clock (``greylist_round``).
"""
from __future__ import annotations

import asyncio
import base64
import functools
import logging
import random
import shutil
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
import dns.exception
import pytest

import asspng
import asspng.auth.dkim
from asspng.checks.pool import PoolBusy
from asspng.config.registry import Level, parse_duration
from asspng.config.settings import REGISTRY
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.net.dns import PtrResult
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.conftest import HOSTNAME, FakeBackend, Proxy, StartProxy
from tests.support.dkim_keys import rsa_key, sign
from tests.support.dkim_workers import process_pool
from tests.support.fake_dns import FakeDns, FakePtrResolver
from tests.support.smtp_client import SmtpDialog

LOCAL = "example.com"
BANK = "bank.example.net"  # SPF, a DKIM key and DMARC p=reject
OTHER = "sender.example.org"  # an ordinary sender domain: an MX, nothing else
SELECTOR = "sel"
BANK_PEER = ("1.2.3.4", 40000)  # the bank's outgoing server, in its SPF record
OTHER_PEER = ("5.6.7.8", 40000)  # any other client
LISTED_PEER = ("9.8.7.6", 40000)  # listed by Spamhaus
NAMES = {"1.2.3.4": "mail.bank.example.net", "5.6.7.8": "mx.sender.example.org",
         "9.8.7.6": "mx.listed.example.org"}
RCPT = "bob@example.com"
EMBARGO_S = parse_duration(str(REGISTRY.get("greylist.embargo").default))

OK = Reply.of(250, "2.0.0 Ok")
QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
LATER = Reply.of(451, "4.7.1 Please try again later")
REJECTED = Reply.of(554, "5.7.1 Rejected by policy")


def default_modes(system: bool) -> dict[str, object]:
    """The registry's ``checks.<name>.mode`` settings at their defaults: the SYSTEM-level
    ones, or the policy-level ones (recipient and sender)."""
    found: dict[str, object] = {}
    for setting in REGISTRY.all():
        parts = setting.key.split(".")
        if len(parts) != 3 or parts[0] != "checks" or parts[2] != "mode":
            continue
        if (setting.level is Level.SYSTEM) == system:
            found[setting.key] = setting.default
    return found


@functools.cache
def bank_key() -> tuple[bytes, bytes]:
    """The bank's DKIM private key and its TXT record (generated once)."""
    return rsa_key(1024)


def records() -> dict[tuple[str, str], list[str]]:
    _, txt = bank_key()
    return {
        (BANK, "MX"): [f"10 mail.{BANK}"],
        (f"mail.{BANK}", "A"): [BANK_PEER[0]],
        (BANK, "TXT"): [f"v=spf1 ip4:{BANK_PEER[0]} -all"],
        (f"{SELECTOR}._domainkey.{BANK}", "TXT"): [txt.decode("ascii")],
        (f"_dmarc.{BANK}", "TXT"): ["v=DMARC1; p=reject"],
        (OTHER, "MX"): [f"10 mx.{OTHER}"],
        (LOCAL, "MX"): [f"10 mx.{LOCAL}"],
        ("6.7.8.9.zen.spamhaus.org", "A"): ["127.0.0.2"],  # LISTED_PEER
    }


def local() -> DomainIndex:
    return DomainIndex([DomainEntry(LOCAL, False)])


def layer(etc_dir: Path, kind: str, name: str, text: str) -> None:
    (etc_dir / kind).mkdir(exist_ok=True)
    (etc_dir / kind / f"{name}.toml").write_text(text, encoding="utf-8")


Start = Callable[..., Awaitable[Proxy]]


@pytest.fixture
def start(proxy_with: StartProxy, etc_dir: Path, fake_clock: FakeClock) -> Start:
    """``await start(peer, **kwargs)``: a proxy with every check in its default mode, the
    shipped regex files, the fake clock and fake DNS (``dns`` replaces the records)."""
    shutil.copytree(Path(asspng.__file__).parent / "data" / "regex", etc_dir / "regex")

    async def run(peer: tuple[str, int], *, config: dict[str, object] | None = None,
                  default_layer: dict[str, object] | None = None,
                  dns: FakeDns | None = None, **kwargs: object) -> Proxy:
        resolver = FakePtrResolver({ip: PtrResult(name, False) for ip, name in NAMES.items()})
        proxy = await proxy_with(
            FakeBackend(), peer=peer, domains=local, resolver=resolver,
            clock=fake_clock.now, dns=dns or FakeDns(records()),
            config={**default_modes(True), **(config or {})},
            default_layer={**default_modes(False), **(default_layer or {})}, **kwargs)
        policies = proxy.deps.policies
        recipient, sender = policies.default_policy(), policies.for_sender("anyone")
        for key, mode in default_modes(False).items():
            level = REGISTRY.get(key).level
            assert (recipient if level is Level.RECIPIENT else sender).values[key] == mode
        for key, mode in default_modes(True).items():
            assert proxy.deps.config.get(key) == mode
        return proxy

    return run


async def envelope(c: SmtpDialog, helo: str, sender: str, rcpt: str = RCPT) -> Reply:
    """Banner, EHLO and MAIL; the reply to RCPT."""
    await c.expect_banner()
    assert (await c.send(f"EHLO {helo}")).code == 250
    assert await c.send(f"MAIL FROM:<{sender}>") == OK
    return await c.send(f"RCPT TO:<{rcpt}>")


async def greylist_round(proxy: Proxy, clock: FakeClock, helo: str, sender: str,
                         rcpt: str = RCPT) -> None:
    """The first attempt of the triplet is greylisted; then the embargo passes."""
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender, rcpt) == LATER
        assert (await c.send("QUIT")).code == 221
    clock.advance(EMBARGO_S + 1)


async def deliver(proxy: Proxy, helo: str, sender: str, message: bytes) -> Reply:
    """One message to ``RCPT`` after a passed greylist round; the reply to its data."""
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        return await c.reply(timeout=10.0)


def plain(sender: str, subject: str = "Your monthly statement") -> bytes:
    return (f"From: {sender}\r\nTo: {RCPT}\r\nSubject: {subject}\r\n"
            "Date: Thu, 19 Nov 2026 10:00:00 +0100\r\n"
            f"Message-ID: <1@{sender.rpartition('@')[2]}>\r\n\r\n"
            "Hello Bob,\r\n\r\nyour statement for November is ready.\r\n").encode("ascii")


def signed(sender: str) -> bytes:
    key, _ = bank_key()
    return sign(plain(sender), BANK, SELECTOR, key)


def header_of(wire: bytes) -> list[bytes]:
    """The unfolded header fields of a delivered message."""
    head = wire.split(b"\r\n\r\n", 1)[0]
    return head.replace(b"\r\n\t", b" ").replace(b"\r\n ", b" ").split(b"\r\n")


async def test_clean_signed_message_is_delivered_with_authentication_results(
        start: Start, fake_clock: FakeClock) -> None:
    proxy = await start(BANK_PEER)
    helo, sender = f"mail.{BANK}", f"statements@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    assert await deliver(proxy, helo, sender, signed(sender)) == QUEUED
    await proxy.wait_sessions()
    [wire] = proxy.fake.messages  # type: ignore[attr-defined]
    fields = header_of(wire)
    assert (f"Authentication-Results: {HOSTNAME}; spf=pass smtp.mailfrom={sender}; "
            f"dkim=pass header.d={BANK} header.s={SELECTOR}; "
            f"dmarc=pass (p=reject) header.from={BANK}").encode() in fields
    assert b"X-ASSP-NG-Score: -10 (spf=-5; dkim=-5)" in fields  # the bonuses only
    assert not any(f.startswith((b"X-ASSP-NG-Warning", b"X-ASSP-NG-Test")) for f in fields)
    record = proxy.maillog[-1]
    assert record.result == "accepted"
    assert record.extra == {"spf": "pass", "dkim": f"pass({BANK})", "dmarc": "pass(reject)",
                            "grey": "passed"}
    assert proxy.check_errors == []


async def test_spoofed_local_sender_is_scored(start: Start, fake_clock: FakeClock) -> None:
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"carol@{LOCAL}"  # example.com publishes no SPF
    await greylist_round(proxy, fake_clock, helo, sender)
    assert await deliver(proxy, helo, sender, plain(sender, "Lunch")) == QUEUED
    await proxy.wait_sessions()
    [wire] = proxy.fake.messages  # type: ignore[attr-defined]
    assert b"X-ASSP-NG-Score: 20 (local_spoof=20)" in header_of(wire)
    assert (await proxy.box.status("5.6.7.8/32")).score == 20  # its IP score
    assert proxy.check_errors == []


async def test_dnsbl_listed_client_is_rejected_after_data(
        start: Start, fake_clock: FakeClock) -> None:
    proxy = await start(LISTED_PEER)
    helo, sender = f"mx.{OTHER}", f"alice@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    assert await deliver(proxy, helo, sender, plain(sender, "Offer")) == REJECTED
    await proxy.wait_sessions()
    assert proxy.fake.messages == []  # type: ignore[attr-defined]
    record = proxy.maillog[-1]
    assert record.result == "rejected" and record.extra["dnsbl"] == "zen.spamhaus.org"
    assert (await proxy.box.status("9.8.7.6/32")).blocked_until is not None
    assert proxy.check_errors == []


async def test_forged_helo_is_rejected_at_mail(start: Start) -> None:
    proxy = await start(OTHER_PEER)
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send(f"EHLO {LOCAL}")).code == 250
        assert await c.send(f"MAIL FROM:<alice@{OTHER}>") == Reply.of(
            554, "5.7.1 Forged HELO")
    await proxy.wait_sessions()
    assert (await proxy.box.status("5.6.7.8/32")).blocked_until is not None  # IP score 150
    assert proxy.check_errors == []


async def test_first_attempt_is_greylisted_and_retry_passes(
        start: Start, fake_clock: FakeClock) -> None:
    proxy = await start(BANK_PEER)
    helo, sender = f"mail.{BANK}", f"statements@{BANK}"
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == LATER
        assert (await c.send("QUIT")).code == 221
    fake_clock.advance(EMBARGO_S - 10)
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == LATER  # still within the embargo
        assert (await c.send("QUIT")).code == 221
    fake_clock.advance(11)
    assert await deliver(proxy, helo, sender, signed(sender)) == QUEUED
    await proxy.wait_sessions()
    # the two sessions without a message, then the message
    assert sorted((r.result, r.extra["grey"]) for r in proxy.maillog) == [
        ("accepted", "passed"), ("quit", "early"), ("quit", "new")]
    assert len(proxy.fake.messages) == 1  # type: ignore[attr-defined]
    assert proxy.check_errors == []


async def test_mail_loop_is_rejected(start: Start, fake_clock: FakeClock) -> None:
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"alice@{OTHER}"
    hop = (f"Received: from mx.{OTHER} (mx.{OTHER} [5.6.7.8])\r\n"
           f"\tby {HOSTNAME} with ESMTP id LOOP; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()
    await greylist_round(proxy, fake_clock, helo, sender)
    reply = await deliver(proxy, helo, sender, hop * 10 + plain(sender, "Again"))
    assert reply == Reply.of(554, "5.4.6 Routing loop detected")
    await proxy.wait_sessions()
    assert proxy.fake.messages == []  # type: ignore[attr-defined]
    assert proxy.check_errors == []


async def test_dmarc_policy_action_rejects_spoofed_bank(
        start: Start, etc_dir: Path, fake_clock: FakeClock) -> None:
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"service@{BANK}"  # not the bank's server, no signature
    await greylist_round(proxy, fake_clock, helo, sender)
    assert await deliver(proxy, helo, sender, plain(sender)) == Reply.of(
        550, f"5.7.1 DMARC policy of {BANK} rejects this message")
    await proxy.wait_sessions()
    assert proxy.fake.messages == []  # type: ignore[attr-defined]
    assert proxy.maillog[-1].extra["dmarc"] == "fail(reject)"
    assert proxy.maillog[-1].extra["spf"] == "fail"
    assert proxy.check_errors == []


SLOW = "slow.attacker.example"  # a domain whose name servers never answer key lookups


def slow_signatures(monkeypatch: pytest.MonkeyPatch, proxy: Proxy) -> None:
    """Key lookups under ``SLOW`` hang until their lifetime ends, as dnspython's would; the
    others keep the fake DNS of the proxy."""
    fake = proxy.deps.services.dns
    assert isinstance(fake, FakeDns)

    def lookup(name: bytes, timeout: float = 5) -> bytes | None:
        if SLOW.encode() in name:
            time.sleep(timeout)
            raise dns.exception.Timeout()
        return fake.dkim_txt(name, timeout)
    monkeypatch.setattr(asspng.auth.dkim, "txt_lookup", lookup)


def signed_by_slow(message: bytes, forged_by: str | None = None) -> bytes:
    """``message`` with two signatures by ``SLOW`` on top and, with ``forged_by``, a forged
    signature of that domain below them (its selector has no key)."""
    key, _ = bank_key()
    if forged_by is not None:
        message = sign(message, forged_by, "forged", key)
    for selector in ("a", "b"):
        message = sign(message, SLOW, selector, key)
    return message


@pytest.mark.parametrize("forged", [False, True], ids=["unsigned", "forged-signature"])
async def test_slow_signatures_cannot_save_a_spoofed_bank(
        start: Start, etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch,
        forged: bool) -> None:
    """Re-review N1: two signatures whose key lookups hang made the DKIM job overrun, so
    DKIM was "not evaluated" and DMARC a neutral temperror instead of the bank's reject."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    proxy = await start(OTHER_PEER, default_layer={"checks.dkim.timeout_ms": 1000})
    slow_signatures(monkeypatch, proxy)
    helo, sender = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    message = signed_by_slow(plain(sender), BANK if forged else None)
    assert await deliver(proxy, helo, sender, message) == Reply.of(
        550, f"5.7.1 DMARC policy of {BANK} rejects this message")
    await proxy.wait_sessions()
    assert proxy.fake.messages == []  # type: ignore[attr-defined]
    record = proxy.maillog[-1]
    assert record.extra["dmarc"] == "fail(reject)"
    # the forged bank signature is a permerror (no key), the slow ones are temperror
    assert record.extra["dkim"] == ("fail" if forged else "temperror")
    assert proxy.check_errors == []


async def test_slow_signatures_cannot_save_a_forged_local_sender(
        start: Start, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = await start(OTHER_PEER, default_layer={"checks.dkim.timeout_ms": 1000})
    slow_signatures(monkeypatch, proxy)
    helo, sender = f"mx.{OTHER}", f"carol@{LOCAL}"
    await greylist_round(proxy, fake_clock, helo, sender)
    assert await deliver(proxy, helo, sender, signed_by_slow(plain(sender, "Lunch"))) == QUEUED
    await proxy.wait_sessions()
    [wire] = proxy.fake.messages  # type: ignore[attr-defined]
    assert b"X-ASSP-NG-Score: 20 (local_spoof=20)" in header_of(wire)
    assert proxy.maillog[-1].extra["dkim"] == "temperror"


async def test_slow_aligned_signatures_cannot_push_out_a_local_signature(
        start: Start, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R28b: the attacker's own From: domain with slow signatures (aligned with
    From:, so first under R28) used up the deadline, and a forged d=<local domain>
    signature placed last was cut to temperror, which kept local_spoof from scoring a forged
    local envelope sender. Local-domain signatures are now verified first."""
    proxy = await start(OTHER_PEER, default_layer={"checks.dkim.timeout_ms": 1000})
    slow_signatures(monkeypatch, proxy)
    helo, sender = f"mx.{OTHER}", f"carol@{LOCAL}"  # the forged local envelope sender
    await greylist_round(proxy, fake_clock, helo, sender)
    key, _ = bank_key()
    message = sign(plain(f"boss@{SLOW}", "Invoice"), LOCAL, "forged", key)  # the last one
    for selector in ("a", "b"):
        message = sign(message, SLOW, selector, key)
    assert await deliver(proxy, helo, sender, message) == QUEUED
    await proxy.wait_sessions()
    [wire] = proxy.fake.messages  # type: ignore[attr-defined]
    [score] = [f for f in header_of(wire) if f.startswith(b"X-ASSP-NG-Score: ")]
    assert b"local_spoof=20" in score
    assert proxy.maillog[-1].extra["dkim"] == "fail"  # the forged signature: no key


def padded_signature(domain: str, run: int = 128 * 1024) -> bytes:
    """A forged signature of ``domain`` whose h= carries a ``run``-byte run of legal folding
    whitespace (the re-review's CPU route of N1): dkimpy's h= split is quadratic in it and
    holds the GIL (about 17 s for 128 KiB). No key and no DNS are needed."""
    lines = b"".join(b"\r\n" + b" " * 900 for _ in range(run // 902))
    return (b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + domain.encode()
            + b"; s=" + SELECTOR.encode() + b"; h=from" + lines + b"x; bh=AAAA; b=AAAA\r\n")


async def test_a_padded_aligned_signature_neither_stalls_nor_saves_a_spoof(
        start: Start, etc_dir: Path, fake_clock: FakeClock) -> None:
    """Ruling R29: the over-bound signature is permerror before dkimpy parses it, so other
    sessions are served while A's message is checked, and DMARC fails the spoof (550 under
    the policy action) at the default DKIM timeout."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    async with proxy.dialog() as a, proxy.dialog() as b:
        assert await envelope(a, helo, sender) == OK
        assert (await a.send("DATA")).code == 354
        await a.send_raw(padded_signature(BANK) + plain(sender) + b".\r\n")
        a_reply = asyncio.ensure_future(a.reply(timeout=60.0))  # A's checks run meanwhile
        await asyncio.sleep(0.1)
        await b.expect_banner()
        asked = time.monotonic()
        assert (await b.send("EHLO other.example", timeout=5.0)).code == 250
        assert time.monotonic() - asked < 1.0
        reply = await a_reply
    assert reply == Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message")
    await proxy.wait_sessions()
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    assert record.extra["dmarc"] == "fail(reject)" and record.extra["dkim"] == "fail"
    assert proxy.check_errors == []


async def test_a_padded_local_signature_cannot_save_a_forged_local_sender(
        start: Start, fake_clock: FakeClock) -> None:
    proxy = await start(OTHER_PEER)
    helo, sender = f"mx.{OTHER}", f"carol@{LOCAL}"
    await greylist_round(proxy, fake_clock, helo, sender)
    message = padded_signature(LOCAL) + plain(sender, "Lunch")
    assert await deliver(proxy, helo, sender, message) == QUEUED
    await proxy.wait_sessions()
    [wire] = proxy.fake.messages  # type: ignore[attr-defined]
    [score] = [f for f in header_of(wire) if f.startswith(b"X-ASSP-NG-Score: ")]
    assert b"local_spoof=20" in score
    assert proxy.maillog[-1].extra["dkim"] == "fail"


async def test_a_long_blank_run_in_a_signed_body_does_not_stall_the_proxy(
        start: Start, fake_clock: FakeClock) -> None:
    """Ruling R30: dkimpy's relaxed body canonicalisation was quadratic in a run of blanks
    and held the GIL. A message signed by a domain whose key the sender controls (here
    sender.example.org, its key in the fake DNS) with a 60 000-blank run froze every
    session for several seconds. The replacement is linear: B is served while A is checked,
    and A's signature still passes."""
    key, txt = bank_key()
    dns = FakeDns({**records(), (f"{SELECTOR}._domainkey.{OTHER}", "TXT"): [txt.decode()]})
    proxy = await start(OTHER_PEER, dns=dns)
    helo, sender = f"mx.{OTHER}", f"alice@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    body = plain(sender, "Report").replace(b"your statement",
                                           b"x" + b" " * 60_000 + b"y your statement")
    message = dkim.sign(body, SELECTOR.encode(), OTHER.encode(), key,
                        canonicalize=(b"relaxed", b"relaxed")) + body
    async with proxy.dialog() as a, proxy.dialog() as b:
        assert await envelope(a, helo, sender) == OK
        assert (await a.send("DATA")).code == 354
        await a.send_raw(message + b".\r\n")
        a_reply = asyncio.ensure_future(a.reply(timeout=60.0))  # A's checks run meanwhile
        await asyncio.sleep(0.1)
        await b.expect_banner()
        asked = time.monotonic()
        assert (await b.send("EHLO other.example", timeout=5.0)).code == 250
        assert time.monotonic() - asked < 1.0
        assert await a_reply == QUEUED
    await proxy.wait_sessions()
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    assert record.extra["dkim"] == f"pass({OTHER})" and proxy.check_errors == []


# --- ruling R31: DKIM in worker processes -------------------------------------------------


@functools.cache
def base64_body(size: int) -> bytes:
    """``size`` bytes (about) of base64 lines, as an attachment has. The same bytes in every
    run: the shipped regex_black rules search the body, and random text can match one."""
    rng = random.Random(31)
    block = b"".join(base64.b64encode(rng.randbytes(57)) + b"\r\n" for _ in range(800))
    return block * max(1, size // len(block))


SPACED = b" x" * 38 + b"\r\n"  # one blank every two bytes: dkimpy's slowest relaxed body


@functools.cache
def big_signed(sender: str) -> bytes:
    """About 50 MiB (under the default max_message_size) of one-letter words with a relaxed
    signature of ``OTHER`` (its key is in the worker's table). Single blanks, no blank at a
    line's end and one final line break: the body is its own relaxed canonical form, so it
    is signed without dkimpy canonicalising 50 MiB in the test process (4.5 GiB there)."""
    key, _ = bank_key()
    message = plain(sender, "Archive") + SPACED * ((50 * 1024 * 1024 - 64 * 1024) // len(SPACED))
    relaxed = dkim.canonicalization.Relaxed
    canonicalize = relaxed.__dict__["canonicalize_body"]
    relaxed.canonicalize_body = staticmethod(lambda body: body)
    try:
        signature: bytes = dkim.sign(message, SELECTOR.encode(), OTHER.encode(), key,
                                     canonicalize=(b"relaxed", b"relaxed"))
    finally:
        relaxed.canonicalize_body = canonicalize
    return signature + message


async def test_a_50_mib_message_is_verified_without_stalling_other_sessions(
        start: Start, fake_clock: FakeClock) -> None:
    """Ruling R31: dkimpy holds the GIL for its linear work in C, seconds for such a 50 MiB
    message in a thread of the proxy. In a worker process it does not: B's EHLO is answered
    at once while A's message is checked, and A's signature passes."""
    _, txt = bank_key()
    pool = process_pool({f"{SELECTOR}._domainkey.{OTHER}": txt})
    dns = FakeDns({**records(), (f"{SELECTOR}._domainkey.{OTHER}", "TXT"): [txt.decode()]})
    proxy = await start(OTHER_PEER, dns=dns, dkim=pool)
    proxy.fake.replies["DATA"] = QUEUED  # type: ignore[attr-defined]  # no 50 MiB copy
    helo, sender = f"mx.{OTHER}", f"alice@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    message = big_signed(sender)
    async with proxy.dialog() as a, proxy.dialog() as b:
        assert await envelope(a, helo, sender) == OK
        assert (await a.send("DATA")).code == 354
        await a.send_raw(message + b".\r\n")
        a_reply = asyncio.ensure_future(a.reply(timeout=120.0))  # A's checks run meanwhile
        await asyncio.sleep(0.1)
        await b.expect_banner()
        asked = time.monotonic()
        assert (await b.send("EHLO other.example", timeout=5.0)).code == 250
        slowest = time.monotonic() - asked
        probes = 0
        while not a_reply.done():  # B keeps being served while A's message is checked
            asked = time.monotonic()  # a frozen event loop delays the sleep or the reply
            await asyncio.sleep(0.05)
            assert (await b.send("NOOP", timeout=10.0)).code == 250
            slowest = max(slowest, time.monotonic() - asked - 0.05)
            probes += 1
        assert probes > 3 and slowest < 1.0, (probes, slowest)
        assert await a_reply == QUEUED
    await proxy.wait_sessions(timeout=60.0)
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    assert record.extra["dkim"] == f"pass({OTHER})" and proxy.check_errors == []


OURS = "ours"  # the selector of our own published key for LOCAL
N1_BODY = 32 * 1024 * 1024
N1_TIMEOUT_MS = 1500


def forged_signature(domain: str, length: int | None = None, selector: str = OURS) -> bytes:
    """A forged relaxed signature: its key exists, so its body is canonicalised and hashed
    (and does not match). Each ``length`` is another body variant."""
    l_tag = b"" if length is None else b"; l=%d" % length
    return (b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + domain.encode()
            + b"; s=" + selector.encode() + l_tag + b"; h=from; bh=AAAA; b=AAAA\r\n")


@pytest.mark.parametrize("target", ["spoofed-bank", "forged-local-sender"])
async def test_forged_local_signatures_cannot_cut_the_evidence(
        start: Start, etc_dir: Path, fake_clock: FakeClock, target: str) -> None:
    """Re-review N1, the CPU route under R28b: forged signatures with our own selector (so
    their key exists and they rank first) and a different l= each made dkimpy canonicalise
    the whole body once per signature. On a large body that used up the DKIM deadline, so
    the aligned (or the remaining local) signatures became temperror: DMARC temperror let a
    p=reject spoof through, and local_spoof stayed neutral. Now at most two body variants
    are hashed; the other signatures are permerror."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    _, txt = bank_key()
    pool = process_pool({f"{OURS}._domainkey.{LOCAL}": txt,
                         f"{SELECTOR}._domainkey.{BANK}": txt})
    dns = FakeDns({**records(), (f"{OURS}._domainkey.{LOCAL}", "TXT"): [txt.decode()]})
    proxy = await start(OTHER_PEER, dns=dns, dkim=pool,
                        config={"checks.dkim.max_signatures": 8},
                        default_layer={"checks.dkim.timeout_ms": N1_TIMEOUT_MS})
    author = f"service@{BANK}" if target == "spoofed-bank" else f"carol@{LOCAL}"
    helo = f"mx.{OTHER}"
    await greylist_round(proxy, fake_clock, helo, author)
    content = plain(author, "Statement") + base64_body(N1_BODY)
    forged = b"".join(forged_signature(LOCAL, N1_BODY - n) for n in range(1, 8))
    if target == "spoofed-bank":
        forged += forged_signature(BANK, selector=SELECTOR)  # aligned, ranked after ours
    reply = await deliver(proxy, helo, author, forged + content)
    await proxy.wait_sessions(timeout=30.0)
    record = proxy.maillog[-1]
    assert record.extra["dkim"] == "fail"  # no signature is left temperror
    if target == "spoofed-bank":
        assert reply == Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message")
        assert record.extra["dmarc"] == "fail(reject)"
    else:
        assert reply == QUEUED
        [wire] = proxy.fake.messages  # type: ignore[attr-defined]
        [score] = [f for f in header_of(wire) if f.startswith(b"X-ASSP-NG-Score: ")]
        assert b"local_spoof=20" in score


async def test_dmarc_waits_for_a_slow_dkim_result(
        start: Start, etc_dir: Path, fake_clock: FakeClock,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R31: DMARC's own budget (3000 ms) starts once DKIM's result is in, so a DKIM
    job that takes longer than DMARC's budget still gives DMARC its evidence."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    proxy = await start(OTHER_PEER)
    fake = proxy.deps.services.dns
    assert isinstance(fake, FakeDns)

    def slow(name: bytes, timeout: float = 5) -> bytes | None:
        time.sleep(3.3)  # longer than DMARC's budget, within DKIM's
        return fake.dkim_txt(name, timeout)
    monkeypatch.setattr(asspng.auth.dkim, "txt_lookup", slow)
    helo, sender = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    message = forged_signature(BANK, selector=SELECTOR) + plain(sender)
    assert await deliver(proxy, helo, sender, message) == Reply.of(
        550, f"5.7.1 DMARC policy of {BANK} rejects this message")
    await proxy.wait_sessions()
    assert proxy.maillog[-1].extra["dkim"] == "fail"
    assert proxy.maillog[-1].extra["dmarc"] == "fail(reject)"


async def test_slow_dns_does_not_stall_other_sessions(
        start: Start, fake_clock: FakeClock) -> None:
    # Every query (core resolver, pyspf, dkimpy) takes 5 s and one pool thread serves the
    # blocking work. For the runtime the HEADER checks that wait for DNS give up after
    # 500 ms instead of 3-5 s; rwl (3 s) and greylist (1 s) keep their defaults, so the
    # greylist round shows that a slow allowlist does not switch greylisting off.
    lowered = {f"checks.{name}.timeout_ms": 500
               for name in ("sender_domain", "spf", "dkim", "dmarc", "dnsbl")}
    proxy = await start(BANK_PEER, dns=FakeDns(records(), delay_s=5.0),
                        config={"pool.threads": 1}, default_layer=lowered)
    helo, sender = f"mail.{BANK}", f"statements@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    async with proxy.dialog() as a, proxy.dialog() as b:
        assert await envelope(a, helo, sender) == OK
        assert (await a.send("DATA")).code == 354
        await a.send_raw(signed(sender) + b".\r\n")
        a_reply = asyncio.ensure_future(a.reply(timeout=30.0))  # A's checks start waiting
        await asyncio.sleep(0.3)
        assert not a_reply.done()
        await b.expect_banner()
        asked = time.monotonic()
        assert (await b.send("EHLO other.example", timeout=1.0)).code == 250
        assert time.monotonic() - asked < 1.0
        # Review M4: B was served while A was provably still waiting for its checks
        assert not a_reply.done()
        reply = await a_reply
    assert reply == QUEUED  # the DNS-based checks timed out, which is neutral
    await proxy.wait_sessions()
    [record] = [r for r in proxy.maillog if r.txn is not None]  # A's message
    assert record.result == "accepted"
    assert record.extra["spf"] == "temperror" and record.extra["grey"] == "passed"
    # its _dmarc query never came back: the check ended itself before the engine's timeout
    assert record.extra["dmarc"] == "temperror()"
    # Review I7: slow DNS and a busy pool are not check failures (any timeout is reported as
    # one), and the checks that wait for DNS return their own neutral result instead of
    # losing to the engine's timeout.
    assert proxy.check_errors == []
    assert all(isinstance(exc, (TimeoutError, PoolBusy)) for _, exc in proxy.check_timeouts)
    dns_checks = {"sender_domain", "spf", "dnsbl", "rwl", "dmarc", "ptr"}
    assert not dns_checks & {name for name, _ in proxy.check_timeouts}


async def test_testmode_domain_logs_would_reject_for_new_checks(
        start: Start, etc_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    # The domain is in test mode; DMARC (which has no block mode) is in its own test mode.
    layer(etc_dir, "domain.d", LOCAL,
          'testmode = true\ndmarc.action = "policy"\nchecks.dmarc.mode = "test"\n')
    caplog.set_level(logging.INFO, logger="asspng.checks")
    trap = f"trap@{LOCAL}"
    proxy = await start(LISTED_PEER, config={"spamtrap.addresses": [trap]})
    helo, sender = f"mx.{OTHER}", f"service@{BANK}"
    hop = (f"Received: from mx.{OTHER} (mx.{OTHER} [9.8.7.6])\r\n"
           f"\tby {HOSTNAME} with ESMTP id LOOP; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == OK  # greylisted only in the log
        assert await c.send(f"RCPT TO:<{trap}>") == OK
        assert (await c.send("DATA")).code == 354
        await c.send_raw(hop * 10 + plain(sender) + b".\r\n")
        assert await c.reply(timeout=10.0) == QUEUED
    await proxy.wait_sessions()
    [wire] = proxy.fake.messages  # type: ignore[attr-defined]
    [test_field] = [f for f in header_of(wire) if f.startswith(b"X-ASSP-NG-Test: ")]
    expected = ["greylist: greylisted", "spamtrap: spam trap", "greylist: greylisted",
                "mail_loop: mail loop: 10 Received fields name this host",
                f"dmarc: DMARC fail for {BANK}, policy reject, action reject",
                "dnsbl: listed in zen.spamhaus.org"]  # one greylist note per recipient
    assert test_field.decode() == "X-ASSP-NG-Test: would reject: " + "; ".join(expected)
    logged = [r.getMessage().split("would reject: ", 1)[1] for r in caplog.records
              if r.name == "asspng.checks" and "would reject: " in r.getMessage()]
    assert logged == expected
    record = proxy.maillog[-1]
    assert record.result == "accepted-test" and record.extra["grey"] == "new"
    assert proxy.check_errors == []
