# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R37a: DMARC's temperror is a tempfail. Every review round since R33 found a new way
to make the proxy's own lateness read as DNS trouble, DMARC temperror and so neutral: the
last one (review R36 C1) a stall that ends within 100 ms after a query's lifetime deadline
with two name servers, where dnspython's attempt timer, not the lifetime, ends the query in
the same task step, before the loop-lag monitor has seen the stall. R37a closes the class by
outcome: a DMARC (or ``local_spoof``) temperror, for any cause, is R34's 451 in block or
score mode. The cost is intended: a domain whose ``_dmarc`` DNS is broken gets 451 until it
is fixed. A LATE answer of any other consumer is read like ``error`` again (R36 narrowed):
a dark DNSBL zone plus an unrelated stall no longer tempfails legitimate mail (review I2).

The routes run through the real core resolver (``AsyncDns`` over dnspython) against two
loopback name servers (``tests.support.loopback_dns``): no real DNS."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from asspng.net.lookup import Answer
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_exhaustion_routes import UNCHECKED
from tests.session.test_lateness import ATTACKER, ORGBANK, PRODUCTION, route_message
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    BANK_PEER,
    LOCAL,
    RCPT,
    OTHER,
    OTHER_PEER,
    Start,
    bank_key,
    envelope,
    greylist_round,
    layer,
    plain,
    records,
    signed,
    start,
)
from tests.support.dkim_keys import sign
from tests.support.fake_dns import FakeDns
from tests.support.loopback_dns import NEVER, LoopbackDns, stalled_at

TARGETS = {"A": f"_dmarc.secure7.{ORGBANK}", "B": f"fresh._domainkey.{BANK}",
           "C": f"fresh._domainkey.{LOCAL}"}


def loopback(servers: int = 2, **rtts: float) -> LoopbackDns:
    table = {**records(), (f"_dmarc.{ORGBANK}", "TXT"): ["v=DMARC1; p=reject"]}
    return LoopbackDns(table, {f"_dmarc.secure7.{ORGBANK}": 0.1, f"fresh._domainkey.{BANK}": 0.1,
                               f"fresh._domainkey.{LOCAL}": 0.1,
                               f"never._domainkey.{ATTACKER}": NEVER, **rtts}, servers)


async def deliver(proxy: object, helo: str, author: str, message: bytes) -> Reply:
    async with proxy.dialog() as c:  # type: ignore[attr-defined]
        assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        reply: Reply = await c.reply(timeout=60.0)
    await proxy.wait_sessions(timeout=60.0)  # type: ignore[attr-defined]
    return reply


@pytest.mark.parametrize("after_deadline", [0.02, 0.05, 0.08])
@pytest.mark.parametrize("route", ["A", "B", "C"])
async def test_a_stall_ending_just_after_the_lifetime_deadline_is_never_250(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        route: str, after_deadline: float) -> None:
    """Review R36 C1 (probe ``test_probe_r36_routes.py``): two loopback name servers, a
    stall from 20 ms after the route's query (before its 100 ms answer) to 20-80 ms after
    its 3 s lifetime: the real resolver answered ``error`` and routes A, B and C were 250
    (A ``dmarc=temperror()``; B ``dkim=temperror``, ``temperror(reject)``; C no
    ``local_spoof``). Now 451 under the default score action, whatever the status."""
    dns = loopback()
    proxy = await start(OTHER_PEER, dns=dns, config=PRODUCTION)
    helo = f"mx.{OTHER}"
    author, message = route_message(route)
    await greylist_round(proxy, fake_clock, helo, author)
    loop = asyncio.get_running_loop()
    stalls: list[float] = []

    def on_start(name: str) -> None:
        if name == TARGETS[route] and not stalls:
            started = time.monotonic()
            stalls.append(started)
            loop.call_later(0.02, stalled_at, started, 3.0 + after_deadline)
    dns.on_start = on_start
    try:
        reply = await deliver(proxy, helo, author, message)
    finally:
        dns.close()
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert stalls, "the route's query was not made"
    assert reply == UNCHECKED, (reply, record.extra, dns.statuses.get(TARGETS[route]))


@pytest.mark.parametrize("dark", ["servfail", "lame"])
async def test_broken_dmarc_dns_of_the_author_is_a_tempfail(
        start: Start, etc_dir: Path, fake_clock: FakeClock, dark: str) -> None:  # noqa: F811
    """Pinned as intended (ruling R37a): without any stall, an author whose ``_dmarc`` name
    servers answer SERVFAIL or not at all gets 451 until its DNS is fixed (before: 250,
    ``dmarc=temperror()``); its mail bounces after the sender's queue lifetime."""
    name = f"_dmarc.{OTHER}"
    dns = loopback(**({name: NEVER} if dark == "lame" else {}))
    if dark == "servfail":
        dns.set(name, "TXT", Answer("error"))
    proxy = await start(OTHER_PEER, dns=dns, config=PRODUCTION)
    helo, sender = f"mx.{OTHER}", f"x@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    try:
        reply = await deliver(proxy, helo, sender, plain(sender))
    finally:
        dns.close()
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == sender][-1]
    assert reply == UNCHECKED, (reply, record.extra)
    assert record.extra["dmarc"] == "temperror()"


async def test_a_dark_list_zone_and_an_unrelated_stall_deliver_legitimate_mail(
        start: Start, etc_dir: Path, fake_clock: FakeClock) -> None:  # noqa: F811
    """Review R36 I2 (probe ``test_probe_late_legit.py``): a shipped DNSBL zone that has gone
    dark for the bank's server and a 150 ms stall 0.8 s into the query's 3 s: R36 read the
    expiry as LATE, the strict list check as not evaluated, and tempfailed a message whose
    SPF, DKIM and DMARC pass. A LATE list answer is DNS trouble again: 250."""
    dns = FakeDns(records())
    dns.delays["4.3.2.1.bl.spameatingmonkey.net"] = NEVER
    proxy = await start(BANK_PEER, dns=dns, config=PRODUCTION)
    helo, sender = f"mail.{BANK}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    async with proxy.dialog() as c:
        assert (await envelope(c, helo, sender)).code == 250
        await asyncio.sleep(0.8)
        time.sleep(0.15)  # an unrelated stall on the event loop
        assert (await c.send("DATA")).code == 354
        await c.send_raw(signed(sender) + b".\r\n")
        reply = await c.reply(timeout=60.0)
    await proxy.wait_sessions(timeout=60.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == sender][-1]
    assert reply.code == 250, (reply, record.extra)
    assert record.extra["dmarc"] == "pass(reject)"


# --- ruling R38a: several authors, a temperror is not beaten by a weaker failure -------------

@pytest.mark.parametrize("after_deadline", [0.02, 0.05, 0.08])
async def test_route_a_with_a_p_none_co_author_is_never_250(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        after_deadline: float) -> None:
    """Review R37 C1 (probe ``B-routeA-2authors-delayed``): the bank's subdomain author ends
    ``temperror`` (its ``_dmarc`` answer lost to a stall, two name servers), and a second
    author of the attacker's own ``p=none`` domain fails: ``fail(none)`` beat the temperror,
    250 without a point. Ruling R38a: a failure decides only when no temperror author has
    an unknown or stricter policy; else the temperror, the 451."""
    dns = loopback(**{"never._domainkey.third.example": NEVER})
    dns.set(f"_dmarc.{ATTACKER}", "TXT", ["v=DMARC1; p=none"])
    proxy = await start(OTHER_PEER, dns=dns, config=PRODUCTION)
    helo, sender = f"mx.{OTHER}", f"x@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    value = f"service@secure7.{ORGBANK}, x@{ATTACKER}"
    message = plain(sender).replace(f"From: {sender}".encode(), f"From: {value}".encode())
    message = sign(message, "third.example", "never", bank_key()[0])
    loop = asyncio.get_running_loop()
    stalls: list[float] = []

    def on_start(name: str) -> None:
        if name == TARGETS["A"] and not stalls:
            started = time.monotonic()
            stalls.append(started)
            loop.call_later(0.02, stalled_at, started, 3.0 + after_deadline)
    dns.on_start = on_start
    try:
        reply = await deliver(proxy, helo, sender, message)
    finally:
        dns.close()
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == sender][-1]
    assert stalls, "route A's query was not made"
    assert reply == UNCHECKED, (reply, record.extra)


def long_bank_subdomain() -> str:
    """A 249-character subdomain of the bank: its ``_dmarc`` name (256) cannot exist."""
    base = ".".join(["a" * 63, "b" * 63, "c" * 63]) + "." + BANK
    name = "d" * (249 - len(base) - 1) + "." + base
    assert 247 <= len(name) <= 253, len(name)
    return name


@pytest.mark.parametrize("fields", ["one", "two"])
@pytest.mark.parametrize("second", ["none", "quarantine"])
async def test_a_long_bank_subdomain_with_a_co_author_is_refused(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        second: str, fields: str) -> None:
    """Review R37 C1 (probes ``B-long``, ``B-long-2fields``): no stall needed. The bank's
    249-character subdomain made dnspython refuse its ``_dmarc`` query (temperror), and a
    ``p=none`` or ``quarantine`` co-author's failure beat it: 250 under policy, also with
    the co-author in a second From: field. Ruling R38a: a ``_dmarc`` name longer than 253
    characters cannot exist: that author is malformed, 550 under policy."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (f"_dmarc.{ATTACKER}", "TXT"): [f"v=DMARC1; p={second}"]})
    proxy = await start(OTHER_PEER, dns=dns, config=PRODUCTION)
    helo, sender = f"mx.{OTHER}", f"x@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    bank = f"service@{long_bank_subdomain()}"
    value = (f"From: {bank}, x@{ATTACKER}" if fields == "one"
             else f"From: Bank Service <{bank}>\r\nFrom: x@{ATTACKER}")
    message = plain(sender).replace(f"From: {sender}".encode(), value.encode())
    reply = await deliver(proxy, helo, sender, message)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == sender][-1]
    assert reply == Reply.of(550, "5.7.1 DMARC: malformed author"), (reply, record.extra)
    assert record.extra["dmarc_reason"] == "malformed-author"
