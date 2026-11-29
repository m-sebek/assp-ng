# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R35 (review C1(b), probe ``test_probe_stall.py``): lateness is never evidence. An
event-loop stall across a check's own wait and the engine's made the engine's TimeoutError
a plain "error": SPF (or DKIM) was absent from the transaction and from its unevaluated
checks, so DMARC was a neutral temperror and a p=reject spoof was delivered (250) under the
default score action and under the policy action. The stall is scheduled here with a
blocking sleep on the event loop, as a slow on-loop step of another session would cause."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
import spf  # type: ignore[import-untyped]

from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_exhaustion_routes import UNCHECKED, spoof_of
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    LOCAL,
    OTHER,
    OTHER_PEER,
    RCPT,
    SELECTOR,
    Start,
    bank_key,
    envelope,
    greylist_round,
    layer,
    plain,
    records,
    start,
)
from tests.support.dkim_keys import sign
from tests.support.dkim_workers import slow_verification
from tests.support.fake_dns import FakeDns

PRODUCTION = {"pool.threads": 8, "pool.queue": 64}


async def send_with_a_stall(proxy: object, helo: str, author: str, message: bytes,
                            stall: tuple[float, float] | None) -> Reply:
    """``message`` from ``author``; ``stall`` = (after, seconds): the event loop is blocked
    that long, that soon after the end of data was sent."""
    async with proxy.dialog() as c:  # type: ignore[attr-defined]
        assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        if stall is not None:
            after, seconds = stall
            asyncio.get_running_loop().call_later(after, time.sleep, seconds)
        return await c.reply(timeout=30.0)


def expected(action: str, stalled: bool) -> int:
    if stalled:
        return UNCHECKED.code
    return 550 if action == "policy" else 554


@pytest.mark.parametrize("stalled", [False, True], ids=["control", "stall"])
@pytest.mark.parametrize("action", ["score", "policy"])
async def test_a_stall_across_the_spf_waits_tempfails(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, action: str, stalled: bool) -> None:
    """pyspf's lookup of the bank's SPF record takes 0.3 s; the loop is blocked from 0.1 s
    to 1.4 s after the end of data, past SPF's own wait (0.95 s) and the engine's (1 s)."""
    policy = 'dmarc.action = "policy"\n' if action == "policy" else ""
    layer(etc_dir, "user.d", RCPT, policy + "checks.spf.timeout_ms = 1000\n")
    proxy = await start(OTHER_PEER, dns=FakeDns(records()), config=PRODUCTION)
    original = spf.DNSLookup  # the harness's hook to the fake DNS

    def slow(name: str, qtype: str, strict: bool = True, timeout: float = 20) -> object:
        if qtype == "TXT" and name.rstrip(".").lower() == BANK:
            time.sleep(0.3)
        return original(name, qtype, strict, timeout)
    monkeypatch.setattr(spf, "DNSLookup", slow)
    helo, author = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, author)
    reply = await send_with_a_stall(proxy, helo, author, plain(author),
                                    (0.1, 1.3) if stalled else None)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply.code == expected(action, stalled), (reply, record.extra)
    if stalled:
        assert record.extra["spf"] == "unevaluated" and record.result == "tempfailed"


@pytest.mark.parametrize("stalled", [False, True], ids=["control", "stall"])
@pytest.mark.parametrize("action", ["score", "policy"])
async def test_a_stall_across_the_dkim_waits_tempfails(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, action: str, stalled: bool) -> None:
    """The forged aligned bank signature takes 0.3 s in its worker; the loop is blocked from
    0.1 s to 1.7 s after the end of data, past DKIM's own wait (1.45 s) and the engine's
    (1.5 s)."""
    policy = 'dmarc.action = "policy"\n' if action == "policy" else ""
    layer(etc_dir, "user.d", RCPT, policy + "checks.dkim.timeout_ms = 1500\n")
    slow_verification(monkeypatch, 0.3, f"s={SELECTOR};".encode())
    proxy = await start(OTHER_PEER, dns=FakeDns(records()), config=PRODUCTION)
    helo = f"mx.{OTHER}"
    author, spoof = spoof_of("spoofed-bank")
    await greylist_round(proxy, fake_clock, helo, author)
    reply = await send_with_a_stall(proxy, helo, author, spoof,
                                    (0.1, 1.6) if stalled else None)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply.code == expected(action, stalled), (reply, record.extra)
    if stalled:
        assert record.extra["dkim"] == "unevaluated" and record.result == "tempfailed"


# --- ruling R36: the resolver's own timer during a stall (review C1, routes A, B, C) -------

ATTACKER = "attacker.example"
ORGBANK = "bank.example"  # an organisational domain publishing p=reject


def route_message(route: str) -> tuple[str, bytes]:
    """A: a fresh subdomain of the bank as the author (its ``_dmarc`` query is a cache
    miss) and a rank-2 signature of the attacker's own domain whose key never answers
    (DKIM waits its 15 s); B: a forged aligned ``d=bank`` signature with a fresh selector;
    C: a forged local sender with a forged local signature, fresh selector."""
    key, _ = bank_key()
    if route == "A":
        author = f"service@secure7.{ORGBANK}"
        return author, sign(plain(author), ATTACKER, "never", key)
    if route == "C":
        author = f"carol@{LOCAL}"
        return author, sign(plain(author, "Lunch"), LOCAL, "fresh", key)
    author = f"service@{BANK}"
    return author, sign(plain(author), BANK, "fresh", key)


def crafted_stall() -> bytes:
    """The review's stall source: a From: naming ~15 000 distinct raw UTF-8 IDN authors."""
    head = f"To: {RCPT}\r\nSubject: x\r\n".encode()
    parts, size, n = [], len(head) + 16, 0
    while True:
        item = f"@\u00e4{n}.\u00f6.\u00fc.\u00e9,".encode()
        if size + len(item) > 254 * 1024:
            break
        parts.append(item)
        size += len(item)
        n += 1
    return head + b"From: " + b"".join(parts) + b"\r\n\r\nhi\r\n"


def the_true_verdict(route: str, action: str, reply: Reply, record: object,
                     wire: list[bytes]) -> bool:
    extra = record.extra  # type: ignore[attr-defined]
    if route == "A":
        if action == "policy":
            return reply.code == 550
        return reply.code == 250 and extra.get("dmarc") == "fail(reject)"
    if route == "B":
        return reply.code == (550 if action == "policy" else 554)
    return reply.code == 250 and any(b"local_spoof=20" in m for m in wire)


@pytest.mark.parametrize("stalled", ["control", "sleep", "crafted5"])
@pytest.mark.parametrize("action", ["score", "policy"])
@pytest.mark.parametrize("route", ["A", "B", "C"])
async def test_a_stall_over_a_dns_query_in_flight_is_never_dns_trouble(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        route: str, action: str, stalled: str) -> None:
    """Review C1 (probe ``test_probe_resolver_route.py``): a 3 s stall made the resolver's
    lifetime timer end a query whose answer had arrived (``error``, read as DNS trouble):
    route A ``dmarc=temperror()``, route B ``dkim=temperror``, route C a forged local sender
    without its local_spoof score, all 250. Ruling R36: such an expiry is ``late``, and a
    late rank-0/1 key or ``_dmarc`` lookup is not evaluated: the 451, or the true verdict
    when the stall did not cover the query; never 250 without the evidence."""
    if action == "policy":
        layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (f"_dmarc.{ORGBANK}", "TXT"): ["v=DMARC1; p=reject"]})
    dns.delays.update({f"_dmarc.secure7.{ORGBANK}": 0.1, f"fresh._domainkey.{BANK}": 0.1,
                       f"fresh._domainkey.{LOCAL}": 0.1,
                       f"never._domainkey.{ATTACKER}": 3600.0})
    current = {"peer": OTHER_PEER}
    proxy = await start(lambda: current["peer"], dns=dns, config=PRODUCTION)
    helo = f"mx.{OTHER}"
    author, message = route_message(route)
    await greylist_round(proxy, fake_clock, helo, author)
    stallers = []
    if stalled == "crafted5":
        current["peer"] = ("5.6.30.1", 40000)
        await greylist_round(proxy, fake_clock, helo, f"y@{OTHER}")
        for n in range(5):
            current["peer"] = (f"5.6.30.{n + 1}", 40000)
            dialog = proxy.dialog()
            client = await dialog.__aenter__()
            stallers.append((dialog, client))
            assert await envelope(client, helo, f"y@{OTHER}") == Reply.of(250, "2.0.0 Ok")
            assert (await client.send("DATA")).code == 354
            await client.send_raw(crafted_stall())
        await asyncio.sleep(0.5)
    current["peer"] = OTHER_PEER
    try:
        async with proxy.dialog() as c:
            assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
            assert (await c.send("DATA")).code == 354
            await c.send_raw(message + b".\r\n")
            if stalled == "sleep":
                asyncio.get_running_loop().call_later(0.03, time.sleep, 3.3)
            elif stallers:
                await asyncio.sleep(0.03)
                for _, client in stallers:
                    client.writer.write(b".\r\n")  # all ends of data at once
            reply = await c.reply(timeout=60.0)
        for _, client in stallers:
            await client.reply(timeout=60.0)
    finally:
        for dialog, _ in stallers:
            await dialog.__aexit__(None, None, None)
    await proxy.wait_sessions(timeout=60.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    wire = list(proxy.fake.messages)  # type: ignore[attr-defined]
    if stalled == "control":
        assert the_true_verdict(route, action, reply, record, wire), (reply, record.extra)
        return
    assert reply == UNCHECKED or the_true_verdict(route, action, reply, record, wire), \
        (reply, record.extra)
    if stalled == "sleep":  # the 3.3 s stall always covers the query in flight
        assert reply == UNCHECKED, (reply, record.extra)
