# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R34, section 3: SPF has its own thread pool (``checks.spf.threads`` 32, queue 256,
4 jobs per client network), never shared with the parse and the regex jobs, and a session's
next transaction waits for its previous SPF job before it evaluates. The review's probes at
the production sizes (``pool.threads`` 8, ``pool.queue`` 64, so ``checks.pool.per_network``
2; the SPF lane at its defaults):

- B2: four networks with two sessions each whose MAIL's SPF hangs filled the eight check
  threads, so a fifth network's spoof had its parse starved and DMARC failed open (250);
- B3: the bank's own server reusing its connection after a greylisted RCPT got R33's SPF
  "none" for its next message, and DMARC failed (550);
- the one-network MAIL/RSET route, at production sizes (review M4).
"""
from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_exhaustion_routes import REJECTS, SLOWSPF, UNCHECKED, hanging_spf
from tests.session.test_unchecked_tempfail import spf_hang  # noqa: F401 (a fixture)
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    BANK_PEER,
    LATER,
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

PRODUCTION = {"pool.threads": 8, "pool.queue": 64}  # the SPF lane keeps its defaults
V4 = [(f"5.6.{10 + n}.1", 40000) for n in range(8)]
V6 = [(f"2a01:4f8:0:{n + 1}::1", 40000) for n in range(8)]  # four /64s of one /48


@pytest.mark.parametrize("family", ["v4", "v6"])
async def test_four_networks_of_hanging_spf_cannot_switch_dmarc_off(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, family: str) -> None:
    """Review B2 (probe ``test_probe_few_networks.py``): with the lane the hanging jobs hold
    SPF threads only; the spoof's parse and its own SPF run at once: 550."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    current = {"peer": OTHER_PEER}
    proxy = await start(lambda: current["peer"], dns=FakeDns(records()), config=PRODUCTION)
    assert proxy.deps.config.get("checks.spf.threads") == 32
    hanging_spf(monkeypatch)
    helo, author = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, author)
    addrs = V4 if family == "v4" else V6
    dialogs, clients = [], []
    try:
        for n in range(4):
            for _ in range(2):  # two sessions per network: its whole check-pool share
                current["peer"] = addrs[n]
                dialog = proxy.dialog()
                client = await dialog.__aenter__()
                dialogs.append(dialog)
                clients.append(client)
                await client.expect_banner()
        for client in clients:
            assert (await client.send("EHLO mx.attacker.example")).code == 250
            assert (await client.send(f"MAIL FROM:<x@{SLOWSPF}>")).code == 250
        current["peer"] = OTHER_PEER
        dialog = proxy.dialog()
        spoof = await dialog.__aenter__()
        dialogs.append(dialog)
        assert await envelope(spoof, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await spoof.send("DATA")).code == 354
        started = time.monotonic()
        await spoof.send_raw(plain(author) + b".\r\n")
        reply = await spoof.reply(timeout=30.0)
        took = time.monotonic() - started
    finally:
        for dialog in dialogs:
            await dialog.__aexit__(None, None, None)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply == REJECTS, (reply, record.extra)
    assert record.extra["spf"] == "fail" and record.extra["dmarc"] == "fail(reject)"
    assert took < 2.0  # nothing waited for the hanging jobs


@pytest.mark.parametrize("delay", [0.0, 0.3])
async def test_the_next_message_on_a_reused_connection_keeps_its_spf(
        start: Start, etc_dir: Path, fake_clock: FakeClock, delay: float) -> None:  # noqa: F811
    """Review B3 (probe ``test_probe_spf_next_txn.py``): the bank's own server (in its SPF)
    sends two messages on one connection; the first is greylisted at RCPT, the client sends
    RSET and the next one at once while the first's SPF lookups (300 ms) still run. The
    next transaction waits for that job and evaluates: 250, spf=pass (R33: none, 550)."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    dns = FakeDns(records())
    proxy = await start(BANK_PEER, dns=dns, config=PRODUCTION)
    helo, sender = f"mail.{BANK}", f"statements@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)  # bob's triplet passes from now on
    dns.delays[BANK] = delay  # the bank's SPF TXT lookup
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send(f"EHLO {helo}")).code == 250
        assert (await c.send(f"MAIL FROM:<{sender}>")).code == 250
        assert await c.send("RCPT TO:<carol@example.com>") == LATER  # a new triplet
        assert (await c.send("RSET")).code == 250
        assert (await c.send(f"MAIL FROM:<{sender}>")).code == 250
        assert (await c.send(f"RCPT TO:<{RCPT}>")).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(plain(sender) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.extra.get("dmarc")][-1]
    assert reply == QUEUED, (reply, record.extra)
    assert record.extra["spf"] == "pass" and record.extra["dmarc"] == "pass(reject)"


@pytest.mark.parametrize("attackers", [1, 4])
async def test_mail_rset_cycles_at_production_sizes(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        spf_hang: Callable[[], None], attackers: int) -> None:  # noqa: F811
    """The R31 pool probe at production sizes (review M4, probe
    ``test_probe_spf_pool_defaults.py``, which had a 550 by R33's self-inflicted rule): one
    or four sessions of the spoof's own network, ten MAIL/RSET cycles each whose SPF hangs
    past every budget. One SPF job per session, in the lane: with one session the spoof's
    SPF and parse run and DMARC fails on evidence (550); four sessions hold the network's
    four lane threads, so the spoof's SPF cannot run: not evaluated, 451. Never 250."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\nchecks.spf.timeout_ms = 1500\n')
    proxy = await start(OTHER_PEER, dns=FakeDns(records()), config=PRODUCTION)
    spf_hang()
    helo, author = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, author)
    dialogs = [proxy.dialog() for _ in range(attackers + 1)]
    clients = [await d.__aenter__() for d in dialogs]
    try:
        for c in clients[:-1]:
            await c.expect_banner()
            assert (await c.send(f"EHLO {helo}")).code == 250
            for i in range(10):
                assert (await c.send(f"MAIL FROM:<x{i}@{SLOWSPF}>")).code == 250
                assert (await c.send("RSET")).code == 250
        spoof = clients[-1]
        assert await envelope(spoof, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await spoof.send("DATA")).code == 354
        await spoof.send_raw(plain(author) + b".\r\n")
        reply = await spoof.reply(timeout=30.0)
    finally:
        for d in dialogs:
            await d.__aexit__(None, None, None)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    if attackers == 1:
        assert reply == REJECTS, (reply, record.extra)
        assert record.extra["spf"] == "fail" and record.extra["dmarc"] == "fail(reject)"
    else:
        assert reply == UNCHECKED, (reply, record.extra)
        assert record.extra["spf"] == "unevaluated"


async def test_a_previous_job_that_ends_in_time_leaves_the_spoof_its_spf_fail(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        spf_hang_for: Callable[[float], None]) -> None:
    """Review B1, the other timing: the MAIL/RSET's SPF lookups take 0.5 s, within the
    spoof's budget. The spoof's SPF waits for that job, then fails: 30 + DMARC 30 = 60,
    rejected by the score (R33: SPF none, 30, delivered)."""
    proxy = await start(OTHER_PEER, config=PRODUCTION)
    spf_hang_for(0.5)
    helo, author = f"mx.{OTHER}", f"service@{BANK}"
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
    assert reply.code == 554, (reply, record.extra)
    assert record.extra["spf"] == "fail" and record.extra["dmarc"] == "fail(reject)"


@pytest.fixture
def spf_hang_for(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    """Call it after the proxy started: pyspf's lookups under ``SLOWSPF`` then take
    ``seconds`` and fail; the others keep the fake DNS."""
    import spf  # type: ignore[import-untyped]

    def install(seconds: float) -> None:
        original = spf.DNSLookup

        def lookup(name: str, qtype: str, strict: bool = True, timeout: float = 20) -> object:
            if SLOWSPF in name:
                time.sleep(seconds)
                raise spf.TempError("DNS timeout")
            return original(name, qtype, strict, timeout)
        monkeypatch.setattr(spf, "DNSLookup", lookup)
    return install


async def idle_hanging_spf(proxy: object, current: dict[str, tuple[str, int]],
                           attackers: list[tuple[str, int]]) -> list[object]:
    """One session per attacker address, each with EHLO and one MAIL whose SPF hangs past
    every budget (no RCPT, no data); returns the open dialogs."""
    dialogs: list[object] = []
    clients = []
    for peer in attackers:
        current["peer"] = peer
        dialog = proxy.dialog()  # type: ignore[attr-defined]
        client = await dialog.__aenter__()
        dialogs.append(dialog)
        clients.append(client)
        await client.expect_banner()
        assert (await client.send("EHLO mx.attacker.example")).code == 250
    for client in clients:
        assert (await client.send(f"MAIL FROM:<x@{SLOWSPF}>")).code == 250
    return dialogs


async def legitimate_bank_message(proxy: object, current: dict[str, tuple[str, int]]
                                  ) -> tuple[Reply, dict[str, str]]:
    current["peer"] = BANK_PEER
    helo, sender = f"mail.{BANK}", f"statements@{BANK}"
    async with proxy.dialog() as c:  # type: ignore[attr-defined]
        assert await envelope(c, helo, sender) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(plain(sender) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await asyncio.sleep(0)
    record = [r for r in proxy.maillog  # type: ignore[attr-defined]
              if r.txn is not None and r.mail_from == sender][-1]
    return reply, record.extra


async def test_one_48_of_idle_hanging_spf_cannot_tempfail_other_networks(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        spf_hang: Callable[[], None]) -> None:  # noqa: F811
    """Review I2 (probe ``test_spf_lane_waves``): 64 sessions from 64 /64s of one /48, each
    with one MAIL whose SPF hangs, held the lane's 32 threads and queued 32 "fresh" networks
    ahead of every other network's job: the bank's own legitimate message got 451
    (spf=unevaluated). Ruling R35: admission groups IPv6 by /48, so the /48 holds one share
    (4 threads) and the bank's SPF runs at once: 250, spf=pass."""
    current = {"peer": BANK_PEER}
    proxy = await start(lambda: current["peer"], dns=FakeDns(records()), config=PRODUCTION)
    spf_hang()
    await greylist_round(proxy, fake_clock, f"mail.{BANK}", f"statements@{BANK}")
    attackers = [(f"2a01:4f8:0:{n + 1:x}::1", 40000) for n in range(64)]
    dialogs = await idle_hanging_spf(proxy, current, attackers)
    try:
        await asyncio.sleep(0.2)
        reply, extra = await legitimate_bank_message(proxy, current)
    finally:
        for dialog in dialogs:
            await dialog.__aexit__(None, None, None)  # type: ignore[attr-defined]
    assert reply == QUEUED, (reply, extra)
    assert extra["spf"] == "pass"
