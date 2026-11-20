# SPDX-License-Identifier: GPL-3.0-or-later
"""Relay networks (spec 5.4): the originating address and the checks that evaluate it."""
from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from ipaddress import ip_network
from pathlib import Path
from typing import Any, cast

import pytest
import spf  # type: ignore[import-untyped]

from asspng.auth.results import SpfResult
from asspng.checks.authchecks import SpfCheck
from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.content import SameSubjectCheck
from asspng.checks.dnsbl import DnsblCheck, RwlCheck, rwl_trust
from asspng.checks.droplist import DropList, DroplistCheck
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.greylist import GreylistCheck
from asspng.checks.limits import ConnLimitsCheck
from asspng.checks.penalty_box import PenaltyBox, PenaltyBoxCheck
from asspng.checks.pool import CheckPool
from asspng.checks.ptr import PtrCheck
from asspng.checks.regexfile import RegexLibrary
from asspng.checks.relay import (
    ip_for,
    net_for,
    note_origin,
    originating_ip,
    received_values,
)
from asspng.checks.sender import LocalSpoofCheck
from asspng.net.dns import PtrResult
from asspng.net.ipnet import parse_ip
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.support.fake_dns import FakePtrResolver
from tests.unit.checks.test_content import SHIPPED, message
from tests.unit.checks.test_dnsbl import REV, DnsblEnv, Records, make

RELAY = "relay.example.org"
RELAY_IP = "1.2.3.4"
RELAY_NET = "1.2.3.4/32"
NAMES = [RELAY, RELAY_IP]
ORIGIN = "8.8.4.4"  # the shared test environment's address: its DNSBL names use REV
ORIGIN_NET = "8.8.4.0/24"
V6 = "2a00:1450:4001:80b::200e"


# --- originating_ip -----------------------------------------------------------------------

@pytest.mark.parametrize("received,expected", [
    # Postfix
    ("from mail.sender.example (mail.sender.example [8.8.4.4]) by relay.example.org "
     "(Postfix) with ESMTPS id 4AbC; Thu, 19 Nov 2026 10:00:00 +0100", ORIGIN),
    ("from helo.example (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP",
     ORIGIN),
    # Exim: with and without a name, a port and an address literal as the HELO
    ("from host.sender.example ([8.8.4.4] helo=host.sender.example) by relay.example.org "
     "with esmtps (Exim 4.96) id 1abc", ORIGIN),
    ("from [8.8.4.4] (helo=host.sender.example) by relay.example.org with esmtp (Exim 4.96)",
     ORIGIN),
    ("from host ([8.8.4.4]:51234 helo=[9.9.9.9]) by relay.example.org with esmtp", ORIGIN),
    # Microsoft: the address in parentheses, without brackets (also in the by part)
    ("from EUR01-VE1-obe.outbound.protection.example (8.8.4.4) by relay.example.org "
     "(10.20.30.40) with Microsoft SMTP Server (version=TLS1_2) id 15.20.1", ORIGIN),
    ("from h.example (2a00:1450:4001:80b::200e) by relay.example.org with Microsoft SMTP "
     "Server", V6),
    # IPv6 literals
    ("from h.example (h.example [IPv6:2a00:1450:4001:80b::200e]) by relay.example.org", V6),
    ("from h.example ([2a00:1450:4001:80b::200e]) by relay.example.org", V6),
    # an IPv4-mapped literal is the IPv4 address
    ("from h.example (h.example [::ffff:8.8.4.4]) by relay.example.org", ORIGIN),
    # folded and in another case
    ("FROM h.example\t(h.example [8.8.4.4])\tBY relay.example.org", ORIGIN),
])
def test_originating_ip_formats(received: str, expected: str) -> None:
    assert originating_ip([received], NAMES) == parse_ip(expected)


@pytest.mark.parametrize("received", [
    [],
    ["by relay.example.org with local; Thu, 19 Nov 2026 10:00:00 +0100"],
    ["from unknown by relay.example.org with SMTP"],
    ["(qmail 1234 invoked from network); 19 Nov 2026 10:00:00 -0000"],
    ["from h (h [not-an-address]) by relay.example.org"],
    ["from h (h [10.1.2.3]) by relay.example.org"],  # private
    ["from localhost (localhost [127.0.0.1]) by relay.example.org"],  # loopback
    ["from h (h [169.254.1.1]) by relay.example.org"],  # link-local
    ["from h (h [fe80::1]) by relay.example.org"],  # link-local
    ["from h (h [224.0.0.5]) by relay.example.org"],  # multicast
    ["from h (h [ff02::1]) by relay.example.org"],  # multicast
    ["from h (h [0.0.0.0]) by relay.example.org"],  # unspecified
    ["from h (h [240.0.0.1]) by relay.example.org"],  # reserved
    ["from h (h [203.0.113.5]) by relay.example.org"],  # documentation range
])
def test_originating_ip_none(received: list[str]) -> None:
    assert originating_ip(received, NAMES) is None


def test_only_a_private_origin_is_none_even_with_public_fields_below() -> None:
    received = ["from inner (inner [10.0.0.9]) by relay.example.org",
                "from mail.sender.example (mail.sender.example [8.8.4.4]) by inner"]
    assert originating_ip(received, NAMES) is None


def test_the_field_the_relay_added_wins_over_the_topmost() -> None:
    received = [
        "from relay.example.org (relay.example.org [1.2.3.4]) by fwd.other.example (Postfix)",
        "from mail.sender.example (mail.sender.example [8.8.4.4]) by relay.example.org "
        "(Postfix) with ESMTPS",
        "from inner.sender.example (inner [9.9.9.9]) by mail.sender.example",
    ]
    assert originating_ip(received, NAMES) == parse_ip(ORIGIN)
    assert originating_ip(received, ["Relay.Example.ORG."]) == parse_ip(ORIGIN)
    # no field names the relay: the topmost one
    assert originating_ip(received, ["other.example"]) == parse_ip(RELAY_IP)
    assert originating_ip(received, []) == parse_ip(RELAY_IP)


def test_the_relay_named_by_its_address() -> None:
    received = ["from x (x [9.9.9.9]) by fwd.other.example",
                "from y (y [8.8.4.4]) by [1.2.3.4] with SMTP",
                "from z (z [8.8.8.8]) by [IPv6:2a00:1450:4001:80b::1] with SMTP"]
    assert originating_ip(received, [RELAY_IP]) == parse_ip(ORIGIN)
    assert originating_ip(received, ["2a00:1450:4001:80b:0::1"]) == parse_ip("8.8.8.8")
    assert originating_ip(received, ["relay.Example.org. "]) == parse_ip("9.9.9.9")
    by_name = ["from y (y [8.8.4.4]) by Relay.Example.ORG. (Postfix)"]
    assert originating_ip(by_name, NAMES) == parse_ip(ORIGIN)


def test_received_values_unfold_and_match_the_name_only() -> None:
    header = (b"Received: from a (a [8.8.4.4])\r\n\tby relay.example.org with ESMTP;\r\n"
              b" Thu, 19 Nov 2026 10:00:00 +0100\r\n"
              b"X-Received: by 10.0.0.1 with SMTP\r\n"
              b"Subject: received\r\n"
              b"RECEIVED : from b by c\n"
              b"received:from d by e\r\n")
    assert received_values(header) == [
        "from a (a [8.8.4.4]) by relay.example.org with ESMTP; Thu, 19 Nov 2026 10:00:00 +0100",
        "from b by c", "from d by e"]
    assert received_values(b"") == []
    assert received_values(b" leading continuation\r\nSubject: x\r\n") == []


# --- the session's view -------------------------------------------------------------------

def relay_env(etc_dir: Path, clock: FakeClock, records: Records | None = None,
              origin: str | None = ORIGIN, **system: object) -> DnsblEnv:
    """A relay session from ``RELAY_IP`` whose message came from ``origin``."""
    e = make(etc_dir, clock, records, **system)
    e.session.relay = True
    e.session.client_ip = parse_ip(RELAY_IP)
    e.session.net_key = RELAY_NET
    if origin is not None:
        e.txn.origin_ip = parse_ip(origin)
        e.txn.origin_net = ORIGIN_NET
    return e


def test_note_origin_sets_the_transaction(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, origin=None)
    e.session.ptr = PtrResult(RELAY, False)
    header = (b"Received: from fwd (fwd [9.9.9.9]) by other.example\r\n"
              b"Received: from mail.sender.example (mail.sender.example [8.8.4.4])\r\n"
              b"\tby relay.example.org (Postfix) with ESMTPS;\r\n"
              b"\tThu, 19 Nov 2026 10:00:00 +0100\r\nSubject: x\r\n")
    assert note_origin(e.txn, e.session, header, 24, 64) == parse_ip(ORIGIN)
    assert (e.txn.origin_ip, e.txn.origin_net) == (parse_ip(ORIGIN), ORIGIN_NET)
    # without the PTR name only the relay's address names it: the topmost field
    e.session.ptr = PtrResult(None, False, RELAY)  # unconfirmed names do not count
    assert note_origin(e.txn, e.session, header, 32, 64) == parse_ip("9.9.9.9")
    assert e.txn.origin_net == "9.9.9.9/32"
    by_address = b"Received: from x (x [2a00:1450:4001:80b::200e]) by [1.2.3.4]\r\n" + header
    assert note_origin(e.txn, e.session, by_address, 24, 48) == parse_ip(V6)
    assert e.txn.origin_net == "2a00:1450:4001::/48"
    assert note_origin(e.txn, e.session, b"Subject: x\r\n", 24, 64) is None
    assert (e.txn.origin_ip, e.txn.origin_net) == (None, "")


def test_ip_for_and_net_for(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock)
    assert (ip_for(e.ctx), net_for(e.ctx)) == (parse_ip(ORIGIN), ORIGIN_NET)
    e.txn.origin_ip, e.txn.origin_net = None, ""
    assert (ip_for(e.ctx), net_for(e.ctx)) == (None, "")
    e.ctx.txn = None
    assert (ip_for(e.ctx), net_for(e.ctx)) == (None, "")
    e.session.relay = False
    assert (ip_for(e.ctx), net_for(e.ctx)) == (parse_ip(RELAY_IP), RELAY_NET)


# --- DNSBL and RWL ------------------------------------------------------------------------

LISTED: Records = {(f"{REV}.bl.spamcop.net", "A"): ["127.0.0.2"],
                   ("4.3.2.1.bl.spamcop.net", "A"): ["127.0.0.2"]}


async def test_dnsbl_queries_the_origin_at_header(etc_dir: Path,
                                                  fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, LISTED)
    check = DnsblCheck()
    check.prefetch(e.ctx, Phase.CONNECT)
    assert e.dns.calls == []  # nothing for the relay's own address
    check.prefetch(e.ctx, Phase.HEADER)
    res = await check.run(e.ctx, Phase.HEADER)
    assert res.hit and res.reason == "listed in bl.spamcop.net"
    assert res.ip_net == ORIGIN_NET
    assert e.dns.calls and all(name.startswith(f"{REV}.") for name, _ in e.dns.calls)


async def test_dnsbl_ip_score_goes_to_the_origin_network(etc_dir: Path,
                                                         fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, LISTED)
    nets: list[str] = []

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        nets.append(net)

    errors: list[str] = []
    engine = CheckEngine([DnsblCheck()], sink, lambda name, exc: errors.append(name))
    engine.prefetch(Phase.HEADER, e.ctx)
    decision = await engine.run_phase(Phase.HEADER, e.ctx)
    assert decision.outcome is Outcome.REJECT
    assert nets == [ORIGIN_NET] and errors == []


async def test_dnsbl_without_origin_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, LISTED, origin=None)
    check = DnsblCheck()
    for trigger in (Phase.CONNECT, Phase.HEADER):
        check.prefetch(e.ctx, trigger)
    assert await check.run(e.ctx, Phase.HEADER) == NEUTRAL
    assert e.dns.calls == []


async def test_dnsbl_lookups_belong_to_the_transaction(etc_dir: Path,
                                                       fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, LISTED)
    DnsblCheck().prefetch(e.ctx, Phase.HEADER)
    assert e.ctx.lookups is not None
    e.ctx.lookups.cancel(f"t{e.txn.number}:")  # the transaction ends
    assert await DnsblCheck().run(e.ctx, Phase.HEADER) == NEUTRAL


@pytest.mark.parametrize("answer,relay_hit", [
    (["127.0.0.10"], False), (["127.0.0.11"], False), (["127.0.0.2", "127.0.0.11"], True)])
async def test_pbl_is_ignored_for_the_origin_only(etc_dir: Path, fake_clock: FakeClock,
                                                  answer: list[str], relay_hit: bool) -> None:
    records: Records = {(f"{REV}.zen.spamhaus.org", "A"): answer}
    e = relay_env(etc_dir, fake_clock, records)
    check = DnsblCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    assert (await check.run(e.ctx, Phase.HEADER)).hit is relay_hit
    direct = make(etc_dir, fake_clock, records)  # a direct client at ORIGIN
    check.prefetch(direct.ctx, Phase.CONNECT)
    assert (await check.run(direct.ctx, Phase.HEADER)).hit


async def test_rwl_uses_the_origin(etc_dir: Path, fake_clock: FakeClock) -> None:
    records: Records = {(f"{REV}.list.dnswl.org", "A"): ["127.0.10.3"],
                        ("4.3.2.1.list.dnswl.org", "A"): ["127.0.10.1"]}
    e = relay_env(etc_dir, fake_clock, records)
    check = RwlCheck()
    check.prefetch(e.ctx, Phase.CONNECT)
    assert e.dns.calls == []
    check.prefetch(e.ctx, Phase.HEADER)
    res = await check.run(e.ctx, Phase.HEADER)
    assert not res.hit and res.bonus == -15 and res.reason == "RWL trust 3 (list.dnswl.org)"
    assert await rwl_trust(e.ctx) == 3
    e.txn.origin_ip, e.txn.origin_net = None, ""
    assert await rwl_trust(e.ctx) is None


# --- greylisting, SPF and local spoofing --------------------------------------------------

async def test_greylisting_is_skipped(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock)
    e.txn.mail_from = Address("alice", "remote.example")
    e.txn.current_rcpt = Address("bob", "example.com")
    engine = CheckEngine([GreylistCheck()], _no_sink, _raise)
    assert (await engine.run_phase(Phase.RCPT, e.ctx)).outcome is Outcome.CONTINUE
    assert await e.store.keys("grey:*") == []
    e.session.relay = False
    assert (await engine.run_phase(Phase.RCPT, e.ctx)).outcome is Outcome.TEMPFAIL


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


def spf_env(etc_dir: Path, clock: FakeClock, pool: CheckPool, sender: str = "a@example.com",
            origin: str | None = ORIGIN) -> DnsblEnv:
    e = relay_env(etc_dir, clock, origin=origin)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, pool=pool)
    e.session.helo = RELAY
    local, _, domain = sender.partition("@")
    e.txn.mail_from = Address(local, domain) if sender else None
    return e


async def test_spf_evaluates_the_origin_at_header(etc_dir: Path, fake_clock: FakeClock,
                                                  pool: CheckPool,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def check2(**kwargs: Any) -> tuple[str, str]:
        calls.append(kwargs)
        return "fail", ""

    monkeypatch.setattr(spf, "check2", check2)
    e = spf_env(etc_dir, fake_clock, pool)
    check = SpfCheck()
    assert "relay" not in check.exempt
    check.prefetch(e.ctx, Phase.MAIL)  # the relay's own address is never evaluated
    check.prefetch(e.ctx, Phase.HEADER)
    res = await check.run(e.ctx, Phase.HEADER)
    assert [(c["i"], c["s"], c["h"]) for c in calls] == [(ORIGIN, "a@example.com", "")]
    assert res.hit and res.reason == "SPF fail for example.com"
    assert e.txn.auth.spf == SpfResult("fail", "example.com", "mailfrom")


async def test_spf_null_sender_and_no_origin(etc_dir: Path, fake_clock: FakeClock,
                                             pool: CheckPool,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(spf, "check2", lambda **k: calls.append(k) or ("pass", ""))
    e = spf_env(etc_dir, fake_clock, pool, sender="")
    check = SpfCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    await check.run(e.ctx, Phase.HEADER)
    assert e.txn.auth.spf == SpfResult("none", "", "helo")  # ruling R21b: no HELO for relays
    e = spf_env(etc_dir, fake_clock, pool, origin=None)
    check.prefetch(e.ctx, Phase.HEADER)
    assert await check.run(e.ctx, Phase.HEADER) == NEUTRAL
    assert e.txn.auth.spf is None and calls == []


async def test_spf_of_a_direct_client_still_starts_at_mail(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
        monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(spf, "check2", lambda **k: calls.append(k) or ("pass", ""))
    e = spf_env(etc_dir, fake_clock, pool)
    e.session.relay = False
    check = SpfCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    assert await check.run(e.ctx, Phase.HEADER) == NEUTRAL  # nothing started at HEADER
    check.prefetch(e.ctx, Phase.MAIL)
    assert not (await check.run(e.ctx, Phase.HEADER)).hit
    assert [(c["i"], c["h"]) for c in calls] == [(RELAY_IP, RELAY)]


def test_local_spoof_runs_for_relays() -> None:
    assert LocalSpoofCheck().exempt == {"trusted", "authenticated"}


# --- DROP and PTR -------------------------------------------------------------------------

def drop_env(etc_dir: Path, clock: FakeClock, origin: str | None = ORIGIN) -> DnsblEnv:
    e = relay_env(etc_dir, clock, origin=origin)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, droplist=DropList(
        [ip_network("1.2.3.0/24"), ip_network("8.8.4.0/24")]))
    return e


async def test_droplist_checks_the_origin_at_header(etc_dir: Path,
                                                    fake_clock: FakeClock) -> None:
    e = drop_env(etc_dir, fake_clock)
    check = DroplistCheck()
    assert check.phases == {Phase.CONNECT, Phase.HEADER} and check.exempt == {"trusted"}
    assert await check.run(e.ctx, Phase.CONNECT) == NEUTRAL  # not the relay itself
    res = await check.run(e.ctx, Phase.HEADER)
    assert res.hit and res.reply == Reply.of(554, "5.7.1 Access denied")
    assert res.reason == "originating network on Spamhaus DROP"
    assert res.ip_net == ORIGIN_NET
    e.session.relay = False  # a direct client is checked at CONNECT only
    assert await check.run(e.ctx, Phase.HEADER) == NEUTRAL
    res = await check.run(e.ctx, Phase.CONNECT)
    assert res.hit and res.reason == "client network on Spamhaus DROP"
    assert res.ip_net == RELAY_NET
    assert await DroplistCheck().run(drop_env(etc_dir, fake_clock, None).ctx,
                                     Phase.HEADER) == NEUTRAL


def ptr_env(etc_dir: Path, clock: FakeClock, results: dict[str, PtrResult],
            origin: str | None = ORIGIN) -> tuple[DnsblEnv, FakePtrResolver]:
    e = relay_env(etc_dir, clock, origin=origin)
    resolver = FakePtrResolver(results)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, ptr=resolver,
                                         regex=RegexLibrary.load(SHIPPED)[0])
    e.session.ptr = PtrResult(RELAY, False)  # the relay's own name is fine
    return e, resolver


async def run_ptr(e: DnsblEnv) -> CheckResult:
    check = PtrCheck()
    check.prefetch(e.ctx, Phase.CONNECT)
    check.prefetch(e.ctx, Phase.HEADER)
    return await check.run(e.ctx, Phase.HEADER)


async def test_ptr_of_the_origin(etc_dir: Path, fake_clock: FakeClock) -> None:
    e, resolver = ptr_env(etc_dir, fake_clock, {})
    assert PtrCheck().exempt == {"trusted", "authenticated"}
    res = await run_ptr(e)
    assert res.hit and res.reason == "no PTR record" and res.ip_net == ORIGIN_NET
    assert (res.msg_score, res.ip_score) == (10, 10)
    assert resolver.lookups == [parse_ip(ORIGIN)]
    e, _ = ptr_env(etc_dir, fake_clock, {ORIGIN: PtrResult("dsl-8-8-4-4.dyn.example", False)})
    res = await run_ptr(e)
    assert res.hit and res.reason == "generic PTR dsl-8-8-4-4.dyn.example"
    assert res.ip_net == ORIGIN_NET
    e, _ = ptr_env(etc_dir, fake_clock, {ORIGIN: PtrResult("mail.sender.example", False)})
    assert await run_ptr(e) == NEUTRAL
    e, _ = ptr_env(etc_dir, fake_clock, {ORIGIN: PtrResult(None, True)})
    assert await run_ptr(e) == NEUTRAL


async def test_ptr_without_origin_or_lookup_is_neutral(etc_dir: Path,
                                                       fake_clock: FakeClock) -> None:
    e, resolver = ptr_env(etc_dir, fake_clock, {}, origin=None)
    assert await run_ptr(e) == NEUTRAL and resolver.lookups == []
    e, resolver = ptr_env(etc_dir, fake_clock, {})
    assert await PtrCheck().run(e.ctx, Phase.HEADER) == NEUTRAL  # never prefetched


async def test_ptr_of_a_direct_client_is_the_sessions(etc_dir: Path,
                                                      fake_clock: FakeClock) -> None:
    e, resolver = ptr_env(etc_dir, fake_clock, {})
    e.session.relay = False
    e.session.ptr = PtrResult(None, False)
    res = await run_ptr(e)
    assert res.hit and res.reason == "no PTR record" and res.ip_net == RELAY_NET
    assert resolver.lookups == []


# --- same subject -------------------------------------------------------------------------

async def test_same_subject_scores_the_origin_network(etc_dir: Path,
                                                      fake_clock: FakeClock) -> None:
    for origin, net, skipped in ((ORIGIN, ORIGIN_NET, False), (None, "", True)):
        e = relay_env(etc_dir, fake_clock, origin=origin)
        e.txn.message = cast(Any, object())  # parsed() only needs it to be set
        assert e.ctx.services is not None
        e.ctx.services.regex = RegexLibrary.load(SHIPPED)[0]
        message(e, f"Repeated {origin}")
        found = [await SameSubjectCheck().run(e.ctx, Phase.HEADER) for _ in range(6)][-1]
        assert found.hit and found.ip_net == net and found.skip_ip_score is skipped


# --- IP score and the penalty box ---------------------------------------------------------

class Hit:
    """A check that always hits with IP score 5 and no network of its own; it borrows the
    settings of the penalty_box check."""

    name = "penalty_box"
    phases = frozenset(Phase)
    exempt: frozenset[str] = frozenset()

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        return CheckResult(True, ip_score=5, reason="r")


async def test_no_ip_score_ever_reaches_the_relay(etc_dir: Path,
                                                  fake_clock: FakeClock) -> None:
    nets: list[str] = []

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        nets.append(net)

    engine = CheckEngine([Hit()], sink, _raise)
    system = {"checks.penalty_box.mode": "monitor"}
    e = relay_env(etc_dir, fake_clock, **system)
    e.session.client_ip = parse_ip("10.0.0.25")  # a backup MX in the LAN
    e.session.net_key = "10.0.0.25/32"
    await engine.run_phase(Phase.HEADER, e.ctx)
    assert nets == [ORIGIN_NET]  # results without a network: the origin's
    e.txn.origin_ip, e.txn.origin_net = None, ""
    await engine.run_phase(Phase.HEADER, e.ctx)
    e.ctx.txn = None
    await engine.run_phase(Phase.CONNECT, e.ctx)
    assert nets == [ORIGIN_NET]  # unknown origin: nobody
    e = relay_env(etc_dir, fake_clock, **system)
    e.session.auth_user = "u@example.com"
    await engine.run_phase(Phase.HEADER, e.ctx)
    assert nets == [ORIGIN_NET]


async def test_the_penalty_box_never_refuses_a_relay(etc_dir: Path,
                                                     fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock)
    box = PenaltyBox(e.store, threshold=50, score_cap=100, score_ttl_s=86400,
                     ladder_s=[3600], history_s=86400, clock=fake_clock.now)
    await box.block(RELAY_NET, 3600, "manual")
    check = PenaltyBoxCheck(box)
    assert check.exempt == {"trusted", "relay"}
    e.ctx.txn = None
    engine = CheckEngine([check], _no_sink, _raise)
    assert (await engine.run_phase(Phase.CONNECT, e.ctx)).outcome is Outcome.CONTINUE
    e.session.relay = False
    assert (await engine.run_phase(Phase.CONNECT, e.ctx)).outcome is Outcome.TEMPFAIL


async def test_the_connection_limits_skip_a_relay(etc_dir: Path,
                                                  fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, **{"limits.net.concurrent": 1})
    for _ in range(3):
        e.tracker.acquire(RELAY_NET)
    check = ConnLimitsCheck()
    assert check.exempt == {"relay"}
    e.ctx.txn = None
    assert (await CheckEngine([check], _no_sink, _raise).run_phase(
        Phase.CONNECT, e.ctx)).outcome is Outcome.CONTINUE
    assert await e.store.get("rl:conn:" + RELAY_NET) is None  # not even counted
    e.session.relay = False
    nets: list[str] = []

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        nets.append(net)

    assert (await CheckEngine([check], sink, _raise).run_phase(
        Phase.CONNECT, e.ctx)).outcome is Outcome.TEMPFAIL
    assert nets == [RELAY_NET]  # a direct client from that network is limited and scored


async def _no_sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
    raise AssertionError(f"unexpected IP score {score} for {net}")


def _raise(name: str, exc: BaseException) -> None:
    raise AssertionError(f"check {name} failed: {exc!r}")
