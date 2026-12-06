# SPDX-License-Identifier: GPL-3.0-or-later
"""Relay networks (spec 5.4): the originating address and the checks that evaluate it."""
from __future__ import annotations

import dataclasses
import time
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
    admission_net,
    ip_for,
    net_for,
    note_origin,
    originating_ip,
    received_values,
)
from asspng.checks.sender import LocalSpoofCheck
from asspng.net.dns import PtrResult
from asspng.net.ipnet import IPAddress, NetworkSet, parse_ip
from asspng.net.lookup import Answer
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.support.fake_dns import FakePtrResolver
from tests.unit.checks.test_content import SHIPPED, message
from tests.unit.checks.test_dnsbl import REV, DnsblEnv, Records, make
from tests.support.timing import scaled

RELAY = "relay.example.org"
RELAY_IP = "1.2.3.4"
RELAY_NET = "1.2.3.4/32"
ORIGIN = "8.8.4.4"  # the shared test environment's address: its DNSBL names use REV
ORIGIN_NET = "8.8.4.0/24"
V6 = "2a00:1450:4001:80b::200e"
# The relay networks: the relay's own and an internal hop of a provider's forwarding farm.
RELAYS = NetworkSet([ip_network("1.2.3.0/24"), ip_network("10.1.1.0/24"),
                     ip_network("2a01:4f8:1::/48")])


def is_relay(address: IPAddress) -> bool:
    return address in RELAYS


# --- originating_ip: the from part of one field -------------------------------------------

@pytest.mark.parametrize("received,expected", [
    # Postfix
    ("from mail.sender.example (mail.sender.example [8.8.4.4]) by relay.example.org "
     "(Postfix) with ESMTPS id 4AbC; Thu, 19 Nov 2026 10:00:00 +0100", ORIGIN),
    ("from helo.example (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP",
     ORIGIN),
    ("from [9.9.9.9] (unknown [8.8.4.4]) by relay.example.org (Postfix)", ORIGIN),
    # Exim: with and without a name, a port and an address literal as the HELO
    ("from host.sender.example ([8.8.4.4] helo=host.sender.example) by relay.example.org "
     "with esmtps (Exim 4.96) id 1abc", ORIGIN),
    ("from [8.8.4.4] (helo=host.sender.example) by relay.example.org with esmtp (Exim 4.96)",
     ORIGIN),
    ("from host ([8.8.4.4]:51234 helo=[9.9.9.9]) by relay.example.org with esmtp", ORIGIN),
    ("from host ([8.8.4.4] helo=[9.9.9.9]) by relay.example.org with esmtp", ORIGIN),
    ("from [8.8.4.4] (helo=[9.9.9.9]) by relay.example.org with esmtp", ORIGIN),
    ("from [8.8.4.4]:51234 (helo=[192.168.1.10]) by relay.example.org with esmtp", ORIGIN),
    ("from [IPv6:2a00:1450:4001:80b::200e] (helo=[192.168.1.10]) by relay.example.org", V6),
    # Microsoft: the address in parentheses, without brackets (also in the by part), after
    # the EHLO name, which may be an address literal
    ("from EUR01-VE1-obe.outbound.protection.example (8.8.4.4) by relay.example.org "
     "(10.20.30.40) with Microsoft SMTP Server (version=TLS1_2) id 15.20.1", ORIGIN),
    ("from h.example (2a00:1450:4001:80b::200e) by relay.example.org with Microsoft SMTP "
     "Server", V6),
    ("from [9.9.9.9] (8.8.4.4) by relay.example.org with Microsoft SMTP Server", ORIGIN),
    ("from [192.168.1.10] (8.8.4.4) by relay.example.org with Microsoft SMTP Server", ORIGIN),
    ("from [IPv6:2a00:1450::1] (2a00:1450:4001:80b::200e) by relay.example.org", V6),
    # qmail: the HELO, then the address
    ("from unknown (HELO [9.9.9.9]) (8.8.4.4) by relay.example.org with SMTP", ORIGIN),
    ("from unknown (HELO mail.sender.example) (8.8.4.4) by relay.example.org with SMTP",
     ORIGIN),
    # a HELO marker counts only inside a comment, where Exim and qmail write it: an EHLO
    # name that spells one cannot hide the real address or bring its own forward
    ("from helo (8.8.4.4) by relay.example.org with Microsoft SMTP Server", ORIGIN),
    # IPv6 literals
    ("from h.example (h.example [IPv6:2a00:1450:4001:80b::200e]) by relay.example.org", V6),
    ("from h.example ([2a00:1450:4001:80b::200e]) by relay.example.org", V6),
    # an IPv4-mapped literal is the IPv4 address
    ("from h.example (h.example [::ffff:8.8.4.4]) by relay.example.org", ORIGIN),
    # folded and in another case
    ("FROM h.example\t(h.example [8.8.4.4])\tBY relay.example.org", ORIGIN),
])
def test_originating_ip_formats(received: str, expected: str) -> None:
    assert originating_ip([received], is_relay) == parse_ip(expected)


@pytest.mark.parametrize("received", [
    [],
    ["by relay.example.org with local; Thu, 19 Nov 2026 10:00:00 +0100"],
    ["from unknown by relay.example.org with SMTP"],
    ["(qmail 1234 invoked from network); 19 Nov 2026 10:00:00 -0000"],
    ["from h (h [not-an-address]) by relay.example.org"],
    ["from h (helo=[8.8.4.4]) by relay.example.org"],  # only a HELO literal
    ["from h (h [10.1.2.3]) by relay.example.org"],  # private
    ["from h (h [169.254.1.1]) by relay.example.org"],  # link-local
    ["from h (h [fe80::1]) by relay.example.org"],  # link-local
    ["from h (h [224.0.0.5]) by relay.example.org"],  # multicast
    ["from h (h [ff02::1]) by relay.example.org"],  # multicast
    ["from h (h [0.0.0.0]) by relay.example.org"],  # unspecified
    ["from h (h [240.0.0.1]) by relay.example.org"],  # reserved
    ["from h (h [203.0.113.5]) by relay.example.org"],  # documentation range
    # an address outside any comment is not read (only Exim's first-token literal is)
    ["from helo= [8.8.4.4] by relay.example.org"],
    ["from h [8.8.4.4] by relay.example.org"],
    # Exim writes helo= right before the literal: with a space it is a candidate (private)
    ["from [8.8.4.4] (helo= [192.168.1.10]) by relay.example.org with esmtp"],
    # ruling R38d: a HELO that is no plain token gives no origin
    ["from [9.9.9.9]helo= (8.8.4.4) by relay.example.org with Microsoft SMTP Server"],
])
def test_originating_ip_none(received: list[str]) -> None:
    assert originating_ip(received, is_relay) is None


# --- originating_ip: the from part follows the relay MTA's layout (ruling R25c) ---------
# The sender controls its HELO, its PTR name and ident text; the relay writes the layout. The
# real client address here is 6.6.6.6, every other address is the sender's choice.

FORGED = "from x (x [9.9.9.9]) by mail.attacker.example"
REAL = "6.6.6.6"


@pytest.mark.parametrize("received", [
    # C2: a "by" inside the comment (a PTR name ending in .by) does not end the from part
    ["from [9.9.9.9] (mail.by [6.6.6.6]) by backup.example.com (Postfix) with ESMTP id X; "
     "Thu, 19 Nov 2026 10:00:00 +0100"],
    ["from mail.by (mail.by [6.6.6.6]) by backup.example.com (Postfix) with ESMTP id X"],
    ["from [9.9.9.9] (mail.by [6.6.6.6]:51234) by backup.example.com (Postfix)"],
    ["from [9.9.9.9] (spam.by [6.6.6.6] (may be forged)) by relay.example.org "
     "(8.17.1/8.17.1) with ESMTP id X"],
    # ... so a loopback or relay-network HELO literal cannot send the walk into forged fields
    ["from [127.0.0.1] (mail.by [6.6.6.6]) by backup.example.com (Postfix)", FORGED],
    ["from [1.2.3.77] (mail.by [6.6.6.6]) by backup.example.com (Postfix)", FORGED],
    # ... nor a private one turn the field into no origin
    ["from [10.0.0.1] (mail.by [6.6.6.6]) by backup.example.com (Postfix)"],
    # ident: Exim's ident=user, qmail's TCPREMOTEINFO user@address
    ["from [6.6.6.6] (port=1234 helo=x ident=y) by relay.example.org with esmtp"],
    ["from h ([6.6.6.6] helo=x ident=y) by relay.example.org with esmtp"],
    ["from unknown (HELO x) (evil@6.6.6.6) by relay.example.org with SMTP"],
    ["from unknown (HELO [9.9.9.9]) (evil@6.6.6.6) by relay.example.org with SMTP"],
    # nothing after the relay's by counts (a for part, or a sender line folded into the field)
    ["from h (unknown [6.6.6.6]) by r (Postfix) with ESMTP id X for <a@[9.9.9.9]>; date"],
    ["from x (unknown [6.6.6.6]) by backup.example.com (Postfix) with ESMTP id X; "
     "Thu, 19 Nov 2026 10:00:00 +0100 (y [9.9.9.9])"],
    # IPv4-mapped loopback is a hop of the relay
    ["from h (h [::ffff:127.0.0.1]) by r", "from y (y [6.6.6.6]) by z"],
])
def test_the_layout_decides_not_the_senders_names(received: list[str]) -> None:
    assert originating_ip(received, is_relay) == parse_ip(REAL)


@pytest.mark.parametrize("received", [
    # R25c read past these HELOs ("skipped whole, whatever it holds"): ruling R38d reads
    # only a strictly shaped from part, so a HELO that is no plain token or a whole address
    # literal gives no origin (SPF is then no evidence, ruling R38b)
    "from helo=[9.9.9.9] (unknown [6.6.6.6]) by backup.example.com (Postfix)",
    "from [9.9.9.9](helo= (6.6.6.6) by relay.example.org with Microsoft SMTP Server",
    "from [9.9.9.9]) (unknown [6.6.6.6]) by relay.example.org (Postfix)",
    "from x ) (unknown [6.6.6.6]) by relay.example.org (Postfix)",
    "from x ) (unknown [6.6.6.6] helo=[9.9.9.9]) by relay.example.org",
    # an ident that is no plain token (M-c)
    "from [6.6.6.6] (port=1234 helo=x ident=[9.9.9.9]) by relay.example.org with esmtp",
    "from h ([6.6.6.6] helo=x ident=[9.9.9.9]) by relay.example.org with esmtp",
    # the qmail HELO with blanks or parentheses
    "from unknown (HELO x by [9.9.9.9]) (6.6.6.6) by relay.example.org with SMTP",
    "from unknown (HELO x)) ((9.9.9.9) (6.6.6.6) by relay.example.org with SMTP",
    # no "by": the match must end at the MTA's own "by"
    "from h (unknown [6.6.6.6]) with ESMTP for <a@[9.9.9.9]>",
])
def test_a_from_part_the_layout_never_writes_gives_no_origin(received: str) -> None:
    assert originating_ip([received], is_relay) is None


def test_a_received_field_folded_with_a_sender_line_keeps_the_relays_address() -> None:
    header = (b"Received: from x (unknown [6.6.6.6])\r\n\tby backup.example.com (Postfix) "
              b"with ESMTP id X;\r\n\tThu, 19 Nov 2026 10:00:00 +0100\r\n"
              b" (y [9.9.9.9])\r\nSubject: s\r\n")
    assert originating_ip(received_values(header), is_relay) == parse_ip(REAL)


def test_the_parser_stays_linear() -> None:
    import time
    started = time.perf_counter()
    for value in ("from x " + "(helo=[1.1.1.1]) " * 20000 + "(6.6.6.6) by r",
                  "from x " + "(" * 120000 + "[6.6.6.6]" + ")" * 120000 + " by r",
                  "from x " + ") " * 100000 + "(y [6.6.6.6]) by r",
                  "from x (" + "by " * 80000 + "[6.6.6.6]) by r",
                  "from " + "x" * 250000 + " (y [6.6.6.6]) by r",
                  "from x (" + "y" * 250000 + " [6.6.6.6]) by r"):
        assert originating_ip([value], is_relay) is None  # no strictly shaped from part
    assert time.perf_counter() - started < scaled(2.0)


# --- originating_ip: the walk down the trusted chain (ruling R25) ------------------------

def test_a_forged_lower_field_naming_the_relay_is_ignored() -> None:
    received = ["from evil (unknown [6.6.6.6]) by backup.example.com (Postfix)",
                "from good ([9.9.9.9]) by [1.2.3.4]",
                "from good ([9.9.9.9]) by static.4.3.2.1.isp.example"]
    assert originating_ip(received, is_relay) == parse_ip("6.6.6.6")


def test_a_content_filter_hop_on_loopback_is_walked_past() -> None:
    received = ["from localhost (localhost [127.0.0.1]) by backup.example.com (Postfix)",
                "from localhost ([::1]) by backup.example.com (amavisd-new)",
                "from mail.sender.example (mail.sender.example [8.8.4.4]) by "
                "backup.example.com (Postfix)",
                "from inner (inner [9.9.9.9]) by mail.sender.example"]
    assert originating_ip(received, is_relay) == parse_ip(ORIGIN)


def test_hops_inside_the_relay_networks_are_walked_past() -> None:
    received = ["from fwd-out (fwd-out [1.2.3.4]) by fwd-final.provider.example",
                "from fwd-in (fwd-in [10.1.1.7]) by fwd-out.provider.example",
                "from fwd-v6 (fwd-v6 [IPv6:2a01:4f8:1::25]) by fwd-in.provider.example",
                "from localhost (localhost [127.0.0.1]) by fwd-v6.provider.example",
                "from mail.sender.example (mail.sender.example [8.8.4.4]) by "
                "fwd-mx.provider.example",
                "from inner (inner [9.9.9.9]) by mail.sender.example"]
    assert originating_ip(received, is_relay) == parse_ip(ORIGIN)
    assert originating_ip(received, lambda address: False) == parse_ip(RELAY_IP)


def test_a_private_hop_outside_the_relay_networks_ends_the_walk() -> None:
    received = ["from inner (inner [10.0.0.9]) by relay.example.org",
                "from mail.sender.example (mail.sender.example [8.8.4.4]) by inner"]
    assert originating_ip(received, is_relay) is None


def test_an_unreadable_field_ends_the_walk() -> None:
    received = ["from unknown by backup.example.com with SMTP",
                "from mail.sender.example (mail.sender.example [8.8.4.4]) by unknown"]
    assert originating_ip(received, is_relay) is None
    received = ["from fwd (fwd [1.2.3.5]) by backup.example.com",
                "(qmail 1234 invoked from network); 19 Nov 2026 10:00:00 -0000",
                "from mail.sender.example (mail.sender.example [8.8.4.4]) by fwd"]
    assert originating_ip(received, is_relay) is None


def test_only_relay_hops_and_at_most_twenty_fields() -> None:
    hop = "from fwd (fwd [1.2.3.5]) by fwd.provider.example"
    origin = "from mail.sender.example (mail.sender.example [8.8.4.4]) by fwd"
    assert originating_ip([hop] * 3, is_relay) is None
    assert originating_ip([hop] * 19 + [origin], is_relay) == parse_ip(ORIGIN)
    assert originating_ip([hop] * 20 + [origin], is_relay) is None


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
    header = (b"Received: from fwd (fwd [1.2.3.9]) by relay.example.org\r\n"
              b"Received: from mail.sender.example (mail.sender.example [8.8.4.4])\r\n"
              b"\tby fwd.example.org (Postfix) with ESMTPS;\r\n"
              b"\tThu, 19 Nov 2026 10:00:00 +0100\r\n"
              b"Received: from good ([9.9.9.9]) by [1.2.3.4]\r\nSubject: x\r\n")
    assert note_origin(e.txn, header, is_relay, 24, 64) == parse_ip(ORIGIN)
    assert (e.txn.origin_ip, e.txn.origin_net) == (parse_ip(ORIGIN), ORIGIN_NET)
    # without the relay networks the relay's own hop is the topmost public address
    assert note_origin(e.txn, header, lambda address: False, 32, 64) == parse_ip("1.2.3.9")
    assert e.txn.origin_net == "1.2.3.9/32"
    v6 = b"Received: from x (x [2a00:1450:4001:80b::200e]) by relay.example.org\r\n"
    assert note_origin(e.txn, v6, is_relay, 24, 48) == parse_ip(V6)
    assert e.txn.origin_net == "2a00:1450:4001::/48"
    assert note_origin(e.txn, b"Subject: x\r\n", is_relay, 24, 64) is None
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
    key = f"t{e.txn.number}:dnsbl:zen.spamhaus.org"
    assert isinstance(await e.ctx.lookups.get(key), Answer)
    e.ctx.lookups.cancel(f"t{e.txn.number}:")  # the transaction ends
    with pytest.raises(KeyError):  # (since review I6 a check's run starts a missing lookup)
        await e.ctx.lookups.get(key)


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
    e.ctx.services = dataclasses.replace(e.ctx.services, spf_pool=pool)  # the SPF lane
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
    # ruling R38b: no SPF evidence, never "positively not run"
    assert e.txn.auth.spf == SpfResult("none", "example.com", "mailfrom") and calls == []


async def test_spf_of_a_direct_client_still_starts_at_mail(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
        monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(spf, "check2", lambda **k: calls.append(k) or ("pass", ""))
    e = spf_env(etc_dir, fake_clock, pool)
    e.session.relay = False
    check = SpfCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    assert e.ctx.lookups is not None
    with pytest.raises(KeyError):  # nothing started at HEADER
        await e.ctx.lookups.get(f"t{e.txn.number}:spf")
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
    # BODY: the IP scores of the end-of-DATA phases are sent when it ends (ruling R34)
    system = {"checks.penalty_box.mode": "monitor"}
    e = relay_env(etc_dir, fake_clock, **system)
    e.session.client_ip = parse_ip("10.0.0.25")  # a backup MX in the LAN
    e.session.net_key = "10.0.0.25/32"
    await engine.run_phase(Phase.BODY, e.ctx)
    assert nets == [ORIGIN_NET]  # results without a network: the origin's
    e.txn.origin_ip, e.txn.origin_net = None, ""
    await engine.run_phase(Phase.BODY, e.ctx)
    e.ctx.txn = None
    await engine.run_phase(Phase.CONNECT, e.ctx)
    assert nets == [ORIGIN_NET]  # unknown origin: nobody
    e = relay_env(etc_dir, fake_clock, **system)
    e.session.auth_user = "u@example.com"
    await engine.run_phase(Phase.BODY, e.ctx)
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


@pytest.mark.parametrize("run", ["[8.8.4.4]", "helo=[9.9.9.9]", "x[1.1.1.1]"])
def test_a_long_run_of_literals_parses_in_linear_time(run: str) -> None:
    """Review I5 (NB1): the helo=/ident= test once sliced the run before every literal, which
    is quadratic on the event loop (about 1 s for a 256 KB run)."""
    count = 256 * 1024 // len(run)
    value = (f"from host ([8.8.4.4] {run * count}) by relay.example.org with esmtp; "
             "Thu, 19 Nov 2026 10:00:00 +0100")
    started = time.perf_counter()
    found = originating_ip([value], is_relay)
    took = time.perf_counter() - started
    assert found is None  # ruling R38d: no strictly shaped Exim comment
    assert took < scaled(0.1)


async def _no_sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
    raise AssertionError(f"unexpected IP score {score} for {net}")


def _raise(name: str, exc: BaseException) -> None:
    raise AssertionError(f"check {name} failed: {exc!r}")


@pytest.mark.parametrize("client,expected", [
    ("2a01:4f8:0:1::1", "2a01:4f8::/48"),
    ("2a01:4f8:0:ffff::7", "2a01:4f8::/48"),
    ("2a01:4f8:1::1", "2a01:4f8:1::/48"),
])
def test_ipv6_clients_are_admitted_by_their_48(etc_dir: Path, fake_clock: FakeClock,
                                               client: str, expected: str) -> None:
    """Ruling R35 (review I2): the three pools key an IPv6 client by
    ``checks.admission.ipv6_prefix`` (48): 64 /64s of one /48 are one network there."""
    e = make(etc_dir, fake_clock, {})
    e.session.client_ip = parse_ip(client)
    e.session.net_key = f"{client}/64"
    assert admission_net(e.ctx) == expected


def test_ipv4_keys_and_the_prefix_setting(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = make(etc_dir, fake_clock, {})
    e.session.net_key = "203.0.113.0/24"
    assert admission_net(e.ctx) == "203.0.113.0/24"  # IPv4: unchanged
    wide = make(etc_dir, fake_clock, {}, **{"checks.admission.ipv6_prefix": 56})
    wide.session.client_ip = parse_ip("2a01:4f8:0:1::1")
    assert admission_net(wide.ctx) == "2a01:4f8::/56"


def test_a_relay_is_admitted_by_its_origin_grouped_the_same_way(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = relay_env(etc_dir, fake_clock, origin=None)
    e.txn.origin_ip = parse_ip("2a01:4f8:0:9::1")
    e.txn.origin_net = "2a01:4f8:0:9::/64"
    assert admission_net(e.ctx) == "2a01:4f8::/48"
    unknown = relay_env(etc_dir, fake_clock, origin=None)
    unknown.session.client_ip = parse_ip("2001:db8:5:6::25")
    assert admission_net(unknown.ctx) == "2001:db8:5::/48"  # the relay's own address
    v4 = relay_env(etc_dir, fake_clock)
    assert admission_net(v4.ctx) == ORIGIN_NET


@pytest.mark.parametrize("received", [
    # review R37 I1: a HELO with blanks, written by the relay's MTA as it came
    "from a by x (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP id 4AbC",
    "from a by (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP id 4AbC",
    "from x (y [10.1.2.3]) by z (unknown [8.8.4.4]) by relay.example.org (Postfix)",
    "from x (y [9.9.9.9]) by z (unknown [8.8.4.4]) by relay.example.org (Postfix)",
    # review R38c N1: an unbalanced "(" in the HELO put the MTA's own "by" at depth 1, and
    # the for clause's payload chose the origin again
    'from x (y [9.9.9.9] (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP id '
    '4A for <"x) ([9.9.9.9]) by (y"@example.com>; Thu, 19 Nov 2026',
    'from mx.a.example ([8.8.4.4] helo=x() by relay.example.org with esmtp (Exim 4.96) '
    '(envelope-from <"x) ([9.9.9.9]) by (y"@bank.example.net>) id 1abc',
    # the Exim helo= route: text before a literal in the client's HELO
    "from mx.a.example ([8.8.4.4] helo=x[9.9.9.9]) by relay.example.org with esmtp",
    "from [8.8.4.4] (helo=x[9.9.9.9]) by relay.example.org with esmtp (Exim 4.96)",
    # review R38d M2: an address-literal HELO followed by the client's own "by" and a
    # mimicked from part; the layout without a reverse name matches up to that "by" (its
    # comment is optional), so only the MTA's own "by" after it refuses the field
    "from [9.9.9.9] by junk (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP "
    "id 4AbC for <bob@example.com>; Thu, 19 Nov 2026",
])
def test_a_from_part_with_the_senders_own_syntax_gives_no_origin(received: str) -> None:
    """Ruling R38d: the origin is read only from a from part that matches its layout's
    strict grammar up to the MTA's own "by": plain tokens where the client or DNS wrote a
    name, the address literal exactly where the MTA writes it. A HELO with blanks,
    parentheses or brackets gives no origin (ruling R38b makes that safe)."""
    assert originating_ip([received], is_relay) is None


@pytest.mark.parametrize("received", [
    # review R38 F1: a "by" the sender wrote after the MTA's own one (Exim's envelope-from,
    # the "for" clause) gives no origin; nothing written there is read for the address
    'from mx.a.example ([8.8.4.4] helo=mx.a.example) by relay.example.org with esmtp '
    '(Exim 4.96) (envelope-from <"x) ([9.9.9.9]) by (y"@bank.example.net>) id 1abc for '
    'bob@example.com; Thu, 19 Nov 2026',
    'from mx.a.example ([8.8.4.4] helo=mx.a.example) by relay.example.org with esmtp '
    '(Exim 4.96) (envelope-from <x) ([9.9.9.9]) by (y@bank.example.net>) id 1abc',
    'from mail.a.example (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP id '
    '4AbC for <"x) ([9.9.9.9]) by (y"@example.com>; Thu, 19 Nov 2026 10:00:00 +0100',
    'from mail.a.example (unknown [8.8.4.4]) by relay.example.org (Postfix) with ESMTP id '
    '4AbC for <"(z [9.9.9.9]) by y"@example.com>; Thu, 19 Nov 2026 10:00:00 +0100',
])
def test_a_by_after_the_mtas_own_gives_no_origin(received: str) -> None:
    assert originating_ip([received], is_relay) is None


@pytest.mark.parametrize("received", [
    "from mx.a.example ([8.8.4.4] helo=[1.2.3.4]) by relay.example.org with esmtp",
    "from [8.8.4.4] (helo=[1.2.3.4]) by relay.example.org with esmtp (Exim 4.96)",
    # a for clause without a "by" is not read: its literal neither hides nor chooses
    "from h (unknown [8.8.4.4]) by r (Postfix) with ESMTP id X for <a@[9.9.9.9]>; date",
])
def test_a_whole_address_literal_as_exim_helo_stays_as_before(received: str) -> None:
    assert originating_ip([received], is_relay) == parse_ip(ORIGIN)


ORDINARY_LAYOUTS = {
    "postfix": "from {helo} (mail.sender.example [8.8.4.4]) by relay.example.org (Postfix) "
               "with ESMTP id 4AbC for <bob@example.com>; Thu, 19 Nov 2026",
    "postfix unknown": "from {helo} (unknown [8.8.4.4]) by relay.example.org (Postfix)",
    "postfix TLS": "from {helo} (mx.a.example [8.8.4.4]) (using TLSv1.3 with cipher "
                   "TLS_AES_256_GCM_SHA384 (256/256 bits) key-exchange X25519 "
                   "server-signature RSA-PSS (2048 bits) server-digest SHA256) (No client "
                   "certificate requested) by relay.example.org (Postfix) with ESMTPS id 4AbC",
    # review R38d I1: Postfix writes the curve or the size after the key exchange and
    # signature names
    "postfix TLS ECDSA": "from {helo} (mx.a.example [8.8.4.4]) (using TLSv1.3 with cipher "
                         "TLS_AES_256_GCM_SHA384 (256/256 bits) key-exchange X25519 "
                         "server-signature ECDSA (P-256) server-digest SHA256) (No client "
                         "certificate requested) by relay.example.org (Postfix) with ESMTPS",
    "postfix TLS ECDHE": "from {helo} (mx.a.example [8.8.4.4]) (using TLSv1.2 with cipher "
                         "ECDHE-RSA-AES256-GCM-SHA384 (256/256 bits) key-exchange ECDHE "
                         "(P-256) server-signature RSA-PSS (2048 bits) server-digest SHA256) "
                         "(No client certificate requested) by relay.example.org (Postfix)",
    "postfix TLS DHE": "from {helo} (mx.a.example [8.8.4.4]) (using TLSv1.2 with cipher "
                       "DHE-RSA-AES256-GCM-SHA384 (256/256 bits) key-exchange DHE (2048 "
                       "bits) server-signature RSA-PSS (2048 bits) server-digest SHA256) "
                       "(No client certificate requested) by relay.example.org (Postfix)",
    "exim": "from mx.a.example ([8.8.4.4] helo={helo}) by relay.example.org with esmtps "
            "(TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <x@a.example>) "
            "id 1abc-0001 for bob@example.com; Thu, 19 Nov 2026",
    "exim without rdns": "from [8.8.4.4] (helo={helo}) by relay.example.org with esmtp "
                         "(Exim 4.96) (envelope-from <x@a.example>) id 1abc",
    "sendmail": "from {helo} (mx.a.example [8.8.4.4]) by relay.example.org "
                "(8.15.2/8.15.2/Debian-22) with ESMTP id 4AJ for <bob@example.com>",
    "sendmail forged": "from {helo} (mx.a.example [8.8.4.4] (may be forged)) by "
                       "relay.example.org (8.17.1/8.17.1) with ESMTP id X",
    "microsoft": "from {helo} (8.8.4.4) by EX2.example.com (10.0.0.2) with Microsoft SMTP "
                 "Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id "
                 "15.20.1 via Frontend Transport; Thu, 19 Nov 2026",
    "qmail": "from unknown (HELO {helo}) (8.8.4.4) by relay.example.org with SMTP; 19 Nov 2026",
    # ruling R38f: CommuniGate Pro writes the client's address first, its HELO in a comment
    "communigate": "from [8.8.4.4] (HELO {helo}) by relay.example.org (CommuniGate Pro SMTP "
                   "6.3.12) with ESMTP id 12345 for bob@example.com; Thu, 19 Nov 2026",
    "communigate ehlo": "from [8.8.4.4] (EHLO {helo}) by relay.example.org (CommuniGate Pro "
                        "SMTP 6.3.12) with ESMTPS id 12345 for bob@example.com",
}


@pytest.mark.parametrize("layout", list(ORDINARY_LAYOUTS))
def test_every_ordinary_layout_reads_its_origin(layout: str) -> None:
    assert originating_ip([ORDINARY_LAYOUTS[layout].format(helo="mx.a.example")],
                          is_relay) == parse_ip(ORIGIN)


@pytest.mark.parametrize("char", list("()[]\"<>;") + [" "])
@pytest.mark.parametrize("layout", list(ORDINARY_LAYOUTS))
def test_one_forbidden_character_in_the_helo_gives_no_origin(layout: str, char: str) -> None:
    helo = f"mx{char}a.example"
    assert originating_ip([ORDINARY_LAYOUTS[layout].format(helo=helo)], is_relay) is None


TLS_FIELD = ("from mx.a.example (mx.a.example [8.8.4.4]) (using TLSv1.3 with cipher "
             "TLS_AES_256_GCM_SHA384 (256/256 bits) {parts}) (Client did not present a "
             "certificate) by relay.example.org (Postfix) with ESMTPS id 4AbC")


@pytest.mark.parametrize("parts", [
    "key-exchange X25519 server-signature ECDSA (P-384) server-digest SHA384",
    "key-exchange ECDHE (P-521) server-signature ECDSA (P-521) server-digest SHA512",
    "key-exchange X448 server-signature ED25519",
    "key-exchange X25519 server-signature RSA-PSS (4096 bits) server-digest SHA256 "
    "client-signature ECDSA (P-256) client-digest SHA256",
    "key-exchange X25519 client-signature RSA-PSS (2048 bits)",
])
def test_postfixs_tls_comment_forms_read_the_origin(parts: str) -> None:
    """Ruling R38e: after the key exchange and each signature name Postfix may write the
    curve or the size in parentheses; these are MTA text, read as such."""
    assert originating_ip([TLS_FIELD.format(parts=parts)], is_relay) == parse_ip(ORIGIN)


@pytest.mark.parametrize("parts", [
    "key-exchange X25519 server-signature ECDSA (P-256;) server-digest SHA256",
    "key-exchange ECDHE (P 256) server-signature RSA-PSS (2048 bits)",
    "key-exchange ECDHE (P-256)) server-signature RSA-PSS (2048 bits)",
    "key-exchange DHE (2048 bits\\) server-signature RSA-PSS (2048 bits)",
    "key-exchange DHE (<2048> bits) server-signature RSA-PSS (2048 bits)",
    "key-exchange X25519 server-signature ECDSA (P-256) (P-256) server-digest SHA256",
    "key-exchange X25519 server-signature ECDSA [P-256] server-digest SHA256",
    "key-exchange X25519 server-signature ECDSA (\"P-256\") server-digest SHA256",
    # a field Postfix does not write after the names
    "key-exchange X25519 server-signature ECDSA (P-256) server-curve P-256",
])
def test_a_tls_comment_postfix_never_writes_gives_no_origin(parts: str) -> None:
    assert originating_ip([TLS_FIELD.format(parts=parts)], is_relay) is None


def test_a_client_certificate_comment_gives_no_origin() -> None:
    """The client chose the certificate's CN and issuer (spec 5.4)."""
    received = ("from mx.a.example (mx.a.example [8.8.4.4]) (using TLSv1.3 with cipher "
                "TLS_AES_256_GCM_SHA384 (256/256 bits) key-exchange X25519 server-signature "
                "RSA-PSS (2048 bits) server-digest SHA256 client-signature ECDSA (P-256) "
                "client-digest SHA256) (Client CN \"mx.a.example\", Issuer \"R3\" (not "
                "verified)) by relay.example.org (Postfix) with ESMTPS id 4AbC")
    assert originating_ip([received], is_relay) is None


@pytest.mark.parametrize("verb", ["HELO", "EHLO", "helo", "Ehlo"])
@pytest.mark.parametrize("helo", ["[9.9.9.9]", "[1.2.3.4]", "[IPv6:2001:4860::1]",
                                  "mx.a.example", "9.9.9.9"])
def test_communigates_field_reads_the_address_it_writes_first(verb: str, helo: str) -> None:
    """Ruling R38f: CommuniGate Pro writes ``from [ADDR] (HELO name) by``. The literal in
    the HELO comment is the client's; the Postfix layout read it as the address (a comment
    with a name before the literal) and the client chose the origin."""
    received = (f"from [8.8.4.4] ({verb} {helo}) by relay.example.org (CommuniGate Pro SMTP "
                "6.3.12) with ESMTP id 12345 for bob@example.com; Thu, 19 Nov 2026")
    assert originating_ip([received], is_relay) == parse_ip(ORIGIN)


@pytest.mark.parametrize("received", [
    # a HELO comment never stands for Postfix's reverse name, whatever comes first
    "from mx.a.example (HELO [9.9.9.9]) by relay.example.org (Postfix) with ESMTP id 4AbC",
    "from [8.8.4.4] (ehlo [9.9.9.9]:25) by relay.example.org (CommuniGate Pro SMTP 6.3)",
    # a CommuniGate HELO with the client's own syntax: the qmail layout read the address
    # after it, so a qmail name is a plain name, never a literal
    "from [8.8.4.4] (HELO x) (9.9.9.9) by relay.example.org (CommuniGate Pro SMTP 6.3)",
    "from [8.8.4.4] (HELO x) (a@9.9.9.9) by relay.example.org (CommuniGate Pro SMTP 6.3)",
    "from [8.8.4.4] (HELO x) (unknown [9.9.9.9]) by relay.example.org (CommuniGate Pro)",
    # a CommuniGate HELO that mimics the MTA's "by": the further-"by" rule
    "from [9.9.9.9] (HELO x) by y (unknown [8.8.4.4]) by relay.example.org (Postfix)",
    # a reverse name "helo" (the sender's own PTR) now reads as a HELO comment: no origin
    # (ruling R38f; ruling R25b read 8.8.4.4 here)
    "from [9.9.9.9] (helo [8.8.4.4] (may be forged)) by relay.example.org (8.17.1/8.17.1)",
    # CommuniGate's other forms read nothing, as before
    "from [8.8.4.4] (account bob@example.com HELO [9.9.9.9]) by relay.example.org "
    "(CommuniGate Pro SMTP 6.3) with ESMTPSA id 1",
    "from mx.a.example ([8.8.4.4] verified) by relay.example.org (CommuniGate Pro SMTP 5.4)",
])
def test_a_helo_comment_never_chooses_the_origin(received: str) -> None:
    assert originating_ip([received], is_relay) is None


@pytest.mark.parametrize("received", [
    "from mx.a.example (mx.a.example [8.8.4.4]) (using TLSv1.3 with cipher "
    "TLS_AES_256_GCM_SHA384 (256/256 bits) key-exchange X25519 server-signature RSA-PSS "
    "(2048 bits) server-digest SHA256) (No client certificate requested) by "
    "relay.example.org (Postfix) with ESMTPS id 4AbC for <bob@example.com>; Thu, 19 Nov 2026",
    "from mx.a.example ([8.8.4.4] helo=mx.a.example) by relay.example.org with esmtps "
    "(TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <x@a.example>) id "
    "1abc-0001 for bob@example.com; Thu, 19 Nov 2026 10:00:00 +0100",
    "from [8.8.4.4] (helo=mx.a.example) by relay.example.org with esmtp (Exim 4.96) "
    "(envelope-from <x@a.example>) id 1abc for bob@example.com; Thu, 19 Nov 2026",
])
def test_the_real_layouts_hold_one_by(received: str) -> None:
    assert originating_ip([received], is_relay) == parse_ip(ORIGIN)
