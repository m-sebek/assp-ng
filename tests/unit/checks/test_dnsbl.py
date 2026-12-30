# SPDX-License-Identifier: GPL-3.0-or-later
"""DNS blocklists (DNSBL) and the DNS allowlist (RWL)."""
from __future__ import annotations

import asyncio
import dataclasses
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import cast

import pytest

from asspng.auth.dkim_pool import DkimPool
from asspng.config.policy import PolicyResolver
from asspng.smtp.address import Address
from asspng.checks.base import CheckResult, Phase
from asspng.checks.dnsbl import (
    DnsblAlerts,
    DnsblCheck,
    RwlCheck,
    Zone,
    classify,
    is_pbl,
    parse_zones,
    query_name,
    rwl_trust,
)
from asspng.checks.droplist import DropList
from asspng.checks.lookups import Lookups
from asspng.checks.pool import CheckPool
from asspng.checks.regex_pool import RegexPool
from asspng.checks.regexfile import RegexLibrary
from asspng.checks.services import CheckServices
from asspng.domains.index import DomainIndex
from asspng.net.ipnet import parse_ip
from asspng.net.lookup import Answer
from tests.conftest import FakeClock
from tests.support.fake_dns import FakeDns, FakePtrResolver
from tests.unit.checks.test_limits import Env

ZEN = "zen.spamhaus.org"
IP = "8.8.4.4"
REV = "4.4.8.8"

Records = Mapping[tuple[str, str], Answer | Sequence[str]]


class DnsblEnv(Env):
    def __init__(self, etc_dir: Path, clock: FakeClock, dns: FakeDns,
                 system: dict[str, object] | None = None,
                 policy: dict[str, object] | None = None) -> None:
        super().__init__(etc_dir, clock, system=system)
        if policy:  # recipient-level settings come from the policy layers
            snap = dataclasses.replace(self.ctx.config, default_layer=MappingProxyType(
                {**self.ctx.config.default_layer, **policy}))
            resolver = PolicyResolver(snap)
            self.ctx.config = snap
            self.ctx.default_policy = resolver.default_policy()
            self.txn.policy = resolver.for_recipient(Address("bob", "example.com"))
        self.session.client_ip = parse_ip(IP)  # public: private clients are never queried
        self.alerts: list[tuple[str, str]] = []
        self.health: list[str] = []
        self.dns = dns
        self.ptr = FakePtrResolver()
        self.ctx.lookups = Lookups()
        self.ctx.services = CheckServices(
            dns=dns, pool=cast(CheckPool, None), spf_pool=cast(CheckPool, None),
            dkim=cast(DkimPool, None), regex_pool=cast(RegexPool, None),
            psl=None,  # type: ignore[arg-type]
            domains=lambda: DomainIndex([]), hostname="mx.proxy.test",
            listener_addresses=frozenset(), alert=lambda e, m: self.alerts.append((e, m)),
            health=self.health.append, regex=RegexLibrary({}), droplist=DropList.empty(),
            dnsbl_alerts=DnsblAlerts(lambda e, m: self.alerts.append((e, m)), clock.now),
            ptr=self.ptr)


def make(etc_dir: Path, clock: FakeClock, records: Records | None = None,
         policy: dict[str, object] | None = None, **system: object) -> DnsblEnv:
    return DnsblEnv(etc_dir, clock, FakeDns(records or {}), system=system or None,
                    policy=policy)


async def run_dnsbl(env: DnsblEnv) -> CheckResult:
    check = DnsblCheck()
    check.prefetch(env.ctx, Phase.CONNECT)
    return await check.run(env.ctx, Phase.HEADER)


def test_parse_zones() -> None:
    assert parse_zones(["a.example", "b.example=>2", "c.Example=>0.5=>v6"]) == [
        Zone("a.example", 1.0, False), Zone("b.example", 2.0, False),
        Zone("c.example", 0.5, True)]


@pytest.mark.parametrize("bad", ["", "a.example=>", "a.example=>x", "a.example=>0",
                                 "a.example=>-1", "a.example=>nan", "a.example=>inf",
                                 "a.example=>1=>v4", "a.example=>1=>v6=>x", "a.example.",
                                 "=>1", "bad zone"])
def test_parse_zones_rejects(bad: str) -> None:
    with pytest.raises(ValueError, match="zone"):
        parse_zones([bad])


def test_query_name() -> None:
    assert query_name(parse_ip(IP), ZEN) == f"{REV}.{ZEN}"
    name = query_name(parse_ip("2001:db8::1"), "z.example")
    assert name == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.z.example"


def test_classify_tables() -> None:
    assert classify(ZEN, ["127.0.0.2"]) == "listed"
    assert classify(ZEN, ["127.0.0.11"]) == "listed"
    assert classify(ZEN, ["127.0.0.12"]) == "clean"
    assert classify(ZEN, ["127.255.255.254"]) == "error"
    assert classify(ZEN, ["127.255.255.252"]) == "error"
    assert classify(ZEN, ["127.0.0.2", "127.255.255.255"]) == "error"
    assert classify(ZEN, ["192.0.2.1"]) == "clean"
    assert classify("bl.example", ["127.0.0.2"]) == "listed"
    assert classify("bl.example", ["127.0.0.254"]) == "listed"
    assert classify("bl.example", ["127.0.0.1"]) == "clean"
    assert classify("bl.example", ["127.0.0.255"]) == "clean"
    assert classify("bl.example", ["10.0.0.2", "::1", "junk"]) == "clean"
    assert classify("bl.example", ["127.255.255.254"]) == "error"
    assert classify("list.dnswl.org", ["127.0.0.255"]) == "error"
    assert classify("list.dnswl.org", ["127.0.3.2"]) == "listed"
    assert classify("bl.example", []) == "clean"


def test_is_pbl() -> None:
    assert is_pbl(ZEN, ["127.0.0.10"]) and is_pbl(ZEN, ["127.0.0.2", "127.0.0.11"])
    assert not is_pbl(ZEN, ["127.0.0.2"]) and not is_pbl("bl.example", ["127.0.0.10"])


async def test_single_weight_one_listing_blocks(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.bl.spamcop.net", "A"): ["127.0.0.2"]})
    res = await run_dnsbl(env)
    assert res.hit and not res.score_only
    assert (res.msg_score, res.ip_score) == (100, 100)
    assert res.reason == "listed in bl.spamcop.net"
    assert env.txn.log["dnsbl"] == "bl.spamcop.net"
    check = DnsblCheck()
    assert check.name == "dnsbl" and check.phases == {Phase.HEADER}
    assert check.exempt == {"trusted", "authenticated"}


async def test_partial_scores_only(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.z.example", "A"): ["127.0.0.2"]},
               **{"dnsbl.zones": ["z.example=>0.4", "y.example=>1"]})
    res = await run_dnsbl(env)
    assert res.hit and res.score_only
    assert (res.msg_score, res.ip_score) == (50, 50)
    assert res.reason == "partially listed in z.example"


@pytest.mark.parametrize("zone", ["dnsbl-1.uceprotect.net", "bl.spameatingmonkey.net"])
async def test_a_strict_list_of_the_default_does_not_block_alone(
        etc_dir: Path, fake_clock: FakeClock, zone: str) -> None:
    """v1 wrote these weights as divisors (2 and 1.2 of the limit), so one listing only scored."""
    env = make(etc_dir, fake_clock, {(f"{REV}.{zone}", "A"): ["127.0.0.2"]})
    res = await run_dnsbl(env)
    assert res.hit and res.score_only
    assert res.reason == f"partially listed in {zone}"


async def test_the_strict_lists_of_the_default_block_together(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {
        (f"{REV}.dnsbl-1.uceprotect.net", "A"): ["127.0.0.2"],
        (f"{REV}.bl.spameatingmonkey.net", "A"): ["127.0.0.2"]})
    res = await run_dnsbl(env)
    assert res.hit and not res.score_only


async def test_two_hits_reach_max_hits(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock,
               {(f"{REV}.a.example", "A"): ["127.0.0.2"],
                (f"{REV}.b.example", "A"): ["127.0.0.3"]},
               **{"dnsbl.zones": ["a.example=>0.2", "b.example=>0.2", "c.example=>1"]})
    res = await run_dnsbl(env)
    assert res.hit and not res.score_only and res.reason == "listed in a.example,b.example"
    assert env.txn.log["dnsbl"] == "a.example,b.example"


async def test_clean_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock)
    assert not (await run_dnsbl(env)).hit
    assert "dnsbl" not in env.txn.log


async def test_spamhaus_public_resolver_code_is_neutral_and_alerts_once(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.{ZEN}", "A"): ["127.255.255.254"]})
    assert not (await run_dnsbl(env)).hit
    env.ctx.lookups = Lookups()
    fake_clock.advance(600)
    assert not (await run_dnsbl(env)).hit
    assert len(env.alerts) == 1
    event, message = env.alerts[0]
    assert event == "dnsbl-error" and ZEN in message and "127.255.255.254" in message
    assert "resolver" in message and IP not in message
    assert env.health == ["dnsbl_error", "dnsbl_error"]
    fake_clock.advance(3600)
    env.ctx.lookups = Lookups()
    await run_dnsbl(env)
    assert len(env.alerts) == 2


async def test_dns_failure_and_timeout_are_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.{ZEN}", "A"): Answer("error")})
    assert not (await run_dnsbl(env)).hit and env.alerts == []
    slow = make(etc_dir, fake_clock, {(f"{REV}.bl.spamcop.net", "A"): ["127.0.0.2"]},
                policy={"checks.dnsbl.timeout_ms": 50})
    slow.dns.delay_s = 0.5
    assert not (await run_dnsbl(slow)).hit


async def test_ipv6_client_queries_only_v6_zones(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock)
    env.session.client_ip = parse_ip("2606:4700::1")
    await run_dnsbl(env)
    zones = {name.split("7.4.6.0.6.2.", 1)[1] for name, _ in env.dns.calls}
    assert zones == {ZEN, "dnsbl-1.uceprotect.net"}


async def test_lookups_start_at_connect(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock)
    DnsblCheck().prefetch(env.ctx, Phase.CONNECT)
    RwlCheck().prefetch(env.ctx, Phase.CONNECT)
    await asyncio.sleep(0.01)
    names = {name for name, _ in env.dns.calls}
    assert f"{REV}.{ZEN}" in names and f"{REV}.list.dnswl.org" in names
    assert len(env.dns.calls) == 6 + 1
    assert all(t == "A" for _, t in env.dns.calls)


async def test_prefetch_ignores_later_triggers(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock)
    DnsblCheck().prefetch(env.ctx, Phase.MAIL)
    await asyncio.sleep(0.01)
    assert env.dns.calls == []


@pytest.mark.parametrize("trust,bonus", [(0, 0), (1, -5), (2, -10), (3, -15)])
async def test_rwl_bonus_by_trust(etc_dir: Path, fake_clock: FakeClock, trust: int,
                                  bonus: int) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.list.dnswl.org", "A"): [f"127.0.5.{trust}"]})
    check = RwlCheck()
    check.prefetch(env.ctx, Phase.CONNECT)
    res = await check.run(env.ctx, Phase.HEADER)
    assert not res.hit and res.bonus == bonus
    if bonus:
        assert res.reason == f"RWL trust {trust} (list.dnswl.org)"
    assert check.name == "rwl" and check.phases == {Phase.HEADER}
    assert check.exempt == {"trusted", "authenticated"}
    assert await rwl_trust(env.ctx) == trust


async def test_rwl_not_listed_and_no_lookups(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock)
    check = RwlCheck()
    check.prefetch(env.ctx, Phase.CONNECT)
    res = await check.run(env.ctx, Phase.HEADER)
    assert res.bonus == 0 and not res.hit
    assert await rwl_trust(env.ctx) is None
    assert await rwl_trust(make(etc_dir, fake_clock).ctx) is None  # started late: not listed


# --- review I6: a check off in the default policy and on for the recipient -----------------

async def test_dnsbl_run_starts_the_lookups_when_not_prefetched(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.{ZEN}", "A"): ["127.0.0.2"]})
    res = await DnsblCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and res.reason == f"listed in {ZEN}"


async def test_rwl_run_and_trust_start_the_lookups_when_not_prefetched(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    records = {(f"{REV}.list.dnswl.org", "A"): ["127.0.5.2"]}
    env = make(etc_dir, fake_clock, records)
    assert (await RwlCheck().run(env.ctx, Phase.HEADER)).bonus == -10
    assert await rwl_trust(make(etc_dir, fake_clock, records).ctx) == 2  # greylisting at RCPT


async def test_rwl_trust_starts_no_lookup_when_rwl_is_off_for_the_recipient(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.list.dnswl.org", "A"): ["127.0.5.2"]},
               policy={"checks.rwl.mode": "off"})
    assert await rwl_trust(env.ctx) is None
    await asyncio.sleep(0.01)
    assert env.dns.calls == []


async def test_rwl_query_limit_code_is_error(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.list.dnswl.org", "A"): ["127.0.0.255"]})
    check = RwlCheck()
    check.prefetch(env.ctx, Phase.CONNECT)
    res = await check.run(env.ctx, Phase.HEADER)
    assert res.bonus == 0
    assert await rwl_trust(env.ctx) is None
    assert len(env.alerts) == 1 and "list.dnswl.org" in env.alerts[0][1]


async def test_rwl_trust_times_out(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.list.dnswl.org", "A"): ["127.0.5.3"]},
               policy={"checks.rwl.timeout_ms": 50})
    env.dns.delay_s = 0.5
    RwlCheck().prefetch(env.ctx, Phase.CONNECT)
    assert await rwl_trust(env.ctx) is None


async def test_rwl_highest_trust_of_several_zones(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock,
               {(f"{REV}.a.example", "A"): ["127.0.0.1", "127.0.0.2"],
                (f"{REV}.b.example", "A"): ["127.0.0.3"]},
               **{"rwl.zones": ["a.example", "b.example"]})
    RwlCheck().prefetch(env.ctx, Phase.CONNECT)
    assert await rwl_trust(env.ctx) == 3


def test_alerts_once_per_zone_and_hour() -> None:
    sent: list[tuple[str, str]] = []
    now = [0.0]
    alerts = DnsblAlerts(lambda e, m: sent.append((e, m)), lambda: now[0])
    alerts.error(ZEN, "127.255.255.252")
    alerts.error(ZEN, "127.255.255.255")
    alerts.error("list.dnswl.org", "127.0.0.255")
    assert len(sent) == 2 and "typo" in sent[0][1] and "excessive" not in sent[0][1]
    now[0] = 3601
    alerts.error(ZEN, "127.255.255.255")
    assert len(sent) == 3 and "excessive" in sent[2][1]


@pytest.mark.parametrize("ip", ["10.1.2.3", "127.0.0.1", "169.254.1.1", "fe80::1", "::1",
                                "::ffff:10.0.0.1"])
async def test_private_clients_are_never_queried(etc_dir: Path, fake_clock: FakeClock,
                                                 ip: str) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.bl.spamcop.net", "A"): ["127.0.0.2"]})
    env.session.client_ip = parse_ip(ip)
    assert not (await run_dnsbl(env)).hit
    rwl = RwlCheck()
    rwl.prefetch(env.ctx, Phase.CONNECT)
    res = await rwl.run(env.ctx, Phase.HEADER)
    assert not res.hit and res.bonus == 0
    assert await rwl_trust(env.ctx) is None
    await asyncio.sleep(0.01)
    assert env.dns.calls == []


@pytest.mark.parametrize("answer", ["127.0.5.4", "127.0.5.255", "127.0.0.2"])
async def test_rwl_trust_above_three_is_not_a_listing(etc_dir: Path, fake_clock: FakeClock,
                                                      answer: str) -> None:
    env = make(etc_dir, fake_clock, {(f"{REV}.list.dnswl.org", "A"): [answer]})
    check = RwlCheck()
    check.prefetch(env.ctx, Phase.CONNECT)
    res = await check.run(env.ctx, Phase.HEADER)
    if answer == "127.0.0.2":  # 127.0.0.2 is trust 2 (category 0): still valid
        assert res.bonus == -10
        return
    assert res.bonus == 0 and not res.hit
    assert await rwl_trust(env.ctx) is None
