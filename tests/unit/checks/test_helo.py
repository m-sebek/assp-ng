# SPDX-License-Identifier: GPL-3.0-or-later
"""Forged HELO and HELO format checks."""
from __future__ import annotations

import time
from pathlib import Path
from typing import cast

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.psl import PublicSuffixList
from asspng.checks.base import Phase
from asspng.checks.dnsbl import DnsblAlerts
from asspng.checks.droplist import DropList
from asspng.checks.helo import HeloForgedCheck, HeloFormatCheck
from asspng.checks.pool import CheckPool
from asspng.checks.regex_pool import RegexPool
from asspng.checks.regexfile import RegexFile, RegexLibrary
from asspng.checks.services import CheckServices
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.net.ipnet import parse_ip
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.support.fake_dns import FakeDns, FakePtrResolver
from tests.unit.checks.test_limits import Env
from tests.unit.checks.test_shipped_regex import SHIPPED


def make_helo_env(etc_dir: Path, clock: FakeClock, helo: str | None) -> Env:
    env = Env(etc_dir, clock)
    library, _ = RegexLibrary.load(SHIPPED)
    index = DomainIndex([DomainEntry("example.com", True), DomainEntry("other.test", False)])
    env.ctx.services = CheckServices(
        dns=FakeDns(), pool=cast(CheckPool, None), spf_pool=cast(CheckPool, None),
        dkim=cast(DkimPool, None), regex_pool=cast(RegexPool, None),
        psl=cast(PublicSuffixList, None),
        domains=lambda: index, hostname="mx.proxy.test",
        listener_addresses=frozenset({parse_ip("198.51.100.5")}),
        alert=lambda e, m: None, health=lambda e: None, regex=library,
        droplist=DropList.empty(), dnsbl_alerts=DnsblAlerts(lambda e, m: None, time.time),
        ptr=FakePtrResolver())
    env.session.helo = helo
    return env


async def test_forged_own_hostname(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "MX.Proxy.Test.")
    check = HeloForgedCheck()
    res = await check.run(env.ctx, Phase.MAIL)
    assert res.hit and res.reply == Reply.of(554, "5.7.1 Forged HELO")
    assert res.reason == "forged HELO mx.proxy.test"
    assert check.name == "helo_forged" and check.phases == {Phase.MAIL}
    assert check.exempt == {"trusted", "authenticated", "relay"}


async def test_forged_local_domain_and_subdomain(etc_dir: Path, fake_clock: FakeClock) -> None:
    for name in ("example.com", "mail.example.com", "a.b.example.com", "other.test"):
        env = make_helo_env(etc_dir, fake_clock, name)
        assert (await HeloForgedCheck().run(env.ctx, Phase.MAIL)).hit, name


async def test_subdomain_of_exact_only_domain_is_not_forged(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "mail.other.test")
    assert not (await HeloForgedCheck().run(env.ctx, Phase.MAIL)).hit


async def test_forged_own_address_literal(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "[198.51.100.5]")
    assert (await HeloForgedCheck().run(env.ctx, Phase.MAIL)).hit


async def test_foreign_names_pass(etc_dir: Path, fake_clock: FakeClock) -> None:
    for name in ("mail.foreign.org", "[203.0.113.9]", "[IPv6:2001:db8::1]", None, "[bad"):
        env = make_helo_env(etc_dir, fake_clock, name)
        assert not (await HeloForgedCheck().run(env.ctx, Phase.MAIL)).hit, name


async def test_second_hit_adds_no_second_ip_score(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "mx.proxy.test")
    check = HeloForgedCheck()
    first = await check.run(env.ctx, Phase.MAIL)
    second = await check.run(env.ctx, Phase.MAIL)
    assert first.hit and not first.skip_ip_score
    assert second.hit and second.skip_ip_score and second.reply == first.reply
    assert "helo_forged" in env.session.flags


async def test_format_invalid_names(etc_dir: Path, fake_clock: FakeClock) -> None:
    check = HeloFormatCheck()
    assert check.name == "helo_format" and check.phases == {Phase.HEADER}
    assert check.exempt == {"trusted", "authenticated", "relay"}
    for name in ("localhost", "192.0.2.99", "pc"):
        env = make_helo_env(etc_dir, fake_clock, name)
        res = await check.run(env.ctx, Phase.HEADER)
        assert res.hit, name
        assert res.reason == f"invalid HELO {name}"


async def test_format_weak_rule_scores_half(etc_dir: Path, fake_clock: FakeClock) -> None:
    """Review I9: invalid-helo.txt's ``\\.user=>0.5`` alone gives half the score."""
    env = make_helo_env(etc_dir, fake_clock, "dsl.user.example")
    res = await HeloFormatCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (5, 5) and res.score_only
    assert res.reason == "invalid HELO dsl.user.example"


async def test_format_weights_add_up_and_round(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "dsl.user.example")
    assert env.ctx.services is not None
    env.ctx.services.regex = RegexLibrary({
        "invalid-helo": RegexFile.parse("invalid-helo", "dsl=>0.5\nuser=>0.5\n")[0]})
    res = await HeloFormatCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (0, 0)  # full: the engine's settings
    env.ctx.services.regex = RegexLibrary({
        "invalid-helo": RegexFile.parse("invalid-helo", "dsl=>0.04\n")[0]})
    assert not (await HeloFormatCheck().run(env.ctx, Phase.HEADER)).hit  # rounds to 0


async def test_format_client_literal_and_good_name_pass(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    for name in ("[192.0.2.7]", "mail.example.org", "Mail.Example.Org.", None):
        env = make_helo_env(etc_dir, fake_clock, name)
        assert not (await HeloFormatCheck().run(env.ctx, Phase.HEADER)).hit, name


async def test_format_foreign_address_literals_hit(etc_dir: Path, fake_clock: FakeClock) -> None:
    for name in ("[203.0.113.9]", "[IPv6:2001:db8::1]", "[bad"):
        env = make_helo_env(etc_dir, fake_clock, name)
        res = await HeloFormatCheck().run(env.ctx, Phase.HEADER)
        assert res.hit and res.reason == "address literal HELO", name


async def test_format_client_own_ipv6_literal_passes(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "[IPv6:2001:db8::7]")
    env.session.client_ip = parse_ip("2001:db8::7")
    assert not (await HeloFormatCheck().run(env.ctx, Phase.HEADER)).hit


async def test_format_bad_syntax_hits(etc_dir: Path, fake_clock: FakeClock) -> None:
    for name in ("my_host.example.com", "a b.example.com", "-a.example.com", "a-.example.com",
                 "a..example.com", "a" * 64 + ".example.com", "café.example.com"):
        env = make_helo_env(etc_dir, fake_clock, name)
        res = await HeloFormatCheck().run(env.ctx, Phase.HEADER)
        assert res.hit and res.reason == "invalid HELO syntax", name


async def test_format_reason_is_capped_and_clean(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make_helo_env(etc_dir, fake_clock, "x\n" + "y" * 300 + ".example.com")
    res = await HeloFormatCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and len(res.reason) < 130 and "\n" not in res.reason


async def test_forged_empty_name_is_not_local(etc_dir: Path, fake_clock: FakeClock) -> None:
    for name in (".", "   "):
        env = make_helo_env(etc_dir, fake_clock, name)
        assert not (await HeloForgedCheck().run(env.ctx, Phase.MAIL)).hit, name
