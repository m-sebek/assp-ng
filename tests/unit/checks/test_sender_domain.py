# SPDX-License-Identifier: GPL-3.0-or-later
"""Sender domain check: unknown TLD, no MX, no MX and no address."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from asspng.auth.psl import PublicSuffixList
from asspng.checks.base import NEUTRAL, CheckResult, Phase
from asspng.checks.sender import SenderDomainCheck
from asspng.net.lookup import Answer
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import DnsblEnv, Records, make

PSL = PublicSuffixList.parse("com\nsk\n")


def env(etc_dir: Path, clock: FakeClock, records: Records, sender: str | None = "a@example.com",
        policy: dict[str, object] | None = None) -> DnsblEnv:
    e = make(etc_dir, clock, records, policy=policy)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, psl=PSL)
    if sender is not None:
        local, _, domain = sender.partition("@")
        e.txn.mail_from = Address(local, domain)
    return e


async def run(e: DnsblEnv) -> CheckResult:
    check = SenderDomainCheck()
    check.prefetch(e.ctx, Phase.MAIL)
    return await check.run(e.ctx, Phase.HEADER)


async def test_no_mx_no_a(etc_dir: Path, fake_clock: FakeClock) -> None:
    result = await run(env(etc_dir, fake_clock, {}))
    assert result.hit and (result.msg_score, result.ip_score) == (15, 15)
    assert result.reason == "sender domain example.com has no MX and no address"


async def test_no_mx_nodata_no_a(etc_dir: Path, fake_clock: FakeClock) -> None:
    records = {("example.com", "MX"): Answer("nodata"), ("example.com", "A"): Answer("nodata"),
               ("example.com", "AAAA"): Answer("nxdomain")}
    result = await run(env(etc_dir, fake_clock, records))
    assert result.reason == "sender domain example.com has no MX and no address"


@pytest.mark.parametrize("rdtype,value", [("A", "192.0.2.1"), ("AAAA", "2001:db8::1")])
async def test_no_mx_with_address(etc_dir: Path, fake_clock: FakeClock, rdtype: str,
                                  value: str) -> None:
    result = await run(env(etc_dir, fake_clock, {("example.com", rdtype): [value]}))
    assert result.hit and (result.msg_score, result.ip_score) == (10, 10)
    assert result.reason == "sender domain example.com has no MX"


async def test_with_mx_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    records = {("example.com", "MX"): ["10 mx.example.com"]}
    assert await run(env(etc_dir, fake_clock, records)) == NEUTRAL


async def test_null_mx(etc_dir: Path, fake_clock: FakeClock) -> None:
    records = {("example.com", "MX"): ["0 ."], ("example.com", "A"): ["192.0.2.1"]}
    result = await run(env(etc_dir, fake_clock, records))
    assert result.hit and result.msg_score == 15
    assert result.reason == "sender domain example.com has a null MX"


async def test_invalid_tld_needs_no_dns(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, {}, sender="a@host.invalidtld")
    result = await run(e)
    assert result.hit and (result.msg_score, result.ip_score) == (15, 15)
    assert result.reason == "sender domain host.invalidtld has an unknown TLD"
    assert e.dns.calls == []


async def test_domain_is_normalised(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, {("example.com", "MX"): ["10 mx.example.com"]},
            sender="a@Example.COM.")
    assert await run(e) == NEUTRAL
    assert ("example.com", "MX") in e.dns.calls


@pytest.mark.parametrize("failing", ["MX", "A", "AAAA"])
async def test_error_answers_are_neutral(etc_dir: Path, fake_clock: FakeClock,
                                         failing: str) -> None:
    records: Records = {("example.com", failing): Answer("error")}
    assert await run(env(etc_dir, fake_clock, records)) == NEUTRAL


async def test_a_error_with_mx_present_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    records: Records = {("example.com", "MX"): ["10 mx.example.com"],
                        ("example.com", "A"): Answer("error")}
    assert await run(env(etc_dir, fake_clock, records)) == NEUTRAL


async def test_lookup_timeout_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, {}, policy={"checks.sender_domain.timeout_ms": 20})
    e.dns.delay_s = 0.5
    assert await run(e) == NEUTRAL


async def test_null_sender_skipped(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, {}, sender=None)
    assert await run(e) == NEUTRAL
    assert e.dns.calls == []


async def test_address_literal_skipped(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, {}, sender="a@[192.0.2.1]")
    assert await run(e) == NEUTRAL
    assert e.dns.calls == []


async def test_run_starts_the_lookups_when_not_prefetched(etc_dir: Path,
                                                          fake_clock: FakeClock) -> None:
    """Review I6: off in the default policy (no prefetch at MAIL), on for the recipient."""
    e = env(etc_dir, fake_clock, {("example.com", "A"): ["192.0.2.1"]})
    result = await SenderDomainCheck().run(e.ctx, Phase.HEADER)
    assert result.reason == "sender domain example.com has no MX"
    assert sorted(e.dns.calls) == [("example.com", "A"), ("example.com", "AAAA"),
                                   ("example.com", "MX")]
