# SPDX-License-Identifier: GPL-3.0-or-later
"""Review I7: a check's own waits end a margin before its engine budget, so the check keeps
the answers that arrived and returns its own result instead of losing to the engine's
timeout."""
from __future__ import annotations

import asyncio
import ipaddress
import dataclasses
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DmarcResult, SpfResult
from asspng.checks.authchecks import DmarcCheck
from asspng.checks.base import Check, CheckContext, Phase, wait_budget
from asspng.checks.dnsbl import DnsblCheck, RwlCheck
from asspng.checks.engine import CheckEngine, Decision, Outcome
from asspng.checks.lookups import Lookups
from asspng.checks.message import ParsedMessage, parsed
from asspng.checks.pool import CheckPool
from asspng.checks.ptr import PtrCheck
from asspng.checks.regexfile import RegexLibrary
from asspng.checks.sender import SenderDomainCheck
from asspng.net.dns import PtrResult
from asspng.net.ipnet import IPAddress, parse_ip
from asspng.net.lookup import Answer
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.support.fake_dns import FakeDns
from tests.unit.checks.test_dnsbl import REV, DnsblEnv, make

SLOW_S = 2.0
ZEN = "zen.spamhaus.org"


class SlowNames(FakeDns):
    """``FakeDns`` whose answers for the ``slow`` (name, type) queries take ``SLOW_S``."""

    def __init__(self, records: Mapping[tuple[str, str], Answer | Sequence[str]],
                 slow: set[tuple[str, str]]) -> None:
        super().__init__(records)
        self.slow = slow

    async def query(self, name: str, rdtype: str) -> Answer:
        if (name, rdtype) in self.slow:
            await asyncio.sleep(SLOW_S)
        return await super().query(name, rdtype)


class Run:
    """One check through the engine, recording failures and timeouts."""

    def __init__(self, env: DnsblEnv) -> None:
        self.env = env
        self.errors: list[tuple[str, BaseException]] = []
        self.timeouts: list[tuple[str, BaseException]] = []

    async def __call__(self, check: Check, prefetch: Phase) -> Decision:
        async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
            return None
        engine = CheckEngine([check], sink, lambda n, e: self.errors.append((n, e)),
                             lambda n, e: self.timeouts.append((n, e)))
        engine.prefetch(prefetch, self.env.ctx)
        return await engine.run_phase(Phase.HEADER, self.env.ctx)


@pytest.fixture
async def cleanup() -> AsyncIterator[list[DnsblEnv]]:
    envs: list[DnsblEnv] = []
    yield envs
    for env in envs:
        assert env.ctx.lookups is not None
        env.ctx.lookups.cancel_all()


def slow_env(etc_dir: Path, clock: FakeClock, cleanup: list[DnsblEnv],
             records: Mapping[tuple[str, str], Answer | Sequence[str]],
             slow: set[tuple[str, str]],
             policy: dict[str, object], **system: object) -> DnsblEnv:
    env = make(etc_dir, clock, policy=policy, **system)
    env.dns = SlowNames(records, slow)
    assert env.ctx.services is not None
    env.ctx.services = dataclasses.replace(env.ctx.services, dns=env.dns)
    cleanup.append(env)
    return env


async def test_dnsbl_keeps_the_answers_that_arrived(etc_dir: Path, fake_clock: FakeClock,
                                                    cleanup: list[DnsblEnv]) -> None:
    env = slow_env(etc_dir, fake_clock, cleanup, {(f"{REV}.{ZEN}", "A"): ["127.0.0.2"]},
                   {(f"{REV}.bl.spamcop.net", "A")}, {"checks.dnsbl.timeout_ms": 300})
    run = Run(env)
    decision = await run(DnsblCheck(), Phase.CONNECT)
    assert decision.outcome is Outcome.REJECT  # zen's listing, without spamcop's answer
    assert run.errors == [] and run.timeouts == []


async def test_rwl_keeps_the_answers_that_arrived(etc_dir: Path, fake_clock: FakeClock,
                                                  cleanup: list[DnsblEnv]) -> None:
    env = slow_env(etc_dir, fake_clock, cleanup, {(f"{REV}.a.example", "A"): ["127.0.0.3"]},
                   {(f"{REV}.b.example", "A")}, {"checks.rwl.timeout_ms": 300},
                   **{"rwl.zones": ["a.example", "b.example"]})
    run = Run(env)
    await run(RwlCheck(), Phase.CONNECT)
    assert env.txn.score == -15  # the high-trust bonus
    assert run.errors == [] and run.timeouts == []


async def test_sender_domain_keeps_the_answers_that_arrived(
        etc_dir: Path, fake_clock: FakeClock, cleanup: list[DnsblEnv]) -> None:
    env = slow_env(etc_dir, fake_clock, cleanup, {("example.com", "AAAA"): ["2001:db8::1"]},
                   {("example.com", "A")}, {"checks.sender_domain.timeout_ms": 300})
    assert env.ctx.services is not None
    env.ctx.services = dataclasses.replace(
        env.ctx.services, psl=PublicSuffixList.parse("com\n"))
    env.txn.mail_from = Address("a", "example.com")
    run = Run(env)
    await run(SenderDomainCheck(), Phase.MAIL)
    assert env.txn.reasons == [("sender_domain: sender domain example.com has no MX", 10)]
    assert run.errors == [] and run.timeouts == []


class SlowPtr:
    async def lookup(self, addr: IPAddress) -> PtrResult:
        await asyncio.sleep(SLOW_S)
        return PtrResult("late.example", False)


async def test_relay_ptr_wait_ends_before_the_engine(
        etc_dir: Path, fake_clock: FakeClock, cleanup: list[DnsblEnv]) -> None:
    env = slow_env(etc_dir, fake_clock, cleanup, {}, set(), {"checks.ptr.timeout_ms": 300})
    env.session.relay = True
    env.txn.origin_ip = parse_ip("8.8.4.4")
    env.txn.origin_net = "8.8.4.0/24"
    assert env.ctx.services is not None
    env.ctx.services = dataclasses.replace(env.ctx.services, ptr=SlowPtr(),
                                           regex=RegexLibrary({}))
    run = Run(env)
    await run(PtrCheck(), Phase.HEADER)
    assert env.txn.reasons == [] and run.errors == [] and run.timeouts == []


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


async def test_dmarc_is_temperror_when_its_queries_are_late(
        etc_dir: Path, fake_clock: FakeClock, cleanup: list[DnsblEnv], pool: CheckPool,
        tmp_path: Path) -> None:
    """Review I7 (c): the _dmarc queries share the check's budget; when they are late the
    result is temperror (neutral, recorded) instead of an engine timeout."""
    env = slow_env(etc_dir, fake_clock, cleanup,
                   {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]},
                   {("_dmarc.example.com", "TXT")}, {"checks.dmarc.timeout_ms": 300})
    assert env.ctx.services is not None
    env.ctx.services = dataclasses.replace(env.ctx.services, pool=pool,
                                           psl=PublicSuffixList.parse("com\n"))
    buf = MessageBuffer(BufferBudget(1_000_000), tmp_path, 100_000, 1_000_000)
    buf.write(b"From: a@example.com\r\nSubject: hi\r\n\r\nHello\r\n")
    env.txn.message = buf
    env.txn.auth.spf = SpfResult("fail", "example.com", "mailfrom")
    env.txn.auth.dkim = []
    run = Run(env)
    decision = await run(DmarcCheck(), Phase.HEADER)
    assert decision.outcome is Outcome.CONTINUE and env.txn.score == 0
    assert env.txn.auth.dmarc == DmarcResult("temperror", "example.com", "")
    assert env.txn.log["dmarc"] == "temperror()"
    assert run.errors == [] and run.timeouts == []


async def test_parse_job_ends_before_the_callers_budget(tmp_path: Path) -> None:
    """Review I7 (d): the parse's pool timeout is the calling check's budget less a margin
    (at most PARSE_TIMEOUT_S less a margin), so it never races the engine's timeout."""
    asked: list[float] = []
    empty = ParsedMessage((), "", (), 0, (), "", (), "")

    class Pool:
        async def run(self, fn: object, *args: object, timeout_s: float,
                      net: str = "") -> ParsedMessage:
            asked.append(timeout_s)
            return empty

    def ctx(number: int) -> Any:
        buf = MessageBuffer(BufferBudget(10_000), tmp_path, 100, 10_000)
        buf.write(b"Subject: hi\r\n\r\nbody\r\n")
        return SimpleNamespace(
            txn=SimpleNamespace(number=number, message=buf, parsed=None),
            services=SimpleNamespace(pool=Pool()), lookups=Lookups(),
            config=SimpleNamespace(get=lambda key: 4096),
            session=SimpleNamespace(relay=False, net_key="192.0.2.1/32",
                                    client_ip=ipaddress.ip_address("192.0.2.1")))

    assert await parsed(cast(Any, ctx(1)), 0.3) is empty
    assert await parsed(cast(Any, ctx(2))) is empty  # the DMARC prefetch: no check budget
    assert await parsed(cast(Any, ctx(3)), 5.0) is empty
    assert asked == pytest.approx([0.25, 0.95, 0.95])


def test_wait_budget_never_goes_below_zero() -> None:
    assert wait_budget(1.0) == pytest.approx(0.95)
    assert wait_budget(0.01) == 0.0
    assert wait_budget(1.0, 0.15) == pytest.approx(0.85)
