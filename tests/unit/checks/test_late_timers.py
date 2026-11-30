# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R36 (review C1(b)), narrowed by R37a: an outcome decided by a timer — the
resolver's lifetime, a check's own wait — is LATE when the timer fired at least 100 ms after
its deadline or its window held at least 100 ms of event-loop stall. LATE stays a diagnostic
(the maillog field ``late``, the health counter ``dns_late``); only an end-of-DATA check's
own wait for its job (SPF, ``same_subject``'s store) turns it into "not evaluated". A LATE DNS
answer is read like ``error``: a temperror DKIM key (DMARC and ``local_spoof`` make their
temperror the 451, R37a), a neutral list, sender domain or PTR. The DNS double answers after
its delay and ends a query at its lifetime on the loop's clock (one timer, one server: see
its docstring), so a blocking sleep on the loop reproduces the review's stall."""
from __future__ import annotations

import asyncio
import dataclasses
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
import spf  # type: ignore[import-untyped]

from asspng.auth.results import DkimSignature, SpfResult
from asspng.checks.base import NEUTRAL, Phase, Unevaluated
from asspng.checks.dnsbl import DnsblCheck, rwl_trust
from asspng.checks.pool import CheckPool
from asspng.net import looplag
from tests.conftest import FakeClock
from tests.unit.checks.test_dkim_check import TXT, env as dkim_env, run as run_dkim
from tests.unit.checks.test_dkim_keys import signed
from tests.unit.checks.test_dmarc_check import env as dmarc_env, record, run as run_dmarc
from tests.unit.checks.test_dnsbl import REV, ZEN, make
from tests.unit.checks.test_sender_domain import env as sd_env, run as run_sd
from tests.unit.checks.test_spf_check import env as spf_env, run as run_spf


@pytest.fixture(autouse=True)
async def lag() -> AsyncIterator[looplag.LoopLag]:
    """A fresh monitor, running on the test's loop (a resolver expiry is LATE only over a
    stall the monitor sees)."""
    monitor = looplag.LoopLag()
    saved = looplag.LOOP_LAG
    looplag.LOOP_LAG = monitor
    monitor.start()
    yield monitor
    await monitor.stop()
    looplag.LOOP_LAG = saved


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


def stall(after: float, seconds: float) -> None:
    """Block the event loop ``seconds`` long, ``after`` seconds from now."""
    asyncio.get_running_loop().call_later(after, time.sleep, seconds)


# --- DKIM keys ----------------------------------------------------------------------------

@pytest.mark.parametrize("rank", ["aligned", "unaligned"])
async def test_a_late_key_lookup_is_a_temperror_noted_as_late(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        rank: str) -> None:
    """Route B's mechanism: the answer arrived during the stall, but the resolver's
    lifetime timer won the race and ended the query. Ruling R37a: the key is temperror for
    every rank (DMARC's temperror for an aligned one is the 451), and the maillog notes the
    LATE lookup."""
    domain = "example.com" if rank == "aligned" else "other.example"
    e, _ = dkim_env(etc_dir, fake_clock, pool, tmp_path, signed("k", domain=domain),
                    **{"checks.dkim.timeout_ms": 4000})
    e.dns.set(f"k._domainkey.{domain}", "TXT", [TXT.decode()])
    e.dns.delays[f"k._domainkey.{domain}"] = 0.2
    e.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    assert await run_dkim(e) == NEUTRAL
    assert e.txn.auth.dkim == [DkimSignature(domain, "k", "temperror")]
    assert e.txn.log["late"] == "dkim"


async def test_a_key_lookup_pending_at_the_budget_is_a_temperror(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        lag: looplag.LoopLag) -> None:
    """A lookup still pending when the keys budget ends is temperror, after a stall too
    (ruling R37a); the stall is noted as LATE."""
    lag.start()
    try:
        e, _ = dkim_env(etc_dir, fake_clock, pool, tmp_path, signed("slow"),
                        **{"checks.dkim.timeout_ms": 2000})  # keys budget 0.5 s
        e.dns.set("slow._domainkey.example.com", "TXT", [TXT.decode()])
        e.dns.delays["slow._domainkey.example.com"] = 5.0
        e.dns.lifetime_s = None  # the sender's name servers are slow, no lifetime here
        stall(0.1, 0.3)  # inside the budget's window; the budget timer itself is on time
        assert await run_dkim(e) == NEUTRAL
        assert e.txn.auth.dkim == [DkimSignature("example.com", "slow", "temperror")]
        assert e.txn.log["late"] == "dkim"
        assert e.ctx.lookups is not None
        e.ctx.lookups.cancel_all()
        quiet, _ = dkim_env(etc_dir, fake_clock, pool, tmp_path, signed("slow"),
                            **{"checks.dkim.timeout_ms": 2000})
        quiet.dns.set("slow._domainkey.example.com", "TXT", [TXT.decode()])
        quiet.dns.delays["slow._domainkey.example.com"] = 5.0
        quiet.dns.lifetime_s = None
        assert await run_dkim(quiet) == NEUTRAL
        assert quiet.txn.auth.dkim == [DkimSignature("example.com", "slow", "temperror")]
        assert "late" not in quiet.txn.log
        assert quiet.ctx.lookups is not None
        quiet.ctx.lookups.cancel_all()
    finally:
        await lag.stop()


# --- DMARC --------------------------------------------------------------------------------

@pytest.mark.parametrize("policy", ["reject", "none"])
async def test_a_late_dmarc_lookup_is_a_tempfail_whatever_the_policy(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        policy: str) -> None:
    """Route A's mechanism: the ``_dmarc`` answer arrived during the stall, the resolver's
    timer ended the query, and DMARC was temperror without a policy: neutral."""
    e = dmarc_env(etc_dir, fake_clock, pool, tmp_path, record(f"v=DMARC1; p={policy}"),
                  **{"dmarc.action": "policy"})
    e.dns.delays["_dmarc.example.com"] = 0.2
    e.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    with pytest.raises(Unevaluated, match="temperror"):  # ruling R37a: any temperror
        await run_dmarc(e)
    assert e.txn.log["late"] == "dmarc"  # the LATE status stays a diagnostic


async def test_dmarcs_own_wait_expiring_is_a_tempfail_late_or_not(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = dmarc_env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
                  **{"checks.dmarc.timeout_ms": 400})
    e.dns.delays["_dmarc.example.com"] = 2.0  # still in flight when DMARC's wait ends
    stall(0.2, 0.4)  # across the wait's deadline (0.35 s)
    with pytest.raises(Unevaluated, match="temperror"):
        await run_dmarc(e)
    quiet = dmarc_env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
                      **{"checks.dmarc.timeout_ms": 400})
    quiet.dns.delays["_dmarc.example.com"] = 2.0
    with pytest.raises(Unevaluated, match="temperror"):  # ruling R37a: on time too
        await run_dmarc(quiet)
    assert quiet.txn.log["dmarc"] == "temperror()"


# --- SPF ----------------------------------------------------------------------------------

async def test_spfs_own_wait_ending_late_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A job still running when SPF's wait ended: temperror only on an on-time loop."""
    release = threading.Event()

    def slow(**k: object) -> tuple[str, str]:
        release.wait(3)
        return "pass", ""
    monkeypatch.setattr(spf, "check2", slow)
    other = CheckPool(2, 2)  # the first job still holds its network's thread here
    try:
        e = spf_env(etc_dir, fake_clock, pool, **{"checks.spf.timeout_ms": 500})
        stall(0.3, 0.4)  # across the wait's deadline (0.45 s)
        with pytest.raises(Unevaluated, match="late"):
            await run_spf(e)
        quiet = spf_env(etc_dir, fake_clock, other, **{"checks.spf.timeout_ms": 500})
        assert await run_spf(quiet) == NEUTRAL
        assert quiet.txn.auth.spf == SpfResult("temperror", "example.com", "mailfrom")
    finally:
        release.set()
        other.close()


# --- the sender domain and the DNS lists ------------------------------------------------

async def test_the_sender_domains_late_answers_read_as_dns_trouble(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """Ruling R37a narrows R36: a LATE answer of the sender domain's lookups is neutral, as
    an error is, and noted."""
    e = sd_env(etc_dir, fake_clock, {("example.com", "MX"): ["10 mx.example.com"]})
    e.dns.delays["example.com"] = 0.2
    e.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    assert await run_sd(e) == NEUTRAL
    assert e.txn.log["late"] == "sender_domain"


async def test_dnsbl_late_answers_read_as_dns_trouble(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """Ruling R37a narrows R36 (review I2: a dark zone plus any stall tempfailed every
    message): a LATE list answer is neutral, as an error is, and noted; greylisting's RWL
    lookup at RCPT keeps its reading too."""
    e = make(etc_dir, fake_clock, {(f"{REV}.{ZEN}", "A"): ["127.0.0.2"]},
             **{"dnsbl.zones": [f"{ZEN}=>1"]})
    e.dns.delays[f"{REV}.{ZEN}"] = 0.2
    e.dns.lifetime_s = 0.4
    check = DnsblCheck()
    check.prefetch(e.ctx, Phase.CONNECT)
    stall(0.05, 0.6)
    assert await check.run(e.ctx, Phase.HEADER) == NEUTRAL
    assert e.txn.log["late"] == "dnsbl"
    g = make(etc_dir, fake_clock, {}, **{"rwl.zones": ["list.dnswl.org"]})
    g.dns.delays[f"{REV}.list.dnswl.org"] = 0.2
    g.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    assert await rwl_trust(g.ctx, 1.0) is None


def test_the_late_status_is_part_of_the_answer_type() -> None:
    from asspng.net.lookup import Answer
    assert Answer("late").status == "late"
    assert dataclasses.replace(Answer("late"), values=("x",)).values == ("x",)


async def test_the_origin_ptr_wait_ending_late_reads_as_dns_trouble(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    """A relay session's PTR check waits for the originating address's PTR (about 0.85 s
    with the default 1 s budget): a slow resolver is neutral, after a stall too (ruling
    R37a narrows R36)."""
    from asspng.net.dns import PtrResult
    from tests.unit.checks.test_relay import ptr_env, run_ptr

    async def hanging(addr: object) -> PtrResult:
        await asyncio.sleep(10)
        return PtrResult(None, False)
    e, resolver = ptr_env(etc_dir, fake_clock, {})
    monkeypatch.setattr(resolver, "lookup", hanging)
    stall(0.3, 0.8)  # across the wait's deadline
    assert await run_ptr(e) == NEUTRAL
    quiet, other = ptr_env(etc_dir, fake_clock, {})
    monkeypatch.setattr(other, "lookup", hanging)
    assert await run_ptr(quiet) == NEUTRAL
    for env_ in (e, quiet):
        assert env_.ctx.lookups is not None
        env_.ctx.lookups.cancel_all()
