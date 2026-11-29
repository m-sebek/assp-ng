# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R36 (review C1(b)): an outcome decided by a timer — the resolver's lifetime, a
check's own wait — is LATE when the timer fired at least 100 ms after its deadline or its
window held at least 100 ms of event-loop stall. At the end of DATA a LATE outcome is not
evaluated (R34's 451): a DKIM key lookup of rank 0 or 1, every ``_dmarc`` lookup (any
author, whatever the policy) and every end-of-DATA check's own wait; a LATE key of rank 2
stays temperror. The DNS double answers after its delay and ends a query at its lifetime on
the loop's clock, as the core resolver over dnspython does, so a blocking sleep on the loop
reproduces the review's stall."""
from __future__ import annotations

import asyncio
import dataclasses
import threading
import time
from collections.abc import Iterator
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
def lag() -> Iterator[looplag.LoopLag]:
    """A fresh monitor, started on the test's loop by the tests that need it."""
    monitor = looplag.LoopLag()
    saved = looplag.LOOP_LAG
    looplag.LOOP_LAG = monitor
    yield monitor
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
async def test_a_late_key_lookup_is_not_evaluated_for_aligned_evidence(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        rank: str) -> None:
    """Route B's mechanism: the answer arrived during the stall, but the resolver's
    lifetime timer won the race and ended the query (an "error", read as DNS trouble)."""
    domain = "example.com" if rank == "aligned" else "other.example"
    e, _ = dkim_env(etc_dir, fake_clock, pool, tmp_path, signed("k", domain=domain),
                    **{"checks.dkim.timeout_ms": 4000})
    e.dns.set(f"k._domainkey.{domain}", "TXT", [TXT.decode()])
    e.dns.delays[f"k._domainkey.{domain}"] = 0.2
    e.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    if rank == "aligned":
        with pytest.raises(Unevaluated, match="late"):
            await run_dkim(e)
    else:
        assert await run_dkim(e) == NEUTRAL
        assert e.txn.auth.dkim == [DkimSignature(domain, "k", "temperror")]


async def test_a_key_lookup_pending_at_the_budget_after_a_stall_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        lag: looplag.LoopLag) -> None:
    """A lookup still pending when the keys budget ends: lateness when the budget's window
    held a stall (the monitor saw it), DNS trouble (temperror) on an on-time loop; R35's
    ``keys_s >= timeouts.dns`` guard is gone."""
    lag.start()
    try:
        e, _ = dkim_env(etc_dir, fake_clock, pool, tmp_path, signed("slow"),
                        **{"checks.dkim.timeout_ms": 2000})  # keys budget 0.5 s
        e.dns.set("slow._domainkey.example.com", "TXT", [TXT.decode()])
        e.dns.delays["slow._domainkey.example.com"] = 5.0
        e.dns.lifetime_s = None  # the sender's name servers are slow, no lifetime here
        stall(0.1, 0.3)  # inside the budget's window; the budget timer itself is on time
        with pytest.raises(Unevaluated, match="late"):
            await run_dkim(e)
        assert e.ctx.lookups is not None
        e.ctx.lookups.cancel_all()
        quiet, _ = dkim_env(etc_dir, fake_clock, pool, tmp_path, signed("slow"),
                            **{"checks.dkim.timeout_ms": 2000})
        quiet.dns.set("slow._domainkey.example.com", "TXT", [TXT.decode()])
        quiet.dns.delays["slow._domainkey.example.com"] = 5.0
        quiet.dns.lifetime_s = None
        assert await run_dkim(quiet) == NEUTRAL
        assert quiet.txn.auth.dkim == [DkimSignature("example.com", "slow", "temperror")]
        assert quiet.ctx.lookups is not None
        quiet.ctx.lookups.cancel_all()
    finally:
        await lag.stop()


# --- DMARC --------------------------------------------------------------------------------

@pytest.mark.parametrize("policy", ["reject", "none"])
async def test_a_late_dmarc_lookup_is_not_evaluated_whatever_the_policy(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        policy: str) -> None:
    """Route A's mechanism: the ``_dmarc`` answer arrived during the stall, the resolver's
    timer ended the query, and DMARC was temperror without a policy: neutral."""
    e = dmarc_env(etc_dir, fake_clock, pool, tmp_path, record(f"v=DMARC1; p={policy}"),
                  **{"dmarc.action": "policy"})
    e.dns.delays["_dmarc.example.com"] = 0.2
    e.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    with pytest.raises(Unevaluated, match="late"):
        await run_dmarc(e)


async def test_dmarcs_own_wait_ending_late_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = dmarc_env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
                  **{"checks.dmarc.timeout_ms": 400})
    e.dns.delays["_dmarc.example.com"] = 2.0  # still in flight when DMARC's wait ends
    stall(0.2, 0.4)  # across the wait's deadline (0.35 s)
    with pytest.raises(Unevaluated, match="late"):
        await run_dmarc(e)
    quiet = dmarc_env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
                      **{"checks.dmarc.timeout_ms": 400})
    quiet.dns.delays["_dmarc.example.com"] = 2.0
    assert await run_dmarc(quiet) == NEUTRAL  # slow DNS on an on-time loop: temperror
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

async def test_the_sender_domains_late_answers_are_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = sd_env(etc_dir, fake_clock, {("example.com", "MX"): ["10 mx.example.com"]})
    e.dns.delays["example.com"] = 0.2
    e.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    with pytest.raises(Unevaluated, match="late"):
        await run_sd(e)


async def test_dnsbl_late_answers_are_not_evaluated_but_greylistings_rwl_wait_is(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """The HEADER lists are not evaluated on a LATE answer; greylisting's RWL lookup at RCPT
    (before DATA, decision 1) keeps its old reading."""
    e = make(etc_dir, fake_clock, {(f"{REV}.{ZEN}", "A"): ["127.0.0.2"]},
             **{"dnsbl.zones": [f"{ZEN}=>1"]})
    e.dns.delays[f"{REV}.{ZEN}"] = 0.2
    e.dns.lifetime_s = 0.4
    check = DnsblCheck()
    check.prefetch(e.ctx, Phase.CONNECT)
    stall(0.05, 0.6)
    with pytest.raises(Unevaluated, match="late"):
        await check.run(e.ctx, Phase.HEADER)
    g = make(etc_dir, fake_clock, {}, **{"rwl.zones": ["list.dnswl.org"]})
    g.dns.delays[f"{REV}.list.dnswl.org"] = 0.2
    g.dns.lifetime_s = 0.4
    stall(0.05, 0.6)
    assert await rwl_trust(g.ctx, 1.0) is None


def test_the_late_status_is_part_of_the_answer_type() -> None:
    from asspng.net.lookup import Answer
    assert Answer("late").status == "late"
    assert dataclasses.replace(Answer("late"), values=("x",)).values == ("x",)


async def test_the_origin_ptr_wait_ending_late_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    """A relay session's PTR check waits for the originating address's PTR (about 0.85 s
    with the default 1 s budget): a slow resolver is neutral on an on-time loop, a wait
    that ended late is not evaluated."""
    from asspng.net.dns import PtrResult
    from tests.unit.checks.test_relay import ptr_env, run_ptr

    async def hanging(addr: object) -> PtrResult:
        await asyncio.sleep(10)
        return PtrResult(None, False)
    e, resolver = ptr_env(etc_dir, fake_clock, {})
    monkeypatch.setattr(resolver, "lookup", hanging)
    stall(0.3, 0.8)  # across the wait's deadline
    with pytest.raises(Unevaluated, match="late"):
        await run_ptr(e)
    quiet, other = ptr_env(etc_dir, fake_clock, {})
    monkeypatch.setattr(other, "lookup", hanging)
    assert await run_ptr(quiet) == NEUTRAL
    for env_ in (e, quiet):
        assert env_.ctx.lookups is not None
        env_.ctx.lookups.cancel_all()
