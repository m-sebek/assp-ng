# SPDX-License-Identifier: GPL-3.0-or-later
"""SpfCheck: prefetch at MAIL, scoring at HEADER."""
from __future__ import annotations

import asyncio
import dataclasses
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import pytest
import spf  # type: ignore[import-untyped]

from asspng.auth.results import SpfResult
from asspng.checks.authchecks import SpfCheck
from asspng.checks.base import NEUTRAL, WAIT_MARGIN_S, CheckResult, Phase, Unevaluated
from asspng.checks.pool import CheckPool
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import DnsblEnv, make


def env(etc_dir: Path, clock: FakeClock, pool: CheckPool, sender: str = "a@example.com",
        **policy: object) -> DnsblEnv:
    e = make(etc_dir, clock, {}, policy=policy or None)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, spf_pool=pool)  # the SPF lane
    e.session.helo = "mx.example.net"
    local, _, domain = sender.partition("@")
    e.txn.mail_from = Address(local, domain) if sender else None
    return e


def fake_result(monkeypatch: pytest.MonkeyPatch, result: str) -> None:
    monkeypatch.setattr(spf, "check2", lambda **k: (result, ""))


async def run(e: DnsblEnv) -> CheckResult:
    check = SpfCheck()
    check.prefetch(e.ctx, Phase.MAIL)
    return await check.run(e.ctx, Phase.HEADER)


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


@pytest.mark.parametrize("result,score", [("fail", 30), ("softfail", 20), ("neutral", 5)])
async def test_scored_outcomes(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                               monkeypatch: pytest.MonkeyPatch, result: str, score: int) -> None:
    fake_result(monkeypatch, result)
    e = env(etc_dir, fake_clock, pool)
    r = await run(e)
    assert r.hit and (r.msg_score, r.ip_score) == (score, score)
    assert r.reason == f"SPF {result} for example.com"
    assert e.txn.auth.spf == SpfResult(result, "example.com", "mailfrom")
    assert e.txn.log["spf"] == result


async def test_permerror_scores_error(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    fake_result(monkeypatch, "permerror")
    r = await run(env(etc_dir, fake_clock, pool))
    assert r.hit and (r.msg_score, r.ip_score) == (10, 10)
    assert r.reason == "SPF permerror for example.com"


async def test_temperror_is_neutral_but_recorded(etc_dir: Path, fake_clock: FakeClock,
                                                 pool: CheckPool,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R27: pyspf's temperror (our DNS) adds no message or IP score; local_spoof,
    DMARC and the maillog still see it."""
    fake_result(monkeypatch, "temperror")
    e = env(etc_dir, fake_clock, pool)
    assert await run(e) == NEUTRAL
    assert e.txn.auth.spf == SpfResult("temperror", "example.com", "mailfrom")
    assert e.txn.log["spf"] == "temperror"


async def test_pass_is_bonus(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                             monkeypatch: pytest.MonkeyPatch) -> None:
    fake_result(monkeypatch, "pass")
    e = env(etc_dir, fake_clock, pool)
    r = await run(e)
    assert not r.hit and r.bonus == -5 and r.reason == "SPF pass for example.com"
    assert e.txn.auth.spf is not None and e.txn.log["spf"] == "pass"


async def test_none_is_neutral_by_default(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    fake_result(monkeypatch, "none")
    e = env(etc_dir, fake_clock, pool)
    assert await run(e) == NEUTRAL
    assert e.txn.auth.spf == SpfResult("none", "example.com", "mailfrom")


async def test_none_scores_when_configured(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    fake_result(monkeypatch, "none")
    r = await run(env(etc_dir, fake_clock, pool, **{"checks.spf.score_none": 3}))
    assert r.hit and r.msg_score == 3 and r.reason == "SPF none for example.com"


async def test_null_sender_uses_helo(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                     monkeypatch: pytest.MonkeyPatch) -> None:
    fake_result(monkeypatch, "fail")
    e = env(etc_dir, fake_clock, pool, sender="")
    r = await run(e)
    assert r.reason == "SPF fail for mx.example.net"
    assert e.txn.auth.spf == SpfResult("fail", "mx.example.net", "helo")


async def test_pool_busy_is_not_evaluated(etc_dir: Path, fake_clock: FakeClock) -> None:
    """Ruling R34: a full pool is the proxy's own resource, not DNS trouble (it was
    temperror): the check raises Unevaluated, which the engine tempfails on."""
    busy = CheckPool(1, 0)
    release = threading.Event()
    first = asyncio.ensure_future(busy.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        e = env(etc_dir, fake_clock, busy)
        with pytest.raises(Unevaluated, match="pool is full"):
            await run(e)
        assert e.txn.auth.spf is None
    finally:
        release.set()
        await first
        busy.close()


async def test_a_job_that_had_its_whole_time_is_temperror(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """pyspf that overruns its own limit (its DNS did not answer) after the job started at
    once: a DNS outcome, temperror (ruling R27: no message or IP score)."""
    release = threading.Event()

    def slow(**k: object) -> tuple[str, str]:
        release.wait(2)
        return "pass", ""
    monkeypatch.setattr(spf, "check2", slow)
    e = env(etc_dir, fake_clock, pool, **{"checks.spf.timeout_ms": 500})
    try:
        assert await run(e) == NEUTRAL
        assert cast(SpfResult, e.txn.auth.spf).result == "temperror"
    finally:
        release.set()


async def test_pyspf_gets_the_budget_less_four_margins(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A job that starts at once ends before its result is due (SPF_JOB_MARGINS)."""
    limits: list[object] = []

    def check2(**k: object) -> tuple[str, str]:
        limits.append(k["timeout"])
        return "pass", ""
    monkeypatch.setattr(spf, "check2", check2)
    await run(env(etc_dir, fake_clock, pool))
    assert limits == [5.0 - 4 * WAIT_MARGIN_S]


async def test_run_starts_the_evaluation_when_not_prefetched(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Review I6: off in the default policy (no prefetch at MAIL), on for the recipient."""
    fake_result(monkeypatch, "fail")
    e = env(etc_dir, fake_clock, pool)
    r = await SpfCheck().run(e.ctx, Phase.HEADER)
    assert r.hit and r.reason == "SPF fail for example.com"


async def test_no_originating_address_is_no_evidence(etc_dir: Path, fake_clock: FakeClock,
                                                     pool: CheckPool,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R38b (review R37 I1): a relayed message whose origin cannot be read has no SPF
    evidence (``none``): it is not "positively not run", which DMARC and ``local_spoof`` read
    as neutral; the sender could reach that state with a HELO containing " by "."""
    fake_result(monkeypatch, "fail")
    e = env(etc_dir, fake_clock, pool)
    e.session.relay = True  # a relayed message whose origin could not be read
    assert await SpfCheck().run(e.ctx, Phase.HEADER) == NEUTRAL
    assert e.txn.auth.spf == SpfResult("none", "example.com", "mailfrom")
    assert "spf" not in e.txn.skipped and e.txn.log["spf"] == "none"
