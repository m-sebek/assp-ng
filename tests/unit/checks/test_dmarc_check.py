# SPDX-License-Identifier: GPL-3.0-or-later
"""DmarcCheck: prefetch at HEADER over the session's lookups, action per recipient."""
from __future__ import annotations

import asyncio
import dataclasses
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, DmarcResult, SpfResult
from asspng.checks.authchecks import DmarcCheck
from asspng.checks.base import NEUTRAL, CheckResult, Phase, Unevaluated
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.pool import CheckPool
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from asspng.net.lookup import Answer
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import DnsblEnv, make

PSL = PublicSuffixList.parse("com\nuk\nco.uk\n")
TXT = "_dmarc.example.com"


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


def env(etc_dir: Path, clock: FakeClock, pool: CheckPool, tmp_path: Path,
        records: dict[tuple[str, str], Answer | list[str]] | None = None,
        header: bytes = b"From: a@Example.COM\r\n", **policy: object) -> DnsblEnv:
    e = make(etc_dir, clock, records, policy=policy or None)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, pool=pool, psl=PSL)
    buf = MessageBuffer(BufferBudget(1_000_000), tmp_path, 100_000, 1_000_000)
    buf.write(header + b"To: b@example.net\r\nSubject: hi\r\n\r\nHello\r\n")
    e.txn.message = buf
    # SPF and DKIM were evaluated: no SPF record, no signature (definitive evidence)
    e.txn.auth.spf = SpfResult("none", "example.net", "mailfrom")
    e.txn.auth.dkim = []
    return e


async def run(e: DnsblEnv) -> CheckResult:
    check = DmarcCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    return await check.run(e.ctx, Phase.HEADER)


def record(text: str) -> dict[tuple[str, str], Answer | list[str]]:
    return {(TXT, "TXT"): [text]}


async def test_score_action_scores_the_policy(etc_dir: Path, fake_clock: FakeClock,
                                              pool: CheckPool, tmp_path: Path) -> None:
    for p, score in (("reject", 30), ("quarantine", 15)):
        e = env(etc_dir, fake_clock, pool, tmp_path, record(f"v=DMARC1; p={p}"),
                **{"checks.dmarc.ip_score_reject": 4})
        r = await run(e)
        assert r.hit and not r.enforce and r.mark == "" and r.reply is None
        assert r.msg_score == score
        assert r.ip_score == (4 if p == "reject" else 0)
        assert r.reason == f"DMARC fail for example.com, policy {p}, action score"
        assert e.txn.auth.dmarc == DmarcResult("fail", "example.com", p)
        assert e.txn.log["dmarc"] == f"fail({p})"


async def test_policy_none_scores_zero_is_neutral(etc_dir: Path, fake_clock: FakeClock,
                                                  pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"))
    assert await run(e) == NEUTRAL
    assert e.txn.log["dmarc"] == "fail(none)"
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"),
            **{"checks.dmarc.score_none": 3})
    r = await run(e)
    assert r.hit and r.msg_score == 3


async def test_pass_none_and_temperror_are_neutral(etc_dir: Path, fake_clock: FakeClock,
                                                   pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"))
    e.txn.auth.spf = SpfResult("pass", "example.com", "mailfrom")
    assert await run(e) == NEUTRAL
    assert e.txn.log["dmarc"] == "pass(reject)"
    e = env(etc_dir, fake_clock, pool, tmp_path)
    assert await run(e) == NEUTRAL
    assert e.txn.log["dmarc"] == "none()"
    e = env(etc_dir, fake_clock, pool, tmp_path, {(TXT, "TXT"): Answer("error")})
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc == DmarcResult("temperror", "example.com", "")
    assert e.txn.log["dmarc"] == "temperror()"


async def test_dkim_from_txn_is_used(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                     tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"))
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "pass")]
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc == DmarcResult("pass", "example.com", "reject")


async def test_policy_action_reject_enforces(etc_dir: Path, fake_clock: FakeClock,
                                             pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.hit and r.enforce and r.msg_score == 30
    assert r.reply == Reply.of(550, "5.7.1 DMARC policy of example.com rejects this message")
    assert r.reason == "DMARC fail for example.com, policy reject, action reject"


async def test_policy_action_reject_enforces_even_with_zero_scores(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy", "checks.dmarc.score_reject": 0})
    r = await run(e)
    assert r.hit and r.enforce and r.msg_score == 0 and r.reply is not None


async def test_policy_action_quarantine_marks(etc_dir: Path, fake_clock: FakeClock,
                                              pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=quarantine"),
            **{"dmarc.action": "policy", "checks.dmarc.score_quarantine": 0})
    r = await run(e)
    assert r.hit and not r.enforce and r.msg_score == 0
    assert r.mark == "DMARC quarantine policy of example.com"
    assert r.reason == "DMARC fail for example.com, policy quarantine, action mark"


async def test_policy_action_none_scores(etc_dir: Path, fake_clock: FakeClock,
                                         pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"),
            **{"dmarc.action": "policy", "checks.dmarc.score_none": 2})
    r = await run(e)
    assert r.hit and r.msg_score == 2 and not r.enforce and r.mark == ""


async def test_pct_lowered_policy_is_what_is_applied(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject; pct=10"),
            **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.mark == "DMARC quarantine policy of example.com" and not r.enforce


async def test_reply_names_the_normalised_domain(etc_dir: Path, fake_clock: FakeClock,
                                                 pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, {(TXT, "TXT"): ["v=DMARC1; p=reject"]},
            header=b"From: A <a@EXAMPLE.Com>\r\n", **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.reply is not None and "example.com" in r.reply.lines[0]
    assert "EXAMPLE" not in r.reply.lines[0]


@pytest.mark.parametrize("header", [
    b"To: x@example.net\r\n",
    b"From: a@example.com, b@example.com\r\n",
    b"From: a@example.com\r\nFrom: b@example.com\r\n",
    b"From: a@[192.0.2.1]\r\n"])
async def test_no_single_author_is_permerror(etc_dir: Path, fake_clock: FakeClock,
                                             pool: CheckPool, tmp_path: Path,
                                             header: bytes) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, header=header,
            **{"checks.dmarc.score_none": 4})
    r = await run(e)
    assert r.hit and r.msg_score == 4 and not r.enforce
    assert r.reason == "DMARC permerror: no single From: address"
    assert e.txn.auth.dmarc == DmarcResult("permerror", "", "")
    assert e.txn.log["dmarc"] == "permerror()"
    assert e.dns.calls == []


async def test_permerror_scored_like_none_is_neutral_at_zero(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, header=b"To: x@example.net\r\n",
            **{"dmarc.action": "policy"})
    assert await run(e) == NEUTRAL


async def test_prefetch_starts_the_author_query_once(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"))
    check = DmarcCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    check.prefetch(e.ctx, Phase.MAIL)  # not the trigger
    await check.run(e.ctx, Phase.HEADER)
    assert e.dns.calls == [(TXT, "TXT")]


async def test_an_author_that_could_not_be_read_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, tmp_path: Path) -> None:
    """The parse that names the author could not run (a full pool): ruling R34, DMARC is not
    evaluated (it was neutral) and stores nothing."""
    busy = CheckPool(1, 0)
    release = threading.Event()
    first = asyncio.ensure_future(busy.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        e = env(etc_dir, fake_clock, busy, tmp_path, record("v=DMARC1; p=reject"))
        with pytest.raises(Unevaluated):
            await run(e)
        assert e.txn.auth.dmarc is None and "dmarc" not in e.txn.log
    finally:
        release.set()
        await first
        busy.close()


@pytest.mark.parametrize("missing", ["dkim", "spf"])
async def test_evidence_the_proxy_could_not_produce_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        missing: str) -> None:
    """Ruling R34: SPF or DKIM not evaluated because of the proxy's own resources (the
    engine records it on the transaction), a published policy and no aligned pass: DMARC
    is not evaluated either (temperror, neutral, before)."""
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    setattr(e.txn.auth, missing, None)
    e.txn.unevaluated[missing] = "no thread in time"
    with pytest.raises(Unevaluated, match=f"{missing} not evaluated"):
        await run(e)
    assert e.txn.auth.dmarc == DmarcResult("temperror", "example.com", "reject")


async def test_an_aligned_pass_decides_without_the_missing_evidence(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    e.txn.auth.spf = None
    e.txn.unevaluated["spf"] = "no thread in time"
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "pass")]
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc == DmarcResult("pass", "example.com", "reject")


async def test_no_policy_needs_no_evidence(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path)
    e.txn.auth.dkim = None
    e.txn.unevaluated["dkim"] = "no worker in time"
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc == DmarcResult("none", "example.com", "")


async def test_test_mode_logs_the_would_be_action(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy", "checks.dmarc.mode": "test"})
    engine = CheckEngine([DmarcCheck()], _sink, lambda name, exc: None)
    engine.prefetch(Phase.HEADER, e.ctx)
    decision = await engine.run_phase(Phase.HEADER, e.ctx)
    assert decision.outcome is Outcome.CONTINUE
    assert decision.would_reject == (
        "dmarc: DMARC fail for example.com, policy reject, action reject",)


@pytest.mark.parametrize("missing", ["dkim", "spf"])
async def test_policy_reject_without_evidence_is_temperror(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        missing: str) -> None:
    """Review C1: DKIM or SPF not evaluated (pool busy, timeout, off) never leads to a 550."""
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    setattr(e.txn.auth, missing, None)
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc == DmarcResult("temperror", "example.com", "reject")
    assert e.txn.log["dmarc"] == "temperror(reject)"


async def test_policy_reject_with_aligned_temperror_signature_is_neutral(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "temperror")]
    assert await run(e) == NEUTRAL
    assert e.txn.log["dmarc"] == "temperror(reject)"


async def _sink(ctx: object, score: int, reason: str, net: str) -> None:
    return None
