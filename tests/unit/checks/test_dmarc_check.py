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


async def test_pass_and_none_are_neutral(etc_dir: Path, fake_clock: FakeClock,
                                         pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"))
    e.txn.auth.spf = SpfResult("pass", "example.com", "mailfrom")
    assert await run(e) == NEUTRAL
    assert e.txn.log["dmarc"] == "pass(reject)"
    e = env(etc_dir, fake_clock, pool, tmp_path)
    assert await run(e) == NEUTRAL
    assert e.txn.log["dmarc"] == "none()"


@pytest.mark.parametrize("answer", ["error", "late"])
async def test_a_dmarc_lookup_error_is_a_tempfail(etc_dir: Path, fake_clock: FakeClock,
                                                  pool: CheckPool, tmp_path: Path,
                                                  answer: str) -> None:
    """Ruling R37a: DMARC temperror is the R34 451, for any cause; a ``_dmarc`` lookup that
    errors (SERVFAIL, a timeout) or ended late is one. Before: neutral."""
    recs = {(TXT, "TXT"): Answer(answer)}  # type: ignore[arg-type]
    e = env(etc_dir, fake_clock, pool, tmp_path, recs)  # type: ignore[arg-type]
    with pytest.raises(Unevaluated, match="temperror"):
        await run(e)
    assert e.txn.auth.dmarc == DmarcResult("temperror", "example.com", "")
    assert e.txn.log["dmarc"] == "temperror()"


async def test_an_organisational_dmarc_lookup_error_is_a_tempfail(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, {("_dmarc.example.com", "TXT"): Answer("error")},
            header=b"From: a@mail.example.com\r\n")
    with pytest.raises(Unevaluated, match="temperror"):
        await run(e)
    assert e.txn.auth.dmarc == DmarcResult("temperror", "mail.example.com", "")


async def test_dmarcs_wait_expiring_is_a_tempfail(etc_dir: Path, fake_clock: FakeClock,
                                                  pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"),
            **{"checks.dmarc.timeout_ms": 300})
    e.dns.delays[TXT] = 2.0
    with pytest.raises(Unevaluated, match="temperror"):
        await run(e)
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


@pytest.mark.parametrize("header,why", [
    (b"To: x@example.net\r\n", "no author"),
    (b"From: undisclosed-recipients:;\r\n", "no author"),
    (b"From: a@[192.0.2.1]\r\n", "no author"),  # the reader finds no address there
    ("From: a@exa\u200dmple.com\r\n".encode(), "a domain that does not normalise"),
    (b"From: a@example.com, nobody\r\n", "an address without a domain")])
async def test_a_malformed_author_set_fails_with_reject(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        header: bytes, why: str) -> None:
    """Ruling R37b: no usable author is a DMARC failure with the reject policy, without a
    query (RFC 7489 6.6.1), never R31's permerror without a policy (spec 10 (c)'s limit
    before). Under the score action DMARC's reject score, under policy a 550."""
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"), header=header)
    r = await run(e)
    assert r.hit and not r.enforce and r.msg_score == 30
    assert r.reason == f"DMARC fail: malformed-author ({why})"
    assert e.txn.auth.dmarc == DmarcResult("fail", "", "reject")
    assert e.txn.log["dmarc"] == "fail(reject)"
    assert e.txn.log["dmarc_reason"] == "malformed-author"
    assert e.dns.calls == []
    e = env(etc_dir, fake_clock, pool, tmp_path, header=header, **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.hit and r.enforce and r.reply == Reply.of(550, "5.7.1 DMARC: malformed author")
    assert e.dns.calls == []


OTHER_TXT = "_dmarc.other.com"


@pytest.mark.parametrize("header", [
    b"From: a@example.com, x@other.com\r\n",
    b"From: x@other.com\r\nFrom: a@example.com\r\n"],
    ids=["two-addresses", "two-fields"])
async def test_every_author_domain_is_evaluated_and_the_strictest_policy_applies(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        header: bytes) -> None:
    """Ruling R34, RFC 7489 6.6.1 (review, out of scope of R33: a second author made DMARC
    permerror, delivered under the policy action): each distinct author domain is
    evaluated; the failing one with the strictest published policy decides."""
    e = env(etc_dir, fake_clock, pool, tmp_path,
            {(TXT, "TXT"): ["v=DMARC1; p=reject"], (OTHER_TXT, "TXT"): ["v=DMARC1; p=none"]},
            header=header, **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.hit and r.enforce
    assert r.reply == Reply.of(550, "5.7.1 DMARC policy of example.com rejects this message")
    assert e.txn.auth.dmarc == DmarcResult("fail", "example.com", "reject")
    assert sorted(e.dns.calls) == [(TXT, "TXT"), (OTHER_TXT, "TXT")]


async def test_dmarc_passes_only_when_every_author_domain_passes(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    records = {(TXT, "TXT"): ["v=DMARC1; p=reject"], (OTHER_TXT, "TXT"): ["v=DMARC1; p=none"]}
    header = b"From: a@example.com, x@other.com\r\n"
    e = env(etc_dir, fake_clock, pool, tmp_path, records, header=header,
            **{"dmarc.action": "policy", "checks.dmarc.score_none": 2})
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "pass")]
    r = await run(e)  # example.com passes, other.com fails its p=none
    assert r.hit and not r.enforce and r.msg_score == 2
    assert e.txn.auth.dmarc == DmarcResult("fail", "other.com", "none")
    e = env(etc_dir, fake_clock, pool, tmp_path, records, header=header,
            **{"dmarc.action": "policy"})
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "pass"),
                       DkimSignature("other.com", "s", "pass")]
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc is not None and e.txn.auth.dmarc.result == "pass"
    e = env(etc_dir, fake_clock, pool, tmp_path, {(TXT, "TXT"): ["v=DMARC1; p=reject"]},
            header=header, **{"dmarc.action": "policy"})
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "pass")]
    assert await run(e) == NEUTRAL  # other.com publishes nothing: none, not pass
    assert e.txn.auth.dmarc == DmarcResult("none", "other.com", "")


async def test_too_many_author_domains_fail_as_reject(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """More than ``MAX_AUTHOR_DOMAINS`` distinct author domains are not looked up one by
    one (each costs DNS queries): RFC 7489 6.6.1 lets the receiver reject such a message,
    so it fails with the reject policy and no query is made."""
    from asspng.checks.message import MAX_AUTHOR_DOMAINS
    many = ", ".join(f"a@d{n}.com" for n in range(MAX_AUTHOR_DOMAINS + 1))
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"),
            header=f"From: {many}\r\n".encode(), **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.hit and r.enforce
    assert r.reply == Reply.of(550, "5.7.1 DMARC: too many author domains")
    assert r.reason == (f"DMARC fail: malformed-author (more than {MAX_AUTHOR_DOMAINS} "
                        "author domains)")
    assert e.txn.log["dmarc_reason"] == "malformed-author"
    assert e.txn.auth.dmarc == DmarcResult("fail", "", "reject")
    assert e.dns.calls == []


async def test_a_message_without_author_is_refused_under_policy(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """R31 scored it like ``none`` (0): neutral. Ruling R37b: a failure with reject."""
    e = env(etc_dir, fake_clock, pool, tmp_path, header=b"To: x@example.net\r\n",
            **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.hit and r.enforce


async def test_prefetch_starts_the_author_query_once(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"))
    check = DmarcCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    check.prefetch(e.ctx, Phase.MAIL)  # not the trigger
    await check.run(e.ctx, Phase.HEADER)
    assert e.dns.calls == [(TXT, "TXT")]


async def test_the_author_needs_no_thread(
        etc_dir: Path, fake_clock: FakeClock, tmp_path: Path) -> None:
    """Ruling R34: the author is read from the header block on the event loop, so a full
    check pool (it held the parse that named the author: neutral before R33, the header
    view in R33) cannot keep DMARC from its evidence."""
    busy = CheckPool(1, 0)
    release = threading.Event()
    first = asyncio.ensure_future(busy.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        e = env(etc_dir, fake_clock, busy, tmp_path, record("v=DMARC1; p=reject"),
                **{"dmarc.action": "policy"})
        r = await run(e)
        assert r.hit and r.enforce
        assert e.txn.auth.dmarc == DmarcResult("fail", "example.com", "reject")
        assert busy.overflows == 0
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


@pytest.mark.parametrize("missing", ["dkim", "spf"])
async def test_a_missing_result_is_not_evaluated_by_default(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        missing: str) -> None:
    """Ruling R35 (review C1(b)): SPF or DKIM absent from the transaction without a record
    that it positively did not run (a check that ended late, a lookup that failed) is not
    evaluated, never neutral."""
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    setattr(e.txn.auth, missing, None)
    with pytest.raises(Unevaluated, match=f"{missing} not evaluated"):
        await run(e)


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
    """Review C1: DKIM or SPF that did not run (off, exempt) never leads to a 550."""
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": "policy"})
    setattr(e.txn.auth, missing, None)
    e.txn.skipped.add(missing)  # off or exempt: the engine records it
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dmarc == DmarcResult("temperror", "example.com", "reject")
    assert e.txn.log["dmarc"] == "temperror(reject)"


@pytest.mark.parametrize("action", ["score", "policy"])
async def test_an_aligned_temperror_signature_is_a_tempfail(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        action: str) -> None:
    """Ruling R37a (review R36 C1 route B): an aligned key that did not answer, for any
    reason, made DMARC neutral and delivered a ``p=reject`` spoof."""
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=reject"),
            **{"dmarc.action": action})
    e.txn.auth.dkim = [DkimSignature("example.com", "s", "temperror")]
    with pytest.raises(Unevaluated, match="temperror"):
        await run(e)
    assert e.txn.log["dmarc"] == "temperror(reject)"


async def test_an_aligned_spf_temperror_is_a_tempfail(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"))
    e.txn.auth.spf = SpfResult("temperror", "example.com", "mailfrom")
    with pytest.raises(Unevaluated, match="temperror"):
        await run(e)


async def test_several_authors_a_failure_wins_over_a_temperror(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """Ruling R37a: DMARC fails when any author domain fails (the strictest policy), else
    it is a temperror (the 451) when any is one, else pass or none as before."""
    recs = {(TXT, "TXT"): ["v=DMARC1; p=reject"], ("_dmarc.other.example", "TXT"): Answer("error")}
    e = env(etc_dir, fake_clock, pool, tmp_path, recs,  # type: ignore[arg-type]
            header=b"From: a@example.com, b@other.example\r\n", **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.hit and r.enforce and e.txn.log["dmarc"] == "fail(reject)"
    recs = {(TXT, "TXT"): ["v=DMARC1; p=reject"], ("_dmarc.other.example", "TXT"): Answer("error")}
    e = env(etc_dir, fake_clock, pool, tmp_path, recs,  # type: ignore[arg-type]
            header=b"From: a@example.com, b@other.example\r\n")
    e.txn.auth.spf = SpfResult("pass", "example.com", "mailfrom")  # example.com passes
    with pytest.raises(Unevaluated, match="other.example"):
        await run(e)
    assert e.txn.log["dmarc"] == "temperror()"


async def _sink(ctx: object, score: int, reason: str, net: str) -> None:
    return None


async def test_more_than_ten_raw_utf8_author_domains_fail_as_reject_without_idna(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R36 (review C1(a)): the rule counts the distinct raw author domains before any
    IDNA work; eleven raw UTF-8 ones fail with the reject policy, without a query and
    without normalising any of them."""
    from asspng.checks import message
    real = message.normalize_domain

    def ascii_only(name: str) -> str:
        assert name.isascii(), name
        return real(name)
    monkeypatch.setattr(message, "normalize_domain", ascii_only)
    many = ", ".join(f"a@\u00e4{n}.example" for n in range(11))
    e = env(etc_dir, fake_clock, pool, tmp_path, record("v=DMARC1; p=none"),
            header=f"From: {many}\r\n".encode(), **{"dmarc.action": "policy"})
    r = await run(e)
    assert r.reply == Reply.of(550, "5.7.1 DMARC: too many author domains")
    assert e.txn.auth.dmarc == DmarcResult("fail", "", "reject")
    assert e.dns.calls == []


@pytest.mark.parametrize("bank,other,expected", [
    ("error", "v=DMARC1; p=none", "temperror"),  # unknown policy: counts as reject
    ("error", "v=DMARC1; p=quarantine", "temperror"),
    ("temporary-reject", "v=DMARC1; p=quarantine", "temperror"),  # a stricter known policy
    ("temporary-none", "v=DMARC1; p=quarantine", "fail(quarantine)"),
    ("temporary-quarantine", "v=DMARC1; p=quarantine", "fail(quarantine)"),
    ("error", "v=DMARC1; p=reject", "fail(reject)"),  # fail(reject) always decides
])
async def test_several_authors_a_temperror_is_not_beaten_by_a_weaker_failure(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        bank: str, other: str, expected: str) -> None:
    """Ruling R38a (review R37 C1): a failure decides only when no temperror author has an
    unknown policy or one stricter than the strongest failure; else the temperror (the
    451). Author 1 (bank.example): its ``_dmarc`` lookup errors (unknown policy), or its
    aligned key is ``temperror`` under a known policy; author 2 (other.example) fails."""
    recs: dict[tuple[str, str], Answer | list[str]] = {
        ("_dmarc.other.example", "TXT"): [other]}
    if bank == "error":
        recs[("_dmarc.bank.example", "TXT")] = Answer("error")
    else:
        recs[("_dmarc.bank.example", "TXT")] = [f"v=DMARC1; p={bank.split('-')[1]}"]
    e = env(etc_dir, fake_clock, pool, tmp_path, recs,
            header=b"From: a@bank.example, b@other.example\r\n", **{"dmarc.action": "policy"})
    if bank != "error":
        e.txn.auth.dkim = [DkimSignature("bank.example", "s", "temperror")]
    if expected == "temperror":
        with pytest.raises(Unevaluated, match="temperror"):
            await run(e)
        assert e.txn.log["dmarc"].startswith("temperror(")
    else:
        r = await run(e)
        assert r.hit and e.txn.log["dmarc"] == expected
