# SPDX-License-Identifier: GPL-3.0-or-later
"""Settling trust at the end of a phase (spec 5.1 to 5.3, 5.5 and 5.6), with a fake gate.

The property tests run the real engine over random checks named after real ones. Run them with
``--hypothesis-show-statistics`` to see how often each branch was reached.
"""
from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from hypothesis import assume, event, given, settings
from hypothesis import strategies as st

from asspng.checks.base import (
    NEUTRAL,
    CheckContext,
    CheckResult,
    Phase,
    SessionInfo,
    TransactionInfo,
    TrustOutcome,
)
from asspng.checks.content import SameSubjectCheck
from asspng.checks.coverage import Level
from asspng.checks.engine import R_UNCHECKED, CheckEngine, Decision, Outcome
from asspng.config.loader import load_config
from asspng.config.model import ConfigSnapshot
from asspng.config.policy import Policy, PolicyResolver
from asspng.net.ipnet import parse_ip
from asspng.proxy.connections import ConnectionTracker
from asspng.smtp.address import Address
from asspng.smtp.replies import R_SCORE, Reply
from asspng.state.memory_store import MemoryStore
from tests.conftest import MINIMAL_SYSTEM_TOML, FakeClock
from tests.unit.checks.test_content import env as content_env
from tests.unit.checks.test_content import message as subject_is
from tests.unit.checks.test_engine import Env, Stub, mode

NET = "8.8.8.8/32"  # the client network of ``Env``
OTHER_NET = "198.51.100.0/24"
HELD = CheckResult(False, unevaluated="no thread in time")
TRUSTED = [Level.BONUS, Level.WHITELIST, Level.NOPROCESSING, Level.NETWORK]


class Gate:
    """A fake ``TrustGate``; ``calls`` holds what the engine asked."""

    def __init__(self, level: Level = Level.NONE, *, candidate: bool = True,
                 protects: bool = False, nets: Collection[str] = (),
                 raises: dict[str, BaseException] | None = None) -> None:
        self.outcome = TrustOutcome(level, f"{level.name.lower()}(author,user)", protects)
        self._candidate, self._nets, self._raises = candidate, nets, raises or {}
        self.calls: list[str] = []

    def _called(self, what: str, call: str) -> None:
        self.calls.append(call)
        if what in self._raises:
            raise self._raises[what]

    async def candidate(self, ctx: CheckContext) -> bool:
        self._called("candidate", "candidate")
        return self._candidate

    async def settle(self, ctx: CheckContext) -> TrustOutcome:
        self._called("settle", "settle")
        return self.outcome

    async def protected(self, ctx: CheckContext, net: str) -> bool:
        self._called("protected", f"protected {net}")
        return net in self._nets


class TrustEnv(Env):
    def __init__(self, etc_dir: Path, gate: Gate, domain_policy: str = "",
                 system: dict[str, object] | None = None) -> None:
        super().__init__(etc_dir, system, domain_policy=domain_policy)
        self.gate = gate
        assert self.txn is not None
        self.message: TransactionInfo = self.txn

    def engine(self, *checks: Stub) -> CheckEngine:
        return CheckEngine(checks, self._sink, lambda n, e: self.errors.append((n, e)),
                           lambda n, e: self.timeouts.append((n, e)), trust=self.gate)

    async def end_of_data(self, *checks: Stub) -> tuple[Outcome, Reply | None]:
        engine = self.engine(*checks)
        decision = await engine.run_phase(Phase.HEADER, self.ctx)
        if decision.outcome is Outcome.CONTINUE:
            decision = await engine.run_phase(Phase.BODY, self.ctx)
        return decision.outcome, decision.reply


def policy(testmode: bool = False, **checks: str) -> str:
    """A domain policy from ``name="mode"`` or ``name="mode points"``."""
    lines = ["testmode = true\n"] if testmode else []
    for name, value in checks.items():
        check_mode, _, points = value.partition(" ")
        lines.append(f'checks.{name}.mode = "{check_mode}"\n')
        if points:
            lines.append(f"checks.{name}.msg_score = {points}\n")
    return "".join(lines)


def header(name: str, result: CheckResult) -> Stub:
    return Stub(name, result, phases=frozenset({Phase.HEADER}))


def body(name: str, result: CheckResult) -> Stub:
    return Stub(name, result, phases=frozenset({Phase.BODY}))


def hit(reason: str = "bad", **fields: object) -> CheckResult:
    return dataclasses.replace(CheckResult(True, reason=reason), **fields)  # type: ignore[arg-type]


def reply(name: str) -> Reply:
    return Reply.of(554, f"5.7.1 {name}")


# --- the examples of the spec -----------------------------------------------------------------


async def test_whitelist_example_of_the_spec(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST),
                   policy(dnsbl="block 50", regex_black="block 40"))
    outcome, _ = await env.end_of_data(header("dnsbl", hit()), body("regex_black", hit()))
    assert outcome is Outcome.CONTINUE
    txn = env.message
    assert txn.score == 10
    assert txn.reasons == [("regex_black: bad", 40), ("trust: whitelist", -30)]
    assert txn.log == {"trust": "whitelist(author,user)", "untrusted": "90",
                       "covered": "dnsbl:50,regex_black"}
    assert (txn.covered, txn.softened) == ({"dnsbl": 50}, ["regex_black"])
    assert txn.trust == env.gate.outcome and txn.would_reject == []


@pytest.mark.parametrize("level,first", [
    (Level.WHITELIST, "helo_forged"), (Level.NONE, "dnsbl")])
async def test_uncovered_rejection_wins(etc_dir: Path, level: Level, first: str) -> None:
    env = TrustEnv(etc_dir, Gate(level), policy(dnsbl="block 50", helo_forged="block"))
    last = header("ptr", NEUTRAL)
    decided = await env.end_of_data(header("dnsbl", hit(reply=reply("dnsbl"))),
                                    header("helo_forged", hit(reply=reply("helo_forged"))), last)
    assert decided == (Outcome.REJECT, reply(first))
    assert last.calls == 1  # a candidate's rejection waits for the last check
    # Also a refused message shows what trust did (spec 5.6).
    if level is Level.NONE:
        assert env.message.log == {"trust": "none(author,user)", "untrusted": "0"}
    else:
        assert env.message.log == {"trust": "whitelist(author,user)", "untrusted": "50",
                                   "covered": "dnsbl:50"}


async def test_without_a_candidate_a_rejection_does_not_wait(etc_dir: Path) -> None:
    gate = Gate(Level.NETWORK, candidate=False)
    env = TrustEnv(etc_dir, gate, policy(dnsbl="block"))
    last = header("ptr", NEUTRAL)
    assert (await env.end_of_data(header("dnsbl", hit()), last))[0] is Outcome.REJECT
    assert last.calls == 0 and gate.calls == ["candidate"]
    assert env.message.trust is None and env.message.log == {}


async def test_only_the_header_phase_asks_for_a_candidate(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.NETWORK), policy(dnsbl="block"))
    stub = Stub("dnsbl", hit())
    for phase in (Phase.MAIL, Phase.RCPT, Phase.BODY):
        assert (await env.run(stub, phase=phase)).outcome is Outcome.REJECT
    assert env.gate.calls == []
    assert (await env.run(stub, phase=Phase.HEADER)).outcome is Outcome.CONTINUE
    assert (await env.run(stub, phase=Phase.BODY)).outcome is Outcome.CONTINUE
    assert env.gate.calls == ["candidate", "settle"]


# --- not evaluated (ruling R34) ---------------------------------------------------------------


@pytest.mark.parametrize("where", [header, body])
@pytest.mark.parametrize("check,level,tempfails", [
    ("dnsbl", Level.BONUS, True), ("dnsbl", Level.WHITELIST, False),
    ("spf", Level.WHITELIST, True), ("spf", Level.NETWORK, False),
    ("regex_black", Level.WHITELIST, True), ("regex_black", Level.NOPROCESSING, False)])
async def test_taken_back_check_no_longer_tempfails(
        etc_dir: Path, where: object, check: str, level: Level, tempfails: bool) -> None:
    assert callable(where)
    env = TrustEnv(etc_dir, Gate(level), policy(**{check: "score"}))
    decided = await env.end_of_data(where(check, HELD))
    assert decided == ((Outcome.TEMPFAIL, R_UNCHECKED) if tempfails else (Outcome.CONTINUE, None))
    assert env.message.affected == ([check] if tempfails else [])
    assert env.message.unevaluated == {check: "no thread in time"}
    assert env.message.log["untrusted"] == "0"


@pytest.mark.parametrize("level", list(Level))
async def test_the_note_of_an_unevaluated_check_keeps_its_place(
        etc_dir: Path, level: Level) -> None:
    """Ruling P19: under test mode the note is replayed with the hits around it."""
    env = TrustEnv(etc_dir, Gate(level), policy(
        testmode=True, mail_loop="block", dnsbl="score", helo_forged="block"))
    await env.end_of_data(header("mail_loop", hit("1")), header("dnsbl", HELD),
                          header("helo_forged", hit("3")))
    noted = ["dnsbl: not evaluated (no thread in time)"] if level <= Level.BONUS else []
    assert env.message.would_reject == ["mail_loop: 1", *noted, "helo_forged: 3"]
    assert env.message.affected == []


async def test_later_checks_see_an_affected_check_at_once(etc_dir: Path) -> None:
    """SameSubject does not count a message that gets the 451 (review N6)."""
    seen: list[list[str]] = []

    class Reader(Stub):
        async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
            assert ctx.txn is not None
            seen.append(list(ctx.txn.affected))
            return NEUTRAL
    env = TrustEnv(etc_dir, Gate(), policy(spf="score"))
    await env.end_of_data(header("spf", HELD),
                          Reader("same_subject", phases=frozenset({Phase.HEADER})))
    assert seen == [["spf"]]


# --- what is taken back -----------------------------------------------------------------------


def begin_message(env: TrustEnv) -> None:
    """Start the transaction from the session's results, as the session does (R62)."""
    env.message.score = env.session.score
    env.message.reasons = list(env.session.reasons)
    env.message.would_reject = list(env.session.would_reject)


@pytest.mark.parametrize("level,gone", [(Level.NOPROCESSING, True), (Level.WHITELIST, False)])
async def test_earlier_phases_are_taken_back(etc_dir: Path, level: Level, gone: bool) -> None:
    env = TrustEnv(etc_dir, Gate(level), "trust.bonus = 0\n", system={
        **mode("early_talker", "score", msg_score=20), **mode("droplist", "test"),
        **mode("conn_limits", "score", msg_score=7)})
    env.ctx.txn = None
    talker = Stub("early_talker", hit(bonus=-2), phases=frozenset({Phase.GREETING}))
    for check in (talker, Stub("droplist", hit()), Stub("conn_limits", hit())):
        await env.run(check, phase=Phase.GREETING)
    env.ctx.txn = env.message
    begin_message(env)
    assert (await env.end_of_data())[0] is Outcome.CONTINUE
    txn = env.message
    kept = [("early_talker: bad", -2), ("conn_limits: bad", 7)]  # a check's bonus stays
    if gone:
        assert (txn.score, txn.reasons, txn.would_reject) == (5, kept, [])
        assert txn.log["covered"] == "early_talker:20,droplist:0"
    else:
        assert (txn.score, txn.would_reject) == (25, ["droplist: bad"])
        assert "covered" not in txn.log
    assert txn.log["untrusted"] == "25"
    # The session keeps its results: the next message is settled on its own.
    assert env.session.score == 25 and env.session.would_reject == ["droplist: bad"]


@pytest.mark.parametrize("level", list(Level))
@pytest.mark.parametrize("later", [0, -10])
async def test_the_warning_of_an_earlier_phase(etc_dir: Path, level: Level, later: int) -> None:
    """40 points at RCPT reach the warning level of 35, with the trust bonus they do not.
    Without trust the warning stays, as today, even when a check's bonus follows."""
    env = TrustEnv(etc_dir, Gate(level), policy(ptr="score 40", tls_bonus="score"))
    await env.run(Stub("ptr", hit()), phase=Phase.RCPT)
    assert env.message.warn is True
    await env.end_of_data(header("tls_bonus", CheckResult(False, bonus=later, reason="TLS")))
    assert env.message.warn is (level is Level.NONE)


@pytest.mark.parametrize("level", list(Level))
async def test_a_warning_that_trust_does_not_touch_stays(etc_dir: Path, level: Level) -> None:
    """The review's example: a forged HELO reached the band at MAIL and the TLS bonus came
    later. Trust takes nothing back and gives no bonus, so the warning is today's."""
    env = TrustEnv(etc_dir, Gate(level), policy(helo_forged="score 40", tls_bonus="score"))
    await env.run(Stub("helo_forged", hit()), phase=Phase.MAIL)
    await env.end_of_data(header("tls_bonus", CheckResult(False, bonus=-10, reason="TLS")))
    assert (env.message.score, env.message.trust_bonus) == (30, 0)
    assert env.message.warn is True


@pytest.mark.parametrize("level,forged,ptr,header_bonus,body_bonus,score,warned", [
    # the trust bonus of 10 offsets ptr: 40 - 10 = 30 at RCPT
    (Level.WHITELIST, 30, 10, 0, 0, 30, False),
    # in BODY the trust bonus is gone again, and with it the reason to drop the warning
    (Level.WHITELIST, 30, 10, 0, -10, 30, True),
    # ptr is taken back; the forged HELO alone reached the band
    (Level.NOPROCESSING, 37, 8, -10, 0, 27, True),
    (Level.NOPROCESSING, 30, 10, -5, 0, 25, False),
    # a bonus that only offsets what is above the band
    (Level.WHITELIST, 30, 12, -5, 0, 30, True),
])
async def test_the_warning_is_today_s_less_what_trust_took(
        etc_dir: Path, level: Level, forged: int, ptr: int, header_bonus: int, body_bonus: int,
        score: int, warned: bool) -> None:
    env = TrustEnv(etc_dir, Gate(level), policy(
        helo_forged=f"score {forged}", ptr=f"score {ptr}", tls_bonus="score",
        regex_black="score"))
    for name in ("helo_forged", "ptr"):
        await env.run(Stub(name, hit()), phase=Phase.RCPT)
    assert env.message.warn is True
    await env.end_of_data(
        header("tls_bonus", CheckResult(False, bonus=header_bonus, reason="TLS")),
        body("regex_black", CheckResult(False, bonus=body_bonus, reason="good words")))
    assert (env.message.score, env.message.warn) == (score, warned)


async def test_a_trust_bonus_that_is_gone_again_changes_no_warning(etc_dir: Path) -> None:
    """Today 40 points at the end of HEADER warn. The trust bonus of 10 hides them until a
    check's bonus in BODY leaves only the 30 points it may not touch."""
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(
        spf="score 30", ptr="score 10", regex_black="score"))
    engine = env.engine(header("spf", hit()), header("ptr", hit()), body(
        "regex_black", CheckResult(False, bonus=-10, reason="good words")))
    await engine.run_phase(Phase.HEADER, env.ctx)
    assert (env.message.trust_bonus, env.message.warn) == (-10, False)
    await engine.run_phase(Phase.BODY, env.ctx)
    assert (env.message.score, env.message.trust_bonus, env.message.warn) == (30, 0, True)


@pytest.mark.parametrize("level", list(Level))
async def test_a_mark_that_is_not_covered_keeps_the_warning(etc_dir: Path, level: Level) -> None:
    env = TrustEnv(etc_dir, Gate(level), policy(spamtrap="score 0"))
    await env.run(Stub("spamtrap", hit(mark="early")), phase=Phase.RCPT)
    await env.end_of_data()
    assert env.message.warn is True and env.message.marks == ["early"]


async def test_a_taken_back_mark_gives_no_warning(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.NETWORK), policy(dmarc="score"))
    await env.end_of_data(header("dmarc", hit(mark="quarantine")))
    assert env.message.warn is False and env.message.marks == []


async def test_a_taken_back_hit_adds_no_ip_score(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(dnsbl="score", ptr="score"))
    await env.end_of_data(header("dnsbl", hit("a", ip_score=5)),
                          header("ptr", hit("b", ip_score=3)))
    assert env.sink_calls == [(3, "b")]


@pytest.mark.parametrize("check_mode,points", [
    ("block", 50), ("score", 50), ("monitor", 0), ("test", 0)])
async def test_covered_points_by_mode(etc_dir: Path, check_mode: str, points: int) -> None:
    """MONITOR and TEST never score, so nothing is added to what ``untrusted`` shows."""
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(dnsbl=f"{check_mode} 50"))
    assert await env.end_of_data(header("dnsbl", hit())) == (Outcome.CONTINUE, None)
    assert env.message.covered == {"dnsbl": points}
    assert env.message.log["untrusted"] == str(points)
    assert (env.message.score, env.message.would_reject) == (0, [])


async def test_a_check_that_hits_in_two_phases_adds_up(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.NOPROCESSING), policy(
        regex_header="block 20", dnsbl="score"))
    both = frozenset({Phase.HEADER, Phase.BODY})
    await env.end_of_data(Stub("regex_header", hit(), phases=both),
                          Stub("dnsbl", hit(msg_score=4), phases=both))
    assert env.message.log["covered"] == "regex_header:40,dnsbl:8"
    assert env.message.log["untrusted"] == "48"


async def test_a_softened_check_is_named_once_and_only_for_a_rejection(etc_dir: Path) -> None:
    both = frozenset({Phase.HEADER, Phase.BODY})
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(
        regex_header="block 5", regex_black="score 5", regex_bomb="score 5"))
    await env.end_of_data(Stub("regex_header", hit(), phases=both),
                          Stub("regex_black", hit(enforce=True, temporary=True), phases=both),
                          Stub("regex_bomb", hit(), phases=both))
    assert env.message.softened == ["regex_header", "regex_black"]
    assert env.message.log["covered"] == "regex_header,regex_black"
    assert env.message.log["untrusted"] == "30"


async def test_a_softened_rejection_scores_under_test_mode_too(etc_dir: Path) -> None:
    """Trusted mail would not be refused for it, so there is nothing to note."""
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(testmode=True, regex_black="block 40"))
    await env.end_of_data(body("regex_black", hit()))
    assert env.message.would_reject == [] and env.message.softened == ["regex_black"]
    assert env.message.reasons == [("regex_black: bad", 40), ("trust: whitelist", -30)]


@pytest.mark.parametrize("level", TRUSTED)
async def test_the_bonus_of_a_check_is_never_taken_back(etc_dir: Path, level: Level) -> None:
    env = TrustEnv(etc_dir, Gate(level), policy(regex_black="score", spf="score"))
    good = CheckResult(False, bonus=-5, reason="good")
    await env.end_of_data(header("spf", good), body("regex_black", dataclasses.replace(
        good, hit=True, msg_score=5)))
    assert ("spf: good", -5) in env.message.reasons
    assert ("regex_black: good", -5) in env.message.reasons


# --- the trust bonus --------------------------------------------------------------------------


async def test_bonus_is_not_spent_before_body(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(
        tls_bonus="score", regex_black="block 40"))
    good = CheckResult(False, bonus=-20, reason="TLS")
    assert (await env.end_of_data(header("tls_bonus", good), body("regex_black", hit())))[0] is (
        Outcome.CONTINUE)
    assert env.message.score == 0 and env.message.trust_bonus == -20
    assert env.message.reasons == [("tls_bonus: TLS", -20), ("regex_black: bad", 40),
                                   ("trust: whitelist", -20)]


async def test_the_bonus_is_recomputed_after_body(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.BONUS), policy(ptr="score 10", regex_black="score 15"))
    engine = env.engine(header("ptr", hit()), body("regex_black", hit()))
    await engine.run_phase(Phase.HEADER, env.ctx)
    assert env.message.reasons == [("ptr: bad", 10), ("trust: bonus", -10)]
    await engine.run_phase(Phase.BODY, env.ctx)
    assert env.message.reasons == [("ptr: bad", 10), ("regex_black: bad", 15),
                                   ("trust: bonus", -25)]
    assert env.message.score == 0 and env.message.log["untrusted"] == "25"


@pytest.mark.parametrize("level,spf,ptr,black,bonus,refused", [
    (Level.NONE, 0, 45, 34, 0, True),  # 79 points
    (Level.BONUS, 0, 45, 34, -30, False),  # the bonus saves it: 49
    (Level.BONUS, 0, 45, 35, -30, True),  # and here not: 50
    (Level.BONUS, 49, 5, 25, -30, False),  # 79 - 30 = 49, exactly the floor
    (Level.BONUS, 50, 0, 25, -25, True),  # only 25 of 30: the floor of 50 is the limit
    (Level.NETWORK, 50, 45, 34, 0, False),  # everything is taken back, nothing to offset
])
async def test_the_score_limit_decides_after_the_bonus(
        etc_dir: Path, level: Level, spf: int, ptr: int, black: int, bonus: int,
        refused: bool) -> None:
    """All points come in BODY, where the limit decides on the final score."""
    env = TrustEnv(etc_dir, Gate(level), policy(
        spf=f"score {spf}", ptr=f"score {ptr}", regex_black=f"score {black}"))
    decided = await env.end_of_data(body("spf", hit()), body("ptr", hit()),
                                    body("regex_black", hit()))
    assert decided == ((Outcome.REJECT, R_SCORE) if refused else (Outcome.CONTINUE, None))
    assert env.message.trust_bonus == bonus


async def test_the_bonus_does_not_pay_for_a_failed_authentication(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(spf="score 45", ptr="score 10"))
    assert (await env.end_of_data(header("spf", hit()), header("ptr", hit())))[0] is (
        Outcome.CONTINUE)
    assert env.message.reasons[-1] == ("trust: whitelist", -10)
    assert env.message.score == 45 and env.message.warn is True


# --- protected networks (spec 5.5) ------------------------------------------------------------


def three_hits_and_droplist() -> list[Stub]:
    return [header("dnsbl", hit("a", ip_score=1)), header("ptr", hit("b", ip_score=2)),
            body("regex_black", hit("c", ip_score=3)), header("droplist", hit("d", ip_score=4))]


THREE = policy(dnsbl="score", ptr="score", regex_black="score")


@pytest.mark.parametrize("candidate", [False, True])
async def test_protected_network_gets_no_ip_score_from_message_checks(
        etc_dir: Path, candidate: bool) -> None:
    """Also for a message without a candidate: a stranger's spam must not block the server
    of a partner (spec 5.1 and 5.5). Abuse still counts."""
    gate = Gate(candidate=candidate, nets=[NET])
    env = TrustEnv(etc_dir, gate, THREE, system=mode("droplist", "monitor"))
    await env.end_of_data(*three_hits_and_droplist())
    assert env.sink_calls == [(4, "d")]
    assert gate.calls.count(f"protected {NET}") == 1


async def test_an_unprotected_network_is_asked_about_once(etc_dir: Path) -> None:
    gate = Gate(candidate=False, nets=[OTHER_NET])
    env = TrustEnv(etc_dir, gate, THREE, system=mode("droplist", "monitor"))
    await env.end_of_data(*three_hits_and_droplist())
    assert env.sink_calls == [(1, "a"), (2, "b"), (4, "d"), (3, "c")]
    assert gate.calls == ["candidate", f"protected {NET}"]


async def test_each_network_is_asked_about(etc_dir: Path) -> None:
    gate = Gate(candidate=False, nets=[OTHER_NET])
    env = TrustEnv(etc_dir, gate, policy(dnsbl="score", ptr="score"))
    await env.end_of_data(header("dnsbl", hit("a", ip_score=1, ip_net=OTHER_NET)),
                          header("ptr", hit("b", ip_score=2)))
    assert env.sink_calls == [(2, "b")] and env.sink_nets == [NET]


async def test_a_message_that_protects_its_network_adds_no_ip_score(etc_dir: Path) -> None:
    gate = Gate(Level.BONUS, protects=True)
    env = TrustEnv(etc_dir, gate, THREE, system=mode("droplist", "monitor"))
    await env.end_of_data(*three_hits_and_droplist())
    assert env.sink_calls == [(4, "d")]
    assert gate.calls == ["candidate", "settle"]


async def test_a_message_protects_its_own_network_only(etc_dir: Path) -> None:
    gate = Gate(Level.BONUS, protects=True)
    env = TrustEnv(etc_dir, gate, policy(dnsbl="score", ptr="score"))
    await env.end_of_data(header("dnsbl", hit("a", ip_score=1, ip_net=OTHER_NET)),
                          header("ptr", hit("b", ip_score=2)))
    assert env.sink_calls == [(1, "a")] and env.sink_nets == [OTHER_NET]


async def test_protection_before_data(etc_dir: Path) -> None:
    gate = Gate(candidate=False, nets=[NET])
    env = TrustEnv(etc_dir, gate, policy(spamtrap="monitor", dnsbl="score"), system={
        **mode("early_talker", "monitor"), **mode("conn_limits", "monitor")})
    env.ctx.txn = None
    for name in ("early_talker", "conn_limits"):
        await env.run(Stub(name, hit(name, ip_score=5)), phase=Phase.CONNECT)
    assert env.sink_calls == [(5, "conn_limits")]
    env.ctx.txn = env.message
    gate.calls.clear()
    await env.run(Stub("spamtrap", hit(ip_score=5)), phase=Phase.RCPT)
    await env.end_of_data(header("dnsbl", hit(ip_score=5)))
    assert env.sink_calls == [(5, "conn_limits")]
    assert gate.calls == [f"protected {NET}", "candidate"]


async def test_nothing_is_asked_without_an_ip_score(etc_dir: Path) -> None:
    """No state-store call for a message that adds none, as one that gets the 451."""
    gate = Gate(candidate=False)
    env = TrustEnv(etc_dir, gate, policy(dnsbl="score", ptr="score", spf="score"))
    await env.end_of_data(header("dnsbl", hit(ip_score=5)), header("ptr", hit(ip_score=0)),
                          header("spf", HELD))
    assert gate.calls == ["candidate"] and env.sink_calls == []


# --- errors -----------------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["candidate", "settle", "protected"])
@pytest.mark.parametrize("rejects", [True, False])
async def test_an_error_in_the_gate_is_no_trust(
        etc_dir: Path, where: str, rejects: bool) -> None:
    boom = RuntimeError("boom")
    gate = Gate(Level.NETWORK, candidate=where != "protected", raises={where: boom})
    env = TrustEnv(etc_dir, gate, policy(
        dnsbl="block" if rejects else "score 20", ptr="score 10"))
    decided = await env.end_of_data(
        header("ptr", hit("a", ip_score=1)),
        header("dnsbl", hit("b", ip_score=2, reply=reply("dnsbl"))))
    assert decided == ((Outcome.REJECT, reply("dnsbl")) if rejects else (Outcome.CONTINUE, None))
    assert env.message.reasons == [("ptr: a", 10)] + ([] if rejects else [("dnsbl: b", 20)])
    assert env.sink_calls == [(1, "a"), (2, "b")]
    assert env.errors == [("trust", boom)]
    if where == "settle":
        assert env.message.trust == TrustOutcome(Level.NONE, "none(error)")
        assert env.message.log["trust"] == "none(error)"
    else:
        assert env.message.trust is None and env.message.log == {}


@pytest.mark.parametrize("where", ["candidate", "settle", "protected"])
async def test_cancellation_propagates_from_the_gate(etc_dir: Path, where: str) -> None:
    gate = Gate(raises={where: asyncio.CancelledError()})
    env = TrustEnv(etc_dir, gate, policy(ptr="score"))
    with pytest.raises(asyncio.CancelledError):
        await env.end_of_data(header("ptr", hit(ip_score=1)))
    assert env.errors == []


# --- SameSubject does not count what is refused (ruling P20) ----------------------------------

GATES = [None, Gate(Level.NETWORK, candidate=False), Gate(Level.NONE), Gate(Level.WHITELIST)]


@pytest.mark.parametrize("gate", GATES, ids=["no gate", "no candidate", "none", "whitelist"])
@pytest.mark.parametrize("dnsbl,found,testmode,counted", [
    ("block", hit(), False, False),
    ("block", hit(temporary=True), False, False),
    ("score", hit(enforce=True), False, False),
    ("score", hit(), False, True),
    ("block", hit(score_only=True), False, True),
    ("monitor", hit(enforce=True), False, True),
    ("block", hit(), True, True),
    ("block", NEUTRAL, False, True),
], ids=["block", "tempfail", "enforce", "score", "score only", "monitor", "test mode", "no hit"])
async def test_a_refused_message_is_not_counted_by_same_subject(
        etc_dir: Path, fake_clock: FakeClock, gate: Gate | None, dnsbl: str, found: CheckResult,
        testmode: bool, counted: bool) -> None:
    """Today a listed host's message ends before SameSubject. Were a candidate's counted, such
    hosts could mark other people's subjects by forging a whitelisted author. Trusted mail in
    that state is not counted either: the check runs before the settlement."""
    env = content_env(etc_dir, fake_clock, policy={
        "checks.dnsbl.mode": dnsbl, "checks.dnsbl.msg_score": 5, "testmode": testmode})
    subject_is(env, "Invoice")
    assert isinstance(env.store, MemoryStore)

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        return None

    def fail(name: str, exc: BaseException) -> None:
        raise AssertionError(f"{name} failed") from exc

    engine = CheckEngine([header("dnsbl", found), SameSubjectCheck()], sink, fail, fail,
                         trust=gate)
    decision = await engine.run_phase(Phase.HEADER, env.ctx)
    refused = not counted and (gate is None or gate.outcome.level is not Level.WHITELIST)
    assert (decision.outcome is not Outcome.CONTINUE) is refused
    digest = hashlib.sha256(b"invoice").hexdigest()
    assert await env.store.get(f"ss:{digest}") == ("1" if counted else None)


# --- debug tap --------------------------------------------------------------------------------


async def test_the_tap_shows_the_level_and_what_it_took(etc_dir: Path) -> None:
    env = TrustEnv(etc_dir, Gate(Level.WHITELIST), policy(
        dnsbl="block 50", regex_header="block 20", ptr="block", helo_forged="block"))
    lines: list[str] = []
    env.ctx.tap = lambda direction, text: lines.append(f"{direction} {text}")
    await env.end_of_data(header("dnsbl", hit(ip_score=9)), header("regex_header", hit()),
                          header("ptr", NEUTRAL), header("helo_forged", hit()),
                          header("dnsbl", hit()))
    ms = r"ms=\d+\.\d"
    expected = [
        rf"CHK phase=HEADER check=ptr outcome=pass score=0 ip_score=0 {ms}",
        rf"CHK phase=HEADER check=trust outcome=whitelist score=0 ip_score=0 {ms} "
        r"reason=whitelist\(author,user\)",
        rf"CHK phase=HEADER check=dnsbl outcome=taken score=50 ip_score=0 {ms} reason=bad",
        rf"CHK phase=HEADER check=regex_header outcome=score score=20 ip_score=\d+ {ms} "
        r"reason=bad",
        rf"CHK phase=HEADER check=helo_forged outcome=reject score=\d+ ip_score=\d+ {ms} "
        r"reason=bad",
    ]
    assert len(lines) == len(expected), lines
    for pattern, line in zip(expected, lines):
        assert re.fullmatch(pattern, line), (pattern, line)


# --- properties over random checks ------------------------------------------------------------

REPUTATION = ("dnsbl", "same_subject")
CONTENT = ("regex_black", "regex_bomb", "regex_header")
TECHNICAL = ("ptr", "sender_domain", "droplist")
AUTHENTICATION = ("spf", "dmarc", "local_spoof")
PROTECTED = ("helo_forged", "mail_loop", "tls_bonus")


@dataclass(frozen=True)
class Case:
    """One check of a random message: its settings, its phases and what it finds."""

    name: str
    phases: frozenset[Phase]
    mode: str
    msg_score: int
    result: CheckResult


class Recorder(Stub):
    """A stub that knows in which phases it ran."""

    def __init__(self, case: Case) -> None:
        super().__init__(case.name, case.result, phases=case.phases)
        self.case = case
        self.ran: list[Phase] = []

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        self.ran.append(phase)
        return await super().run(ctx, phase)


@dataclass
class Played:
    decisions: list[Decision]
    txn: TransactionInfo
    sink: list[tuple[int, str, str]]
    checks: list[Recorder]

    @property
    def seen(self) -> tuple[object, ...]:
        """What the client, the MTA's copy of the message and the penalty box see."""
        txn = self.txn
        return (self.decisions, txn.score, txn.reasons, txn.would_reject, txn.marks, txn.warn,
                self.sink)

    @property
    def passed(self) -> bool:
        """Every check that remained was applied: no check ended a phase."""
        return len(self.decisions) == 3 and self.decisions[-1].outcome is Outcome.CONTINUE


@dataclass(frozen=True)
class Base:
    snapshot: ConfigSnapshot = field(repr=False)
    policy: Policy = field(repr=False)

    async def play(self, cases: Sequence[Case], testmode: bool, gate: Gate | None,
                   bonus: int = 30) -> Played:
        """RCPT, HEADER and BODY of one message, until a phase ends it."""
        values: dict[str, object] = {"testmode": testmode, "trust.bonus": bonus}
        for case in cases:
            values[f"checks.{case.name}.mode"] = case.mode
            values[f"checks.{case.name}.msg_score"] = case.msg_score
        snapshot = dataclasses.replace(self.snapshot, system={**self.snapshot.system, **values})
        rules = dataclasses.replace(self.policy, values={**self.policy.values, **values})
        session = SessionInfo("s1", parse_ip("8.8.8.8"), NET, snapshot.listeners[0], None, None,
                              None, False, False, 0, 0, 0)
        rcpt = Address("bob", "example.com")
        txn = TransactionInfo(1, None, [rcpt], rcpt, rules, 0, [], [], False, None)
        ctx = CheckContext(session, txn, snapshot, rules, None, MemoryStore(100, lambda: 0.0),
                           lambda: 0.0, ConnectionTracker())
        played = Played([], txn, [], [Recorder(case) for case in cases])

        async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
            played.sink.append((score, reason, net))

        def fail(name: str, exc: BaseException) -> None:
            raise AssertionError(f"{name} failed") from exc

        engine = CheckEngine(played.checks, sink, fail, fail, trust=gate)
        for phase in (Phase.RCPT, Phase.HEADER, Phase.BODY):
            played.decisions.append(await engine.run_phase(phase, ctx))
            if played.decisions[-1].outcome is not Outcome.CONTINUE:
                break
        return played


@pytest.fixture(scope="module")
def base(tmp_path_factory: pytest.TempPathFactory) -> Base:
    etc = tmp_path_factory.mktemp("etc")
    (etc / "assp-ng.toml").write_text(MINIMAL_SYSTEM_TOML, encoding="utf-8")
    (etc / "default.toml").write_text("", encoding="utf-8")
    snapshot = load_config(etc)
    return Base(snapshot, PolicyResolver(snapshot).default_policy())


@st.composite
def messages(draw: st.DrawFn, early: bool = True, min_size: int = 1) -> list[Case]:
    """The checks of a message, in engine order. Hits that score are the most frequent, so that
    most messages reach BODY with points. With ``early`` False the RCPT results never end the
    message, and leave only what can be taken back later (no mark and no IP score: no covered
    check gives them before DATA)."""
    names = draw(st.lists(st.sampled_from(
        REPUTATION + CONTENT + TECHNICAL + AUTHENTICATION + PROTECTED),
        min_size=min_size, max_size=8, unique=True))
    return [draw(cases(name, early)) for name in names]


@st.composite
def cases(draw: st.DrawFn, name: str, early: bool) -> Case:
    phases = draw(st.sampled_from([{Phase.HEADER}] * 3 + [{Phase.BODY}] * 3
                                  + [{Phase.HEADER, Phase.BODY}]
                                  + [{Phase.RCPT}] * (1 if early else 3)))
    calm = not early and Phase.RCPT in phases
    check_mode = draw(st.sampled_from(["score"] * 5 + ["test", "monitor"]
                                      + ([] if calm else ["block"] * 2)))
    points = draw(st.sampled_from([8, 15, 0] if calm else [15, 8, 30, 0]))
    kind = draw(st.sampled_from(["hit"] * 8 + ["bonus", "bonus", "neutral"]
                                + ([] if calm else ["held"])))
    if kind != "hit":
        return Case(name, frozenset(phases), check_mode, points, {
            "bonus": CheckResult(False, reason=f"{name} good", bonus=draw(
                st.sampled_from([-5, -20]))),
            "held": HELD, "neutral": NEUTRAL}[kind])
    found = CheckResult(
        True, reason=f"{name} hit", bonus=draw(st.sampled_from([0, 0, 0, 0, -5])),
        msg_score=draw(st.sampled_from([0, 40, 3] if calm else [0, 0, 12, 5, 20, 45])),
        skip_ip_score=calm)
    if not calm:
        sometimes = st.sampled_from([False] * 4 + [True])
        found = dataclasses.replace(
            found, ip_score=draw(st.sampled_from([0, 5])), temporary=draw(sometimes),
            score_only=draw(sometimes), skip_ip_score=draw(sometimes), enforce=draw(sometimes),
            reply=draw(st.sampled_from([None, reply(name)])),
            mark=draw(st.sampled_from(["", "", f"marked by {name}"])),
            ip_net=draw(st.sampled_from(["", "", OTHER_NET])))
    return Case(name, frozenset(phases), check_mode, points, found)


def branches(played: Played, testmode: bool) -> set[str]:
    """The branches of the engine that ``played`` reached, for the statistics."""
    found = {f"ends: {played.decisions[-1].outcome.value} in phase {len(played.decisions)}/3"}
    if len(played.decisions) > 1 and played.decisions[-1].reply == R_SCORE:
        found.add("ends: score limit")
    for check in played.checks:
        case, result = check.case, check.case.result
        for phase in set(check.ran):
            kinds = []
            if result.unevaluated:
                kinds.append("unevaluated")
            elif result.bonus:
                kinds.append("bonus")
            if result.hit:
                active = case.mode in ("block", "score")
                blocks = (case.mode == "block" and not result.score_only) or (
                    case.mode == "score" and result.enforce)
                if blocks:
                    kinds.append("blocking noted" if testmode else "blocking")
                    kinds.extend(["temporary"] if result.temporary else [])
                    kinds.extend(["enforce"] if case.mode == "score" else [])
                else:
                    would_score = case.mode == "test" and result.score_only
                    kinds.append("scoring" if active else "would score" if would_score
                                 else case.mode)
                if result.mark and active and (testmode or not blocks):
                    kinds.append("mark")
            found.update(f"{phase.name}: {kind}" for kind in kinds)
    return found


def count(played: Played, testmode: bool) -> None:
    for branch in branches(played, testmode):
        event(branch)


@settings(max_examples=600, deadline=None)
@given(message=messages(), testmode=st.booleans())
async def test_level_none_equals_no_trust(base: Base, message: list[Case],
                                          testmode: bool) -> None:
    """Invariants 1 and 2 of spec 11: without a candidate, and for a candidate without trust,
    everything is as without the lists."""
    today = await base.play(message, testmode, None)
    count(today, testmode)
    stranger = Gate(Level.NETWORK, candidate=False)
    without = await base.play(message, testmode, stranger)
    assert without.seen == today.seen
    # The whole transaction is the same, except for the answers kept about networks.
    without.txn.protected_nets.clear()
    assert without.txn == today.txn
    assert [check.ran for check in without.checks] == [check.ran for check in today.checks]
    asked = {f"protected {net}" for _, reason, net in today.sink if "droplist" not in reason}
    assert set(stranger.calls) == asked | ({"candidate"} if len(today.decisions) > 1 else set())
    assert len(stranger.calls) == len(set(stranger.calls))
    settled = await base.play(message, testmode, Gate(Level.NONE))
    assert settled.seen == today.seen
    # A recorded result says at once that today's engine would have ended the phase on it.
    last = today.decisions[-1]
    assert settled.txn.refusal_waits == (
        len(today.decisions) == 2 and last.outcome is not Outcome.CONTINUE
        and last.reply != R_SCORE)
    if len(today.decisions) == 3:  # else checks after the one that refused it ran as well
        assert settled.txn.affected == today.txn.affected
        assert settled.txn.unevaluated == today.txn.unevaluated


def without_trust_bonus(txn: TransactionInfo) -> list[tuple[str, int]]:
    return [(note, points) for note, points in txn.reasons if not note.startswith("trust: ")]


@settings(max_examples=600, deadline=None)
@given(message=messages(min_size=4), testmode=st.booleans(),
       level=st.sampled_from([*TRUSTED, *TRUSTED, Level.NONE]),
       bonus=st.sampled_from([30, 30, 10, 10, 100, 0]))
async def test_floor(base: Base, message: list[Case], testmode: bool, level: Level,
                     bonus: int) -> None:
    """Invariant 3 of spec 11: the bonus never pays for a check of the last two rows that the
    level does not cover."""
    played = await base.play(message, testmode, Gate(level), bonus)
    txn = played.txn
    if txn.trust is None:
        event("refused before DATA")
        return
    reasons = without_trust_bonus(txn)
    score = sum(points for _, points in reasons)
    uncovered = PROTECTED + (() if level is Level.NETWORK else AUTHENTICATION)
    floor = sum(points for note, points in reasons
                if points > 0 and note.split(":")[0] in uncovered)
    given_back = txn.score - score
    assert txn.score >= min(score, floor)
    assert -bonus <= given_back <= 0
    expected = 0 if level is Level.NONE else min(bonus, max(0, score - floor))
    assert given_back == txn.trust_bonus == -expected
    added = [points for note, points in txn.reasons if note.startswith("trust: ")]
    assert added == ([-expected] if expected else [])
    event("bonus: " + ("none" if not expected else "all" if expected == bonus
                       else "cut at the floor" if floor > 0 else "cut at 0"))
    warning_level = 35  # the default of ``scoring.warn``
    assert txn.warn or txn.score < warning_level or not played.passed
    if not txn.covered and not txn.softened and not expected:
        today = await base.play(message, testmode, None)
        if [d.outcome for d in today.decisions] == [d.outcome for d in played.decisions]:
            # else a trust bonus at the end of HEADER, gone again in BODY, saved the message
            assert txn.warn == today.txn.warn
            event(f"trust changed nothing, warned: {txn.warn}")


def taken(name: str, level: Level) -> bool:
    return (level >= Level.WHITELIST and name in REPUTATION
            or level >= Level.NOPROCESSING and name in CONTENT + TECHNICAL
            or level is Level.NETWORK and name in AUTHENTICATION)


def softened(name: str, level: Level) -> bool:
    return level is Level.WHITELIST and name in CONTENT


def without_the_covered(case: Case, level: Level) -> Case:
    """``case`` as it would be if the level's part of spec 5.3 had never been found."""
    result = case.result
    if taken(case.name, level):
        result = CheckResult(False, bonus=result.bonus, reason=result.reason)
    elif softened(case.name, level) and result.hit and not (
            case.mode == "test" and Phase.RCPT in case.phases):  # noted before the settlement
        result = dataclasses.replace(result, score_only=True, enforce=False)
    return dataclasses.replace(case, result=result)


@settings(max_examples=600, deadline=None)
@given(message=messages(early=False), testmode=st.booleans(), level=st.sampled_from(TRUSTED))
async def test_a_level_equals_today_without_what_it_covers(
        base: Base, message: list[Case], testmode: bool, level: Level) -> None:
    """Trusted mail is treated as today's engine treats a message for which the covered checks
    found nothing, or only a score (spec 5.3); the bonus is tested on its own."""
    assume(sum(case.result.msg_score or case.msg_score for case in message
               if Phase.RCPT in case.phases and case.result.hit) < 50)  # no score limit there
    played = await base.play(message, testmode, Gate(level), bonus=0)
    plain = [without_the_covered(case, level) for case in message]
    model = await base.play(plain, testmode, None)
    count(played, testmode)
    assert played.decisions[0].outcome is model.decisions[0].outcome is Outcome.CONTINUE
    assert played.decisions[1:] == model.decisions[1:]  # RCPT noted before the settlement
    txn, expected = played.txn, model.txn
    assert (txn.score, txn.reasons, txn.would_reject, txn.marks) == (
        expected.score, expected.reasons, expected.would_reject, expected.marks)
    assert played.sink == model.sink
    if len(model.decisions) == 3:
        assert txn.affected == expected.affected
    assert txn.warn == expected.warn
    if Phase.RCPT in {phase for check in played.checks for phase in check.ran}:
        event(f"points at RCPT, warned: {txn.warn}")
    if not played.passed:
        return
    event("passed at " + level.name)
    covered: dict[str, int] = {}
    for case in message:
        if taken(case.name, level) and case.result.hit:
            scores = case.mode in ("block", "score")
            points = (case.result.msg_score or case.msg_score) if scores else 0
            if Phase.RCPT not in case.phases or points or case.mode == "test":
                covered[case.name] = points * len(case.phases)
    assert txn.covered == covered
    assert int(txn.log["untrusted"]) == txn.score + sum(covered.values())
    blocked = {case.name for case in message if softened(case.name, level) and case.result.hit
               and (case.mode == "block" and not case.result.score_only
                    or case.mode == "score" and case.result.enforce)
               and Phase.RCPT not in case.phases}
    assert set(txn.softened) == blocked and len(txn.softened) == len(blocked)
