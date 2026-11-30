# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R34: a message the proxy could not check is tempfailed. A check whose evidence the
proxy could not produce because of its own resources (``CheckResult.unevaluated`` or
``Unevaluated``) is neither a pass nor a failure; in block or score mode it is affected, and
the end of DATA answers 451 4.3.0 unless an evaluated block-mode check rejects. Monitor, test
and off never tempfail, nor does ``testmode``; the score limit never decides with an affected
check, and the message adds no IP score."""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any, cast

import pytest

from asspng.checks.base import CheckResult, Phase, Unevaluated
from asspng.checks.engine import Outcome
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import make
from tests.unit.checks.test_engine import Env, Stub

UNCHECKED = Reply.of(451, "4.3.0 Message could not be checked now, try again later")
HELD = CheckResult(False, unevaluated="no thread in time")
IP_HIT = CheckResult(True, reason="bad", msg_score=10, ip_score=5)
REJECT_HIT = CheckResult(True, reason="listed")


async def end_of_data(env: Env, *checks: Stub) -> tuple[Outcome, Reply | None]:
    """The session's two end-of-DATA phases: HEADER, then BODY when it continues."""
    engine = env.engine(*checks)
    decision = await engine.run_phase(Phase.HEADER, env.ctx)
    if decision.outcome is Outcome.CONTINUE:
        decision = await engine.run_phase(Phase.BODY, env.ctx)
    return decision.outcome, decision.reply


def policy(**modes: str) -> str:
    """A domain policy (the checks here are recipient-level settings)."""
    return "".join(f'checks.{name}.mode = "{value}"\n' for name, value in modes.items())


def header(name: str, result: CheckResult) -> Stub:
    return Stub(name, result, phases=frozenset({Phase.HEADER}))


@pytest.mark.parametrize("check_mode", ["score", "block"])
async def test_an_affected_check_tempfails_the_message(etc_dir: Path, check_mode: str) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim=check_mode))
    assert await end_of_data(env, header("dkim", HELD)) == (Outcome.TEMPFAIL, UNCHECKED)
    assert env.txn is not None
    assert env.txn.unevaluated == {"dkim": "no thread in time"}
    assert env.txn.affected == ["dkim"]


@pytest.mark.parametrize("check_mode", ["monitor", "test", "off"])
async def test_monitor_test_and_off_never_tempfail(etc_dir: Path, check_mode: str) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim=check_mode))
    assert await end_of_data(env, header("dkim", HELD)) == (Outcome.CONTINUE, None)
    assert env.txn is not None and env.txn.affected == []


async def test_testmode_notes_it_instead(etc_dir: Path) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim="score") + "testmode = true\n")
    assert await end_of_data(env, header("dkim", HELD)) == (Outcome.CONTINUE, None)
    assert env.txn is not None
    assert env.txn.would_reject == ["dkim: not evaluated (no thread in time)"]


async def test_the_header_phase_leaves_the_decision_to_the_body_phase(etc_dir: Path) -> None:
    """The BODY checks may still reject on evidence: HEADER continues, BODY tempfails."""
    env = Env(etc_dir, domain_policy=policy(dkim="score"))
    decision = await env.engine(header("dkim", HELD)).run_phase(Phase.HEADER, env.ctx)
    assert decision.outcome is Outcome.CONTINUE
    body = await env.engine(header("dkim", HELD)).run_phase(Phase.BODY, env.ctx)
    assert (body.outcome, body.reply) == (Outcome.TEMPFAIL, UNCHECKED)


@pytest.mark.parametrize("where", ["header", "body"])
async def test_an_evaluated_block_rejection_wins(etc_dir: Path, where: str) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim="score", dnsbl="block"))
    phases = frozenset({Phase.HEADER if where == "header" else Phase.BODY})
    rejecting = Stub("dnsbl", REJECT_HIT, phases=phases)
    outcome, _ = await end_of_data(env, header("dkim", HELD), rejecting)
    assert outcome is Outcome.REJECT


async def test_the_score_limit_never_decides_with_an_affected_check(etc_dir: Path) -> None:
    """The missing check could carry a bonus: no 554 on the other checks' scores."""
    env = Env(etc_dir, domain_policy=policy(dkim="score", ptr="score"))
    ptr = header("ptr", CheckResult(True, reason="generic", msg_score=60))
    assert await end_of_data(env, ptr, header("dkim", HELD)) == (Outcome.TEMPFAIL, UNCHECKED)


async def test_the_tempfailed_message_adds_no_ip_score(etc_dir: Path) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim="score", ptr="score"))
    outcome, _ = await end_of_data(env, header("ptr", IP_HIT), header("dkim", HELD))
    assert outcome is Outcome.TEMPFAIL
    assert env.sink_calls == []
    control = Env(etc_dir)  # the same domain policy
    assert (await end_of_data(control, header("ptr", IP_HIT)))[0] is Outcome.CONTINUE
    assert control.sink_calls == [(5, "bad")]


async def test_a_rejected_message_still_adds_its_ip_score(etc_dir: Path) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim="score", ptr="score", dnsbl="block"))
    outcome, _ = await end_of_data(env, header("ptr", IP_HIT), header("dkim", HELD),
                                   Stub("dnsbl", REJECT_HIT, phases=frozenset({Phase.BODY})))
    assert outcome is Outcome.REJECT
    assert env.sink_calls == [(5, "bad")]


async def test_a_raised_unevaluated_names_its_maillog_field(etc_dir: Path) -> None:
    env = Env(etc_dir, domain_policy=policy(same_subject="score"))
    raising = Stub("same_subject", raises=Unevaluated("the parse did not end", "content"),
                   phases=frozenset({Phase.HEADER}))
    assert await end_of_data(env, raising) == (Outcome.TEMPFAIL, UNCHECKED)
    assert env.txn is not None
    assert env.txn.log == {"content": "unevaluated"}
    assert env.errors == [] and env.timeouts == []


async def test_it_is_logged_with_the_network_and_counted(
        etc_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    services = make(etc_dir, FakeClock(), {})
    env = Env(etc_dir, domain_policy=policy(dkim="monitor"))
    env.ctx.services = services.ctx.services
    with caplog.at_level(logging.INFO, logger="asspng.checks"):
        assert await end_of_data(env, header("dkim", HELD)) == (Outcome.CONTINUE, None)
    assert services.health == ["unevaluated_dkim"]
    assert ("s=s1 check dkim not evaluated (network 8.8.8.8/32): no thread in time"
            in caplog.messages)


@pytest.mark.parametrize("late", ["engine-timeout", "pool-busy"])
async def test_lateness_at_the_end_of_data_tempfails(etc_dir: Path, late: str) -> None:
    """Review C1(b): a loop stall across a check's own wait and the engine's made the
    engine's TimeoutError a plain "error" (None): SPF absent from the transaction, DMARC
    neutral, the spoof delivered. Ruling R35: lateness and a full pool are the proxy's own
    budget: not evaluated, with the check's maillog field."""
    from asspng.checks.pool import PoolBusy

    class Late:
        name = "spf"
        phases = frozenset({Phase.HEADER})
        exempt: frozenset[str] = frozenset()
        maillog_field = "spf"

        async def run(self, ctx: object, phase: Phase) -> CheckResult:
            if late == "pool-busy":
                raise PoolBusy("the check pool is full")
            await asyncio.sleep(10)
            raise AssertionError("not reached")
    env = Env(etc_dir, domain_policy=policy(spf="score") + "checks.spf.timeout_ms = 20\n")
    assert await end_of_data(env, cast(Any, Late())) == (Outcome.TEMPFAIL, UNCHECKED)
    assert env.txn is not None
    assert env.txn.log == {"spf": "unevaluated"}
    assert list(env.txn.unevaluated) == ["spf"]


async def test_a_check_that_is_off_or_exempt_is_recorded_as_not_run(etc_dir: Path) -> None:
    """DMARC and local_spoof read a missing SPF or DKIM result as not evaluated unless the
    check positively did not run (ruling R35): the engine records off and exempt checks."""
    env = Env(etc_dir, domain_policy=policy(spf="off"))
    exempt = Stub("dkim", HELD, exempt=frozenset({"authenticated"}),
                  phases=frozenset({Phase.HEADER}))
    env.session.auth_user = "u@example.com"
    await end_of_data(env, header("spf", HELD), exempt)
    assert env.txn is not None and env.txn.skipped == {"spf", "dkim"}


async def test_the_debug_tap_shows_it(etc_dir: Path) -> None:
    env = Env(etc_dir, domain_policy=policy(dkim="score"))
    lines: list[str] = []
    env.ctx.tap = lambda direction, text: lines.append(text)
    await end_of_data(env, header("dkim", HELD))
    assert any("check=dkim outcome=unevaluated" in line and "reason=no thread in time" in line
               for line in lines), lines
    assert any("check=unevaluated outcome=tempfail" in line for line in lines), lines


@pytest.mark.parametrize("name", ["sender_domain", "dnsbl", "rwl", "ptr"])
async def test_the_dns_checks_name_their_maillog_field(etc_dir: Path, name: str) -> None:
    """Review R36 N4: a 451 caused by ``sender_domain``, ``dnsbl``, ``rwl`` or ``ptr``
    showed no maillog field naming the check."""
    from asspng.checks.dnsbl import DnsblCheck, RwlCheck
    from asspng.checks.ptr import PtrCheck
    from asspng.checks.sender import SenderDomainCheck
    real = {"sender_domain": SenderDomainCheck, "dnsbl": DnsblCheck, "rwl": RwlCheck,
            "ptr": PtrCheck}[name]

    class Slow(real):  # type: ignore[valid-type,misc]
        async def run(self, ctx: object, phase: Phase) -> CheckResult:
            await asyncio.sleep(10)
            raise AssertionError("not reached")
    check = Slow()
    assert check.maillog_field == name
    env = Env(etc_dir, domain_policy=policy(**{name: "score"})
              + f"checks.{name}.timeout_ms = 20\n")
    assert await end_of_data(env, cast(Any, check)) == (Outcome.TEMPFAIL, UNCHECKED)
    assert env.txn is not None and env.txn.log == {name: "unevaluated"}
