# SPDX-License-Identifier: GPL-3.0-or-later
"""SpamtrapCheck: trap recipients through the engine with the production check order."""
from __future__ import annotations

from pathlib import Path

from asspng.checks.base import NEUTRAL, Phase
from asspng.checks.engine import CheckEngine, Decision, Outcome
from asspng.checks.penalty_box import PenaltyBox
from asspng.checks.recipient import SpamtrapCheck
from asspng.checks.registry import default_checks
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import DnsblEnv, make

TRAPS = ["Trap@Example.com", "  other@example.com "]
UNKNOWN = Reply.of(550, "5.1.1 User unknown")


def env(etc_dir: Path, clock: FakeClock, rcpt: str = "trap@example.com",
        policy: dict[str, object] | None = None, **system: object) -> DnsblEnv:
    e = make(etc_dir, clock, policy=policy, **{"spamtrap.addresses": TRAPS, **system})
    local, _, domain = rcpt.partition("@")
    e.txn.current_rcpt = Address(local, domain)
    return e


async def decide(e: DnsblEnv) -> tuple[Decision, list[tuple[int, str]]]:
    scores: list[tuple[int, str]] = []

    async def sink(ctx: object, score: int, reason: str, net: str) -> None:
        scores.append((score, reason))

    box = PenaltyBox(e.store, threshold=50, score_cap=100, score_ttl_s=3600,
                     ladder_s=[60], history_s=3600, clock=e.ctx.clock)
    assert e.ctx.services is not None
    engine = CheckEngine(default_checks(box, e.ctx.services), sink, lambda n, x: None)
    return await engine.run_phase(Phase.RCPT, e.ctx), scores


def test_check_attributes() -> None:
    c = SpamtrapCheck()
    assert c.name == "spamtrap" and c.phases == {Phase.RCPT}
    assert c.exempt == {"trusted", "authenticated"}


async def test_block_mode_refuses_and_scores_the_ip(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    d, scores = await decide(e)
    assert (d.outcome, d.reply) == (Outcome.REJECT, UNKNOWN)
    assert scores == [(50, "spam trap")]
    assert await e.store.keys("grey:*") == []  # a trap hit leaves no greylist state


async def test_match_is_case_insensitive_and_entries_are_stripped(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    for rcpt in ("TRAP@EXAMPLE.COM", "Other@Example.com"):
        d, _ = await decide(env(etc_dir, fake_clock, rcpt))
        assert d.outcome is Outcome.REJECT and d.reply == UNKNOWN


async def test_quotes_do_not_hide_a_trap(etc_dir: Path, fake_clock: FakeClock) -> None:
    d, _ = await decide(env(etc_dir, fake_clock, '"trap"@example.com'))
    assert d.reply == UNKNOWN


async def test_other_recipients_are_unaffected(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, "bob@example.com")
    d, scores = await decide(e)
    assert d.reply != UNKNOWN and not scores
    assert await SpamtrapCheck().run(e.ctx, Phase.RCPT) == NEUTRAL


async def test_score_mode_accepts_and_scores_the_message(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, policy={"checks.spamtrap.mode": "score"})
    d, _ = await decide(e)
    assert d.reply != UNKNOWN
    assert e.txn.score == 50


async def test_no_current_recipient_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    e.txn.current_rcpt = None
    assert await SpamtrapCheck().run(e.ctx, Phase.RCPT) == NEUTRAL


async def test_empty_trap_list_is_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, **{"spamtrap.addresses": []})
    assert await SpamtrapCheck().run(e.ctx, Phase.RCPT) == NEUTRAL
