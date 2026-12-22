# SPDX-License-Identifier: GPL-3.0-or-later
"""What the settled trust level does to a message (lists and trust, spec 5.3 and 5.6): the
points it covers, what it takes back from the earlier phases, and its bonus. The check engine
decides when; nothing here runs a check or waits.
"""
from __future__ import annotations

from collections.abc import Callable

from asspng.checks.base import CheckContext, TransactionInfo
from asspng.checks.coverage import Effect, Level, check_of, effect, floor_points


def level_of(ctx: CheckContext) -> Level:
    """The settled trust level of the message; NONE before that and without a candidate."""
    if ctx.txn is None or ctx.txn.trust is None:
        return Level.NONE
    return ctx.txn.trust.level


def cover(txn: TransactionInfo, check: str, points: int) -> None:
    txn.covered[check] = txn.covered.get(check, 0) + points


def take_back(txn: TransactionInfo, level: Level) -> None:
    """Take back what the checks that ``level`` covers left on the message before the
    settlement: points and notes of the earlier phases, and the 451 of unevaluated ones. A
    negative score is a check's bonus, which always stays. There is no mark to take back: the
    covered checks that run before DATA run before there is a transaction to mark. A hit that
    test mode or the mode ``test`` only noted left no points, so ``covered`` and ``untrusted``
    count 0 for it, also in block mode (a HEADER or BODY hit in block mode counts its points)."""
    reasons, txn.reasons = txn.reasons, []
    for note, points in reasons:
        if points > 0 and effect(check_of(note), level) is Effect.TAKEN:
            txn.score -= points
            txn.warn_margin -= points
            cover(txn, check_of(note), points)
        else:
            txn.reasons.append((note, points))
    notes, txn.would_reject = txn.would_reject, []
    for note in notes:
        if effect(check_of(note), level) is Effect.TAKEN:
            cover(txn, check_of(note), 0)
        else:
            txn.would_reject.append(note)
    txn.affected = [check for check in txn.affected if effect(check, level) is not Effect.TAKEN]


def sum_up(txn: TransactionInfo, bonus: Callable[[], int]) -> None:
    """Bring the trust bonus of a settled message up to date (spec 5.3: it never takes the
    score below the floor), and with it the warning; write its maillog fields (5.6).
    ``bonus()`` reads ``trust.bonus``; it is called only above level NONE."""
    if txn.trust is None:
        return
    level = txn.trust.level
    note = f"trust: {level.name.lower()}"
    if txn.trust_bonus:
        txn.reasons.remove((note, txn.trust_bonus))
        txn.score -= txn.trust_bonus
        txn.trust_bonus = 0
    score = txn.score
    if level is not Level.NONE:
        spare = max(0, score - floor_points(txn.reasons, level))
        txn.trust_bonus = -min(bonus(), spare)
        if txn.trust_bonus:
            txn.score += txn.trust_bonus
            txn.reasons.append((note, txn.trust_bonus))
        # The phases before this one; the engine's score limit adds the warning of this one.
        txn.warn = bool(txn.marks) or txn.warn_margin + txn.trust_bonus >= 0
    txn.log["trust"] = txn.trust.label
    txn.log["untrusted"] = str(score + sum(txn.covered.values()))
    if txn.covered or txn.softened:
        txn.log["covered"] = ",".join(
            [f"{check}:{points}" for check, points in txn.covered.items()] + txn.softened)
