# SPDX-License-Identifier: GPL-3.0-or-later
"""Recipient checks: spam traps (spec: ``spamtrap``)."""
from __future__ import annotations

from typing import cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.smtp.replies import Reply

_UNKNOWN = Reply.of(550, "5.1.1 User unknown")


class SpamtrapCheck:
    """A recipient listed in ``spamtrap.addresses`` is a hit. The engine turns it into the
    550 and the IP score in block mode, or into the message score in score mode."""

    name = "spamtrap"
    phases = frozenset({Phase.RCPT})
    exempt = frozenset({"trusted", "authenticated"})

    def __init__(self) -> None:
        self._cache: tuple[tuple[str, ...], frozenset[str]] = ((), frozenset())

    def _traps(self, ctx: CheckContext) -> frozenset[str]:
        raw = tuple(cast("list[str]", ctx.config.get("spamtrap.addresses")))
        if raw != self._cache[0]:  # lower-case once per settings value, not per recipient
            self._cache = (raw, frozenset(a.strip().lower() for a in raw if a.strip()))
        return self._cache[1]

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        txn = ctx.txn
        if txn is None or txn.current_rcpt is None:
            return NEUTRAL
        written, traps = txn.current_rcpt, self._traps(ctx)
        if not any(f"{rcpt.local}@{rcpt.domain}".lower() in traps
                   for rcpt in (written, written.plain)):
            return NEUTRAL
        txn.log["trap"] = "hit"
        return CheckResult(True, reply=_UNKNOWN, reason="spam trap")
