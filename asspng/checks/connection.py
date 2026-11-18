# SPDX-License-Identifier: GPL-3.0-or-later
"""Connection checks: the early talker (GREETING) and the TLS score bonus (HEADER)."""
from __future__ import annotations

from typing import cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.smtp.replies import Reply

R_EARLY_TALKER = Reply.of(554, "5.7.1 Misbehaved SMTP session (EarlyTalker)")


class EarlyTalkerCheck:
    """A client that sent data before the banner. The session sets ``early_data``."""

    name = "early_talker"
    phases = frozenset({Phase.GREETING})
    exempt = frozenset({"trusted", "relay"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.session.early_data:
            return CheckResult(True, reason="data before the banner", reply=R_EARLY_TALKER)
        return NEUTRAL


class TlsBonusCheck:
    """A score bonus (negative) for a message delivered over TLS."""

    name = "tls_bonus"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.session.tls_version:
            return CheckResult(
                False, bonus=cast(int, ctx.setting("checks.tls_bonus.bonus_tls")), reason="TLS")
        return NEUTRAL
