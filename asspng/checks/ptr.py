# SPDX-License-Identifier: GPL-3.0-or-later
"""Reverse DNS check: a missing, unconfirmed or generated PTR name."""
from __future__ import annotations

from typing import cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase

_REGEX_TIMEOUT_S = 0.05


class PtrCheck:
    """Outcomes ``missing`` (no PTR record) and ``generic`` (a name that does not confirm or
    looks generated). A temporary DNS failure is neutral. Relayed mail is exempt until the
    originating address's PTR is looked up (Task 25)."""

    name = "ptr"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated", "relay"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        ptr = ctx.session.ptr
        if ptr is None or ctx.services is None or ptr.temporary:
            return NEUTRAL
        if ptr.name is None and ptr.unconfirmed is None:
            return self._hit(ctx, "missing", "no PTR record")
        if ptr.name is None:
            return self._hit(ctx, "generic", f"unconfirmed PTR {ptr.unconfirmed}")
        regex = ctx.services.regex
        if (regex.get("invalid-ptr").matches_any(ptr.name, timeout_s=_REGEX_TIMEOUT_S)
                and not regex.get("valid-ptr").matches_any(ptr.name, timeout_s=_REGEX_TIMEOUT_S)):
            return self._hit(ctx, "generic", f"generic PTR {ptr.name}")
        return NEUTRAL

    @staticmethod
    def _hit(ctx: CheckContext, outcome: str, reason: str) -> CheckResult:
        return CheckResult(
            True, msg_score=cast(int, ctx.setting(f"checks.ptr.score_{outcome}")),
            ip_score=cast(int, ctx.setting(f"checks.ptr.ip_score_{outcome}")), reason=reason)
