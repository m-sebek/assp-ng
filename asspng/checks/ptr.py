# SPDX-License-Identifier: GPL-3.0-or-later
"""Reverse DNS check: a missing, unconfirmed or generated PTR name."""
from __future__ import annotations

import asyncio
import time
from typing import cast

from asspng.checks.base import (
    NEUTRAL,
    WAIT_MARGIN_S,
    CheckContext,
    CheckResult,
    Phase,
    Unevaluated,
    wait_budget,
    weighted_hit,
)
from asspng.checks.regexfile import LOOP_SEARCH_S, name_weight
from asspng.checks.relay import net_for
from asspng.net.dns import PtrResult
from asspng.net.looplag import late


class PtrCheck:
    """Outcomes ``missing`` (no PTR record) and ``generic`` (a name that does not confirm or
    looks generated). A generated name scores the summed weight of the ``invalid-ptr`` rules
    it matches, at most once the outcome's scores (``weighted_hit``); a ``valid-ptr`` match
    exempts it. A temporary DNS failure is neutral. The client's PTR comes from the
    session (looked up at connect); for a relay session (spec 5.4) the PTR of each message's
    originating address is looked up at HEADER with the core's resolver (``services.ptr``),
    and the check is neutral when that address is unknown; it is not evaluated when its
    wait for that lookup ended LATE (ruling R36; the resolver's own timeout is not
    lateness-aware: a temporary result)."""

    name = "ptr"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.HEADER or not ctx.session.relay:
            return
        services, lookups, txn = ctx.services, ctx.lookups, ctx.txn
        if services is None or lookups is None or txn is None or txn.origin_ip is None:
            return
        resolver, origin = services.ptr, txn.origin_ip
        lookups.start(f"t{txn.number}:ptr", lambda: resolver.lookup(origin))

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        ptr = await self._origin_ptr(ctx) if ctx.session.relay else ctx.session.ptr
        if ptr is None or ctx.services is None or ptr.temporary:
            return NEUTRAL
        if ptr.name is None and ptr.unconfirmed is None:
            return self._hit(ctx, "missing", "no PTR record")
        if ptr.name is None:
            return self._hit(ctx, "generic", f"unconfirmed PTR {ptr.unconfirmed}")
        regex = ctx.services.regex
        weight = name_weight(regex.get("invalid-ptr"), regex.get("valid-ptr"), ptr.name)
        if weight <= 0:
            return NEUTRAL
        return self._hit(ctx, "generic", f"generic PTR {ptr.name}", weight)

    @staticmethod
    async def _origin_ptr(ctx: CheckContext) -> PtrResult | None:
        """The PTR of the originating address, if its lookup finished within the check's
        timeout less a margin for the rule searches that follow (so the check, not the
        engine, decides); None when there is no lookup or it failed. A wait that ended LATE
        with the lookup still pending raises ``Unevaluated`` (ruling R36)."""
        lookups, txn = ctx.lookups, ctx.txn
        if lookups is None or txn is None or txn.origin_ip is None:
            return None
        task = asyncio.ensure_future(lookups.get(f"t{txn.number}:ptr"))
        timeout_s = cast(int, ctx.setting("checks.ptr.timeout_ms")) / 1000
        wait_s = wait_budget(timeout_s, WAIT_MARGIN_S + 2 * LOOP_SEARCH_S)
        started = time.monotonic()
        pending = True
        try:
            await asyncio.wait({task}, timeout=wait_s)
        finally:
            pending = not task.done()
            if pending:
                task.cancel()
        if pending and late(started, started + wait_s):
            raise Unevaluated("the wait for the originating address's PTR ended late")
        if pending or task.cancelled() or task.exception() is not None:
            return None
        found = task.result()
        return found if isinstance(found, PtrResult) else None

    @staticmethod
    def _hit(ctx: CheckContext, outcome: str, reason: str, weight: float = 1.0
             ) -> CheckResult:
        return weighted_hit(
            weight, cast(int, ctx.setting(f"checks.ptr.score_{outcome}")),
            cast(int, ctx.setting(f"checks.ptr.ip_score_{outcome}")), reason=reason,
            ip_net=net_for(ctx))
