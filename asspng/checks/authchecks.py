# SPDX-License-Identifier: GPL-3.0-or-later
"""Email authentication checks (SPF and DKIM; DMARC follows)."""
from __future__ import annotations

from typing import cast

from asspng.auth.dkim import verify_dkim_pooled
from asspng.auth.results import DkimSignature, SpfResult
from asspng.auth.spf import check_spf_pooled
from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase

_SCORED = {"fail": "fail", "softfail": "softfail", "neutral": "neutral",
           "temperror": "error", "permerror": "error", "none": "none"}


class SpfCheck:
    """SPF is started at MAIL FROM and scored with the message: ``pass`` earns ``bonus_pass``,
    ``fail``, ``softfail`` and ``neutral`` their scores, ``temperror`` and ``permerror`` the
    ``error`` scores, ``none`` the ``none`` scores. The relay's own address is not checked
    (ruling R14)."""

    name = "spf"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated", "relay"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.MAIL or ctx.services is None or ctx.lookups is None:
            return
        if ctx.txn is None:
            return
        sender = ctx.txn.mail_from
        address = f"{sender.local}@{sender.domain}" if sender is not None else ""
        pool = ctx.services.pool
        ip = str(ctx.session.client_ip)
        helo = ctx.session.helo or ""
        timeout_s = cast(int, ctx.setting("checks.spf.timeout_ms")) / 1000
        ctx.lookups.start(
            f"t{ctx.txn.number}:spf",
            lambda: check_spf_pooled(pool, ip, address, helo, timeout_s))

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        try:
            found = await ctx.lookups.get(f"t{ctx.txn.number}:spf")
        except Exception:
            return NEUTRAL
        if not isinstance(found, SpfResult):
            return NEUTRAL
        ctx.txn.auth.spf = found
        ctx.txn.log["spf"] = found.result
        reason = f"SPF {found.result} for {found.domain}"
        if found.result == "pass":
            return CheckResult(False, bonus=cast(int, ctx.setting("checks.spf.bonus_pass")),
                               reason=reason)
        outcome = _SCORED.get(found.result)
        if outcome is None:
            return NEUTRAL
        msg = cast(int, ctx.setting(f"checks.spf.score_{outcome}"))
        ip_score = cast(int, ctx.setting(f"checks.spf.ip_score_{outcome}"))
        if outcome == "none" and msg == 0 and ip_score == 0:
            return NEUTRAL
        return CheckResult(True, msg_score=msg, ip_score=ip_score, reason=reason)


class DkimCheck:
    """DKIM is verified in the pool over a private reader of the whole message. Any passing
    signature earns ``bonus_pass``; signatures but none passing score ``fail``; no signature is
    neutral. A full pool or a timeout leaves the result unset (neutral)."""

    name = "dkim"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.HEADER or ctx.services is None or ctx.lookups is None:
            return
        if ctx.txn is None:
            return
        pool = ctx.services.pool
        buffer = ctx.txn.message
        if buffer is None:
            return
        limit = cast(int, ctx.config.get("checks.dkim.max_signatures"))
        timeout_s = cast(int, ctx.setting("checks.dkim.timeout_ms")) / 1000

        async def compute() -> list[DkimSignature] | None:
            reader = buffer.open_reader()  # on the event loop (ruling R7b)
            return await verify_dkim_pooled(pool, reader, limit, timeout_s)

        ctx.lookups.start(f"t{ctx.txn.number}:dkim", compute)

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        try:
            found = await ctx.lookups.get(f"t{ctx.txn.number}:dkim")
        except Exception:
            return NEUTRAL
        if not isinstance(found, list):
            return NEUTRAL
        ctx.txn.auth.dkim = found
        passed = next((s for s in found if s.result == "pass"), None)
        if passed is not None:
            ctx.txn.log["dkim"] = f"pass({passed.domain})"
            return CheckResult(False, bonus=cast(int, ctx.setting("checks.dkim.bonus_pass")),
                               reason=f"DKIM pass for {passed.domain}")
        if not found:
            ctx.txn.log["dkim"] = "none"
            return NEUTRAL
        ctx.txn.log["dkim"] = "fail"
        return CheckResult(True, msg_score=cast(int, ctx.setting("checks.dkim.score_fail")),
                           ip_score=cast(int, ctx.setting("checks.dkim.ip_score_fail")),
                           reason="DKIM signature invalid")
