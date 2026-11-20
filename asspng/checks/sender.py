# SPDX-License-Identifier: GPL-3.0-or-later
"""Sender domain check (ASSP v1): an unknown TLD, no MX, or neither MX nor address records."""
from __future__ import annotations

import asyncio
from typing import cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.net.lookup import Answer
from asspng.smtp.address import AddressError, normalize_domain

_NULL_MX = "0 ."
_EMPTY = frozenset({"nxdomain", "nodata"})


def _domain(ctx: CheckContext) -> str | None:
    """The normalised sender domain, or None for a null sender, an address literal or a
    domain that cannot be normalised."""
    sender = ctx.txn.mail_from if ctx.txn is not None else None
    if sender is None or not sender.domain:
        return None
    try:
        domain = normalize_domain(sender.domain)
    except AddressError:
        return None
    if not domain or domain.startswith("["):
        return None
    return domain


def _known_tld(ctx: CheckContext, domain: str) -> bool:
    services = ctx.services
    return services is None or services.psl.known_tld(domain.rsplit(".", 1)[-1])


class SenderDomainCheck:
    """Outcomes ``invalid_tld``, ``no_mx_no_a`` (also a null MX, RFC 7505) and ``no_mx``.
    A lookup that fails, times out or answers with an error is neutral."""

    name = "sender_domain"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.MAIL or ctx.services is None or ctx.lookups is None:
            return
        domain = _domain(ctx)
        if domain is None or not _known_tld(ctx, domain):
            return
        number = ctx.txn.number if ctx.txn is not None else 0
        for key, rdtype in (("mx", "MX"), ("a", "A"), ("aaaa", "AAAA")):
            ctx.lookups.start_dns(f"t{number}:{key}", ctx.services.dns, domain, rdtype)

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        domain = _domain(ctx)
        if domain is None or ctx.services is None or ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        if not _known_tld(ctx, domain):
            return self._hit(ctx, "invalid_tld", f"sender domain {domain} has an unknown TLD")
        number = ctx.txn.number
        timeout_s = cast(int, ctx.setting("checks.sender_domain.timeout_ms")) / 1000
        answers = await self._collect(ctx, [f"t{number}:{k}" for k in ("mx", "a", "aaaa")],
                                      timeout_s)
        mx, a, aaaa = answers
        if mx is None or (mx.status != "ok" and mx.status not in _EMPTY):
            return NEUTRAL
        if mx.status == "ok":
            if mx.values and all(v.strip() == _NULL_MX for v in mx.values):
                return self._hit(ctx, "no_mx_no_a", f"sender domain {domain} has a null MX")
            return NEUTRAL
        if any(x is not None and x.status == "ok" for x in (a, aaaa)):
            return self._hit(ctx, "no_mx", f"sender domain {domain} has no MX")
        if all(x is not None and x.status in _EMPTY for x in (a, aaaa)):
            return self._hit(ctx, "no_mx_no_a",
                             f"sender domain {domain} has no MX and no address")
        return NEUTRAL

    @staticmethod
    async def _collect(ctx: CheckContext, keys: list[str], timeout_s: float
                       ) -> list[Answer | None]:
        """The answers that arrived within ``timeout_s``; failed and late ones are None."""
        lookups = ctx.lookups
        assert lookups is not None
        tasks = [asyncio.ensure_future(lookups.get(key)) for key in keys]
        try:
            await asyncio.wait(tasks, timeout=timeout_s)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
        found: list[Answer | None] = []
        for task in tasks:
            ok = task.done() and not task.cancelled() and task.exception() is None
            result = task.result() if ok else None
            found.append(result if isinstance(result, Answer) else None)
        return found

    @staticmethod
    def _hit(ctx: CheckContext, outcome: str, reason: str) -> CheckResult:
        return CheckResult(
            True, msg_score=cast(int, ctx.setting(f"checks.sender_domain.score_{outcome}")),
            ip_score=cast(int, ctx.setting(f"checks.sender_domain.ip_score_{outcome}")),
            reason=reason)
