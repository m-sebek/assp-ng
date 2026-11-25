# SPDX-License-Identifier: GPL-3.0-or-later
"""Email authentication checks: SPF, DKIM and DMARC."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Sequence
from typing import cast

from asspng.auth.dmarc import evaluate_dmarc
from asspng.auth.results import DkimSignature, DmarcResult, SpfResult
from asspng.auth.spf import check_spf_pooled
from asspng.checks.base import (
    NEUTRAL,
    WAIT_MARGIN_S,
    CheckContext,
    CheckResult,
    Phase,
    wait_budget,
)
from asspng.checks.lookups import Lookups
from asspng.checks.message import ParsedMessage, parsed
from asspng.checks.relay import ip_for
from asspng.checks.sender import sender_domains, signer_covers
from asspng.checks.services import CheckServices
from asspng.net.lookup import Answer, Dns
from asspng.smtp.address import AddressError, normalize_domain
from asspng.smtp.replies import Reply

_SCORED = {"fail": "fail", "softfail": "softfail", "neutral": "neutral",
           "permerror": "error", "none": "none"}


class SpfCheck:
    """SPF is started at MAIL FROM and scored with the message: ``pass`` earns ``bonus_pass``,
    ``fail``, ``softfail`` and ``neutral`` their scores, ``permerror`` the ``error`` scores,
    ``none`` the ``none`` scores. ``temperror`` (also a full pool or a timeout) is neutral
    (ruling R27: our own DNS trouble never scores), but the result is still recorded for
    ``local_spoof``, DMARC and the maillog. For a relay session (spec 5.4) it starts at
    HEADER for the message's originating address, never for the relay's own; the origin's
    HELO name is not reliably known, so it is empty (ruling R21b: a null sender gets
    ``none``). Without an originating address SPF is skipped (neutral)."""

    name = "spf"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is (Phase.HEADER if ctx.session.relay else Phase.MAIL):
            self._start(ctx)

    @staticmethod
    def _start(ctx: CheckContext) -> None:
        """Start the evaluation, unless it is running or done already."""
        if ctx.services is None or ctx.lookups is None or ctx.txn is None:
            return
        origin = ip_for(ctx)
        if origin is None:
            return
        sender = ctx.txn.mail_from
        address = f"{sender.local}@{sender.domain}" if sender is not None else ""
        pool = ctx.services.pool
        ip = str(origin)
        helo = "" if ctx.session.relay else ctx.session.helo or ""
        timeout_s = cast(int, ctx.setting("checks.spf.timeout_ms")) / 1000
        ctx.lookups.start(
            f"t{ctx.txn.number}:spf",
            lambda: check_spf_pooled(pool, ip, address, helo, timeout_s))

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        # Off in the default policy but on for this recipient: the prefetch at MAIL (which
        # sees the default policy) did not start it (review I6).
        self._start(ctx)
        try:
            found = await ctx.lookups.get(f"t{ctx.txn.number}:spf")
        except Exception:
            return NEUTRAL
        if not isinstance(found, SpfResult):
            return NEUTRAL
        ctx.txn.auth.spf = found
        ctx.txn.log["spf"] = found.result
        if found.result == "temperror":
            return NEUTRAL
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
    """DKIM is verified in the DKIM worker processes (ruling R31) over a private reader of
    the whole message. Any passing
    signature earns ``bonus_pass``; signatures but none passing score ``fail``, unless every
    one of them has a temporary error (ruling R27: neutral, logged ``temperror``); no
    signature is neutral. The job has one deadline, the check's timeout less a margin from
    the prefetch, and verifies the signatures covering a local domain first, then those
    aligned with the ``From:`` domain (the author domain as DMARC reads it), then the rest
    (ruling R28b), so a sender's slow signatures cannot leave the result unset; a signature
    over the size bounds is ``permerror`` unseen (ruling R29), and so is one that needs a
    body variant beyond ``checks.dkim.max_body_variants`` (ruling R31). A full pool or an
    unreadable message leaves it unset (neutral)."""

    name = "dkim"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.HEADER or ctx.services is None or ctx.lookups is None:
            return
        if ctx.txn is None:
            return
        dkim = ctx.services.dkim
        buffer = ctx.txn.message
        if buffer is None:
            return
        limit = cast(int, ctx.config.get("checks.dkim.max_signatures"))
        variants = cast(int, ctx.config.get("checks.dkim.max_body_variants"))
        timeout_s = cast(int, ctx.setting("checks.dkim.timeout_ms")) / 1000
        services = ctx.services

        async def compute() -> list[DkimSignature] | None:
            # The job ends two margins before the check's budget and the wait for it one
            # margin before (re-review M1, as the regex checks do); the parse wait counts.
            deadline = time.monotonic() + wait_budget(timeout_s, 2 * WAIT_MARGIN_S)
            parse_s = timeout_s / 2  # the parse only orders the signatures (re-review M2)
            try:
                async with asyncio.timeout(parse_s):
                    message: ParsedMessage | None = await parsed(ctx, parse_s)
            except Exception:  # parse failure, pool busy or timeout: From: is unknown
                message = None
            priority = _signature_priority(
                services, _author_of(message) if message is not None else None,
                sender_domains(ctx, message.from_addresses if message is not None else ()))
            reader = buffer.open_reader()  # on the event loop (ruling R7b)
            return await dkim.verify(reader, max_signatures=limit,
                                     max_body_variants=variants,
                                     timeout_s=timeout_s, priority=priority, deadline=deadline)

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
        if all(s.result == "temperror" for s in found):
            ctx.txn.log["dkim"] = "temperror"
            return NEUTRAL
        ctx.txn.log["dkim"] = "fail"
        return CheckResult(True, msg_score=cast(int, ctx.setting("checks.dkim.score_fail")),
                           ip_score=cast(int, ctx.setting("checks.dkim.ip_score_fail")),
                           reason="DKIM signature invalid")


class _LookupsDns:
    """The ``Dns`` protocol over a session's ``Lookups``: a query already started (by the
    prefetch) is reused, and every query shows in the debug tap."""

    def __init__(self, lookups: Lookups, dns: Dns, number: int) -> None:
        self._lookups = lookups
        self._dns = dns
        self._number = number

    async def query(self, name: str, rdtype: str) -> Answer:
        key = f"t{self._number}:dns:{rdtype}:{name}"
        self._lookups.start_dns(key, self._dns, name, rdtype)
        answer = await self._lookups.get(key)
        assert isinstance(answer, Answer)
        return answer


class DmarcCheck:
    """DMARC (RFC 7489) for the ``From:`` domain, after SPF and DKIM. The ``_dmarc`` query
    starts at HEADER, while the other checks run. ``dmarc.action`` says what a failure
    leads to: ``score`` adds the score of the published policy; ``policy`` follows it
    (``reject`` refuses the message, ``quarantine`` marks it). It fails only on evidence:
    with ``spf`` or ``dkim`` not evaluated (off, exempt, busy, timed out) the result is
    ``temperror``, which is neutral, as it is when the ``_dmarc`` queries do not answer
    within the check's timeout."""

    name = "dmarc"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.HEADER or ctx.services is None or ctx.lookups is None:
            return
        txn = ctx.txn
        if txn is None or txn.message is None:
            return
        lookups = ctx.lookups
        dns = ctx.services.dns
        number = txn.number

        async def compute() -> str | None:
            domain = await _author_domain(ctx)
            if domain is not None:  # start the author query now; the evaluation reuses it
                name = f"_dmarc.{domain}"
                lookups.start_dns(f"t{number}:dns:TXT:{name}", dns, name, "TXT")
            return domain

        lookups.start(f"t{number}:dmarc", compute)

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None or ctx.services is None:
            return NEUTRAL
        txn = ctx.txn
        # The check ends itself a margin before the engine would (review I7): the author
        # domain may wait for the parse, the evaluation for two sequential TXT queries.
        budget_s = wait_budget(cast(int, ctx.setting("checks.dmarc.timeout_ms")) / 1000)
        deadline = asyncio.get_running_loop().time() + budget_s
        try:
            async with asyncio.timeout_at(deadline):
                domain = await ctx.lookups.get(f"t{txn.number}:dmarc")
        except Exception:  # pool busy, parse timeout, out of time
            return NEUTRAL
        if domain is None:
            outcome = DmarcResult("permerror", "", "")
        else:
            assert isinstance(domain, str)
            try:
                async with asyncio.timeout_at(deadline):
                    outcome = await evaluate_dmarc(
                        _LookupsDns(ctx.lookups, ctx.services.dns, txn.number),
                        ctx.services.psl, domain, txn.auth.spf, txn.auth.dkim)
            except TimeoutError:  # the _dmarc queries did not answer in time
                outcome = DmarcResult("temperror", domain, "")
            except Exception:  # a lookup that failed
                return NEUTRAL
        txn.auth.dmarc = outcome
        txn.log["dmarc"] = f"{outcome.result}({outcome.policy})"
        return self._decide(ctx, outcome)

    @staticmethod
    def _decide(ctx: CheckContext, outcome: DmarcResult) -> CheckResult:
        if outcome.result not in ("fail", "permerror"):
            return NEUTRAL
        permerror = outcome.result == "permerror"
        policy = "none" if permerror else outcome.policy
        action = "score" if permerror else cast(str, ctx.setting("dmarc.action"))
        msg = cast(int, ctx.setting(f"checks.dmarc.score_{policy}"))
        ip_score = cast(int, ctx.setting(f"checks.dmarc.ip_score_{policy}"))
        by_policy = action == "policy" and policy in ("reject", "quarantine")
        would = ("reject" if policy == "reject" else "mark") if by_policy else "score"
        if permerror:
            reason = "DMARC permerror: no single From: address"
        else:
            reason = f"DMARC fail for {outcome.domain}, policy {policy}, action {would}"
        if by_policy and policy == "reject":
            text = f"5.7.1 DMARC policy of {outcome.domain} rejects this message"
            return CheckResult(True, enforce=True, msg_score=msg, ip_score=ip_score,
                               reason=reason, reply=Reply.of(550, text))
        if by_policy:
            return CheckResult(True, msg_score=msg, ip_score=ip_score, reason=reason,
                               mark=f"DMARC quarantine policy of {outcome.domain}")
        if msg == 0 and ip_score == 0:
            return NEUTRAL
        return CheckResult(True, msg_score=msg, ip_score=ip_score, reason=reason)


def _signature_priority(services: CheckServices, author: str | None,
                        domains: Sequence[str]) -> Callable[[str], int]:
    """The order in which DKIM verifies the signatures within its one deadline (ruling
    R28b), by ``d=``: 0 when it covers a local domain (a local domain itself, or a parent
    of one of the message's local sender ``domains`` in the same organisational domain, as
    ``local_spoof`` reads it), 1 when it aligns (relaxed, as DMARC reads it) with the
    ``author`` domain, 2 otherwise. The first two groups' keys live in our own DNS and in
    the author domain's, which a forger does not control."""
    psl = services.psl
    index = services.domains()
    local = [domain for domain in domains if index.is_local(domain)]
    org = psl.org_domain(author) if author is not None else None

    def rank(signer: str) -> int:
        if signer and (index.is_local(signer)
                       or any(signer_covers(psl, signer, domain) for domain in local)):
            return 0
        if org is not None and psl.org_domain(signer) == org:
            return 1
        return 2
    return rank


async def _author_domain(ctx: CheckContext) -> str | None:
    """The normalised domain of the single ``From:`` address, or None."""
    return _author_of(await parsed(ctx))


def _author_of(message: ParsedMessage) -> str | None:
    """The normalised domain of the message's single ``From:`` address, or None."""
    if message.from_fields != 1 or len(message.from_addresses) != 1:
        return None
    _, at, raw = message.from_addresses[0].rpartition("@")
    if not at:
        return None
    try:
        domain = normalize_domain(raw)
    except AddressError:
        return None
    return None if not domain or domain.startswith("[") else domain
