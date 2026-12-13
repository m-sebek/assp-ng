# SPDX-License-Identifier: GPL-3.0-or-later
"""Email authentication checks: SPF, DKIM and DMARC."""
from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import Callable, Sequence
from typing import cast

from asspng.auth.dkim import HeaderSignature, KeyTable, header_signatures, signature_order
from asspng.auth.dmarc import evaluate_dmarc
from asspng.auth.results import DkimSignature, DmarcResult, SpfResult
from asspng.auth.spf import check_spf_pooled, spf_subject
from asspng.checks.base import (
    NEUTRAL,
    WAIT_MARGIN_S,
    CheckContext,
    CheckResult,
    Phase,
    TransactionInfo,
    Unevaluated,
    wait_budget,
)
from asspng.checks.lookups import Lookups, note_late
from asspng.checks.message import (
    AuthorDomains,
    authors_domains,
    header_block,
    transaction_author_domains,
)
from asspng.checks.pool import Ticket
from asspng.checks.relay import admission_net, ip_for
from asspng.checks.sender import local_sender_domains
from asspng.checks.services import CheckServices
from asspng.net.looplag import late
from asspng.net.lookup import Answer, Dns
from asspng.smtp.replies import Reply

_SCORED = {"fail": "fail", "softfail": "softfail", "neutral": "neutral",
           "permerror": "error", "none": "none"}


class SpfCheck:
    """SPF is started at MAIL FROM and scored with the message: ``pass`` earns ``bonus_pass``,
    ``fail``, ``softfail`` and ``neutral`` their scores, ``permerror`` the ``error`` scores,
    ``none`` the ``none`` scores. ``temperror`` (DNS trouble) is neutral (ruling R27: our
    DNS trouble never scores), but the result is still recorded for ``local_spoof``, DMARC
    and the maillog. For a relay session (spec 5.4) it starts at HEADER for the message's
    originating address, never for the relay's own; the origin's HELO name is not reliably
    known, so it is empty (ruling R21b: a null sender gets ``none``). Without an originating
    address SPF is ``none``, no evidence and neutral for its own score (ruling R38b: never
    "positively not run").

    The job runs in the SPF lane (``CheckServices.spf_pool``, ruling R34: never in the
    threads of the parse and the regex jobs) and counts for the client network there
    (ruling R33). A session runs one SPF job at a time per network (a job outlives its
    transaction: ``RSET`` only stops waiting for it): a new transaction waits for the
    previous job, within its own budget, and then evaluates. pyspf gets its own time from
    the job's start (``SPF_JOB_MARGINS`` less than the budget). SPF is not evaluated (the
    message is tempfailed in block or score mode) when the proxy could not run it: the lane
    was full, the job had no thread in time to use pyspf's whole time before the result is
    due, or the session's previous job was still running when that time was over, and when
    its own wait ended LATE (ruling R36: the event loop's lateness)."""

    name = "spf"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "spf"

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
        lane = ctx.services.spf_pool
        ip = str(origin)
        helo = "" if ctx.session.relay else ctx.session.helo or ""
        job_s = _spf_job_s(ctx)
        net = admission_net(ctx)
        outstanding = ctx.session.spf_jobs
        txn = ctx.txn

        async def compute() -> SpfResult:
            started = time.monotonic()
            previous = outstanding.get(net)
            if previous is not None and not await _ended(previous, started + job_s):
                raise Unevaluated("the session's previous SPF job was still running", "spf")
            ticket = outstanding[net] = txn.spf_ticket = Ticket()
            return await check_spf_pooled(lane, ip, address, helo, job_s, net=net,
                                          ticket=ticket,
                                          start_s=started + job_s - time.monotonic())

        ctx.lookups.start(f"t{ctx.txn.number}:spf", compute)

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        if ip_for(ctx) is None:
            # relayed mail without an originating address: no SPF evidence (ruling R38b,
            # review R37 I1: the sender can make the origin unreadable), never "positively
            # not run": DMARC decides on DKIM alone, local_spoof sees no SPF pass
            sender = ctx.txn.mail_from
            address = f"{sender.local}@{sender.domain}" if sender is not None else ""
            domain, identity = spf_subject(address, "")
            ctx.txn.auth.spf = SpfResult("none", domain, identity)
            ctx.txn.log["spf"] = "none"
            return NEUTRAL
        # Off in the default policy but on for this recipient: the prefetch at MAIL (which
        # sees the default policy) did not start it (review I6).
        self._start(ctx)
        wait_s = wait_budget(cast(int, ctx.setting("checks.spf.timeout_ms")) / 1000)
        due = time.monotonic() + wait_s
        try:
            async with asyncio.timeout(wait_s):
                found = await ctx.lookups.get(f"t{ctx.txn.number}:spf")
        except Unevaluated:
            raise
        except TimeoutError:
            if late(due - wait_s, due):
                raise Unevaluated("the wait for the SPF result ended late", "spf") from None
            found = self._late(ctx, due)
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

    @staticmethod
    def _late(ctx: CheckContext, due: float) -> SpfResult:
        """The result of a job not delivered when it is ``due``: ``temperror`` when pyspf had
        its whole time before then and still runs (its DNS did not answer in time), else not
        evaluated: the job got its thread too late, or none, or waited for the session's
        previous job (ruling R34), or ended but its result reached the check too late
        (ruling R35: our lateness)."""
        assert ctx.txn is not None
        ticket = ctx.txn.spf_ticket
        if ticket is None:
            raise Unevaluated("the session's previous SPF job was still running", "spf")
        if ticket.started is None:
            raise Unevaluated("no SPF thread was free in time", "spf")
        if ticket.done:
            raise Unevaluated("the SPF result came too late", "spf")
        if ticket.started + _spf_job_s(ctx) > due:
            raise Unevaluated("the SPF job got its thread too late", "spf")
        sender = ctx.txn.mail_from
        address = f"{sender.local}@{sender.domain}" if sender is not None else ""
        helo = "" if ctx.session.relay else ctx.session.helo or ""
        domain, identity = spf_subject(address, helo)
        return SpfResult("temperror", domain, identity)


# pyspf's own time is the SPF budget less this many margins, so that a job that starts at
# once (at MAIL, or at HEADER for relayed mail) always ends before its result is due.
SPF_JOB_MARGINS = 4
_POLL_S = 0.01  # how often a transaction looks whether the previous SPF job ended


async def _ended(ticket: Ticket, until: float) -> bool:
    """Whether the job of ``ticket`` ends (it no longer counts for its network) by ``until``
    (``time.monotonic``); the pool marks it from its thread, so this looks every
    ``_POLL_S``."""
    while not ticket.done:
        left = until - time.monotonic()
        if left <= 0:
            return False
        await asyncio.sleep(min(_POLL_S, left))
    return True


def _spf_job_s(ctx: CheckContext) -> float:
    """pyspf's own time limit for this transaction's SPF job."""
    budget_s = cast(int, ctx.setting("checks.spf.timeout_ms")) / 1000
    return wait_budget(budget_s, SPF_JOB_MARGINS * WAIT_MARGIN_S)


# The share of the DKIM budget that the key lookups may take, counted from the prefetch (the
# parse that orders the signatures included); the job is submitted once every lookup is in, or
# when it is over. The rest of the budget is the worker's (ruling R33).
DKIM_KEYS_SHARE = 0.25
# The highest signature rank (ruling R28b: 0 local, 1 aligned with an author, 2 the rest)
# whose result the deadline must not cut: DMARC and local_spoof decide on these (ruling R34).
RANKED_EVIDENCE = 1


class DkimCheck:
    """DKIM is verified in the DKIM worker processes (ruling R31) over a private reader of
    the whole message. Any passing signature earns ``bonus_pass``; signatures but none
    passing score ``fail``, unless every one of them has a temporary error (ruling R27:
    neutral, logged ``temperror``); no signature is neutral.

    At the HEADER prefetch the check reads the signature fields from the header block on
    the event loop (ruling R33), ranks them (ruling R28b: those covering a local domain,
    then those aligned with any author domain as DMARC reads it, then the rest; at most
    ``checks.dkim.max_signatures``; the authors come from the header block too, never from
    the pooled parse: ruling R34) and looks their keys up through the session's lookups
    and the core resolver. The job goes to a worker once the lookups are in, or when
    ``DKIM_KEYS_SHARE`` of the budget is over, with the records as data: a lookup that ended
    with an error, or still pending when that share ends, is a ``temperror`` signature and
    holds no worker, LATE or not (ruling R37a: DMARC's and ``local_spoof``'s temperror for an
    aligned or local signature is the 451; a LATE lookup is noted in the maillog field
    ``late``). A signature over the size
    bounds is ``permerror`` unseen (ruling R29), and so is one that needs a body variant
    beyond ``checks.dkim.max_body_variants`` (ruling R31). The job ends two margins before
    the check's budget. Ruling R34: a message with signatures whose job could not run or
    end (a full pool, no worker before the deadline, an unreadable message, a failed
    worker) is not evaluated, and so is one whose deadline cut a signature of rank 0 or 1
    (``RANKED_EVIDENCE``) before its result (also at the worker's key probe: never a
    reported ``temperror``), or whose wait the engine had to end (ruling R35): the message
    is then tempfailed in block or score mode. A cut signature of rank 2 is ``temperror``,
    as DNS trouble is."""

    name = "dkim"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "dkim"

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.HEADER or ctx.services is None or ctx.lookups is None:
            return
        if ctx.txn is None:
            return
        txn = ctx.txn
        buffer = txn.message
        if buffer is None:
            return
        limit = cast(int, ctx.config.get("checks.dkim.max_signatures"))
        variants = cast(int, ctx.config.get("checks.dkim.max_body_variants"))
        timeout_s = cast(int, ctx.setting("checks.dkim.timeout_ms")) / 1000
        services = ctx.services
        lookups = ctx.lookups
        net = admission_net(ctx)

        async def compute() -> list[DkimSignature] | None:
            # The job ends two margins before the check's budget and the wait for it one
            # margin before (re-review M1, as the regex checks do); the key lookups count.
            started = time.monotonic()
            deadline = started + wait_budget(timeout_s, 2 * WAIT_MARGIN_S)
            found = header_signatures(header_block(txn))  # on the event loop (R33)
            if not found:
                return []
            # on the event loop, no parse to wait for (R34), linear (R35)
            priority = _signature_priority(services, authors_domains(txn),
                                           local_sender_domains(ctx, services))
            order = signature_order([(s.domain, s.selector) for s in found], priority, limit)
            chosen = [found[idx] for idx in order]
            keys_s = timeout_s * DKIM_KEYS_SHARE
            keys, pending, ended_late = await _dkim_keys(lookups, services.dns, txn.number,
                                                         chosen, started + keys_s)
            if ended_late or (pending and late(started, started + keys_s)):
                note_late(txn, services, "dkim")  # a diagnostic: temperror (ruling R37a)
            if not any(_needs_worker(sig, keys) for sig in chosen):
                return [DkimSignature(sig.domain, sig.selector, "permerror", sig.partial)
                        for sig in chosen]
            reader = buffer.open_reader()  # on the event loop (ruling R7b)
            reported: set[int] = set()
            results = await services.dkim.verify(
                reader, signatures=[(sig.index, sig.domain, sig.selector) for sig in chosen],
                keys=keys, max_body_variants=variants, timeout_s=timeout_s, deadline=deadline,
                net=net, reported=reported)
            if results is None:
                raise Unevaluated("the DKIM job could not run or end", "dkim")
            if any(pos not in reported and priority(chosen[pos].domain) <= RANKED_EVIDENCE
                   for pos in range(len(results))):
                raise Unevaluated("the DKIM job's deadline cut a local or aligned signature",
                                  "dkim")
            return [dataclasses.replace(result, partial=sig.partial)
                    for sig, result in zip(chosen, results, strict=True)]

        lookups.start(f"t{txn.number}:dkim", compute)

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        wait_s = wait_budget(cast(int, ctx.setting("checks.dkim.timeout_ms")) / 1000)
        try:
            async with asyncio.timeout(wait_s):  # the job ends before (two margins)
                found = await ctx.lookups.get(f"t{ctx.txn.number}:dkim")
        except Unevaluated:
            raise
        except TimeoutError:
            raise Unevaluated("the DKIM job did not end in time", "dkim") from None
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


def _needs_worker(sig: HeaderSignature, keys: KeyTable) -> bool:
    """Whether only a worker can tell the signature's result: not when it is over the R29
    bounds, names no key, or its key has no record (each a permerror whatever dkimpy says)."""
    if sig.over_bound or sig.key is None:
        return False
    return not (sig.key in keys and keys[sig.key] is None)


async def _dkim_keys(lookups: Lookups, dns: Dns, number: int,
                     signatures: Sequence[HeaderSignature], until: float
                     ) -> tuple[dict[str, bytes | None], set[str], set[str]]:
    """The key records of ``signatures`` (ruling R33), looked up through ``lookups`` (so each
    query shows in the debug tap) until all are in or ``until`` (``time.monotonic``) passed,
    the key names whose lookup was still pending then, and those whose query's lifetime
    expired LATE (ruling R36). A record is the first TXT value; no record (NXDOMAIN, no TXT
    record) or a name that is not a domain name is None, without a query for the latter. A
    lookup that failed or did not answer in time is left out: the worker then has no
    answer, which is a temperror."""
    keys: dict[str, bytes | None] = {}
    waiting: dict[str, asyncio.Future[object]] = {}
    for sig in signatures:
        if sig.over_bound or sig.key is None or sig.key in keys or sig.key in waiting:
            continue
        if not sig.query:
            keys[sig.key] = None
            continue
        key = f"t{number}:dns:TXT:{sig.query}"
        lookups.start_dns(key, dns, sig.query, "TXT")
        waiting[sig.key] = asyncio.ensure_future(lookups.get(key))
    if not waiting:
        return keys, set(), set()
    try:
        await asyncio.wait(waiting.values(), timeout=max(0.0, until - time.monotonic()))
    finally:
        pending = {name for name, task in waiting.items() if not task.done()}
        for task in waiting.values():
            task.cancel()  # the wait only: the query itself ends with the transaction
    ended_late: set[str] = set()
    for name, task in waiting.items():
        if not task.done() or task.cancelled() or task.exception() is not None:
            continue
        answer = task.result()
        if not isinstance(answer, Answer):
            continue
        if answer.status == "ok" and answer.values:
            keys[name] = answer.values[0].encode("utf-8", "surrogateescape")
        elif answer.status in ("ok", "nxdomain", "nodata"):
            keys[name] = None
        elif answer.status == "late":
            ended_late.add(name)
    return keys, pending, ended_late


class LookupsDns:
    """The ``Dns`` protocol over a session's ``Lookups``: a query already started (by the
    prefetch, or by trust) is reused, and every query shows in the debug tap."""

    def __init__(self, lookups: Lookups, dns: Dns, number: int) -> None:
        self._lookups = lookups
        self._dns = dns
        self._number = number

    def start(self, name: str, rdtype: str) -> str:
        """Start the query, unless it was started before; its key in the lookups."""
        key = f"t{self._number}:dns:{rdtype}:{name}"
        self._lookups.start_dns(key, self._dns, name, rdtype)
        return key

    async def query(self, name: str, rdtype: str) -> Answer:
        answer = await self._lookups.get(self.start(name, rdtype))
        assert isinstance(answer, Answer)
        return answer


_STRICTNESS = {"reject": 3, "quarantine": 2, "none": 1, "": 0}
R_TOO_MANY_AUTHORS = Reply.of(550, "5.7.1 DMARC: too many author domains")
R_MALFORMED_AUTHOR = Reply.of(550, "5.7.1 DMARC: malformed author")


class DmarcCheck:
    """DMARC (RFC 7489) for every author domain, after SPF and DKIM. The authors are read
    from the header block on the event loop (``message.authors``, ruling R34), and the
    ``_dmarc`` queries start at HEADER, while the other checks run. With several distinct
    author domains (several addresses in ``From:``, several ``From:`` fields; RFC 7489
    6.6.1, DMARCbis) each is evaluated: DMARC passes only when every one passes, and the
    failing domain with the strictest published policy (reject, quarantine, none) decides.
    Ruling R37b: an author set that is not usable (``AuthorDomains``: no address, an
    address without a domain, an address literal, a domain that does not normalise to LDH
    labels, more than ``MAX_AUTHOR_DOMAINS`` distinct raw domains) fails with the reject
    policy without a query (RFC 7489 6.6.1), maillog ``dmarc_reason=malformed-author``;
    never ``permerror``. ``dmarc.action`` says what a failure leads to: ``score`` adds the score
    of the published policy; ``policy`` follows it (``reject`` refuses the message,
    ``quarantine`` marks it). It fails only on evidence. Ruling R37a: a ``temperror`` for
    any cause (a ``_dmarc`` lookup of an author or its organisational domain that errors,
    times out or ended LATE; an aligned DKIM key or SPF ``temperror``; the check's own wait
    expiring; SPF or DKIM that the proxy could not evaluate, ruling R34) is not evaluated:
    the 451 in block or score mode. Several authors (ruling R38a): a failure with
    ``reject`` decides; another failure decides only when no temperror author has an
    unknown policy or one stricter than the strongest failure; else the temperror. Only a
    ``temperror`` because SPF or DKIM positively did not run (off or exempt for the
    recipient) stays neutral: a retry could not change it. A relayed message without an
    originating address has SPF ``none``, no evidence (ruling R38b)."""

    name = "dmarc"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is not Phase.HEADER or ctx.services is None or ctx.lookups is None:
            return
        txn = ctx.txn
        if txn is None or txn.message is None:
            return
        dns = LookupsDns(ctx.lookups, ctx.services.dns, txn.number)
        found = transaction_author_domains(txn)  # on the event loop (ruling R34)
        if not found.malformed:
            for domain in found.domains:  # start the author queries now; the evaluation reuses them
                dns.start(f"_dmarc.{domain}", "TXT")

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.lookups is None or ctx.txn is None or ctx.services is None:
            return NEUTRAL
        txn = ctx.txn
        # The check ends itself a margin before the engine would (review I7): each author
        # domain's evaluation waits for up to two sequential TXT queries.
        budget_s = wait_budget(cast(int, ctx.setting("checks.dmarc.timeout_ms")) / 1000)
        started = time.monotonic()
        deadline = asyncio.get_running_loop().time() + budget_s
        outcomes: list[DmarcResult] = []
        found = transaction_author_domains(txn)
        domains = found.domains
        if found.malformed:
            outcome = DmarcResult("fail", "", "reject", cause="malformed-author")
            txn.log["dmarc_reason"] = "malformed-author"
        else:
            dns = LookupsDns(ctx.lookups, ctx.services.dns, txn.number)
            psl, spf, dkim = ctx.services.psl, txn.auth.spf, txn.auth.dkim

            async def one(domain: str) -> DmarcResult:
                try:
                    async with asyncio.timeout_at(deadline):
                        return await evaluate_dmarc(dns, psl, domain, spf, dkim)
                except TimeoutError:  # the _dmarc queries did not answer in time
                    cause = "late" if late(started, started + budget_s) else "timeout"
                    return DmarcResult("temperror", domain, "", cause=cause)
                except Exception:  # a lookup that failed (cancelled): no evidence
                    return DmarcResult("temperror", domain, "", cause="dns")
            outcomes = list(await asyncio.gather(*(one(domain) for domain in domains)))
            if any(o.cause == "late" for o in outcomes):
                note_late(txn, ctx.services, self.name)
            outcome = _strictest(outcomes)
        txn.auth.dmarc = outcome
        txn.log["dmarc"] = f"{outcome.result}({outcome.policy})"
        if outcome.result == "temperror":  # no author domain fails (_strictest)
            self._tempfail(txn, outcomes)
        return self._decide(ctx, outcome, found)

    @staticmethod
    def _tempfail(txn: TransactionInfo, outcomes: Sequence[DmarcResult]) -> None:
        """Ruling R37a: a DMARC temperror is not evaluated (the 451), unless every author's
        temperror is due only to SPF or DKIM that positively did not run (off or exempt: a
        retry would not change it; ruling R35, a missing result of a check that ran is never
        neutral; ruling R38b: no originating address is SPF ``none``, not "did not run")."""
        missing = [name for name in ("spf", "dkim")
                   if getattr(txn.auth, name) is None and name not in txn.skipped]
        for o in outcomes:
            if o.result != "temperror":
                continue
            if o.cause != "missing":
                raise Unevaluated(f"DMARC temperror ({o.cause}) for {o.domain}")
            if missing:
                raise Unevaluated(f"{' and '.join(missing)} not evaluated")

    @staticmethod
    def _decide(ctx: CheckContext, outcome: DmarcResult, authors: AuthorDomains
                ) -> CheckResult:
        if outcome.result != "fail":
            return NEUTRAL
        policy = outcome.policy
        action = cast(str, ctx.setting("dmarc.action"))
        msg = cast(int, ctx.setting(f"checks.dmarc.score_{policy}"))
        ip_score = cast(int, ctx.setting(f"checks.dmarc.ip_score_{policy}"))
        by_policy = action == "policy" and policy in ("reject", "quarantine")
        would = ("reject" if policy == "reject" else "mark") if by_policy else "score"
        if not outcome.domain:
            reason = f"DMARC fail: malformed-author ({authors.malformed})"
        else:
            reason = f"DMARC fail for {outcome.domain}, policy {policy}, action {would}"
        if by_policy and policy == "reject" and not outcome.domain:
            reply = R_TOO_MANY_AUTHORS if authors.too_many else R_MALFORMED_AUTHOR
            return CheckResult(True, enforce=True, msg_score=msg, ip_score=ip_score,
                               reason=reason, reply=reply)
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


def _temporary_strictness(outcome: DmarcResult) -> int:
    """How strict a temperror author's policy may be: its policy, or ``reject`` when it is
    unknown (the ``_dmarc`` lookup itself failed)."""
    return _STRICTNESS.get(outcome.policy, 0) if outcome.policy else _STRICTNESS["reject"]


def _strictest(outcomes: Sequence[DmarcResult]) -> DmarcResult:
    """The result of several author domains (RFC 7489 6.6.1). Ruling R38a: a failure with
    ``reject`` decides; another failure decides only when no temperror author has an
    unknown policy or one stricter than the strongest failure (review R37 C1: a co-author's
    ``p=none`` failure beat the bank's temperror); else the strictest temperror (the 451,
    R37a); then a domain without a policy; then the first pass."""
    failed = [o for o in outcomes if o.result == "fail"]
    temporary = [o for o in outcomes if o.result == "temperror"]
    if failed:
        worst = max(failed, key=lambda o: _STRICTNESS.get(o.policy, 0))
        bound = _STRICTNESS.get(worst.policy, 0)
        if worst.policy == "reject" or all(_temporary_strictness(o) <= bound
                                           for o in temporary):
            return worst
        return max(temporary, key=_temporary_strictness)
    for result in ("temperror", "none"):
        found = [o for o in outcomes if o.result == result]
        if found:
            return max(found, key=lambda o: _STRICTNESS.get(o.policy, 0))
    return outcomes[0]


def _signature_priority(services: CheckServices, authors: Sequence[str],
                        local: Sequence[str]) -> Callable[[str], int]:
    """The order in which DKIM verifies the signatures within its one deadline (ruling
    R28b), by ``d=``: 0 when it covers a local domain (a local domain itself, or a parent
    of one of the message's ``local`` sender domains in the same organisational domain, as
    ``local_spoof`` reads it), 1 when it aligns (relaxed, as DMARC reads it) with any of the
    ``authors`` domains (ruling R34), 2 otherwise. The first two groups' keys live in our
    own DNS and in the author domains', which a forger does not control.

    Linear on the event loop (ruling R35: a From: can name ten thousand authors, a header 64
    signatures): one organisational domain per author, once and only when a signer is not
    local; the covered names are the local domains and their parents within their
    organisational domain (what ``signer_covers`` accepts), a set; a signer's rank is kept."""
    psl = services.psl
    index = services.domains()
    org_of: dict[str, str] = {}

    def org_domain(name: str) -> str:
        org = org_of.get(name)
        if org is None:
            org = org_of[name] = psl.org_domain(name)
        return org

    covered: set[str] = set()
    for domain in local:
        covered.add(domain)
        org = org_domain(domain)
        labels = domain.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            if parent != org and not parent.endswith("." + org):
                break  # above the organisational domain: covers nothing (d=com)
            covered.add(parent)
    orgs: set[str] | None = None
    ranks: dict[str, int] = {}

    def rank(signer: str) -> int:
        nonlocal orgs
        found = ranks.get(signer)
        if found is not None:
            return found
        if not signer:
            found = 2
        elif index.is_local(signer) or signer.lower().rstrip(".") in covered:
            found = 0
        else:
            if orgs is None:
                orgs = {org_domain(author) for author in authors}
            org = org_domain(signer)
            found = 1 if org and org in orgs else 2
        ranks[signer] = found
        return found
    return rank
