# SPDX-License-Identifier: GPL-3.0-or-later
"""Weighted regular-expression content checks (spec 4.10): black, bomb and header rules.

Each check runs all its file searches in one job of the regex worker pool (ruling R39,
``asspng.checks.regex_pool``): worker processes, so a slow pattern never stalls the event loop
and no other thread of the proxy slows the searches down. Matched text and patterns never
reach a reason or a log line; reasons name the file and the rule lines.

Ruling R34: a check whose job could not get a worker (a full pool, no worker in time), whose
worker failed, whose message parse could not run, or whose job had a rule file cut by the
job's deadline after it waited for its worker or began (behind the parse it waited for) with
less than one rule file's budget left (review N1), is not evaluated (maillog
``content=unevaluated``). A rule file that reaches its own deadline
(``regex.search_timeout_ms``), or the job's deadline in a job that began at once with that
time left, depends on the content: its matches so far count.

The job's deadline is hard: a worker still searching then (python3-regex counts its timeout
in CPU time, so a worker starved of CPU overruns) is killed, and the job is what the worker
reported by then, cut at the deadline. When the wait for the job ends first, the job is read
the same way if its driver thread had read the worker's reports to their end (it was
replacing a killed worker), and is not evaluated if not (review M2: the proxy's own driver
was late). A worker that is still compiling the rules is not killed for a job's deadline
(ruling R39b): the job is "no worker in time". The wait is lateness-aware (ruling R36): a job
read after a LATE wait, or a file cut while the job's window held an event-loop stall, is not
evaluated.
"""
from __future__ import annotations

import logging
import time
from typing import cast

from asspng.checks.base import (
    NEUTRAL,
    WAIT_MARGIN_S,
    CheckContext,
    CheckResult,
    Mode,
    Phase,
    Unevaluated,
    check_budget,
)
from asspng.checks.lookups import note_late
from asspng.checks.message import ParsedMessage, parsed
from asspng.checks.pool import PoolBusy, Ticket
from asspng.checks.regexfile import RegexHits
from asspng.checks.relay import admission_net
from asspng.net.looplag import late, stalled

_log = logging.getLogger(__name__)

Plan = list[tuple[str, tuple[str, ...]]]  # a rule file name and the texts it is searched in


class _RegexCheck:
    """Base: subclasses name the check and say which files are searched in which texts."""

    name: str
    phases: frozenset[Phase]
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "content"
    files: tuple[str, ...] = ()  # the rule files ``_plan`` may name

    def _plan(self, ctx: CheckContext, message: ParsedMessage) -> Plan:
        raise NotImplementedError

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        assert ctx.services is not None
        services = ctx.services
        started = time.monotonic()
        check_s = check_budget(ctx, self.name)
        library = services.regex
        if not any(library.get(name).rules for name in self.files):
            return NEUTRAL  # nothing to search: the parse is not needed
        message = await parsed(ctx, check_s)  # Unevaluated when it could not run (R34)
        plan = [(name, texts) for name, texts in self._plan(ctx, message) if texts]
        if not any(library.get(name).rules for name, _ in plan):
            return NEUTRAL
        timeout_s = int(cast(int, ctx.setting("regex.search_timeout_ms"))) / 1000
        max_hits = int(cast(int, ctx.setting("regex.max_hits")))
        # Review I8: the job ends with its partial hits two margins before the engine would
        # end the check, and the wait for it ends one margin before.
        engine_end = started + check_s
        job_deadline = engine_end - 2 * WAIT_MARGIN_S
        wait_end = engine_end - WAIT_MARGIN_S
        ticket = Ticket()
        try:
            job = await services.regex_pool.search(
                library, plan, timeout_s=timeout_s, max_hits=max_hits, deadline=job_deadline,
                wait_s=max(0.0, wait_end - time.monotonic()), net=admission_net(ctx),
                ticket=ticket)
        except PoolBusy:
            raise Unevaluated("the regex pool is full", "content") from None
        if job.failure is not None:
            raise Unevaluated(job.failure, "content")
        if job.began is None:
            raise Unevaluated("the regex job got no worker in time", "content")
        if job.waited_out:
            if not job.complete:  # review M2: our driver thread had not read the reports
                note_late(ctx.txn, services, self.name)
                raise Unevaluated("the regex job's reports were read late", "content")
            if late(ticket.submitted, wait_end):  # ruling R36: our lateness, not the content
                note_late(ctx.txn, services, self.name)
                raise Unevaluated("the wait for the regex job ended late", "content")
        elif any(hits.timed_out for hits in job.files) and stalled(job.began, job_deadline):
            # a file cut while the event loop stalled the job (ruling R36)
            note_late(ctx.txn, services, self.name)
            raise Unevaluated("the regex job's deadline passed in a stalled event loop",
                              "content")
        waited = job.began - ticket.submitted
        # the time it waited for a worker was missing, or it began (after the parse it
        # waited for) with less than one rule file's budget left, as far as the check's own
        # budget allows one (review N1)
        needed = min(timeout_s, job_deadline - started - WAIT_MARGIN_S)
        if job.cut and (waited > WAIT_MARGIN_S or job_deadline - job.began < needed):
            raise Unevaluated("the regex job started too late and its deadline cut a rule "
                              "file", "content")
        found = [(name, hits) for (name, _), hits in zip(plan, job.files)]
        for name, hits in found:
            if hits.timed_out:
                _log.warning("s=%s regex timeout in %s.txt line %s", ctx.session.session_id,
                             name, hits.timeout_line or "?")
                services.health("regex_timeout")
        return self._score(ctx, found)

    def _score(self, ctx: CheckContext, found: list[tuple[str, RegexHits]]) -> CheckResult:
        weight = sum(hits.weight for _, hits in found)
        prefix = f"checks.{self.name}"
        score = int(cast(int, ctx.setting(f"{prefix}.msg_score")))
        reason = "; ".join(
            f"{name}.txt:{','.join(str(rule.line) for rule in hits.rules)}"
            for name, hits in found if hits.rules)
        if weight < 0:
            bonus = round(weight * score)
            return CheckResult(False, bonus=bonus, reason=reason) if bonus else NEUTRAL
        if weight == 0:
            return NEUTRAL
        capped = min(round(weight * score), int(cast(int, ctx.setting("regex.max_score"))))
        if capped == 0:  # the engine would read a 0 as "use the setting"
            return NEUTRAL
        ip_score = max(0, round(weight * int(cast(int, ctx.setting(f"{prefix}.ip_score")))))
        mode = Mode(ctx.setting(f"{prefix}.mode"))
        return CheckResult(
            True, msg_score=capped, ip_score=ip_score, skip_ip_score=ip_score == 0,
            score_only=mode in (Mode.BLOCK, Mode.TEST) and weight < 1, reason=reason)


class RegexBlackCheck(_RegexCheck):
    """v1 DoBlackRe: ``black.txt`` over the header and the body text."""

    name = "regex_black"
    phases = frozenset({Phase.BODY})
    files = ("black",)

    def _plan(self, ctx: CheckContext, message: ParsedMessage) -> Plan:
        return [("black", (message.header_text + "\n" + message.body_text,))]


class RegexBombCheck(_RegexCheck):
    """v1 DoBombRe: ``bomb.txt`` and ``suspicious.txt`` over header and body text, and
    ``charsets.txt`` over every MIME charset."""

    name = "regex_bomb"
    phases = frozenset({Phase.BODY})
    files = ("bomb", "suspicious", "charsets")

    def _plan(self, ctx: CheckContext, message: ParsedMessage) -> Plan:
        text = (message.header_text + "\n" + message.body_text,)
        return [("bomb", text), ("suspicious", text), ("charsets", message.charsets)]


class RegexHeaderCheck(_RegexCheck):
    """v1 DoBombHeaderRe: ``header.txt`` over the header, ``subject.txt`` over the decoded
    subject, ``sender.txt`` over the envelope sender and each ``From:`` address."""

    name = "regex_header"
    phases = frozenset({Phase.HEADER})
    files = ("header", "subject", "sender")

    def _plan(self, ctx: CheckContext, message: ParsedMessage) -> Plan:
        senders = list(message.from_addresses)
        sender = ctx.txn.mail_from if ctx.txn is not None else None
        if sender is not None and (sender.local or sender.domain):
            senders.insert(0, f"{sender.local}@{sender.domain}")
        return [("header", (message.header_text,)), ("subject", (message.subject,)),
                ("sender", tuple(senders))]
