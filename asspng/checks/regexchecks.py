# SPDX-License-Identifier: GPL-3.0-or-later
"""Weighted regular-expression content checks (spec 4.10): black, bomb and header rules.

Each check runs all its file searches in one job of the check pool, so a slow pattern never
stalls the event loop (``RegexFile.search`` has a deadline and may release the GIL). Matched
text and patterns never reach a reason or a log line; reasons name the file and the rule
lines.

Ruling R34: a check whose job could not run (a full pool, no thread in time), whose message
parse could not run, or whose job had a rule file cut by the job's deadline after it waited
for a thread or started (behind the parse it waited for) with less than one rule file's
budget left (review N1), is not evaluated (maillog ``content=unevaluated``). A rule file
that reaches its own deadline (``regex.search_timeout_ms``), or the job's deadline in a job
that started at once with that time left, depends on the content: its matches so far count,
as before.

python3-regex counts its timeout in the process's CPU time, so on a host loaded by other
processes a cut search returns late, without a bound (0.2-0.5 s measured with two CPU-bound
processes per CPU), after the wait for the job has ended. A job whose function ran and that
overran that wait is read as if it had returned when the wait ended: the hits found by then
count, the file it was in and every later file are cut, and the same rules decide, judged
from when it really started (``regex_overrun`` in health). A job whose function never ran is
"no thread in time". The wait for the job is lateness-aware (ruling R36): an overrun after a
stalled event loop, or a file cut while the job's window held a stall, is not evaluated.
"""
from __future__ import annotations

import logging
import threading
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
from asspng.checks.regexfile import RegexFile, RegexHits, Rule, SearchProgress
from asspng.checks.relay import admission_net
from asspng.net.looplag import late, stalled

_log = logging.getLogger(__name__)

Job = tuple[RegexFile, tuple[str, ...]]  # a rule file and the texts it is searched in
Plan = list[tuple[str, tuple[str, ...]]]  # a rule file name and the texts it is searched in


class _JobProgress:
    """What a regex job has found so far, for a caller whose wait ended first: when its
    function began, the files it finished and whether the job's deadline cut one of them, and
    the file it is in with that file's own deadline. The job moves from one file to the next
    under the lock, so a snapshot never counts a file twice or misses one."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._began: float | None = None
        self._files: list[RegexHits] = []
        self._cut = False
        self._current = SearchProgress()
        self._own: float | None = None

    def begin(self, own: float) -> SearchProgress:
        with self._lock:
            if self._began is None:
                self._began = time.monotonic()
            self._current, self._own = SearchProgress(), own
            return self._current

    def finish(self, hits: RegexHits, cut: bool) -> None:
        with self._lock:
            self._files.append(hits)
            self._cut = self._cut or cut
            self._own = None

    def as_cut(self, files: int, job_deadline: float, max_hits: int
               ) -> tuple[list[RegexHits], bool, float | None]:
        """The job as if it had returned now: the finished files, the file it is in with its
        hits so far and timed out (also when its search had just returned: fail-closed),
        every later file timed out without hits; whether the job's deadline cut a file before
        that file's own deadline (a finished file it cut, the file it is in, always a file it
        never reached); and when its function began (None: it never ran)."""
        with self._lock:
            began, found, cut = self._began, list(self._files), self._cut
            own, line = self._own, self._current.line
            rules: dict[int, Rule] = {}
            for rule in tuple(self._current.rules):
                rules.setdefault(rule.line, rule)
        if own is not None and len(found) < files:
            found.append(RegexHits(tuple(rules.values())[:max_hits], True, line))
            cut = cut or job_deadline < own
        if len(found) < files:
            cut = True
            found.extend(RegexHits((), True) for _ in range(files - len(found)))
        return found, cut, began


def _search_files(jobs: tuple[Job, ...], timeout_s: float, max_hits: int,
                  job_deadline: float, progress: _JobProgress | None = None
                  ) -> tuple[list[RegexHits], bool]:
    """Pool job: per file, the distinct rules hit in any of its texts (at most ``max_hits``),
    and whether ``job_deadline`` cut a file before its own deadline. Each file has one
    deadline for all its texts (spec 4.10: ``timeout_s`` per file and message), and none
    goes past ``job_deadline`` (``time.monotonic``), so the job returns before its caller
    stops waiting. A timeout ends that file's search; its hits so far count. ``progress``
    follows the job for a caller whose wait may end first."""
    found: list[RegexHits] = []
    cut = False
    for rule_file, texts in jobs:
        rules: dict[int, Rule] = {}
        timed_out = False
        timeout_line: int | None = None
        own = time.monotonic() + timeout_s
        deadline = min(own, job_deadline)
        current = progress.begin(own) if progress is not None else None
        for text in texts:
            hits = rule_file.search(text, deadline=deadline, max_hits=max_hits,
                                    progress=current)
            for rule in hits.rules:
                rules.setdefault(rule.line, rule)
            if hits.timed_out:
                timed_out, timeout_line = True, hits.timeout_line
                break
        file_cut = timed_out and job_deadline < own
        cut = cut or file_cut
        done = RegexHits(tuple(rules.values())[:max_hits], timed_out, timeout_line)
        if progress is not None:
            progress.finish(done, file_cut)
        found.append(done)
    return found, cut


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
        if not any(services.regex.get(name).rules for name in self.files):
            return NEUTRAL  # nothing to search: the parse is not needed
        message = await parsed(ctx, check_s)  # Unevaluated when it could not run (R34)
        plan = [(name, texts) for name, texts in self._plan(ctx, message) if texts]
        jobs = tuple((services.regex.get(name), texts) for name, texts in plan)
        if not any(rule_file.rules for rule_file, _ in jobs):
            return NEUTRAL
        timeout_s = int(cast(int, ctx.setting("regex.search_timeout_ms"))) / 1000
        max_hits = int(cast(int, ctx.setting("regex.max_hits")))
        # Review I8: the job ends with its partial hits two margins before the engine would
        # end the check, and the wait for it ends one margin before; only a job that never
        # got a thread still times out.
        engine_end = started + check_s
        job_deadline = engine_end - 2 * WAIT_MARGIN_S
        wait_end = engine_end - WAIT_MARGIN_S
        ticket = Ticket()
        progress = _JobProgress()
        overran = False
        try:
            results, cut = await services.pool.run(
                _search_files, jobs, timeout_s, max_hits, job_deadline, progress,
                timeout_s=max(0.0, wait_end - time.monotonic()), net=admission_net(ctx),
                ticket=ticket)
        except PoolBusy:
            raise Unevaluated("the check pool is full", "content") from None
        except TimeoutError:
            results, cut, began = progress.as_cut(len(jobs), job_deadline, max_hits)
            if ticket.started is None or began is None:  # its function never ran
                raise Unevaluated("the regex job got no thread in time", "content") from None
            if late(ticket.submitted, wait_end):  # ruling R36: our lateness, not the content
                note_late(ctx.txn, services, self.name)
                raise Unevaluated("the wait for the regex job ended late", "content") from None
            # its function ran and a cut search returned after the wait: what it found by
            # then counts, judged below from when it really began
            overran, job_started = True, max(ticket.started, began)
            _log.info("s=%s %s: the regex job overran the wait for it; the hits found by "
                      "then count", ctx.session.session_id, self.name)
            services.health("regex_overrun")
        if not overran:
            job_started = ticket.started if ticket.started is not None else job_deadline
            if any(hits.timed_out for hits in results) and stalled(job_started, job_deadline):
                # a file cut while the event loop stalled the job (ruling R36)
                note_late(ctx.txn, services, self.name)
                raise Unevaluated("the regex job's deadline passed in a stalled event loop",
                                  "content")
        waited = job_started - ticket.submitted
        # the time it waited for a thread was missing, or it started (after the parse it
        # waited for) with less than one rule file's budget left, as far as the check's own
        # budget allows one (review N1)
        needed = min(timeout_s, job_deadline - started - WAIT_MARGIN_S)
        if cut and (waited > WAIT_MARGIN_S or job_deadline - job_started < needed):
            raise Unevaluated("the regex job started too late and its deadline cut a rule "
                              "file", "content")
        found = [(name, hits) for (name, _), hits in zip(plan, results)]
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
            score_only=mode is Mode.BLOCK and weight < 1, reason=reason)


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
