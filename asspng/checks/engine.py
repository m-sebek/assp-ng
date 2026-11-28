# SPDX-License-Identifier: GPL-3.0-or-later
"""Decision engine: applies check modes, test mode, message and IP scoring (ASSP v1 semantics).

Score precedence: the effective message or IP score of a hit is the check result's score when
it is non-zero, otherwise the configured ``checks.<name>.msg_score`` / ``ip_score``. Core
checks return 0, so configuration decides, and an admin can disable a check's score by setting
it to 0. A non-zero message score, positive or negative (bonuses), is added in SCORE mode; only
a positive IP score is sent to the IP score sink, for the result's ``ip_net`` or else
``net_for(ctx)``: in a relay session the originating network, and nobody while it is unknown,
so a relay never collects IP score itself (spec 5.4).

Debug output (spec 8.11): every check decision goes to the context's tap as one ``CHK`` line
with the phase, the check, its outcome (pass, error, exempt, reject, tempfail, would-reject,
monitor or score), the hit's effective message and IP scores and the duration in ms. Reaching
the score limit is a decision of its own (check ``score_limit``).

Ruling R34: a check whose evidence the proxy could not produce because of its own resources
(``CheckResult.unevaluated``, or ``Unevaluated`` raised) is neither a pass nor a failure. Its
debug outcome is ``unevaluated``; one INFO line names it, the client network and the reason,
and the health counter ``unevaluated_<check>`` counts it. When its mode for the recipient is
block or score (not monitor, test or off, and not under ``testmode``, which only notes it)
the check is *affected*: the end-of-DATA phases then answer ``R_UNCHECKED`` (451), unless a
block-mode check that was evaluated rejects (that rejection wins), and the score limit does
not decide (a missing check could carry a bonus). The IP scores of the end-of-DATA phases
are held until the message's outcome is known and dropped with that 451: the retry is
checked again.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import Enum

from asspng.checks.base import (
    Check,
    CheckContext,
    CheckResult,
    CheckSettings,
    Mode,
    Phase,
    SessionInfo,
    Unevaluated,
    spared_from_ip_score,
)
from asspng.checks.pool import PoolBusy
from asspng.checks.relay import admission_net, net_for
from asspng.log.debug import CHK
from asspng.smtp.replies import R_SCORE, Reply

R_REJECT = Reply.of(554, "5.7.1 Rejected by policy")
R_TEMPFAIL = Reply.of(451, "4.7.1 Try again later")
# Ruling R34: a message that could not be checked now (milter_default_action = tempfail).
R_UNCHECKED = Reply.of(451, "4.3.0 Message could not be checked now, try again later")
# The phases at the end of DATA; BODY comes last and decides on a message not checked.
_END_OF_DATA = (Phase.HEADER, Phase.BODY)

_log = logging.getLogger("asspng.checks")


def _as_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"expected an integer setting, got {value!r}")
    return value


class Outcome(Enum):
    CONTINUE = "continue"
    REJECT = "reject"
    TEMPFAIL = "tempfail"


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    reply: Reply | None = None
    would_reject: tuple[str, ...] = ()


class CheckEngine:
    """``on_error(name, exc)`` hears of a check that failed (and of broken settings);
    ``on_timeout(name, exc)`` of one that ran out of time or found the check pool full, which
    is a busy or slow environment, not a failure (review I7). Both outcomes are neutral."""

    def __init__(
        self,
        checks: Sequence[Check],
        ip_score_sink: Callable[[CheckContext, int, str, str], Awaitable[None]],
        on_error: Callable[[str, BaseException], None],
        on_timeout: Callable[[str, BaseException], None] | None = None,
    ) -> None:
        self._checks = tuple(checks)
        self._sink = ip_score_sink
        self._on_error = on_error
        self._on_timeout = on_timeout or _ignore

    async def run_phase(self, phase: Phase, ctx: CheckContext) -> Decision:
        notes: list[str] = []
        testmode = bool(self._read(ctx, "testmode"))
        for check in self._checks:
            if phase not in check.phases:
                continue
            settings = self._settings(check, ctx)
            if settings is None or settings.mode is Mode.OFF:
                _not_run(ctx, check)
                continue
            if self._exempt(check, ctx):
                _not_run(ctx, check)
                _tap(ctx, phase, check.name, "exempt")
                continue
            started = time.perf_counter()
            result = await self._run_check(check, ctx, phase, settings.timeout_s)
            ms = (time.perf_counter() - started) * 1000
            if result is not None and result.unevaluated:
                self._unevaluated(check, ctx, settings, result.unevaluated, phase, testmode,
                                  notes, ms)
                continue
            if result is not None and result.bonus:
                self._bonus(check, ctx, settings, result, phase)
            if result is None or not result.hit:
                _tap(ctx, phase, check.name, "error" if result is None else "pass", ms=ms)
                continue
            await self._ip_score(ctx, settings, result, phase)
            ended = self._apply(check, ctx, settings, result, testmode, notes)
            _tap(ctx, phase, check.name, _hit_outcome(settings.mode, testmode, result),
                 score=result.msg_score or settings.msg_score,
                 ip_score=result.ip_score or settings.ip_score, ms=ms, reason=result.reason)
            if ended is not None:  # an evaluated check decided: it wins over R34's 451
                self._record(ctx, notes)
                await self._release_ip(ctx)
                return Decision(ended[0], ended[1], tuple(notes))
        txn = ctx.txn
        if txn is not None and txn.affected and phase in _END_OF_DATA:
            self._record(ctx, notes)
            if phase is not Phase.BODY:  # the BODY checks may still reject on evidence
                return Decision(Outcome.CONTINUE, None, tuple(notes))
            txn.held_ip.clear()  # the retry is checked (and scored) again
            _tap(ctx, phase, "unevaluated", "tempfail",
                 reason=f"not evaluated: {', '.join(txn.affected)}")
            return Decision(Outcome.TEMPFAIL, R_UNCHECKED, tuple(notes))
        rejected = self._score_limit(ctx, phase, notes)
        self._record(ctx, notes)
        if rejected is not None or phase is Phase.BODY:
            await self._release_ip(ctx)
        if rejected is not None:
            return Decision(Outcome.REJECT, rejected, tuple(notes))
        return Decision(Outcome.CONTINUE, None, tuple(notes))

    def _unevaluated(self, check: Check, ctx: CheckContext, settings: CheckSettings,
                     reason: str, phase: Phase, testmode: bool, notes: list[str],
                     ms: float) -> None:
        """A result the proxy could not produce (ruling R34): recorded on the transaction
        for the checks that depend on it, logged with the client network and counted; in
        block or score mode the check is affected (under ``testmode`` only noted)."""
        txn = ctx.txn
        session_id = ctx.session.session_id
        _log.info("s=%s check %s not evaluated (network %s): %s", session_id, check.name,
                  admission_net(ctx), reason)
        services = ctx.services
        if services is not None:
            try:
                services.health(f"unevaluated_{check.name}")
            except Exception as exc:
                self._on_error("health", exc)
        _tap(ctx, phase, check.name, "unevaluated", ms=ms, reason=reason)
        if txn is None:
            return
        txn.unevaluated.setdefault(check.name, reason)
        if settings.mode not in (Mode.BLOCK, Mode.SCORE) or phase not in _END_OF_DATA:
            return  # before DATA only noted: the 451 is the end of DATA's answer
        if testmode:
            note = f"{check.name}: not evaluated ({reason})"
            notes.append(note)
            _log.info("s=%s would tempfail: %s", session_id, note)
            return
        txn.affected.append(check.name)

    def prefetch(self, trigger: Phase, ctx: CheckContext) -> None:
        """Let the checks that want it start early lookups; never raises."""
        for check in self._checks:
            start = getattr(check, "prefetch", None)
            if start is None:
                continue
            settings = self._settings(check, ctx)
            if settings is None or settings.mode is Mode.OFF or self._exempt(check, ctx):
                continue
            try:
                start(ctx, trigger)
            except Exception as exc:
                self._on_error(check.name, exc)

    @staticmethod
    def _bonus(check: Check, ctx: CheckContext, settings: CheckSettings, result: CheckResult,
               phase: Phase) -> None:
        """A bonus counts in BLOCK and SCORE mode (also under test mode); never IP score."""
        if settings.mode in (Mode.BLOCK, Mode.SCORE):
            _add_score(ctx, f"{check.name}: {result.reason}", result.bonus)
        _tap(ctx, phase, check.name, "bonus", score=result.bonus, reason=result.reason)

    def _settings(self, check: Check, ctx: CheckContext) -> CheckSettings | None:
        prefix = f"checks.{check.name}"
        try:
            return CheckSettings(
                mode=Mode(ctx.setting(f"{prefix}.mode")),
                msg_score=_as_int(ctx.setting(f"{prefix}.msg_score")),
                ip_score=_as_int(ctx.setting(f"{prefix}.ip_score")),
                timeout_s=_as_int(ctx.setting(f"{prefix}.timeout_ms")) / 1000,
            )
        except Exception as exc:  # a broken setting must never block mail
            self._on_error(check.name, exc)
            return None

    @staticmethod
    def _exempt(check: Check, ctx: CheckContext) -> bool:
        return ("trusted" in check.exempt and ctx.session.trusted) or (
            "authenticated" in check.exempt and bool(ctx.session.auth_user)) or (
            "relay" in check.exempt and ctx.session.relay)

    async def _run_check(self, check: Check, ctx: CheckContext, phase: Phase,
                         timeout_s: float) -> CheckResult | None:
        """The check's result; None when it failed (it counts as no hit). A check that ran
        out of time or found the check pool full is not evaluated (ruling R35: the proxy's
        own lateness or resources, never a pass or a neutral)."""
        try:
            return await asyncio.wait_for(check.run(ctx, phase), timeout_s)
        except Unevaluated as exc:  # our own resources (ruling R34)
            if exc.field and ctx.txn is not None:
                ctx.txn.log[exc.field] = "unevaluated"
            return CheckResult(False, unevaluated=exc.reason)
        except (TimeoutError, PoolBusy) as exc:  # the engine's or the check's own wait
            session_id = ctx.session.session_id
            if isinstance(exc, PoolBusy):
                _log.info("s=%s check %s: check pool busy", session_id, check.name)
                reason = "the check pool is full"
            else:
                _log.info("s=%s check %s timed out after %d ms", session_id, check.name,
                          round(timeout_s * 1000))
                reason = "the check did not end in time"
            self._on_timeout(check.name, exc)
            field = getattr(check, "maillog_field", "")
            if field and ctx.txn is not None:
                ctx.txn.log[field] = "unevaluated"
            return CheckResult(False, unevaluated=reason)
        except Exception as exc:  # CancelledError propagates
            self._on_error(check.name, exc)
            return None

    async def _ip_score(self, ctx: CheckContext, settings: CheckSettings,
                        result: CheckResult, phase: Phase) -> None:
        score = result.ip_score or settings.ip_score
        net = result.ip_net or net_for(ctx)
        if score <= 0 or result.skip_ip_score or not net or _spared(ctx.session):
            return
        if ctx.txn is not None and phase in _END_OF_DATA:  # sent with the outcome (R34)
            ctx.txn.held_ip.append((score, result.reason, net))
            return
        await self._send_ip(ctx, score, result.reason, net)

    async def _release_ip(self, ctx: CheckContext) -> None:
        """Send the IP scores held during the end-of-DATA phases."""
        if ctx.txn is None:
            return
        held, ctx.txn.held_ip = ctx.txn.held_ip, []
        for score, reason, net in held:
            await self._send_ip(ctx, score, reason, net)

    async def _send_ip(self, ctx: CheckContext, score: int, reason: str, net: str) -> None:
        try:
            await self._sink(ctx, score, reason, net)
        except Exception as exc:
            self._on_error("ip_score", exc)

    def _read(self, ctx: CheckContext, key: str) -> object:
        """Read a policy setting; on error report it and use the built-in default."""
        try:
            return ctx.setting(key)
        except Exception as exc:
            self._on_error(key, exc)
            setting = ctx.registry.get(key)
            return ctx.registry.coerce(key, setting.default)

    @staticmethod
    def _apply(check: Check, ctx: CheckContext, settings: CheckSettings, result: CheckResult,
               testmode: bool, notes: list[str]) -> tuple[Outcome, Reply] | None:
        """Apply one hit; return (outcome, reply) when it ends the phase."""
        note = f"{check.name}: {result.reason}"
        mode = settings.mode
        blocks = (mode is Mode.BLOCK and not result.score_only) or (
            mode is Mode.SCORE and result.enforce)
        if blocks and not testmode:
            if result.temporary:
                return Outcome.TEMPFAIL, result.reply or R_TEMPFAIL
            return Outcome.REJECT, result.reply or R_REJECT
        session_id = ctx.session.session_id
        if blocks or mode is Mode.TEST:
            notes.append(note)
            _log.info("s=%s would reject: %s", session_id, note)
        elif mode is Mode.MONITOR:
            _log.info("s=%s monitor: %s", session_id, note)
        else:  # SCORE, or BLOCK with a score-only result
            score = result.msg_score or settings.msg_score
            if score != 0:
                _add_score(ctx, note, score)
        if mode in (Mode.BLOCK, Mode.SCORE) and result.mark and ctx.txn is not None:
            ctx.txn.warn = True
            ctx.txn.marks.append(result.mark)
        return None

    def _score_limit(self, ctx: CheckContext, phase: Phase, notes: list[str]) -> Reply | None:
        """Update warn state; return R_SCORE when the message must be rejected."""
        txn = ctx.txn
        if txn is None:
            return None
        score = txn.score
        limit = _as_int(self._read(ctx, "scoring.limit"))
        warn = _as_int(self._read(ctx, "scoring.warn"))
        if score >= warn:
            txn.warn = True
        if score < limit:
            return None
        testmode = bool(self._read(ctx, "testmode"))
        _tap(ctx, phase, "score_limit", "would-reject" if testmode else "reject", score=score,
             reason=f"score {score} >= {limit}")
        if not testmode:
            return R_SCORE
        if not txn.score_limit_noted:
            txn.score_limit_noted = True
            note = f"score: {score} >= {limit}"
            notes.append(note)
            _log.info("s=%s would reject: %s", ctx.session.session_id, note)
        return None

    @staticmethod
    def _record(ctx: CheckContext, notes: list[str]) -> None:
        """Keep the notes on the transaction or, before MAIL, on the session (R62)."""
        if ctx.txn is not None:
            ctx.txn.would_reject.extend(notes)
            return
        kept = ctx.session.would_reject
        for note in notes:
            if note not in kept:  # a repeated phase (a second EHLO) notes nothing new
                kept.append(note)


def _ignore(name: str, exc: BaseException) -> None:
    return None


def _not_run(ctx: CheckContext, check: Check) -> None:
    """Record that ``check`` positively did not run for the transaction (off, exempt)."""
    if ctx.txn is not None:
        ctx.txn.skipped.add(check.name)


def _spared(session: SessionInfo) -> bool:
    """Whether a hit adds no IP score. A relay session scores the originating network, which
    is never private, so only trust and authentication spare it; its exempt status covers the
    relay's own limits, not the origin."""
    if session.relay:
        return session.trusted or bool(session.auth_user)
    return spared_from_ip_score(session)


def _hit_outcome(mode: Mode, testmode: bool, result: CheckResult) -> str:
    """The debug name of what a hit did (see ``CheckEngine._apply``)."""
    blocks = (mode is Mode.BLOCK and not result.score_only) or (
        mode is Mode.SCORE and result.enforce)
    if blocks and not testmode:
        return "tempfail" if result.temporary else "reject"
    if blocks or mode is Mode.TEST:
        return "would-reject"
    return "monitor" if mode is Mode.MONITOR else "score"


def _tap(ctx: CheckContext, phase: Phase, check: str, outcome: str, *, score: int = 0,
         ip_score: int = 0, ms: float = 0.0, reason: str = "") -> None:
    """One ``CHK`` line on the session's debug tap; the reason comes last (free text)."""
    if ctx.tap is None:
        return
    text = (f"phase={phase.name} check={check} outcome={outcome} score={score} "
            f"ip_score={ip_score} ms={ms:.1f}")
    ctx.tap(CHK, f"{text} reason={reason}" if reason else text)


def _add_score(ctx: CheckContext, note: str, score: int) -> None:
    """Add a message score to the transaction or, before MAIL, to the session (R62)."""
    if ctx.txn is not None:
        ctx.txn.score += score
        ctx.txn.reasons.append((note, score))
        return
    session = ctx.session
    if (note, score) in session.reasons:  # a repeated phase must not count twice
        return
    session.score += score
    session.reasons.append((note, score))
