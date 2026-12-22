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
monitor, score or, for a hit that trust takes back, taken), the hit's effective message and IP
scores and the duration in ms. Reaching the score limit is a decision of its own (check
``score_limit``), and so is the settled trust level (check ``trust``).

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

Trust (spec 5 of the lists design): the ``TrustGate`` says at the start of HEADER whether the
message is a *candidate*, one that at least one recipient could trust. Any other is handled as
above. For a candidate all HEADER checks run, but what they found (hits, bonuses, notes of
unevaluated results) waits. Then the gate settles the level, what the level covers is taken
back from the earlier phases, and the waiting results are applied in their order by the same
method that applies a result at once: the first rejection that remains is the answer. An
unevaluated result marks the transaction at once all the same, because later checks read
``affected``; the settlement removes the checks that the level takes back. A hit that would
have ended the phase sets ``refusal_waits`` at once, so that SameSubject does not count a
message that is refused today before it gets there (ruling P20). In BODY the level is known,
so each result is covered as it arrives.

With level NONE a candidate gets the reply, the score and the header fields of a message that
is no candidate. Its maillog fields, log lines and health counters can differ: the checks
after the one that refuses it ran as well. It can still protect its network (below), when
only some of its recipients trust the sender (ruling P30).

The trust bonus is part of the score once and is computed anew at the end of HEADER and of
BODY, so it is never spent before the points it should offset exist. A warning for the score
is given when the highest score at the end of a phase reached ``scoring.warn``, as without
trust, but less the points that trust took back from before DATA and less the trust bonus. So
it is today's warning whenever trust took nothing back and gave no bonus, also when a check's
own bonus lowered the score later. A mark always warns.

A protected network (spec 5.5) gets no IP score from the checks of messages, whoever sent the
message; the gate is asked right before such a score would be sent, once per transaction and
network. An error in the gate is reported as ``trust`` and means no trust.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from enum import Enum

from asspng.checks.base import (
    Check,
    CheckContext,
    CheckResult,
    CheckSettings,
    Mode,
    Phase,
    TransactionInfo,
    TrustGate,
    TrustOutcome,
    Unevaluated,
    spared_from_ip_score,
)
from asspng.checks.coverage import ABUSE_CHECKS, Effect, Level, check_of, effect, floor_points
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


@dataclass(frozen=True)
class _Ran:
    """A check that ran, with what applying its result needs."""

    check: Check
    settings: CheckSettings
    result: CheckResult
    ms: float


class CheckEngine:
    """``on_error(name, exc)`` hears of a check that failed (and of broken settings);
    ``on_timeout(name, exc)`` of one that ran out of time or found the check pool full, which
    is a busy or slow environment, not a failure (review I7). Both outcomes are neutral.
    ``trust`` says which messages and networks are trusted; without it none is."""

    def __init__(
        self,
        checks: Sequence[Check],
        ip_score_sink: Callable[[CheckContext, int, str, str], Awaitable[None]],
        on_error: Callable[[str, BaseException], None],
        on_timeout: Callable[[str, BaseException], None] | None = None,
        *,
        trust: TrustGate | None = None,
    ) -> None:
        self._checks = tuple(checks)
        self._sink = ip_score_sink
        self._on_error = on_error
        self._on_timeout = on_timeout or _ignore
        self._trust = trust

    async def run_phase(self, phase: Phase, ctx: CheckContext) -> Decision:
        notes: list[str] = []
        testmode = bool(self._read(ctx, "testmode"))
        # The trust gate, when this HEADER phase is to be settled; the results that wait for it.
        gate = self._gate(ctx) if phase is Phase.HEADER else None
        waiting: list[_Ran] = []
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
            if result is None:
                _tap(ctx, phase, check.name, "error", ms=ms)
                continue
            ran = _Ran(check, settings, result, ms)
            if result.unevaluated:
                self._unevaluated(ran, ctx, phase, testmode)
            if gate is not None and (result.hit or result.bonus or result.unevaluated):
                waiting.append(ran)
                if ctx.txn is not None and _refuses(ran, testmode):
                    ctx.txn.refusal_waits = True
                continue
            ended = await self._apply_result(ran, ctx, phase, testmode, notes)
            if ended is not None:
                if phase is Phase.RCPT and ended[0] is Outcome.REJECT:
                    _name_refusal(ctx, check.name)
                return await self._decided(ctx, notes, ended)
        if gate is not None:
            await self._settle(gate, ctx, phase)
            for ran in waiting:
                ended = await self._apply_result(ran, ctx, phase, testmode, notes)
                if ended is not None:
                    return await self._decided(ctx, notes, ended)
        self._sum_up_trust(ctx)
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

    async def _decided(self, ctx: CheckContext, notes: list[str],
                       ended: tuple[Outcome, Reply]) -> Decision:
        """The end of a phase on a check's evidence: it wins over ruling R34's 451."""
        self._sum_up_trust(ctx)
        self._record(ctx, notes)
        await self._release_ip(ctx)
        return Decision(ended[0], ended[1], tuple(notes))

    async def _apply_result(self, ran: _Ran, ctx: CheckContext, phase: Phase, testmode: bool,
                            notes: list[str]) -> tuple[Outcome, Reply] | None:
        """Apply what one check found, as far as the message's trust level lets it count;
        return (outcome, reply) when it ends the phase. The only place where a result takes
        effect: at once, or for a candidate's HEADER phase after the settlement."""
        check, settings, result = ran.check, ran.settings, ran.result
        treatment = effect(check.name, _level(ctx))
        if result.unevaluated:
            if treatment is not Effect.TAKEN and testmode and _tempfails(ran, ctx, phase):
                note = f"{check.name}: not evaluated ({result.unevaluated})"
                notes.append(note)
                _log.info("s=%s would tempfail: %s", ctx.session.session_id, note)
            return None
        if result.bonus:
            self._bonus(check, ctx, settings, result, phase)
        if not result.hit:
            _tap(ctx, phase, check.name, "pass", ms=ran.ms)
            return None
        if treatment is Effect.TAKEN and ctx.txn is not None:
            points = 0
            if settings.mode in (Mode.BLOCK, Mode.SCORE):
                points = result.msg_score or settings.msg_score
            _cover(ctx.txn, check.name, points)
            _tap(ctx, phase, check.name, "taken", score=points, ms=ran.ms, reason=result.reason)
            return None
        if treatment is Effect.SCORES and ctx.txn is not None:
            if _blocks(settings.mode, result) and check.name not in ctx.txn.softened:
                ctx.txn.softened.append(check.name)
            result = replace(result, score_only=True, enforce=False)
        await self._ip_score(check, ctx, settings, result, phase)
        ended = self._apply(check, ctx, settings, result, testmode, notes)
        _tap(ctx, phase, check.name, _hit_outcome(settings.mode, testmode, result),
             score=result.msg_score or settings.msg_score,
             ip_score=result.ip_score or settings.ip_score, ms=ran.ms, reason=result.reason)
        return ended

    def _gate(self, ctx: CheckContext) -> TrustGate | None:
        """The trust gate when the message is a candidate (spec 5.1), else None."""
        if self._trust is None or ctx.txn is None:
            return None
        try:
            return self._trust if self._trust.candidate(ctx) else None
        except Exception as exc:
            self._on_error("trust", exc)
            return None

    async def _settle(self, gate: TrustGate, ctx: CheckContext, phase: Phase) -> None:
        """Fix the trust level of a candidate and take back what it covers so far."""
        txn = ctx.txn
        assert txn is not None  # only a transaction is a candidate
        started = time.perf_counter()
        try:
            txn.trust = await gate.settle(ctx)
        except Exception as exc:  # CancelledError propagates
            self._on_error("trust", exc)
            txn.trust = TrustOutcome(label="none(error)")
        level, label = txn.trust.level, txn.trust.label
        _tap(ctx, phase, "trust", level.name.lower(),
             ms=(time.perf_counter() - started) * 1000, reason=label)
        if level is not Level.NONE:
            _take_back(txn, level)

    def _sum_up_trust(self, ctx: CheckContext) -> None:
        """Bring the trust bonus of a settled message up to date (spec 5.3: it never takes the
        score below the floor), and with it the warning; write its maillog fields (5.6)."""
        txn = ctx.txn
        if txn is None or txn.trust is None:
            return
        level = txn.trust.level
        note = f"trust: {level.name.lower()}"
        if txn.trust_bonus:
            txn.reasons.remove((note, txn.trust_bonus))
            txn.score -= txn.trust_bonus
            txn.trust_bonus = 0
        score = txn.score
        if level is not Level.NONE:
            spare = max(0, score - floor_points(txn.reasons, level))
            txn.trust_bonus = -min(_as_int(self._read(ctx, "trust.bonus")), spare)
            if txn.trust_bonus:
                _add_score(ctx, note, txn.trust_bonus)
            # The phases before this one; ``_score_limit`` adds the warning of this one.
            txn.warn = bool(txn.marks) or txn.warn_margin + txn.trust_bonus >= 0
        txn.log["trust"] = txn.trust.label
        txn.log["untrusted"] = str(score + sum(txn.covered.values()))
        if txn.covered or txn.softened:
            txn.log["covered"] = ",".join(
                [f"{check}:{points}" for check, points in txn.covered.items()] + txn.softened)

    def _unevaluated(self, ran: _Ran, ctx: CheckContext, phase: Phase, testmode: bool) -> None:
        """A result the proxy could not produce (ruling R34): recorded on the transaction
        for the checks that depend on it, logged with the client network and counted; in
        block or score mode the check is affected (under ``testmode`` only noted, by
        ``_apply_result``), unless the trust level is known and takes the check back."""
        check, reason, txn = ran.check, ran.result.unevaluated, ctx.txn
        session_id = ctx.session.session_id
        _log.info("s=%s check %s not evaluated (network %s): %s", session_id, check.name,
                  admission_net(ctx), reason)
        services = ctx.services
        if services is not None:
            try:
                services.health(f"unevaluated_{check.name}")
            except Exception as exc:
                self._on_error("health", exc)
        _tap(ctx, phase, check.name, "unevaluated", ms=ran.ms, reason=reason)
        if txn is None:
            return
        txn.unevaluated.setdefault(check.name, reason)
        if (_tempfails(ran, ctx, phase) and not testmode
                and effect(check.name, _level(ctx)) is not Effect.TAKEN):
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

    async def _ip_score(self, check: Check, ctx: CheckContext, settings: CheckSettings,
                        result: CheckResult, phase: Phase) -> None:
        score = result.ip_score or settings.ip_score
        net = result.ip_net or net_for(ctx)
        if score <= 0 or result.skip_ip_score or not net or _spared(ctx):
            return
        if ctx.txn is not None and phase in _END_OF_DATA:  # sent with the outcome (R34)
            ctx.txn.held_ip.append((score, result.reason, net, check.name))
            return
        await self._send_ip(ctx, score, result.reason, net, check.name)

    async def _release_ip(self, ctx: CheckContext) -> None:
        """Send the IP scores held during the end-of-DATA phases."""
        if ctx.txn is None:
            return
        held, ctx.txn.held_ip = ctx.txn.held_ip, []
        for score, reason, net, check in held:
            await self._send_ip(ctx, score, reason, net, check)

    async def _send_ip(self, ctx: CheckContext, score: int, reason: str, net: str,
                       check: str) -> None:
        if check not in ABUSE_CHECKS and await self._protected(ctx, net):
            return
        try:
            await self._sink(ctx, score, reason, net)
        except Exception as exc:
            self._on_error("ip_score", exc)

    async def _protected(self, ctx: CheckContext, net: str) -> bool:
        """Whether trusted mail protects ``net`` from the IP scores of message checks (spec
        5.5): this message itself, or an earlier one. Asked once per transaction."""
        gate, txn = self._trust, ctx.txn
        if gate is None:
            return False
        if txn is not None:
            if txn.trust is not None and txn.trust.protects and net == net_for(ctx):
                return True
            if net in txn.protected_nets:
                return txn.protected_nets[net]
        try:
            protected = await gate.protected(ctx, net)
        except Exception as exc:
            self._on_error("trust", exc)
            protected = False
        if txn is not None:
            txn.protected_nets[net] = protected
        return protected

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
        blocks = _blocks(mode, result)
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
        txn.warn_margin = max(txn.warn_margin, score - txn.trust_bonus - warn)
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


def _name_refusal(ctx: CheckContext, check: str) -> None:
    """Name the check that refused the current recipient in the maillog field ``refused``
    (ruling P46), each check once: the record itself lists accepted recipients only."""
    if ctx.txn is not None:
        named = ctx.txn.log.get("refused", "").split(",")
        if check not in named:
            ctx.txn.log["refused"] = ",".join([*filter(None, named), check])


def _spared(ctx: CheckContext) -> bool:
    """Whether a hit adds no IP score. A relay session scores the originating network, which
    is never private, so only trust, authentication and a server-wide list entry for the
    originating address spare it; that the relay itself is exempt or vouched for covers its own
    limits, not the origin."""
    session, txn, services = ctx.session, ctx.txn, ctx.services
    if not session.relay:
        return spared_from_ip_score(session)
    if session.trusted or session.auth_user:
        return True
    return (txn is not None and txn.origin_ip is not None and services is not None
            and services.lists.index.vouched(txn.origin_ip, ctx.clock()))


def _blocks(mode: Mode, result: CheckResult) -> bool:
    """Whether a hit refuses the message (unless ``testmode`` only notes it)."""
    return (mode is Mode.BLOCK and not result.score_only) or (
        mode is Mode.SCORE and result.enforce)


def _refuses(ran: _Ran, testmode: bool) -> bool:
    """Whether a result ends the phase when trust does not cover it."""
    return (ran.result.hit and not ran.result.unevaluated and not testmode
            and _blocks(ran.settings.mode, ran.result))


def _tempfails(ran: _Ran, ctx: CheckContext, phase: Phase) -> bool:
    """Whether a result that was not evaluated makes the message a 451 (ruling R34). Before
    DATA it is only recorded: the 451 is the end of DATA's answer."""
    return (ctx.txn is not None and phase in _END_OF_DATA
            and ran.settings.mode in (Mode.BLOCK, Mode.SCORE))


def _level(ctx: CheckContext) -> Level:
    """The settled trust level of the message; NONE before that and without a candidate."""
    if ctx.txn is None or ctx.txn.trust is None:
        return Level.NONE
    return ctx.txn.trust.level


def _cover(txn: TransactionInfo, check: str, points: int) -> None:
    txn.covered[check] = txn.covered.get(check, 0) + points


def _take_back(txn: TransactionInfo, level: Level) -> None:
    """Take back what the checks that ``level`` covers left on the message before the
    settlement: points and notes of the earlier phases, and the 451 of unevaluated ones. A
    negative score is a check's bonus, which always stays. There is no mark to take back: the
    covered checks that run before DATA run before there is a transaction to mark. A hit that
    test mode or the mode ``test`` only noted left no points, so ``covered`` and ``untrusted``
    count 0 for it, also in block mode (a HEADER or BODY hit in block mode counts its points)."""
    reasons, txn.reasons = txn.reasons, []
    for note, points in reasons:
        if points > 0 and effect(check_of(note), level) is Effect.TAKEN:
            txn.score -= points
            txn.warn_margin -= points
            _cover(txn, check_of(note), points)
        else:
            txn.reasons.append((note, points))
    notes, txn.would_reject = txn.would_reject, []
    for note in notes:
        if effect(check_of(note), level) is Effect.TAKEN:
            _cover(txn, check_of(note), 0)
        else:
            txn.would_reject.append(note)
    txn.affected = [check for check in txn.affected if effect(check, level) is not Effect.TAKEN]


def _hit_outcome(mode: Mode, testmode: bool, result: CheckResult) -> str:
    """The debug name of what a hit did (see ``CheckEngine._apply``)."""
    blocks = _blocks(mode, result)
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
