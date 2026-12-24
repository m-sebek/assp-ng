# SPDX-License-Identifier: GPL-3.0-or-later
"""Checks of a message's form (spec 4.10): SameSubject, mail loop detection, and the limits of
its MIME structure.

None of them puts message content into a reason; the subject is only hashed.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from typing import cast

from asspng.checks.base import (
    NEUTRAL,
    CheckContext,
    CheckResult,
    Phase,
    Unevaluated,
    check_budget,
    wait_budget,
)
from asspng.checks.message import header_block, normalize_subject, parsed
from asspng.checks.regexfile import LOOP_SEARCH_S
from asspng.checks.relay import net_for, received_by, received_values
from asspng.net.looplag import late
from asspng.smtp.replies import Reply
from asspng.state.base import StateError

_log = logging.getLogger(__name__)
# Less than this left for the state store after the parse: a store timeout is the proxy's
# own budget (the parse used it), not a slow store (review R36 N2).
STORE_FLOOR_S = 0.1

R_LOOP = Reply.of(554, "5.4.6 Routing loop detected")
R_TOO_COMPLEX = Reply.of(554, "5.6.0 Message structure is too complex")
_MAX_TOTAL = 100  # RFC 5321 6.3: more Received fields than this is a loop


def _seconds(ctx: CheckContext, key: str) -> int:
    return int(cast(int, ctx.config.get(key)))


class SameSubjectCheck:
    """More than ``same_subject.limit`` messages with one normalised subject within
    ``same_subject.interval`` mark the subject for ``same_subject.expiry``; every message
    with a marked subject is a hit. Its IP score goes to ``net_for``: for relayed mail the
    originating network, and none when that is unknown (the message still counts). A
    transaction that an earlier check already makes a 451 (ruling R34) is not counted, nor
    one that an earlier check refuses unless trust takes that back (ruling P20): without the
    lists it never gets here, and counting it would let listed hosts that forge a trusted
    sender mark the subjects of others.

    The state calls end a margin before the engine's budget (review N5): a slow or failed
    state store is neutral, logged and counted (``same_subject_state``), never "not
    evaluated": the store's trouble is no evidence about the message, and the engine's
    timeout would answer every message 451. A wait for the store that ended LATE (ruling
    R36: the event loop's lateness), or that had less than ``STORE_FLOOR_S`` left after the
    parse, is not evaluated: the proxy's own budget."""

    name = "same_subject"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "content"

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.txn is not None and (ctx.txn.affected or ctx.txn.refusal_waits):
            # affected: the message is answered 451 and retried: counting it would count it
            # once per attempt (review N6); it runs after SPF, DKIM and DMARC in HEADER
            return NEUTRAL
        budget_s = check_budget(ctx, self.name)
        started = time.monotonic()
        deadline = started + wait_budget(budget_s)
        message = await parsed(ctx, budget_s)
        left_s = deadline - time.monotonic()  # for the state store
        key = normalize_subject(message.subject)
        if not key:
            return NEUTRAL
        assert ctx.services is not None
        skip = ctx.services.regex.get("same-subject-skip")
        # Two searches, one deadline each, whatever the number of fields (review I5): the
        # subject, and the distinct field names one per line (the shipped rules are
        # unanchored, so a rule matches a name within the joined text as it matches alone).
        names = "\n".join(dict.fromkeys(name for name, _ in message.fields))
        if (skip.matches_any(message.subject, timeout_s=LOOP_SEARCH_S)
                or skip.matches_any(names, timeout_s=LOOP_SEARCH_S)):
            return NEUTRAL
        digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
        try:
            async with asyncio.timeout(max(0.0, deadline - time.monotonic())):
                return await _count(ctx, digest)
        except TimeoutError:
            if late(started, deadline):
                raise Unevaluated("the wait for the state store ended late",
                                  self.maillog_field) from None
            if left_s < STORE_FLOOR_S:
                raise Unevaluated("the parse left the state store no time",
                                  self.maillog_field) from None
            what = "did not answer in time"
        except StateError as exc:  # the type only: never a key
            what = f"failed: {type(exc).__name__}"
        _log.info("s=%s check same_subject: the state store %s; neutral",
                  ctx.session.session_id, what)
        if ctx.services is not None:
            ctx.services.health("same_subject_state")
        return NEUTRAL


async def _count(ctx: CheckContext, digest: str) -> CheckResult:
    """Count the subject ``digest`` and mark it past the limit (the state calls)."""
    mark_key = f"ssmark:{digest}"
    expiry = _seconds(ctx, "same_subject.expiry")
    if await ctx.state.get_hash(mark_key):
        await _mark(ctx, mark_key, expiry)  # refresh; a marked subject is not counted
        return _hit(ctx, "same subject marked as repeated")
    count = await ctx.state.incr_window(f"ss:{digest}", _seconds(ctx, "same_subject.interval"))
    if count > int(cast(int, ctx.config.get("same_subject.limit"))):
        await _mark(ctx, mark_key, expiry)
        return _hit(ctx, f"same subject seen {count} times")
    return NEUTRAL


def _hit(ctx: CheckContext, reason: str) -> CheckResult:
    net = net_for(ctx)
    return CheckResult(True, reason=reason, ip_net=net, skip_ip_score=not net)


async def _mark(ctx: CheckContext, key: str, expiry: int) -> None:
    await ctx.state.update_hash(key, add={}, values={"m": "1"}, defaults={}, ttl_s=expiry)


class MailLoopCheck:
    """Too many ``Received`` fields naming this host, or too many in total (554 5.4.6). The
    fields are read from the header block on the event loop (``received_values``, bounded
    by the session's header limit), not from the pooled parse: the check runs for every
    session, trusted and authenticated ones too, and never waits for a thread (ruling R34)."""

    name = "mail_loop"
    phases = frozenset({Phase.HEADER})
    exempt: frozenset[str] = frozenset()

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if ctx.txn is None:
            return NEUTRAL
        received = received_values(header_block(ctx.txn))
        assert ctx.services is not None
        own_name = ctx.services.hostname.lower().rstrip(".")
        own = sum(1 for value in received if received_by(value) == own_name)
        total = len(received)
        if own >= int(cast(int, ctx.config.get("mail_loop.max_own"))):
            return CheckResult(
                True, reply=R_LOOP, reason=f"mail loop: {own} Received fields name this host")
        if total > _MAX_TOTAL:
            return CheckResult(True, reply=R_LOOP, reason=f"mail loop: {total} Received fields")
        return NEUTRAL


class MimeLimitsCheck:
    """A message whose structure passes a limit (message reading design, 3): the other checks
    could not read it to its end. The reply is permanent, because the same message would pass
    the limit again."""

    name = "mime_limits"
    phases = frozenset({Phase.BODY})
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "content"

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        message = await parsed(ctx, check_budget(ctx, self.name))
        if not message.exceeded:
            return NEUTRAL
        return CheckResult(True, reason=message.exceeded, reply=R_TOO_COMPLEX)
