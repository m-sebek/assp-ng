# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounces and automatic replies that answer mail nobody here sent (lists design, spec 8.3).

When a spammer puts one of our addresses in ``MAIL FROM``, the servers that cannot deliver his
mail answer us. A genuine answer brings back something that only the message sent from here had:
its signed token, or a Message-ID that the state store remembers for the recipient.

Everything read here was written by a stranger; it is bounded, and never logged.
"""
from __future__ import annotations

import functools
import time
from itertools import dropwhile
from typing import cast

from asspng.checks.automatic import is_auto_reply
from asspng.checks.base import (
    NEUTRAL,
    CheckContext,
    CheckResult,
    Phase,
    TransactionInfo,
    check_budget,
    wait_budget,
)
from asspng.checks.identity import is_forwarded, without_batv
from asspng.checks.message import ParsedMessage, header_block, parsed
from asspng.checks.statewait import ask_state
from asspng.replies.ids import message_ids, own_id, references
from asspng.replies.sent import UNKNOWN, Sent, find
from asspng.replies.tokens import Tokens, day_of, tokens_in
from asspng.smtp.headers import field_values
from asspng.smtp.replies import Reply

R_NOT_SENT = Reply.of(550, "5.7.1 This answers a message that was not sent from here")
MARK = "backscatter: it answers a message that was not sent from here"
_TEXT_CHARS = 65536  # so much of the text is searched for a quoted token


class BackscatterCheck:
    """A message with a null sender, or an automatic reply, needs a proof for each recipient
    that he sent what it answers. Only one that brings back the header of a message, without
    a proof, can be refused: a token would be in there. References only add points and the
    mark, because the store can have gaps.

    Trouble of the store never refuses a message: while its answer is not complete, references
    say nothing, and returned headers that name a message only score (ruling F16).

    Only a hit that can refuse adds the IP score (ruling F17): the servers that send genuine
    bounces, too, would be locked out for the others."""

    name = "backscatter"
    phases = frozenset({Phase.BODY})
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "backscatter"

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        started = time.monotonic()
        txn, services = ctx.txn, ctx.services
        if txn is None or services is None:
            return NEUTRAL
        if txn.mail_from is not None and not is_auto_reply(header_block(txn)):
            return NEUTRAL
        # The tokens of the moment: a reload replaces them.
        verdict, result = await _judge(ctx, txn, services.tokens, started)
        txn.log[self.maillog_field] = verdict
        return result


async def _judge(ctx: CheckContext, txn: TransactionInfo, tokens: Tokens, started: float
                 ) -> tuple[str, CheckResult]:
    """The word for the maillog and the result: the table of spec 8.3.

    It ends before the engine would end the check, which ``started`` at that time, whatever the
    store does (ruling F1): the message would be tempfailed as not evaluated."""
    recipients = _recipients(txn)
    if not tokens.keys or not recipients:
        return "neutral", NEUTRAL
    budget_s = check_budget(ctx, "backscatter")
    message = await parsed(ctx, budget_s)
    now = ctx.clock()
    found = [token for text in (*message.returned, message.body_text[:_TEXT_CHARS])
             for token in tokens_in(text)]

    @functools.cache  # a hundred BATV addresses may hold the same mailbox
    def signed(mailbox: str) -> bool:
        return any(tokens.keys.proves(token, mailbox, day_of(now)) for token in found)

    # the first recipient without a token, and those after him
    rest = list(dropwhile(lambda mailboxes: any(map(signed, mailboxes)), recipients))
    if not rest:
        return "valid", NEUTRAL
    ids = _refers_to(header_block(txn), message)
    sent = Sent()  # complete: without an id there is nothing that the store could know
    if ids:
        left_s = started + wait_budget(budget_s) - time.monotonic()
        sent = await ask_state(ctx, "backscatter", find(ctx.state, ids), wait_s=left_s) or UNKNOWN
        if all(any(sent.by(mailbox) or signed(mailbox) for mailbox in mailboxes)
               for mailboxes in rest):
            return "valid", NEUTRAL
    if message.returned:
        reason = "returned headers without a proof"
    elif not ids:
        return "unknown", _weak_hit(ctx, "nothing to judge")
    elif not sent.complete:
        return "neutral", NEUTRAL
    else:
        reason = "references without a proof"
    if tokens.in_grace(now):  # older messages have no token
        return "missing", _weak_hit(ctx, f"{reason} (grace period)")
    weak = not message.returned or not sent.complete
    return "missing", CheckResult(True, reason=reason, reply=R_NOT_SENT, mark=MARK,
                                  score_only=weak, skip_ip_score=weak)


def _weak_hit(ctx: CheckContext, reason: str) -> CheckResult:
    """A hit that adds ``score_unknown`` points to the message and does nothing else: no mark
    and no IP score. With 0 it is none: the engine would read a 0 as "use the setting"."""
    points = cast(int, ctx.setting("checks.backscatter.score_unknown"))
    if not points:
        return NEUTRAL
    return CheckResult(True, msg_score=points, score_only=True, skip_ip_score=True,
                       reason=reason)


def _recipients(txn: TransactionInfo) -> list[tuple[str, ...]]:
    """The recipients, each once: the mailbox that a proof must name, or either of two for a
    BATV address. An MTA behind the proxy may add the tag after the proxy signed for the
    plain sender (ruling F13).

    Not the SRS addresses: a bounce to one answers a message that this server only forwarded,
    so it never had a token, and the MTA checks the address itself."""
    found: dict[tuple[str, ...], None] = {}
    for key in (rcpt.key for rcpt in txn.recipients):
        if not is_forwarded(key):
            local, _, domain = key.rpartition("@")
            found[tuple(dict.fromkeys((f"{without_batv(local)}@{domain}", key)))] = None
    return list(found)


def _refers_to(header: bytes, message: ParsedMessage) -> list[str]:
    """The ids of the messages that the message names as the one it answers: at most 35."""
    originals = " ".join([*field_values(header, "Original-Message-ID"), *message.original_ids])
    # The parser cut the blocks as bytes, so they always encode again.
    returned = [own_id(block.encode("utf-8", "surrogateescape")) for block in message.returned]
    return list(dict.fromkeys([*references(header), *message_ids(originals),
                               *filter(None, returned)]))
