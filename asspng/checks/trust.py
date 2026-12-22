# SPDX-License-Identifier: GPL-3.0-or-later
"""How far a message is trusted (lists and trust, spec 4.3, 5.1, 5.5 and 8.2).

``grade`` is the rule: the list entries in effect for the message's identities, the messages of
the recipients that it answers and the evidence for these identities give its trust level.
``Trust`` applies it as the check engine's gate: first as if every identity were proved (could
any recipient trust the message at all?), then, after the last HEADER check, with the evidence.

The engine sets no time limit (ruling P21), so everything here that waits has its own: the
state store a second for all questions about a message together (``asspng.checks.statewait``),
and the evidence the budget of the DMARC check, counted from the start of the HEADER phase, so
the time that the store took to say what the message answers is part of it. Labels and log
lines never hold an address, a domain or a Message-ID.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import cast

from asspng.checks.base import (
    CheckContext,
    TransactionInfo,
    TrustOutcome,
    check_budget,
    wait_budget,
)
from asspng.checks.coverage import Level
from asspng.checks.feed import domain_of
from asspng.checks.identity import (
    NOTHING_PROVED,
    Evidence,
    Identities,
    Status,
    envelope_entry,
    gather,
    identities,
    is_forwarded,
    start_lookups,
)
from asspng.checks.message import header_block
from asspng.checks.relay import ip_for, net_for
from asspng.checks.statewait import ask_state
from asspng.lists.index import ListIndex
from asspng.lists.model import ListEntry, ListName
from asspng.net.ipnet import IPAddress
from asspng.replies.ids import references
from asspng.replies.sent import UNKNOWN, Sent, find

_log = logging.getLogger(__name__)

# --- the rule (spec 4.3) ----------------------------------------------------------------------

# What an entry gives to an identity that is proved; the lists left out give no trust.
_LEVELS: Mapping[ListName, Level] = {
    ListName.WHITELIST: Level.WHITELIST, ListName.NOPROCESSING: Level.NOPROCESSING,
    ListName.WHITELISTIP: Level.WHITELIST, ListName.NOPROCESSINGIP: Level.NETWORK}
_LEVEL_NAMES: Mapping[Level, str] = {
    Level.BONUS: "bonus", Level.WHITELIST: "whitelist", Level.NOPROCESSING: "noprocessing",
    Level.NETWORK: "noprocessing"}
_NO_ENTRY = TrustOutcome(label="none")
_BLACKLISTED = TrustOutcome(label="none(blacklist)")


@dataclass(frozen=True)
class _Match:
    """What speaks for the message in one mailbox, and the level it gives: the entry in effect
    for one identity, or that the message answers one of the mailbox's own."""

    identity: str  # its name in the label
    entry: ListEntry | None  # None: an answer
    level: Level


def grade(index: ListIndex, ids: Identities, ip: IPAddress | None, mailboxes: Sequence[str],
          evidence: Evidence, now: float, sent: Sent = Sent()) -> TrustOutcome:
    """The trust of a message from ``ids`` and the address ``ip`` (None: unknown) to
    ``mailboxes``: the lowest level that one of them gives it, with the label of the first
    such mailbox. ``sent`` is what is remembered of the messages it refers to. One mailbox that
    trusts a sender proved by SPF is enough for ``protects``, also when the level is NONE
    (rulings P30 and P31).

    The label of level NONE gives the reason. When several apply, what no evidence could change
    comes first, whatever the order of the mailboxes: ``none(blacklist)`` (a mailbox has a
    blacklist entry in effect), then ``none(recipients)`` (nothing speaks for the sender in a
    mailbox, but something does in another one), then ``none(<identity>:fail)``. Plain ``none``:
    nothing does in any mailbox."""
    graded = [_for_mailbox(index, ids, ip, mailbox, evidence, now, sent)
              for mailbox in mailboxes]
    if not graded:
        return _NO_ENTRY
    lowest = min(graded, key=lambda outcome: outcome.level)
    protects = any(outcome.protects for outcome in graded)
    if lowest.level is Level.NONE:
        if _BLACKLISTED in graded:
            lowest = _BLACKLISTED
        elif _NO_ENTRY in graded and any(outcome != _NO_ENTRY for outcome in graded):
            lowest = TrustOutcome(label="none(recipients)")
        return replace(lowest, protects=protects)
    # each entry once, in the order of the mailboxes
    used = dict.fromkeys(entry for outcome in graded for entry in outcome.entries)
    return replace(lowest, protects=protects, entries=tuple(used))


def outlook(index: ListIndex, ids: Identities, ip: IPAddress | None, mailboxes: Sequence[str],
            now: float, sent: Sent = Sent()) -> tuple[bool, bool]:
    """What can be said before the evidence is known: whether a mailbox could trust the message
    at all (ruling P30), and whether the evidence can still change the message's level or its
    protection. Both only rise with the evidence, so they are certain when they are the same
    with everything and with nothing proved. (The label may then name the network where a proved
    author would have given the same level.)"""
    proved = Evidence(Status.PASS, Status.PASS, list=bool(ids.list), dmarc_failed=False)
    best = [grade(index, ids, ip, [mailbox], proved, now, sent) for mailbox in mailboxes]
    if all(outcome.level is Level.NONE for outcome in best):
        return False, False
    worst = grade(index, ids, ip, mailboxes, NOTHING_PROVED, now, sent)
    return True, ((min(outcome.level for outcome in best),
                   any(outcome.protects for outcome in best)) != (worst.level, worst.protects))


def _for_mailbox(index: ListIndex, ids: Identities, ip: IPAddress | None, mailbox: str,
                 evidence: Evidence, now: float, sent: Sent) -> TrustOutcome:
    def in_effect(address: str) -> ListEntry | None:
        return index.effective(address, mailbox, now) if address else None

    author = in_effect(ids.author)
    # A listed forwarder counts and never helps, unless the original sender has a manual entry
    # (rulings P29, P33 and P34).
    envelope = envelope_entry(index, ids.envelope, ids.raw_envelope, mailbox, now)
    if any(entry is not None and entry.list is ListName.BLACKLIST
           for entry in (author, envelope)):
        return _BLACKLISTED
    posted = in_effect(ids.list)
    if posted is not None and (posted.auto or posted.pattern != ids.list):
        # Anyone can register partner-bounces at a provider that allows hyphens (ruling P25).
        posted = None
    network = index.effective_ip(ip, mailbox, now) if ip is not None else None

    failed = evidence.dmarc_failed
    by_author = Status.FAIL if failed else evidence.author
    by_envelope = Status.FAIL if failed else evidence.envelope
    matches = [
        _Match(identity, entry, _given(entry, status))
        for identity, entry, status in (  # in the order of the label (ruling P29)
            ("author", author, by_author),
            ("envelope", envelope, by_envelope),
            ("list", posted, Status.PASS if evidence.list else Status.FAIL),
            ("network", network, Status.PASS))
        if entry is not None and entry.list in _LEVELS]
    # Whoever is at the domain that the mailbox wrote to may answer (spec 8.2). In an SRS
    # address SPF speaks for the forwarder, and the sender chose what it decodes to.
    sender = "" if is_forwarded(ids.raw_envelope) else ids.envelope
    answers = [status for address, status in ((ids.author, by_author), (sender, by_envelope))
               if address and sent.to(mailbox, domain_of(address))]
    if answers:  # only a proof counts: status none gives no bonus here (spec 4.3)
        matches.append(_Match("reply", None,
                              Level.WHITELIST if Status.PASS in answers else Level.NONE))
    if not matches:
        return _NO_ENTRY
    best = max(matches, key=lambda match: match.level)  # the first of equal ones
    if best.level is Level.NONE:
        return TrustOutcome(label=f"none({best.identity}:fail)")
    # What a mailbox wrote itself speaks for that user only.
    scope = "user" if best.entry is None else best.entry.scope.partition(":")[0]
    # Only SPF ties a sender to the network that delivers the message (ruling P31). DKIM does
    # not: anyone who holds a genuine signed message can send it again from a server of his own.
    # An answer never protects: all that it takes besides the domain is a Message-ID.
    tied = {"envelope", "list"}
    if domain_of(ids.author) == domain_of(ids.envelope):
        tied.add("author")
    return TrustOutcome(
        best.level, f"{_LEVEL_NAMES[best.level]}({best.identity},{scope})",
        protects=evidence.envelope is Status.PASS and any(
            match.level >= Level.WHITELIST and match.identity in tied for match in matches),
        entries=() if best.entry is None else (best.entry,))


def _given(entry: ListEntry, status: Status) -> Level:
    if status is Status.PASS:
        return _LEVELS[entry.list]
    return Level.BONUS if status is Status.NONE else Level.NONE


# --- the gate (spec 5.1 and 5.5) --------------------------------------------------------------

PROTECTED = "trust:net:"  # + the network: the state key of its protection
_DAY_S = 86400


class Trust:
    """The ``TrustGate`` of the running proxy. It keeps nothing itself: the lists are
    ``ctx.services.lists``, what a candidate waits for stands on its transaction, and the state
    store holds ``trust:net:<net>`` for each protected network."""

    async def candidate(self, ctx: CheckContext) -> bool:
        """Runs for every message. With references it costs one question to the state store;
        with neither references nor list entries only the search for the two header fields."""
        called_at = asyncio.get_running_loop().time()
        txn, services, session = ctx.txn, ctx.services, ctx.session
        if txn is None or services is None:
            return False
        if session.trusted or session.auth_user or not ctx.setting("trust.enabled"):
            return False
        sent = Sent()
        refers_to = references(header_block(txn))
        if refers_to:
            sent = await ask_state(ctx, "trust", find(ctx.state, refers_to)) or UNKNOWN
        index = services.lists.index
        if not sent.found and not len(index):
            return False
        ids = identities(txn)
        possible, undecided = outlook(index, ids, ip_for(ctx), _mailboxes(txn), ctx.clock(), sent)
        if not possible:
            return False
        deadline = None
        if undecided:
            deadline = called_at + wait_budget(check_budget(ctx, "dmarc"))
            start_lookups(ctx, ids)
        txn.trust_waits = ids, deadline, sent
        return True

    async def settle(self, ctx: CheckContext) -> TrustOutcome:
        txn, services = ctx.txn, ctx.services
        assert txn is not None and services is not None and txn.trust_waits is not None
        ids, deadline, sent = txn.trust_waits
        evidence = NOTHING_PROVED if deadline is None else await gather(ctx, ids, deadline)
        outcome = grade(services.lists.index, ids, ip_for(ctx), _mailboxes(txn), evidence,
                        ctx.clock(), sent)
        for entry in outcome.entries:
            services.lists.note_hit(entry)
        if not outcome.protects:
            return outcome
        days = _protect_days(ctx)
        if not days:
            return replace(outcome, protects=False)
        net = net_for(ctx)  # "" for relayed mail of unknown origin
        if net:
            # If this fails the message still protects itself: its sender is proved all the same.
            await ask_state(ctx, "trust", _protect(ctx, net, days))
        return outcome

    async def protected(self, ctx: CheckContext, net: str) -> bool:
        if not _protect_days(ctx):
            return False
        return bool(await ask_state(ctx, "trust", ctx.state.get_hash(PROTECTED + net)))


def _mailboxes(txn: TransactionInfo) -> list[str]:
    return [rcpt.key for rcpt in txn.recipients]


async def _protect(ctx: CheckContext, net: str, days: int) -> None:
    """Note ``net`` in the state store, with the time of this message, the last trusted one."""
    await ctx.state.set_hash(PROTECTED + net, {"last": repr(ctx.clock())}, days * _DAY_S)
    _log.info("s=%s trust: network %s is protected for %d days", ctx.session.session_id, net,
              days)


def _protect_days(ctx: CheckContext) -> int:
    return cast(int, ctx.config.get("trust.protect_days"))
