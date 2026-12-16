# SPDX-License-Identifier: GPL-3.0-or-later
"""Blacklists (lists design, spec 6): senders, authors and client networks that the admin or a
user refused.

``blacklist`` looks at the envelope sender at RCPT, for that recipient, before greylisting and
without any authentication; the null sender is never matched. The address as sent (BATV, SRS)
counts only when the decoded address has no entry (ruling P33). In the HEADER phase it looks at
the authors. ``blacklistip`` looks at the client on the port 25 listener only, so that a user in
a listed range can still log in to send: a server-wide entry refuses at connect, unless a
narrower ``whitelistip`` or ``noprocessingip`` entry touches the address; then, and for domain
and mailbox entries, RCPT decides for each recipient. In a relay session the originating
address is looked at in the HEADER phase instead, like an author.

In the HEADER phase a hit refuses the message only when every recipient has an entry in effect
for it (for one of the authors); otherwise it only scores, so that one user's blacklist cannot
refuse another user's copy. No hit adds IP score (the admin decided about the network already),
each entry that matched counts one hit per decision (a recipient at RCPT, the message in the
HEADER phase), and a reason names the list and the scope of an entry, never the address.
Nothing here reads the header before DATA (ruling P3), and nothing depends on the trust that
the HEADER phase settles: the engine may replay these results after it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.identity import envelope_entry, envelope_identity
from asspng.checks.message import MAX_AUTHOR_DOMAINS, authors, usable_domain
from asspng.checks.relay import ip_for
from asspng.config.model import ListenerKind
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.smtp.replies import Reply

R_BLACKLISTED = Reply.of(554, "5.7.1 Sender rejected by policy")
R_BLACKLISTED_IP = Reply.of(554, "5.7.1 Access denied")
# Session flag: CONNECT found the client on the server-wide blacklistip. Its result counts for
# every transaction of the session (ruling R62), so RCPT does not count the client again.
_LISTED_AT_CONNECT = "blacklistip"


class BlacklistCheck:
    """The envelope sender at RCPT, for the current recipient: decoded (BATV, SRS) and, when
    the decoded address has no entry, as sent (``envelope_entry``, rulings P29 and P33). The
    authors in the HEADER phase, for all recipients."""

    name = "blacklist"
    phases = frozenset({Phase.RCPT, Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        txn, lists = ctx.txn, _lists(ctx)
        if txn is None or lists is None:
            return NEUTRAL
        index, now = lists.index, ctx.clock()
        if phase is Phase.RCPT:
            if txn.current_rcpt is None:
                return NEUTRAL
            raw, decoded = envelope_identity(txn.mail_from)

            def sender(mailbox: str) -> list[ListEntry]:
                return _blacklisted([envelope_entry(index, decoded, raw, mailbox, now)])

            return _decide(lists, [txn.current_rcpt.key], sender, "sender", R_BLACKLISTED)
        found = _author_keys(authors(txn))

        def author(mailbox: str) -> list[ListEntry]:
            return _blacklisted([index.effective(address, mailbox, now) for address in found])

        return _decide(lists, [rcpt.key for rcpt in txn.recipients], author, "author",
                       R_BLACKLISTED)


class BlacklistIpCheck:
    """The client at CONNECT (server-wide entries) and at RCPT (for the current recipient), on
    the port 25 listener; in a relay session the originating address in the HEADER phase."""

    name = "blacklistip"
    phases = frozenset({Phase.CONNECT, Phase.RCPT, Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        session, txn, lists = ctx.session, ctx.txn, _lists(ctx)
        if lists is None or session.listener.kind is not ListenerKind.SMTP:
            return NEUTRAL
        ip, now = ip_for(ctx), ctx.clock()
        if ip is None:  # relayed mail whose origin is unknown, or before HEADER
            return NEUTRAL
        index = lists.index

        def listed(mailbox: str) -> list[ListEntry]:
            found = index.effective_ip(ip, mailbox, now)
            return [found] if found is not None and found.list is ListName.BLACKLISTIP else []

        if session.relay:
            if phase is not Phase.HEADER or txn is None:
                return NEUTRAL
            return _decide(lists, [rcpt.key for rcpt in txn.recipients], listed,
                           "originating address", R_BLACKLISTED_IP)
        if phase is Phase.CONNECT:
            if index.has_narrower_ip(ip, now):
                return NEUTRAL
            result = _decide(lists, [""], listed, "client", R_BLACKLISTED_IP)
            if result.hit:
                session.flags.add(_LISTED_AT_CONNECT)
            return result
        if phase is not Phase.RCPT or txn is None or txn.current_rcpt is None:
            return NEUTRAL
        if _LISTED_AT_CONNECT in session.flags:
            return NEUTRAL
        return _decide(lists, [txn.current_rcpt.key], listed, "client", R_BLACKLISTED_IP)


def _lists(ctx: CheckContext) -> Lists | None:
    """The lists, or None when there is nothing to look up."""
    services = ctx.services
    if services is None or not len(services.lists.index):
        return None
    return services.lists


def _decide(lists: Lists, mailboxes: Sequence[str],
            listed: Callable[[str], list[ListEntry]], who: str, reply: Reply) -> CheckResult:
    """A hit when ``listed`` gives an entry for one of the ``mailboxes`` (``""`` is the server
    scope); it only scores unless every mailbox has one. Each entry counts once."""
    found = [listed(mailbox) for mailbox in mailboxes]
    entries = dict.fromkeys(entry for per_mailbox in found for entry in per_mailbox)
    if not entries:
        return NEUTRAL
    for entry in entries:
        lists.note_hit(entry)
    first = next(iter(entries))
    return CheckResult(True, reason=f"{who} on the {first.list} ({_kind(first.scope)})",
                       reply=reply, score_only=not all(found), skip_ip_score=True)


def _blacklisted(entries: Iterable[ListEntry | None]) -> list[ListEntry]:
    return [entry for entry in entries if entry is not None and entry.list is ListName.BLACKLIST]


def _kind(scope: str) -> str:
    """``user``, ``domain`` or ``server``: the scope without the mailbox or domain."""
    return scope.partition(":")[0]


def _author_keys(addresses: Iterable[str]) -> tuple[str, ...]:
    """The first ``MAX_AUTHOR_DOMAINS`` distinct author addresses in the form of
    ``Address.key``; one whose domain is not a usable host name is left out. Distinct is
    decided before any IDNA work, so at most that many domains are normalised."""
    seen: dict[str, None] = {}
    for address in addresses:
        local, _, domain = address.rpartition("@")
        seen.setdefault(f"{local.lower()}@{domain}", None)
        if len(seen) >= MAX_AUTHOR_DOMAINS:
            break
    keys: list[str] = []
    for address in seen:
        local, _, domain = address.rpartition("@")
        name = usable_domain(domain)
        if name:
            keys.append(f"{local}@{name}")
    return tuple(dict.fromkeys(keys))
