# SPDX-License-Identifier: GPL-3.0-or-later
"""Relay networks (spec 5.4, ASSP v1 ``ispip``): servers that relay mail to us for others.

A client in ``/etc/assp-ng/relay-networks.txt`` (and not in the trusted networks: trusted wins)
is a relay, for example a backup MX or a provider's forwarding host. Its own address says
nothing about the mail, so for each message the session reads the **originating address** from
the buffered header, right before the HEADER lookups start (ruling R21).

The ``Received`` fields are read top-down along the trusted chain (ruling R25, the walk that
SpamAssassin does over its trusted networks): the topmost field was added by the relay that
handed the message to us; the address in its ``from`` part is the host that relay received the
message from. A loopback address (a content filter on the relay) or an address in the relay
networks is a hop of the relay itself, so the walk goes on to the next field down; the first
other address is the origin. Nothing below it is read: those fields may be written by the
sender, so a field is never chosen by what its ``by`` part says. The walk stops without an
origin at a field without a readable address, at a private (or otherwise non-public) address
outside the relay networks, after 20 fields, or when the fields run out.

Within a field the address is read by the layout the relay MTA writes (ruling R25c), since the
sender controls the HELO name, its PTR name and ident text, not the layout: the first word
after ``from`` is the HELO (skipped), the address sits in the comments in parentheses that
follow, and the from part ends at a ``by`` outside every comment.

The IP-based checks (``dnsbl``, ``rwl``, ``droplist``, ``ptr``, ``same_subject``) and SPF then
evaluate that address through ``ip_for``, and every IP score of the message goes to its network
(``net_for``). When no originating address can be read they skip the message (neutral), and no
IP score is added at all: the relay's own network never collects any.

Addresses read here come from message content: they are never logged, except in the debug tap
next to the client address it already shows.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from ipaddress import IPv6Address

from asspng.checks.base import CheckContext, TransactionInfo
from asspng.net.ipnet import IPAddress, is_private, network_key, parse_ip

MAX_HOPS = 20  # the walk reads at most this many Received fields
_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
# ``from`` and the first word after it: the client's HELO (Postfix, Sendmail, Microsoft, qmail)
# or, in Exim without a reverse name, the real ``[address]``.
_FROM = re.compile(r"\s*from\s+(\S+)", re.IGNORECASE)
# The pieces of the rest: a parenthesis, or a run of other non-blank characters.
_PIECE = re.compile(r"[()]|[^\s()]+")
# An address literal: ``[a.b.c.d]``, ``[IPv6:...]`` or ``[...v6...]``; a ``:port`` may follow.
_LITERAL = re.compile(r"\[(?:ipv6:)?([0-9a-f:.]+)\]", re.IGNORECASE)
_FIRST_LITERAL = re.compile(r"\[(?:ipv6:)?([0-9a-f:.]+)\](?::\d+)?", re.IGNORECASE)
# A bare address that fills a parenthesised group (Microsoft, qmail), qmail with
# TCPREMOTEINFO writing ``user@address``.
_BARE = re.compile(r"(?:[^@]*@)?([0-9a-f:.]+)", re.IGNORECASE)
# Exim writes the client's own text right before a literal: ``helo=[x]``, ``ident=[x]``.
_CLIENT_TEXT = ("helo=", "ident=")
_CLIENT_TEXT_MAX = max(map(len, _CLIENT_TEXT))


def received_by(value: str) -> str | None:
    """The host of a ``Received`` value's ``by`` part, lower case without a trailing dot."""
    found = _BY.search(value)
    return found.group(1).lower().rstrip(".") if found else None


def received_values(header: bytes) -> list[str]:
    """The values of the ``Received`` fields of a header block, topmost first, unfolded."""
    fields: list[list[bytes]] = []
    current: list[bytes] | None = None
    for line in header.split(b"\n"):
        line = line.rstrip(b"\r")
        if line[:1] in (b" ", b"\t"):
            if current is not None:
                current.append(line.strip())
            continue
        name, colon, value = line.partition(b":")
        current = None
        if colon and name.strip().lower() == b"received":
            current = [value.strip()]
            fields.append(current)
    return [b" ".join(part for part in parts if part).decode("ascii", "replace")
            for parts in fields]


def _from_address(value: str) -> IPAddress | None:
    """The client address of a ``Received`` value, read by the relay MTA's layout (ruling
    R25c). The value starts with ``from``; the word after it (the client's HELO) is skipped
    whole. The from part then ends at the first word ``by`` outside every comment (the
    parenthesis depth never goes below 0). Ruling R38c: a second such ``by`` anywhere in the
    value makes the address unreadable (None): a HELO with blanks (``HELO a by x``, review
    R37 I1) or a quoted local part that the MTA writes after its own ``by`` (Exim's
    envelope-from, the ``for`` clause; review R38 F1) can then neither hide the address nor
    choose it, and without an origin SPF is no evidence (ruling R38b). The candidates are
    the address literals inside
    comments, except those Exim writes right after ``helo=`` or ``ident=``, and bare addresses
    (``user@`` allowed) that fill a parenthesised group; the last one that parses wins.
    Postfix, Sendmail and Exim write the address last, Microsoft and qmail after the HELO.
    Without a candidate, an address literal as the first word is the address (Exim without a
    reverse name: ``from [address] (helo=x)``)."""
    start = _FROM.match(value)
    if start is None:
        return None
    candidates: list[str] = []
    seen_by = False  # the first depth-0 "by" ends the from part
    depth = 0
    group: list[str] | None = None  # the runs since the latest "(", None after a ")"
    for piece in _PIECE.finditer(value, start.end()):
        text = piece.group()
        if text == "(":
            depth += 1
            group = []
        elif text == ")":
            if depth and group is not None and len(group) == 1:
                bare = _BARE.fullmatch(group[0])
                if bare is not None:
                    candidates.append(bare.group(1))
            depth = max(0, depth - 1)
            group = None
        elif depth == 0:
            if text.lower() == "by" and value[piece.start() - 1].isspace() and (
                    piece.end() == len(value) or value[piece.end()].isspace()):
                if seen_by:
                    return None  # a second "by": the sender wrote one (ruling R38c)
                seen_by = True
        elif seen_by:
            continue  # the by part's own comments are no client address
        else:
            if group is not None:
                group.append(text)
            for literal in _LITERAL.finditer(text):
                # only the few characters before the literal: slicing the whole prefix of a
                # long run for every literal is quadratic (review I5, NB1)
                at = literal.start()
                if not text[max(0, at - _CLIENT_TEXT_MAX):at].lower().endswith(_CLIENT_TEXT):
                    candidates.append(literal.group(1))
    if not candidates:
        first = _FIRST_LITERAL.fullmatch(start.group(1))
        if first is not None:
            candidates.append(first.group(1))
    for text in reversed(candidates):
        try:
            return parse_ip(text)
        except ValueError:
            continue
    return None


def originating_ip(received: Sequence[str], is_relay: Callable[[IPAddress], bool]
                   ) -> IPAddress | None:
    """The originating address of relayed mail, walking the ``received`` values top-down
    (ruling R25): a loopback ``from`` address or one for which ``is_relay`` is true is a hop of
    the relay, so the walk goes on; the first other address is the origin. None when a field
    has no readable ``from`` address, the origin is private, link-local, unspecified,
    reserved, documentation space or multicast, or no origin is found within ``MAX_HOPS``
    fields."""
    for value in received[:MAX_HOPS]:
        address = _from_address(value)
        if address is None:
            return None
        if address.is_loopback or is_relay(address):
            continue
        if is_private(address) or address.is_multicast:
            return None
        return address
    return None


def note_origin(txn: TransactionInfo, header: bytes, is_relay: Callable[[IPAddress], bool],
                v4_prefix: int, v6_prefix: int) -> IPAddress | None:
    """Read the originating address of a relay session's message from its ``header`` block
    and set ``txn.origin_ip`` and ``txn.origin_net`` (the network key with the session's
    prefixes; "" when unknown). ``is_relay`` tells whether an address is in the relay
    networks."""
    origin = originating_ip(received_values(header), is_relay)
    txn.origin_ip = origin
    txn.origin_net = "" if origin is None else network_key(origin, v4_prefix, v6_prefix)
    return origin


def ip_for(ctx: CheckContext) -> IPAddress | None:
    """The address the IP-based checks evaluate: for a relay session the message's originating
    address (None when it is unknown or before HEADER), otherwise the client's."""
    if not ctx.session.relay:
        return ctx.session.client_ip
    return ctx.txn.origin_ip if ctx.txn is not None else None


def net_for(ctx: CheckContext) -> str:
    """The network that collects the IP score: for a relay session the originating network
    ("" when it is unknown: no IP score), otherwise the client's."""
    if not ctx.session.relay:
        return ctx.session.net_key
    return ctx.txn.origin_net if ctx.txn is not None else ""


def admission_net(ctx: CheckContext) -> str:
    """The client network a check's pool jobs count for (ruling R33): ``net_for`` (for a
    relay session the message's originating network), and for relayed mail whose origin is
    unknown the relay's own network. An IPv6 address (the client's, the origin's or the
    relay's) is grouped by ``checks.admission.ipv6_prefix`` (ruling R35: a /48 by default,
    since one allocation holds many /64s); IPv4 keys are the IP-score networks."""
    address = ip_for(ctx)
    if address is None:  # relayed mail whose origin is unknown: the relay itself
        address = ctx.session.client_ip
    if isinstance(address, IPv6Address) and address.ipv4_mapped is None:
        prefix = int(str(ctx.config.get("checks.admission.ipv6_prefix")))
        return network_key(address, 32, prefix)
    return net_for(ctx) or ctx.session.net_key
