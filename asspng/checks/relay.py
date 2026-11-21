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

from asspng.checks.base import CheckContext, TransactionInfo
from asspng.net.ipnet import IPAddress, is_private, network_key, parse_ip

MAX_HOPS = 20  # the walk reads at most this many Received fields
_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_FROM = re.compile(r"\s*from\s", re.IGNORECASE)
# The address tokens of a from part, in text order: an address literal (``[a.b.c.d]``,
# ``[IPv6:...]``, ``[...]``) or a bare address in parentheses (Microsoft, qmail). A token right
# after ``helo=`` is the client's HELO (Exim ``helo=[x]``, the only format that writes the HELO
# after the address). No other marker counts (ruling R25b): qmail's ``(HELO [x]) (ip)`` needs
# none, since the address comes last, and ``helo `` may be a name the sender controls (its
# EHLO, or the unverified rDNS name Sendmail writes in front of the address).
_TOKEN = re.compile(
    r"(?P<helo>\bhelo\s*=\s*)?"
    r"(?:\[(?:ipv6:)?(?P<literal>[0-9a-f:.]+)\]|\(\s*(?P<bare>[0-9a-f:.]+)\s*\))",
    re.IGNORECASE)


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
    """The address of a ``Received`` value's ``from`` part (the text before ``by``): the last
    address token that parses and is not a HELO (marked by Exim's ``helo=`` inside a comment).
    Postfix, Exim and Sendmail put the connecting address last; Microsoft and qmail put it
    after the HELO, which may be a literal."""
    found = _BY.search(value)
    part = value[:found.start()] if found else value
    if not _FROM.match(part):
        return None
    tokens: list[str] = []
    depth, pos = 0, 0  # parenthesis depth at ``pos``
    for match in _TOKEN.finditer(part):
        depth += part.count("(", pos, match.start()) - part.count(")", pos, match.start())
        # A HELO marker counts only inside a comment, where Exim and qmail write it; outside
        # one it is part of the client's own EHLO name.
        if match["helo"] is None or depth <= 0:
            tokens.append(match["literal"] or match["bare"])
        depth += part.count("(", match.start(), match.end()) - part.count(
            ")", match.start(), match.end())
        pos = match.end()
    for text in reversed(tokens):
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
