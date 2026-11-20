# SPDX-License-Identifier: GPL-3.0-or-later
"""Relay networks (spec 5.4, ASSP v1 ``ispip``): servers that relay mail to us for others.

A client in ``/etc/assp-ng/relay-networks.txt`` (and not in the trusted networks: trusted wins)
is a relay, for example a backup MX or a provider's forwarding host. Its own address says
nothing about the mail, so for each message the session reads the **originating address** from
the buffered header, right before the HEADER lookups start (ruling R21): the first ``Received``
field whose ``by`` part names the relay (its confirmed PTR name or its address), else the
topmost one, and in it the address of the ``from`` part.

The IP-based checks (``dnsbl``, ``rwl``, ``droplist``, ``ptr``, ``same_subject``) and SPF then
evaluate that address through ``ip_for``, and every IP score of the message goes to its network
(``net_for``). When no originating address can be read they skip the message (neutral), and no
IP score is added at all: the relay's own network never collects any.

Addresses read here come from message content: they are never logged, except in the debug tap
next to the client address it already shows.
"""
from __future__ import annotations

import re
from collections.abc import Sequence

from asspng.checks.base import CheckContext, SessionInfo, TransactionInfo
from asspng.net.ipnet import IPAddress, is_private, network_key, parse_ip

_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_FROM = re.compile(r"\s*from\s", re.IGNORECASE)
# An address literal; Exim's ``helo=[...]`` is the client's HELO name, not its address.
_LITERAL = re.compile(r"(?<!helo=)\[(?:ipv6:)?([0-9a-f:.]+)\]", re.IGNORECASE)
# Microsoft (and qmail) write the address in parentheses, without brackets.
_BARE = re.compile(r"\(\s*([0-9a-f:.]+)\s*\)", re.IGNORECASE)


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


def _name(text: str) -> str:
    """A host name or address for comparison: an address in canonical form (brackets and an
    ``IPv6:`` tag removed), a name in lower case without a trailing dot."""
    name = text.strip().lower().rstrip(".")
    literal = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    if literal.startswith("ipv6:"):
        literal = literal[5:]
    try:
        return str(parse_ip(literal))
    except ValueError:
        return name


def _address(texts: Sequence[str]) -> IPAddress | None:
    """The last of ``texts`` that is an address."""
    for text in reversed(texts):
        try:
            return parse_ip(text)
        except ValueError:
            continue
    return None


def _from_address(value: str) -> IPAddress | None:
    """The address of a ``Received`` value's ``from`` part (the text before ``by``): its last
    address literal, else (Microsoft) the last address in parentheses."""
    found = _BY.search(value)
    part = value[:found.start()] if found else value
    if not _FROM.match(part):
        return None
    literal = _address(_LITERAL.findall(part))
    return literal if literal is not None else _address(_BARE.findall(part))


def originating_ip(received: Sequence[str], relay_names: Sequence[str]) -> IPAddress | None:
    """The originating address of relayed mail: from the first ``received`` value (topmost
    first) whose ``by`` host is one of ``relay_names`` (host names or addresses), else from the
    topmost one. None when there is no such field, its ``from`` part has no address, or the
    address is private, loopback, link-local, unspecified, reserved or multicast."""
    if not received:
        return None
    names = {_name(name) for name in relay_names if name.strip()}
    chosen = next((value for value in received
                   if (host := received_by(value)) is not None and _name(host) in names),
                  received[0])
    address = _from_address(chosen)
    if address is None or is_private(address) or address.is_multicast:
        return None
    return address


def note_origin(txn: TransactionInfo, session: SessionInfo, header: bytes, v4_prefix: int,
                v6_prefix: int) -> IPAddress | None:
    """Read the originating address of a relay session's message from its ``header`` block
    and set ``txn.origin_ip`` and ``txn.origin_net`` (the network key with the session's
    prefixes; "" when unknown). The relay is named by its confirmed PTR name and its
    address."""
    names = [str(session.client_ip)]
    if session.ptr is not None and session.ptr.name:
        names.append(session.ptr.name)
    origin = originating_ip(received_values(header), names)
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
