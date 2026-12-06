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

Within a field the address is read only when the field, from its start up to the relay MTA's
own ``by``, strictly matches a layout the MTAs write (ruling R38d, see ``_from_address``),
since the sender controls the HELO name, its PTR name and ident text, not the layout.

The IP-based checks (``dnsbl``, ``rwl``, ``droplist``, ``ptr``, ``same_subject``) and SPF then
evaluate that address through ``ip_for``, and every IP score of the message goes to its network
(``net_for``). When no originating address can be read the IP-based checks skip the message
(neutral), SPF is ``none`` (no evidence, ruling R38b), and no IP score is added at all: the
relay's own network never collects any.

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
# Ruling R38d: the origin is read only from a from part that matches one of the layouts the
# relay MTAs write, strictly, from the field's start up to the MTA's own "by". A name the
# client or DNS chose (HELO, reverse name, Exim's helo= and ident= values) must be a plain
# token; the address literal must sit exactly where the MTA writes it.
_TOKEN = r"[A-Za-z0-9._:-]{1,255}"
_ADDRESS = r"(?:IPv6:)?[0-9A-Fa-f:.]{2,45}"
_HELO = rf"(?:{_TOKEN}|\[{_ADDRESS}\])"  # a plain name or a whole address literal
_GAP = r"[ \t]+"
_PORT = r"(?::[0-9]{1,5})?"
_END = rf"{_GAP}by(?:[ \t]|$)"  # the MTA's own "by"; nothing after it is read
# Postfix's TLS comments (MTA text, never the client's: a client certificate's CN gives no
# match, so no origin). After the key exchange and each signature name Postfix writes the
# curve, as in "(P-256)", or the size, as in "(2048 bits)" (ruling R38e).
_TLS_NAME = r"[A-Za-z0-9_-]{1,32}"
_TLS_SIZE = rf"(?: \((?:{_TLS_NAME}|[0-9]{{1,5}} bits)\))?"
_TLS = (rf"(?:{_GAP}\(using TLSv1(?:\.[0-3])? with cipher [A-Za-z0-9_-]{{1,64}} "
        rf"\([0-9]{{1,4}}/[0-9]{{1,4}} bits\)"
        rf"(?: key-exchange {_TLS_NAME}{_TLS_SIZE})?"
        rf"(?: server-signature {_TLS_NAME}{_TLS_SIZE})?"
        rf"(?: server-digest {_TLS_NAME})?"
        rf"(?: client-signature {_TLS_NAME}{_TLS_SIZE})?"
        rf"(?: client-digest {_TLS_NAME})?\))?"
        rf"(?:{_GAP}\((?:No client certificate requested|Client did not present a "
        rf"certificate)\))?")
_EXIM_FIELD = rf"(?:helo={_HELO}|ident={_TOKEN})"
# A comment that starts with the word HELO or EHLO holds the client's HELO (CommuniGate Pro,
# qmail), never Postfix's or Sendmail's reverse name (ruling R38f)
_NOT_HELO = r"(?!(?:HELO|EHLO)[ \t])"
# A word "by" after the matched part: the HELO mimicked a whole from part and its "by"
# (``HELO x (y [9.9.9.9]) by z``), or the sender wrote one after the MTA's own "by"
_ANOTHER_BY = re.compile(r"(?<!\S)by(?!\S)", re.IGNORECASE)
_LAYOUTS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    # Postfix and Sendmail: from HELO (NAME [address]) or (NAME [address]:port), Sendmail's
    # "(may be forged)", or without a name ([address]); Postfix's TLS comments may follow
    rf"[ \t]*from{_GAP}{_HELO}{_GAP}\((?:{_NOT_HELO}{_TOKEN}{_GAP})?"
    rf"\[(?P<address>{_ADDRESS})\]{_PORT}(?:{_GAP}\(may be forged\))?\){_TLS}{_END}",
    # Exim: from NAME ([address]:port helo=HELO ident=USER)
    rf"[ \t]*from{_GAP}{_TOKEN}{_GAP}\(\[(?P<address>{_ADDRESS})\]{_PORT}"
    rf"(?:{_GAP}{_EXIM_FIELD}){{0,2}}\){_END}",
    # Exim without a reverse name: from [address]:port (port=N helo=HELO ident=USER)
    rf"[ \t]*from{_GAP}\[(?P<address>{_ADDRESS})\]{_PORT}"
    rf"(?:{_GAP}\((?:port=[0-9]{{1,5}}{_GAP})?{_EXIM_FIELD}(?:{_GAP}{_EXIM_FIELD})?\))?"
    rf"{_END}",
    # CommuniGate Pro: from [address] (HELO HELO) (ruling R38f: the address it writes first)
    rf"[ \t]*from{_GAP}\[(?P<address>{_ADDRESS})\]{_GAP}\((?:HELO|EHLO){_GAP}{_HELO}\)"
    rf"{_END}",
    # Microsoft: from HELO (address); qmail: from NAME (HELO HELO) (address) or (user@address),
    # where NAME is a plain name (qmail writes the reverse name or "unknown", never a literal:
    # a literal before a HELO comment is CommuniGate's address, ruling R38f)
    rf"[ \t]*from{_GAP}(?:{_TOKEN}{_GAP}\(HELO{_GAP}{_HELO}\)|{_HELO}){_GAP}"
    rf"\((?:{_TOKEN}@)?(?P<address>{_ADDRESS})\){_END}",
))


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
    """The client address of a ``Received`` value (ruling R38d): read only when the value,
    from its start up to the relay MTA's own ``by``, matches one of the layouts the MTAs
    write, strictly (Postfix with its TLS comments, Sendmail, Exim with and without a
    reverse name, CommuniGate Pro, Microsoft, qmail). A comment that starts with ``HELO`` or
    ``EHLO`` holds the client's HELO, never the reverse name (ruling R38f). Every name the
    client or DNS chose (the HELO, the reverse name, Exim's ``helo=`` and ``ident=`` values)
    must be a plain token (letters, digits and ``.``, ``_``, ``:``, ``-``), a HELO may also
    be a whole address literal, and the address must sit exactly where the MTA writes it.
    Nothing after the MTA's own ``by`` is read for the address (the envelope addresses
    written there, Exim's envelope-from and the ``for`` clause, are the sender's), but a
    further word ``by`` anywhere after it gives no address: a HELO can mimic a whole from
    part and its ``by`` (``HELO x (y [9.9.9.9]) by z``), and a quoted local part after the
    MTA's ``by`` can hold one. Any other value gives no address too: a HELO with blanks,
    parentheses, brackets or quotes (reviews R37 I1, R38 F1, R38c N1) can then neither hide
    the address nor choose it, and without an origin SPF is no evidence (ruling R38b)."""
    for layout in _LAYOUTS:
        found = layout.match(value)
        if found is None:
            continue
        if _ANOTHER_BY.search(value, found.end()):
            return None
        text = found.group("address")
        if text[:5].lower() == "ipv6:":
            text = text[5:]
        try:
            return parse_ip(text)
        except ValueError:
            return None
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
