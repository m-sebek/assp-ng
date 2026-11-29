# SPDX-License-Identifier: GPL-3.0-or-later
"""Asynchronous DNS queries that answer with a status instead of raising."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Literal, Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.PTR import PTR
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA

from asspng.net.looplag import late

log = logging.getLogger(__name__)

SUPPORTED_RDTYPES = frozenset({"A", "AAAA", "MX", "TXT", "PTR"})


@dataclass(frozen=True)
class Answer:
    """Outcome of one query: a status and, for ``ok``, the values as text. ``late``: the
    resolver's lifetime expired LATE (ruling R36), the event loop's lateness, not DNS
    trouble; ``error``: a timeout on an on-time loop, SERVFAIL and other DNS failures."""

    status: Literal["ok", "nxdomain", "nodata", "error", "late"]
    values: tuple[str, ...] = ()


class Dns(Protocol):
    """Anything that can answer a DNS question."""

    async def query(self, name: str, rdtype: str) -> Answer: ...


def lifetime_expired(started: float, lifetime_s: float) -> Answer:
    """The answer for a query whose lifetime (``lifetime_s`` from ``started``, on
    ``time.monotonic``) expired: ``late`` when the expiry was LATE (the timer fired 100 ms
    after its deadline, or the window held 100 ms of event-loop stall: after a stall the
    lifetime timer runs before the wakeup of an answer that had arrived, review R35 C1),
    else ``error``."""
    return Answer("late") if late(started, started + lifetime_s) else Answer("error")


def _host(name: object) -> str:
    return str(name).rstrip(".").lower()


def _values(rdtype: str, answer: dns.resolver.Answer) -> tuple[str, ...]:
    """Extract the values of the queried type; records of other types are ignored."""
    if rdtype in ("A", "AAAA"):
        return tuple(r.address for r in answer if isinstance(r, (A, AAAA)))
    if rdtype == "PTR":
        return tuple(_host(r.target) for r in answer if isinstance(r, PTR))
    if rdtype == "MX":
        mxs = sorted(
            (r for r in answer if isinstance(r, MX)),
            key=lambda r: (r.preference, _host(r.exchange)),
        )
        return tuple(f"{r.preference} {_host(r.exchange) or '.'}" for r in mxs)
    return tuple(
        b"".join(r.strings).decode("utf-8", errors="replace")
        for r in answer
        if isinstance(r, TXT)
    )


class AsyncDns:
    """Resolver wrapper; never raises except CancelledError (and ValueError for bad rdtype)."""

    def __init__(
        self, timeout_s: float, resolver: dns.asyncresolver.Resolver | None = None
    ) -> None:
        self._timeout_s = timeout_s
        self._resolver = resolver if resolver is not None else dns.asyncresolver.Resolver()

    async def query(self, name: str, rdtype: str) -> Answer:
        """Query name for rdtype; timeouts and SERVFAIL give status ``error``, a lifetime
        that expired LATE the status ``late``."""
        rdtype = rdtype.upper()
        if rdtype not in SUPPORTED_RDTYPES:
            raise ValueError(f"unsupported DNS record type: {rdtype}")
        qname = name if name.endswith(".") else name + "."
        started = time.monotonic()
        try:
            answer = await self._resolver.resolve(
                qname, rdtype, lifetime=self._timeout_s, search=False
            )
        except dns.resolver.NXDOMAIN:
            return Answer("nxdomain")
        except dns.resolver.NoAnswer:
            return Answer("nodata")
        except dns.exception.Timeout:
            return lifetime_expired(started, self._timeout_s)
        except dns.exception.DNSException:
            return Answer("error")
        values = _values(rdtype, answer)
        return Answer("ok", values) if values else Answer("nodata")
