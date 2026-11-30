# SPDX-License-Identifier: GPL-3.0-or-later
"""In-memory DNS double for tests: no test may query real DNS."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping, Sequence

import spf  # type: ignore[import-untyped]

from asspng.net.dns import PtrResult
from asspng.net.ipnet import IPAddress
from asspng.net.lookup import Answer, Dns, lifetime_expired


def _key(name: str, rdtype: str) -> tuple[str, str]:
    return name.rstrip(".").lower(), rdtype.upper()


class FakeDns(Dns):
    """Answers from a table; unknown names are NXDOMAIN. Every query waits ``delay_s`` first,
    a query for a name in ``delays`` (lower case, no final dot) that many seconds instead (a
    name server that never answers: a large value). Like the core resolver (``AsyncDns``,
    ``timeouts.dns``) a query ends after at most ``lifetime_s``, on the loop's clock, with the
    status ``error``, or ``late`` when the expiry was LATE (ruling R36; None: never); a
    single lifetime timer, not dnspython's attempts (``query``).

    pyspf resolves synchronously in the check pool, through its own hook: ``spf_lookup`` (for
    ``spf.DNSLookup``) answers from the same table, so one ``FakeDns`` serves every check (the
    DKIM key lookups go through ``query``, ruling R33). Like a real resolver it waits at most
    its ``timeout``: a delay above it is a DNS timeout.
    """

    def __init__(
        self,
        records: Mapping[tuple[str, str], Answer | Sequence[str]] = {},
        delay_s: float = 0.0,
        lifetime_s: float | None = 3.0,
    ) -> None:
        self._records: dict[tuple[str, str], Answer | Sequence[str]] = {
            _key(n, t): v for (n, t), v in records.items()
        }
        self.delay_s = delay_s
        self.lifetime_s = lifetime_s
        self.delays: dict[str, float] = {}
        self.calls: list[tuple[str, str]] = []

    def _delay(self, name: str) -> float:
        return self.delays.get(name.rstrip(".").lower(), self.delay_s)

    def set(self, name: str, rdtype: str, answer: Answer | Sequence[str]) -> None:
        self._records[_key(name, rdtype)] = answer

    async def query(self, name: str, rdtype: str) -> Answer:
        """The answer arrives after the name's delay; the query waits for it at most
        ``lifetime_s`` on the loop's clock: after a stall the expired lifetime timer runs
        before the answer's wakeup, so it wins even when the answer had arrived (review R35
        C1). One timer and one name server: dnspython's per-attempt timer and its move to
        the next server (review R36 C1) are not modelled; ``tests.support.loopback_dns``
        runs the real resolver for that."""
        self.calls.append((name, rdtype))
        delay = self._delay(name)
        if delay:
            loop = asyncio.get_running_loop()
            arrived: asyncio.Future[None] = loop.create_future()
            loop.call_later(delay, lambda: arrived.done() or arrived.set_result(None))
            started = time.monotonic()
            try:
                await asyncio.wait_for(arrived, self.lifetime_s)
            except TimeoutError:
                return self._expired(started)
        return self._answer(name, rdtype)

    def _expired(self, started: float) -> Answer:
        """The resolver's answer for a lifetime that expired, classified as ``AsyncDns``
        does."""
        assert self.lifetime_s is not None
        return lifetime_expired(started, self.lifetime_s)

    def _answer(self, name: str, rdtype: str) -> Answer:
        found = self._records.get(_key(name, rdtype))
        if found is None:
            return Answer("nxdomain")
        if isinstance(found, Answer):
            return found
        return Answer("ok", tuple(found))

    def _blocking(self, name: str, rdtype: str, timeout: float) -> Answer | None:
        """The answer for a blocking resolver; None when the delay exceeds ``timeout``."""
        self.calls.append((name, rdtype))
        delay = self._delay(name)
        if delay:
            time.sleep(min(delay, timeout))
            if delay > timeout:
                return None
        return self._answer(name, rdtype)

    def spf_lookup(self, name: str, qtype: str, strict: bool = True, timeout: float = 20
                   ) -> list[tuple[tuple[str, str], object]]:
        """``spf.DNSLookup``: the answers in pyspf's form; a timeout or an ``error`` answer
        raises ``spf.TempError``, no records give an empty list."""
        answer = self._blocking(name, qtype, timeout)
        if answer is None or answer.status == "error":
            raise spf.TempError("DNS timeout" if answer is None else "DNS error")
        found: list[tuple[tuple[str, str], object]] = []
        for value in answer.values:
            if qtype in ("TXT", "SPF"):
                found.append(((name, qtype), [value.encode("utf-8")]))
            elif qtype == "MX":
                preference, _, exchange = value.partition(" ")
                found.append(((name, qtype), (int(preference), exchange)))
            else:  # A, AAAA, PTR
                found.append(((name, qtype), value))
        return found


class FakePtrResolver:
    """``PtrResolver`` double: answers from a table of address text -> ``PtrResult``; any
    other address has no PTR record. ``lookups`` records the addresses asked for."""

    def __init__(self, results: Mapping[str, PtrResult] = {}) -> None:
        self._results = dict(results)
        self.lookups: list[IPAddress] = []

    async def lookup(self, addr: IPAddress) -> PtrResult:
        self.lookups.append(addr)
        return self._results.get(str(addr), PtrResult(None, False))
