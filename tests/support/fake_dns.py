# SPDX-License-Identifier: GPL-3.0-or-later
"""In-memory DNS double for tests: no test may query real DNS."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping, Sequence

import dkim  # type: ignore[import-untyped]
import spf  # type: ignore[import-untyped]

from asspng.net.dns import PtrResult
from asspng.net.ipnet import IPAddress
from asspng.net.lookup import Answer, Dns


def _key(name: str, rdtype: str) -> tuple[str, str]:
    return name.rstrip(".").lower(), rdtype.upper()


class FakeDns(Dns):
    """Answers from a table; unknown names are NXDOMAIN. Every query waits ``delay_s`` first.

    pyspf and the DKIM key lookup resolve synchronously in the check pool, through their own
    hooks: ``spf_lookup`` (for ``spf.DNSLookup``) and ``dkim_txt`` (for
    ``asspng.auth.dkim.txt_lookup``) answer them from the same table, so one ``FakeDns``
    serves every check. Like a real
    resolver they wait at most their ``timeout``: a ``delay_s`` above it is a DNS timeout.
    """

    def __init__(
        self,
        records: Mapping[tuple[str, str], Answer | Sequence[str]] = {},
        delay_s: float = 0.0,
    ) -> None:
        self._records: dict[tuple[str, str], Answer | Sequence[str]] = {
            _key(n, t): v for (n, t), v in records.items()
        }
        self.delay_s = delay_s
        self.calls: list[tuple[str, str]] = []

    def set(self, name: str, rdtype: str, answer: Answer | Sequence[str]) -> None:
        self._records[_key(name, rdtype)] = answer

    async def query(self, name: str, rdtype: str) -> Answer:
        self.calls.append((name, rdtype))
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        return self._answer(name, rdtype)

    def _answer(self, name: str, rdtype: str) -> Answer:
        found = self._records.get(_key(name, rdtype))
        if found is None:
            return Answer("nxdomain")
        if isinstance(found, Answer):
            return found
        return Answer("ok", tuple(found))

    def _blocking(self, name: str, rdtype: str, timeout: float) -> Answer | None:
        """The answer for a blocking resolver; None when ``delay_s`` exceeds ``timeout``."""
        self.calls.append((name, rdtype))
        if self.delay_s:
            time.sleep(min(self.delay_s, timeout))
            if self.delay_s > timeout:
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

    def dkim_txt(self, name: bytes, timeout: float = 5) -> bytes | None:
        """``asspng.auth.dkim.txt_lookup``: the first TXT value of ``name``, None without one; a
        timeout or an ``error`` answer raises ``dkim.DnsTimeoutError``."""
        answer = self._blocking(name.decode("ascii", "replace"), "TXT", timeout)
        if answer is None or answer.status == "error":
            raise dkim.DnsTimeoutError("DNS timeout" if answer is None else "DNS error")
        return answer.values[0].encode("utf-8") if answer.values else None


class FakePtrResolver:
    """``PtrResolver`` double: answers from a table of address text -> ``PtrResult``; any
    other address has no PTR record. ``lookups`` records the addresses asked for."""

    def __init__(self, results: Mapping[str, PtrResult] = {}) -> None:
        self._results = dict(results)
        self.lookups: list[IPAddress] = []

    async def lookup(self, addr: IPAddress) -> PtrResult:
        self.lookups.append(addr)
        return self._results.get(str(addr), PtrResult(None, False))
