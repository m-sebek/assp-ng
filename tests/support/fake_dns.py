# SPDX-License-Identifier: GPL-3.0-or-later
"""In-memory DNS double for tests: no test may query real DNS."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence

from asspng.net.dns import PtrResult
from asspng.net.ipnet import IPAddress
from asspng.net.lookup import Answer, Dns


def _key(name: str, rdtype: str) -> tuple[str, str]:
    return name.rstrip(".").lower(), rdtype.upper()


class FakeDns(Dns):
    """Answers from a table; unknown names are NXDOMAIN."""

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
        found = self._records.get(_key(name, rdtype))
        if found is None:
            return Answer("nxdomain")
        if isinstance(found, Answer):
            return found
        return Answer("ok", tuple(found))


class FakePtrResolver:
    """``PtrResolver`` double: answers from a table of address text -> ``PtrResult``; any
    other address has no PTR record. ``lookups`` records the addresses asked for."""

    def __init__(self, results: Mapping[str, PtrResult] = {}) -> None:
        self._results = dict(results)
        self.lookups: list[IPAddress] = []

    async def lookup(self, addr: IPAddress) -> PtrResult:
        self.lookups.append(addr)
        return self._results.get(str(addr), PtrResult(None, False))
