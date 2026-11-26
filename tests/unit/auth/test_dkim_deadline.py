# SPDX-License-Identifier: GPL-3.0-or-later
"""Re-review N1 and ruling R28: one deadline for a DKIM job, signatures aligned with the
author domain first, and a result for every signature the job considered. The in-process
reference (``verify_dkim``) still looks keys up inside the job; the pool gets them with the
job since ruling R33, a lookup that did not answer being left out of the table."""
from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator
from functools import lru_cache
from typing import Any

import dns.exception
import dns.resolver
import pytest

import asspng.auth.dkim
from asspng.auth.dkim import verify_dkim
from asspng.auth.dkim_pool import DkimPool
from asspng.auth.dmarc import evaluate_dmarc
from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, DmarcResult, SpfResult
from asspng.net.lookup import Answer
from tests.support.dkim_keys import rsa_key, sign
from tests.support.dkim_workers import thread_pool, verify_message

SPOOF = (b"From: security@bank.example\r\nTo: victim@ours.example\r\nSubject: verify\r\n"
         b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nClick here\r\n")
PSL = PublicSuffixList.parse("example\n")
ATTACKER = "slow.attacker.example"


@lru_cache(maxsize=None)
def key() -> tuple[bytes, bytes]:
    return rsa_key(1024)


def bank_first(domain: str) -> int:
    """The bank's signatures (aligned with From:) first, the others after them."""
    return 0 if PSL.org_domain(domain) == PSL.org_domain("bank.example") else 1


def test_signatures_are_verified_by_rank(resolver: Callable[..., Resolver]) -> None:
    """Ruling R28b: the ranks the caller gives (local domains, then From:-aligned, then the
    rest) decide the order, each rank in header order, before max_signatures applies."""
    lookups = resolver()
    priv, _ = key()
    msg = SPOOF
    for domain in ("ours.example", "bank.example", ATTACKER, "mail.ours.example"):
        msg = sign(msg, domain, "sel", priv)  # the last signed is the topmost

    def rank(domain: str) -> int:
        return {"ours.example": 0, "mail.ours.example": 0, "bank.example": 1}.get(domain, 2)
    found = verify_dkim(msg, max_signatures=3, timeout_s=0.3, priority=rank,
                        dnsfunc=lookups)
    assert [s.domain for s in found] == ["mail.ours.example", "ours.example", "bank.example"]


class Resolver:
    """Key lookups: names under the attacker's domain hang (like dnspython, until the
    lifetime it is given expires, or ``ignore_s`` when set), the bank's names do not exist
    (or answer SERVFAIL), the rest answer with the test key."""

    def __init__(self, *, ignore_s: float | None = None, bank_servfail: bool = False) -> None:
        self.ignore_s = ignore_s
        self.bank_servfail = bank_servfail
        self.names: list[bytes] = []
        self.timeouts: list[float] = []
        self.lock = threading.Lock()

    def __call__(self, name: bytes, timeout: float = 5) -> bytes | None:
        with self.lock:
            self.names.append(name)
            self.timeouts.append(timeout)
        if ATTACKER.encode() in name:
            time.sleep(self.ignore_s if self.ignore_s is not None else timeout)
            raise dns.exception.Timeout()
        if b"bank.example" in name:
            if self.bank_servfail:
                raise dns.resolver.NoNameservers()
            return None
        return key()[1]


def spoof(*, aligned_first_in_header: bool = False, with_aligned: bool = True,
          slow: int = 2) -> bytes:
    """The spoof: ``slow`` signatures by the attacker's slow domain and, unless
    ``with_aligned`` is False, one forged signature by the bank (its key does not exist).
    ``sign`` prepends, so what is signed last comes first in the header."""
    priv, _ = key()
    msg = SPOOF
    if with_aligned and not aligned_first_in_header:
        msg = sign(msg, "bank.example", "forged", priv)  # below the slow ones
    for n in range(slow):
        msg = sign(msg, ATTACKER, f"s{n}", priv)
    if with_aligned and aligned_first_in_header:
        msg = sign(msg, "bank.example", "forged", priv)
    return msg


@pytest.fixture
def resolver() -> Callable[..., Resolver]:
    def make(**kwargs: object) -> Resolver:
        return Resolver(**kwargs)  # type: ignore[arg-type]
    return make


@pytest.fixture
def pool() -> Iterator[DkimPool]:
    p = thread_pool(2, 2)
    yield p
    p.close()


def proxy_keys(message: bytes, *, bank_servfail: bool = False
               ) -> tuple[dict[str, bytes | None], list[str]]:
    """The key records the proxy's lookups find for ``message`` (ruling R33), as ``Resolver``
    answers them: the attacker's never answer, the bank's do not exist (or SERVFAIL), the
    rest have the test key. The names that did not answer are left out."""
    from asspng.auth.dkim import header_signatures
    from asspng.smtp.headers import split_header
    records: dict[str, bytes | None] = {}
    unanswered: list[str] = []
    for sig in header_signatures(split_header(message)[0]):
        assert sig.key is not None
        if ATTACKER in sig.key or (bank_servfail and "bank.example" in sig.key):
            unanswered.append(sig.key)
        else:
            records[sig.key] = None if "bank.example" in sig.key else key()[1]
    return records, unanswered


async def pooled(pool: DkimPool, message: bytes, timeout_s: float,
                 priority: Callable[[str], int] | None = None, *,
                 bank_servfail: bool = False, net: str = "") -> list[DkimSignature] | None:
    records, unanswered = proxy_keys(message, bank_servfail=bank_servfail)
    return await verify_message(pool, message, records, timeout_s=timeout_s,
                                priority=priority, unanswered=unanswered, net=net)


def slow_work(monkeypatch: pytest.MonkeyPatch, seconds: float, marker: bytes,
              release: threading.Event | None = None) -> None:
    """In thread workers, verifying a signature whose field contains ``marker`` takes
    ``seconds`` first (or until ``release``), as a large body hash would."""
    real = asspng.auth.dkim._verify_one

    def slow(d: Any, idx: int, dnsfunc: Any, deadline: float) -> str:
        sigs = [value for name, value in d.headers if name.lower() == b"dkim-signature"]
        if marker in sigs[idx]:
            if release is not None:
                release.wait(seconds)
            else:
                time.sleep(seconds)
        return real(d, idx, dnsfunc, deadline)  # type: ignore[no-any-return]
    monkeypatch.setattr(asspng.auth.dkim, "_verify_one", slow)


class Bank:
    """The bank's DMARC record (p=reject); the attacker uses its own envelope domain."""

    async def query(self, name: str, rdtype: str) -> Answer:
        if (name, rdtype) == ("_dmarc.bank.example", "TXT"):
            return Answer("ok", ("v=DMARC1; p=reject",))
        return Answer("nxdomain")


async def dmarc(dkim: list[DkimSignature] | None) -> DmarcResult:
    spf = SpfResult("pass", "attacker.example", "mailfrom")
    return await evaluate_dmarc(Bank(), PSL, "bank.example", spf, dkim)


def test_one_deadline_for_all_signatures(resolver: Callable[..., Resolver]) -> None:
    lookups = resolver()
    started = time.monotonic()
    found = verify_dkim(spoof(with_aligned=False), max_signatures=5, timeout_s=0.5,
                        dnsfunc=lookups)
    took = time.monotonic() - started
    assert took < 0.9  # one budget of 0.5 s, not 0.5 s per signature (1.0 s before)
    assert [s.result for s in found] == ["temperror", "temperror"]  # one result each
    assert len(lookups.names) == 1  # the second signature was not reached in time
    assert lookups.timeouts[0] <= 0.5


def test_aligned_signatures_are_verified_first(resolver: Callable[..., Resolver]) -> None:
    lookups = resolver()
    found = verify_dkim(spoof(slow=3), max_signatures=5, timeout_s=0.5,
                        priority=bank_first, dnsfunc=lookups)
    assert found[0] == DkimSignature("bank.example", "forged", "permerror")  # verified
    assert [s.result for s in found[1:]] == ["temperror"] * 3
    assert lookups.names[0] == b"forged._domainkey.bank.example."


def test_max_signatures_counts_after_the_aligned_ones(
        resolver: Callable[..., Resolver]) -> None:
    found = verify_dkim(spoof(slow=5), max_signatures=2, timeout_s=0.5, priority=bank_first,
                        dnsfunc=resolver())
    assert [s.domain for s in found] == ["bank.example", ATTACKER]
    assert found[0].result == "permerror"


def test_without_an_author_the_header_order_stays(resolver: Callable[..., Resolver]) -> None:
    found = verify_dkim(spoof(slow=1), max_signatures=5, timeout_s=0.3, dnsfunc=resolver())
    assert [s.domain for s in found] == [ATTACKER, "bank.example"]
    assert [s.result for s in found] == ["temperror", "temperror"]  # cut: not aligned-first


@pytest.mark.parametrize("with_aligned", [False, True])
async def test_slow_unaligned_signatures_cannot_turn_dmarc_off(
        pool: DkimPool, with_aligned: bool) -> None:
    """The re-review's probe: two hanging signatures by the attacker's domain made the job
    overrun, DKIM became None and DMARC temperror for a spoofed p=reject domain. Since
    ruling R33 their lookups are the proxy's and the job gets no answer for them."""
    started = time.monotonic()
    found = await pooled(pool, spoof(with_aligned=with_aligned), 1.0, priority=bank_first)
    assert time.monotonic() - started < 0.5  # no lookup in the job
    assert found is not None and len(found) == (3 if with_aligned else 2)
    assert await dmarc(found) == DmarcResult("fail", "bank.example", "reject")


async def test_an_aligned_servfail_is_still_temperror(pool: DkimPool) -> None:
    found = await pooled(pool, spoof(), 1.0, priority=bank_first, bank_servfail=True)
    assert found is not None and found[0] == DkimSignature("bank.example", "forged",
                                                           "temperror")
    assert await dmarc(found) == DmarcResult("temperror", "bank.example", "reject")


async def test_a_job_that_overruns_keeps_the_results_found(
        pool: DkimPool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Work that keeps the job busy (a huge body) makes the job overrun its deadline: the
    wait ends, and the aligned result found first counts."""
    slow_work(monkeypatch, 1.0, ATTACKER.encode())
    started = time.monotonic()
    found = await pooled(pool, spoof(), 0.4, priority=bank_first)
    assert time.monotonic() - started < 0.9  # the wait ended, not the 1 s lookup
    assert found is not None
    assert [s.result for s in found] == ["permerror", "temperror", "temperror"]
    assert await dmarc(found) == DmarcResult("fail", "bank.example", "reject")


async def test_a_job_that_never_got_a_worker_is_not_evaluated(
        monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    slow_work(monkeypatch, 5.0, b"blocker", release)
    busy = thread_pool(1, 1)
    blocker = asyncio.ensure_future(pooled(busy, sign(SPOOF, "ours.example", "blocker",
                                                      key()[0]), 10.0, net="other"))
    await asyncio.sleep(0.05)  # the blocker holds the only worker; the job waits in the queue
    try:
        assert await pooled(busy, spoof(), 0.2) is None
    finally:
        release.set()
        await blocker
        busy.close()
