# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R35 (re-review C1(a)): everything the checks do on the event loop with a message's
authors stays linear and small. The reader, the DKIM ranking (``_signature_priority`` over
every signature field) and the local-domain passes of the DKIM prefetch and ``local_spoof``
together stay under 50 ms for the worst crafted 255 KiB header the review measured: 64
signatures and about 10 000 authors under a signer whose organisational domain has public
suffixes below it (``s3.amazonaws.com``, ``blob.core.windows.net``), and ``d=com`` against
a local domain served with its subdomains. The ranking took 2.5-6.3 s there, a loop stall
that turned R34's "unevaluated" into a delivered spoof."""
from __future__ import annotations

import sys
import time
from types import SimpleNamespace
from typing import Any, cast

import pytest

from asspng.auth.dkim import header_signatures, signature_order
from asspng.auth.psl import PublicSuffixList
from asspng.checks.authchecks import _signature_priority
from asspng.checks.message import author_addresses, author_domains
from asspng.checks.sender import signer_covers
from asspng.domains.index import DomainEntry, DomainIndex

LIMIT = 255 * 1024
PSL = PublicSuffixList.load()


def crafted(signer: str, author_suffix: str, signatures: int = 64) -> bytes:
    field = (f"DKIM-Signature: v=1; a=rsa-sha256; d={signer}; s=s; h=from; bh=A; b=A\r\n"
             ).encode()
    head = field * signatures
    parts, size, n = [], len(head) + 8, 0
    while True:
        item = f"a@x{n}.{author_suffix},"
        if size + len(item) + 4 > LIMIT:
            break
        parts.append(item)
        size += len(item)
        n += 1
    return head + b"From: " + "".join(parts).rstrip(",").encode() + b"\r\n"


CASES = {
    "plain organisation": ("attacker.example", "attacker.example", False),
    "s3.amazonaws.com": ("amazonaws.com", "s3.amazonaws.com", False),
    "blob.core.windows.net": ("windows.net", "blob.core.windows.net", False),
    "d=com, local subdomains": ("com", "example.com", True),
}


def tracing() -> bool:
    """Coverage (the gate) slows Python code down several times."""
    monitoring = getattr(sys, "monitoring", None)
    return sys.gettrace() is not None or (
        monitoring is not None and monitoring.get_tool(monitoring.COVERAGE_ID) is not None)


def on_the_loop(header: bytes, index: DomainIndex) -> list[int]:
    """What the HEADER prefetch and local_spoof do with the authors on the event loop."""
    services = cast(Any, SimpleNamespace(psl=PSL, domains=lambda: index))
    domains = author_domains(author_addresses(header))
    found = header_signatures(header)
    # one is_local pass per transaction, shared by the ranking and local_spoof
    local = [domain for domain in domains if index.is_local(domain)]
    priority = _signature_priority(services, domains, local)
    return signature_order([(s.domain, s.selector) for s in found], priority, 5)


@pytest.mark.parametrize("case", list(CASES))
def test_all_on_loop_author_work_stays_under_50_ms(case: str) -> None:
    signer, suffix, subdomains = CASES[case]
    header = crafted(signer, suffix)
    assert len(header) <= LIMIT
    index = DomainIndex([DomainEntry("example.com", subdomains)])
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        on_the_loop(header, index)
        best = min(best, time.perf_counter() - started)
    bound = 0.15 if tracing() else 0.05
    assert best < bound, (case, best)


def test_the_ranking_is_unchanged() -> None:
    """The same ranks as the R28b definition (local coverage through ``signer_covers``,
    alignment by organisational domain) on mixed signers, authors and local domains."""
    index = DomainIndex([DomainEntry("example.com", True), DomainEntry("mail.ours.org", False),
                         DomainEntry("bank.co.uk", False)])
    services = cast(Any, SimpleNamespace(psl=PSL, domains=lambda: index))
    authors = ["attacker.org", "x.s3.amazonaws.com", "sub.example.com", "bank.co.uk",
               "deep.a.b.example.com"]
    local = [d for d in [*authors, "mail.ours.org"] if index.is_local(d)]
    rank = _signature_priority(services, authors, local)
    orgs = {PSL.org_domain(a) for a in authors}
    for signer in ("example.com", "sub.example.com", "b.example.com", "a.b.example.com",
                   "com", "ours.org", "mail.ours.org", "attacker.org", "x.attacker.org",
                   "amazonaws.com", "s3.amazonaws.com", "x.s3.amazonaws.com", "co.uk",
                   "bank.co.uk", "other.net", "", "Example.COM"):
        if signer and (index.is_local(signer)
                       or any(signer_covers(PSL, signer, d) for d in local)):
            expected = 0
        elif signer and PSL.org_domain(signer) and PSL.org_domain(signer) in orgs:
            expected = 1
        else:
            expected = 2
        assert rank(signer) == expected, signer
