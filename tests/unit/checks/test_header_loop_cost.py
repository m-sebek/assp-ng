# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R35 (re-review C1(a)): everything the checks do on the event loop with a message's
authors stays linear and small. The reader, the DKIM ranking (``_signature_priority`` over
every signature field) and the local-domain passes of the DKIM prefetch and ``local_spoof``
together stay under 50 ms for the worst crafted 255 KiB header the review measured: 64
signatures and about 10 000 authors under a signer whose organisational domain has public
suffixes below it (``s3.amazonaws.com``, ``blob.core.windows.net``), and ``d=com`` against
a local domain served with its subdomains. The ranking took 2.5-6.3 s there, a loop stall
that turned R34's "unevaluated" into a delivered spoof.

Ruling R36 (review C1(a)): raw UTF-8 authors (RFC 6532) cost 269-604 ms through the IDNA
codec, the stall of the review's resolver route. The raw domains are deduplicated before
any IDNA work, more than ten distinct ones normalise no non-ASCII one, and a local IDN
domain is found by its U-label form: the UTF-8 and mixed shapes stay under 50 ms too."""
from __future__ import annotations

import time
from types import SimpleNamespace
from typing import Any, cast

import pytest

from asspng.auth.dkim import header_signatures, signature_order
from asspng.auth.psl import PublicSuffixList
from asspng.checks.authchecks import _signature_priority
from asspng.checks.blacklist import _author_keys
from asspng.checks.message import author_addresses, read_author_domains
from asspng.checks.sender import local_domains_of, malformed_local_author, signer_covers
from asspng.domains.index import DomainEntry, DomainIndex
from tests.support.timing import scaled

LIMIT = 255 * 1024
PSL = PublicSuffixList.load()


def crafted(signer: str, author: str, signatures: int = 64) -> bytes:
    """64 signature fields of ``signer`` and a From: of as many distinct authors as fit in
    255 KiB: ``author`` with ``{n}`` replaced by the author's number, or for a plain suffix
    ``a@x{n}.<suffix>``."""
    field = (f"DKIM-Signature: v=1; a=rsa-sha256; d={signer}; s=s; h=from; bh=A; b=A\r\n"
             ).encode()
    head = field * signatures
    shape = author if "{n}" in author else f"a@x{{n}}.{author}"
    parts, size, n = [], len(head) + 8, 0
    while True:
        item = (shape.replace("{n}", str(n)) + ",").encode()
        if size + len(item) + 4 > LIMIT:
            break
        parts.append(item)
        size += len(item)
        n += 1
    return head + b"From: " + b"".join(parts).rstrip(b",") + b"\r\n"


LOCAL = ("example.com", "xn--bnk-qla.sk")  # the second one: b\u00e4nk.sk
CASES = {
    "plain organisation": ("attacker.example", "attacker.example", False),
    "s3.amazonaws.com": ("amazonaws.com", "s3.amazonaws.com", False),
    "blob.core.windows.net": ("windows.net", "blob.core.windows.net", False),
    "d=com, local subdomains": ("com", "example.com", True),
    # ruling R36: raw UTF-8 authors, the review's shapes (``loop_cost.txt``)
    "utf-8, one non-ASCII label": ("attacker.example", "a@\u00e4{n}.example", False),
    "utf-8, distinct labels": ("attacker.example",
                               "a@\u00e4{n}.\u00f6.\u00fc.\u00e9", False),
    "utf-8, many 1-char labels": ("attacker.example", "a@\u00e4{n}" + ".\u00e4" * 40, False),
    "utf-8, CJK labels": ("attacker.example", "a@\u4e00{n}.\u4e01.\u4e02", False),
    "utf-8 under a local IDN with subdomains": (
        "sk", "a@\u00e4{n}.b\u00e4nk.sk", True),
    "mixed ASCII and UTF-8": ("example.com", "a@x{n}.example.com, b@\u00e4{n}.example.com",
                              True),
    # ruling R37b: 64 distinct malformed domains of ~4 KiB of format and blank characters
    # each, skeleton-checked against a local domain served with its subdomains
    "64 malformed 4 KiB domains": ("example.com", "a@" + "\u200d\u00a0" * 1000
                                   + "{n}.example\u200f.org", True),
}


def on_the_loop(header: bytes, index: DomainIndex) -> list[int]:
    """What the HEADER prefetch and local_spoof do with the authors on the event loop."""
    services = cast(Any, SimpleNamespace(psl=PSL, domains=lambda: index))
    authors = read_author_domains(author_addresses(header))
    found = header_signatures(header)
    # one local pass per transaction, shared by the ranking and local_spoof, and the
    # skeleton pass of local_spoof over a malformed set (ruling R37b, at most 64 domains)
    local = local_domains_of(index, authors.domains)
    if authors.malformed:
        malformed_local_author(index, authors)
    priority = _signature_priority(services, authors.domains, local)
    return signature_order([(s.domain, s.selector) for s in found], priority, 5)


@pytest.mark.parametrize("case", list(CASES))
def test_all_on_loop_author_work_stays_under_50_ms(case: str) -> None:
    signer, suffix, subdomains = CASES[case]
    header = crafted(signer, suffix)
    assert len(header) <= LIMIT
    index = DomainIndex([DomainEntry(name, subdomains) for name in LOCAL])
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        on_the_loop(header, index)
        best = min(best, time.perf_counter() - started)
    bound = scaled(0.05)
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


def test_one_huge_malformed_domain_stays_under_50_ms() -> None:
    """One 250 KiB author domain of format, blank and dot look-alike characters."""
    header = ("From: a@" + "\u200d\u00a0\u2024" * 28_000 + "example.com\r\n").encode()
    index = DomainIndex([DomainEntry(name, True) for name in LOCAL])
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        on_the_loop(header, index)
        best = min(best, time.perf_counter() - started)
    assert best < scaled(0.05), best


@pytest.mark.parametrize("domain", [
    ".".join(["\u00e4"] * 60_000),  # every label costs an IDNA conversion
    "\u00ad" * 60_000 + "example.com",
], ids=["labels", "padding"])
def test_one_huge_domain_costs_no_idna_work(domain: str) -> None:
    """Final review I3: 60 000 labels took 257 ms in the reader and 244 ms in ``blacklist``."""
    index = DomainIndex([DomainEntry(name, True) for name in LOCAL])
    header = f"From: a@{domain}\r\n".encode()
    addresses = author_addresses(header)
    assert len(addresses) == 1
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        on_the_loop(header, index)
        assert _author_keys(addresses) == ()
        best = min(best, time.perf_counter() - started)
    assert best < scaled(0.05), best


def test_ten_long_domains_stay_under_50_ms() -> None:
    """The longest names that are still normalised, as many as a message may have."""
    size = 2 * 253
    header = ("From: " + ", ".join(
        f"a@{chr(0xe0 + n)}" + (".\u00e4" * size)[:size - 1] for n in range(10))
        + "\r\n").encode()
    index = DomainIndex([DomainEntry(name, True) for name in LOCAL])
    addresses = author_addresses(header)
    assert len(addresses) == 10
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        on_the_loop(header, index)
        _author_keys(addresses)
        best = min(best, time.perf_counter() - started)
    assert best < scaled(0.05), best
