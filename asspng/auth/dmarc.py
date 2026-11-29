# SPDX-License-Identifier: GPL-3.0-or-later
"""DMARC evaluation (RFC 7489) over the asynchronous resolver."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, DmarcResult, SpfResult
from asspng.net.lookup import Dns

_POLICIES = ("none", "quarantine", "reject")
_LOWERED = {"reject": "quarantine", "quarantine": "none", "none": "none"}


@dataclass(frozen=True)
class DmarcRecord:
    p: str
    sp: str | None
    adkim: str
    aspf: str
    pct: int
    testing: bool


def parse_record(text: str) -> DmarcRecord | None:
    """Parse a DMARC TXT record; ``None`` when it is not a valid one (no record)."""
    tags = [tag.strip() for tag in text.split(";")]
    if not tags or tags[0] != "v=DMARC1":
        return None
    values: dict[str, str] = {}
    for tag in tags[1:]:
        key, eq, value = tag.partition("=")
        key = key.strip().lower()
        if eq and key and key not in values:
            values[key] = value.strip()
    p = values.get("p", "").lower()
    if p not in _POLICIES:
        return None
    sp = values.get("sp", "").lower()
    adkim = "s" if values.get("adkim", "").lower() == "s" else "r"
    aspf = "s" if values.get("aspf", "").lower() == "s" else "r"
    return DmarcRecord(p, sp if sp in _POLICIES else None, adkim, aspf, _pct(values.get("pct")),
                       values.get("t", "").lower() == "y")


def _pct(value: str | None) -> int:
    if value is None or not value.isascii() or not value.isdigit():
        return 100
    number = int(value)
    return number if number <= 100 else 100


class _Error(Exception):
    """A DNS error while looking for the record."""


class _Late(_Error):
    """The query's lifetime expired LATE (ruling R36): the proxy's lateness."""


async def _find(dns: Dns, name: str) -> DmarcRecord | None:
    """The single valid record at ``name``; ``None`` for none or several of them."""
    answer = await dns.query(name, "TXT")
    if answer.status == "late":
        raise _Late
    if answer.status == "error":
        raise _Error
    records = [r for r in map(parse_record, answer.values) if r is not None]
    return records[0] if len(records) == 1 else None


def _aligned(psl: PublicSuffixList, mode: str, from_domain: str, domain: str) -> bool:
    if mode == "s":
        return from_domain == domain
    return psl.org_domain(from_domain) == psl.org_domain(domain)


def _unprovable(psl: PublicSuffixList, record: DmarcRecord, from_domain: str,
                spf: SpfResult | None, dkim: Sequence[DkimSignature] | None) -> bool:
    """Whether the evidence for a failure is missing or temporary: DKIM or SPF was not
    evaluated (``None``: off, exempt, pool busy, timeout, no originating address), an aligned
    signature has a temporary error, or SPF has a temporary error for an aligned domain. Our
    own trouble must never turn into a DMARC failure."""
    if dkim is None or spf is None:
        return True
    if any(sig.result == "temperror" and _aligned(psl, record.adkim, from_domain, sig.domain)
           for sig in dkim):
        return True
    return spf.result == "temperror" and _aligned(psl, record.aspf, from_domain, spf.domain)


async def evaluate_dmarc(dns: Dns, psl: PublicSuffixList, from_domain: str,
                         spf: SpfResult | None,
                         dkim: Sequence[DkimSignature] | None) -> DmarcResult:
    """DMARC result for the (normalised) author domain from the SPF and DKIM results.
    ``None`` means that check was not evaluated; without an aligned pass the result is then
    ``temperror`` (neutral), never ``fail``, as it is when an aligned result is temporary.
    A ``_dmarc`` query whose lifetime expired LATE gives the result ``late`` (ruling R36:
    not evaluated, whatever the policy)."""
    try:
        record = await _find(dns, f"_dmarc.{from_domain}")
        policy = record.p if record is not None else ""
        if record is None:
            org = psl.org_domain(from_domain)
            if org and org != from_domain:
                record = await _find(dns, f"_dmarc.{org}")
                if record is not None:
                    policy = record.sp or record.p
    except _Late:
        return DmarcResult("late", from_domain, "")
    except _Error:
        return DmarcResult("temperror", from_domain, "")
    if record is None:
        return DmarcResult("none", from_domain, "")
    if record.pct < 100 or record.testing:
        policy = _LOWERED[policy]
    spf_ok = (spf is not None and spf.result == "pass"
              and _aligned(psl, record.aspf, from_domain, spf.domain))
    dkim_ok = dkim is not None and any(
        sig.result == "pass" and _aligned(psl, record.adkim, from_domain, sig.domain)
        for sig in dkim)
    if spf_ok or dkim_ok:
        return DmarcResult("pass", from_domain, policy)
    if _unprovable(psl, record, from_domain, spf, dkim):
        return DmarcResult("temperror", from_domain, policy)
    return DmarcResult("fail", from_domain, policy)
