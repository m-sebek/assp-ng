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


async def _find(dns: Dns, name: str) -> DmarcRecord | None:
    """The single valid record at ``name``; ``None`` for none or several of them."""
    answer = await dns.query(name, "TXT")
    if answer.status == "error":
        raise _Error
    records = [r for r in map(parse_record, answer.values) if r is not None]
    return records[0] if len(records) == 1 else None


def _aligned(psl: PublicSuffixList, mode: str, from_domain: str, domain: str) -> bool:
    if mode == "s":
        return from_domain == domain
    return psl.org_domain(from_domain) == psl.org_domain(domain)


async def evaluate_dmarc(dns: Dns, psl: PublicSuffixList, from_domain: str,
                         spf: SpfResult | None,
                         dkim: Sequence[DkimSignature]) -> DmarcResult:
    """DMARC result for the (normalised) author domain from the SPF and DKIM results."""
    try:
        record = await _find(dns, f"_dmarc.{from_domain}")
        policy = record.p if record is not None else ""
        if record is None:
            org = psl.org_domain(from_domain)
            if org and org != from_domain:
                record = await _find(dns, f"_dmarc.{org}")
                if record is not None:
                    policy = record.sp or record.p
    except _Error:
        return DmarcResult("temperror", from_domain, "")
    if record is None:
        return DmarcResult("none", from_domain, "")
    if record.pct < 100 or record.testing:
        policy = _LOWERED[policy]
    spf_ok = (spf is not None and spf.result == "pass"
              and _aligned(psl, record.aspf, from_domain, spf.domain))
    dkim_ok = any(sig.result == "pass" and _aligned(psl, record.adkim, from_domain, sig.domain)
                  for sig in dkim)
    return DmarcResult("pass" if spf_ok or dkim_ok else "fail", from_domain, policy)
