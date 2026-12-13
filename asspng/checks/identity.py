# SPDX-License-Identifier: GPL-3.0-or-later
"""Who a message comes from, and what proves it (lists and trust, spec 4.1 and 4.2).

An identity is an address the message claims: the envelope sender, the author and the
mailing list. The evidence says how far each claim is proved; only both together give trust.
Everything here reads sender-chosen text on the event loop, so it is linear and bounded.
Addresses are never logged.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, replace
from enum import Enum
from urllib.parse import unquote

from asspng.auth.dmarc import evaluate_dmarc
from asspng.auth.results import SpfResult
from asspng.checks.authchecks import LookupsDns
from asspng.checks.base import CheckContext, TransactionInfo
from asspng.checks.message import (
    authors,
    header_block,
    transaction_author_domains,
    usable_domain,
)
from asspng.lists.model import MAX_PATTERN
from asspng.smtp.address import Address
from asspng.smtp.headers import field_values

# --- identities (spec 4.1) -------------------------------------------------------------------

# prvs=<tag>=<local>
_BATV = re.compile(r"prvs=[^=]+=(.+)", re.IGNORECASE | re.ASCII | re.DOTALL)
# SRS0=<hash>=<time>=<domain>=<local>, where the first "=" may be "+" or "-"; SRS1 puts
# <hash>=<host>= and a second such separator in front of the first forwarder's <hash>
_SRS = re.compile(r"srs(?:0|1[=+-][^=]+=[^=]+=)[=+-][^=]+=[^=]+=([^=]+)=(.+)",
                  re.IGNORECASE | re.ASCII | re.DOTALL)
_MAILTO = re.compile(r"<[ \t]*mailto:([^<>]*)>", re.IGNORECASE)
# The plain forms of a From: value with one address: "name <address>", where the name may
# hold quoted strings and comments, and "address (comment)". Possessive: linear.
_ADDRESS = r"""[ \t]*([^\s<>()\[\]",;:@\\]++@[^\s<>()\[\]",;:@\\]++)[ \t]*"""
_COMMENT = r"\([^()\\]*+\)"
_AUTHOR = re.compile(rf"""(?:"(?:[^"\\]|\\.)*+"|{_COMMENT}|[^"()<>@\\])*+<{_ADDRESS}>"""
                     rf"|{_ADDRESS}(?:{_COMMENT})?")


@dataclass(frozen=True)
class Identities:
    """The addresses a message claims to come from, in the form of ``Address.key``; "" for
    one it does not name, or not usably."""

    envelope: str = ""  # decoded (BATV, SRS); "" for the null sender
    raw_envelope: str = ""  # as sent
    author: str = ""  # "" unless From: plainly names exactly one address
    list: str = ""  # "" unless the envelope belongs to the list (``owns_list``)


def _without_batv(local: str) -> str:
    tagged = _BATV.fullmatch(local)
    return tagged[1] if tagged is not None else local


def decode_sender(address: str) -> str:
    """The address that a BATV (``prvs=``) or SRS envelope address stands for; any other
    address, and one that names no usable domain, unchanged."""
    original, _, domain = address.rpartition("@")
    local = _without_batv(original)
    forwarded = _SRS.fullmatch(local)
    if forwarded is not None:
        domain, local = forwarded[1], _without_batv(forwarded[2])
    if local == original or not usable_domain(domain):
        return address
    return f"{local}@{domain}"


def _normalised(address: str) -> str:
    """``address`` in the form of ``Address.key``, or "" when it has no local part or no
    usable domain, or is longer than any list entry (so a crafted one costs nothing)."""
    local, _, domain = address.rpartition("@")
    if not local or len(address) > MAX_PATTERN:
        return ""
    domain = usable_domain(domain)
    return Address(local, domain).key if domain else ""


def envelope_identity(sender: Address | None) -> tuple[str, str]:
    """The envelope address as sent and decoded (``Identities``). Needs no header: the
    checks at RCPT use this and never ``identities``."""
    if sender is None:
        return "", ""
    raw = sender.key
    return raw, _normalised(decode_sender(raw))


def owns_list(envelope: str, list_address: str) -> bool:
    """Whether the envelope address visibly belongs to the mailing list: the same domain,
    and one of the usual bounce forms of the list's name. Nobody checks ``List-Post:``, so
    anything looser would let a customer of the domain claim any address in it."""
    local, _, domain = envelope.rpartition("@")
    name, _, list_domain = list_address.rpartition("@")
    if not name or not domain or domain != list_domain:
        return False
    return any(local == form or local.startswith((f"{form}+", f"{form}="))
               for form in (f"{name}-bounces", f"{name}-bounce", f"{name}-owner",
                            f"owner-{name}"))


def identities(txn: TransactionInfo) -> Identities:
    """The identities of a message whose header is known. Never before DATA:
    ``message.authors`` keeps its first answer, and without a header that is "no author",
    which fails DMARC."""
    assert txn.header or txn.message is not None
    raw, envelope = envelope_identity(txn.mail_from)
    header = header_block(txn)
    posted = _list_address(header)
    return Identities(envelope, raw, _author(txn, header),
                      posted if owns_list(envelope, posted) else "")


def _author(txn: TransactionInfo, header: bytes) -> str:
    """The author's address when ``From:`` is plain enough that everybody reads the same one:
    the author's provider, which checks or signs the field, dkimpy and we. A user of the
    provider could otherwise write as a colleague of his.

    dkimpy skips every line that starts with "From " (an mbox separator): one put into a
    signed ``From:`` hides the rest of the field from us, and a ``From :`` is in no signature.
    Both pass, so a header with such a line names no author."""
    named = authors(txn)
    fields = field_values(header, "From")
    if len(named) != 1 or len(fields) != 1 or b"\nFrom " in b"\n" + header:
        return ""
    plain = _AUTHOR.fullmatch(fields[0])
    if plain is None:
        return ""
    author = _normalised(plain[1] or plain[2])
    return author if author == _normalised(named[0]) else ""


def _list_address(header: bytes) -> str:
    """The address of the only ``<mailto:…>`` of the only ``List-Post:`` field, or ""."""
    fields = field_values(header, "List-Post")
    if len(fields) != 1:
        return ""
    found = _MAILTO.findall(fields[0])
    if len(found) != 1:
        return ""
    return _normalised(unquote(found[0].partition("?")[0]).strip())


# --- evidence (spec 4.2) ---------------------------------------------------------------------


class Status(Enum):
    PASS = "pass"  # SPF, DKIM or DMARC proves the identity
    NONE = "none"  # its domain publishes nothing to check against
    FAIL = "fail"  # everything else, also a check that is off and a late answer


@dataclass(frozen=True)
class Evidence:
    """How far the identities are proved. ``dmarc_failed``: an author is malformed or did not
    get a DMARC ``pass`` or ``none``; the envelope and the author then deserve no trust,
    whatever their status. It can be True where the DMARC check passed: for trust, signatures
    with ``l=`` and the SPF pass of a forwarder or a HELO name do not count."""

    envelope: Status
    author: Status
    list: bool
    dmarc_failed: bool


_NOTHING_PROVED = Evidence(Status.FAIL, Status.FAIL, list=False, dmarc_failed=True)
_SPF_RECORD = re.compile(r"v=spf1(?: |\Z)", re.IGNORECASE | re.ASCII)
_NO_RECORD = frozenset({"nodata", "nxdomain"})


def _domain(identity: str) -> str:
    return identity.rpartition("@")[2]


def start_lookups(ctx: CheckContext, ids: Identities) -> None:
    """Start every DNS query that ``gather`` may need, at once, so that it waits for the
    slowest and not for their sum. The DMARC check shares them."""
    txn, services, lookups = ctx.txn, ctx.services, ctx.lookups
    if txn is None or services is None or lookups is None:
        return
    dns = LookupsDns(lookups, services.dns, txn.number)
    own = [domain for domain in (_domain(ids.envelope), _domain(ids.author)) if domain]
    for domain in own:
        dns.start(domain, "TXT")
    found = transaction_author_domains(txn)  # at most ten, or malformed
    for domain in own if found.malformed else [*found.domains, *own]:
        dns.start(f"_dmarc.{domain}", "TXT")
        dns.start(f"_dmarc.{services.psl.org_domain(domain)}", "TXT")


async def gather(ctx: CheckContext, ids: Identities, deadline: float) -> Evidence:
    """The evidence for ``ids``, after the SPF, DKIM and DMARC checks. It waits for DNS until
    ``deadline`` (the event loop's time); an answer missing then, or a failed lookup, proves
    nothing, and an answer already in counts even when ``deadline`` has passed. Never raises
    (but can be cancelled) and changes nothing on the transaction."""
    if ctx.txn is None or ctx.services is None or ctx.lookups is None:
        return _NOTHING_PROVED
    proofs = _Proofs(ctx, _domain(ids.envelope), deadline)
    found = transaction_author_domains(ctx.txn)
    failed = bool(found.malformed)
    if not failed:
        results = [await proofs.dmarc(domain) for domain in found.domains]
        failed = any(result not in ("pass", "none") for result in results)
    envelope = await proofs.envelope()
    author = Status.FAIL if found.malformed else await proofs.author(_domain(ids.author))
    return Evidence(envelope, author, bool(ids.list) and envelope is Status.PASS, failed)


def _own_spf(spf: SpfResult | None, envelope: str) -> SpfResult | None:
    """The SPF result as trust reads it (ruling P24): a pass counts only for the domain of the
    decoded envelope address, else it is ``none``. A pass of a forwarder (SRS) or of a HELO
    name would vouch for a forged author at the domain of whoever passed the mail on."""
    if spf is None or spf.result != "pass" or (spf.identity == "mailfrom"
                                               and spf.domain == envelope):
        return spf
    return replace(spf, result="none")


class _Proofs:
    """What SPF, DKIM and DNS say about the domains a transaction names; ``envelope`` is the
    domain of its decoded envelope address. A signature with ``l=`` proves nothing: anyone can
    append text to a genuine message that has one."""

    def __init__(self, ctx: CheckContext, envelope: str, deadline: float) -> None:
        assert ctx.txn is not None and ctx.services is not None and ctx.lookups is not None
        self._psl = ctx.services.psl
        self._dns = LookupsDns(ctx.lookups, ctx.services.dns, ctx.txn.number)
        self._deadline = deadline
        self._envelope = envelope
        self._spf = _own_spf(ctx.txn.auth.spf, envelope)
        signatures = ctx.txn.auth.dkim
        self._strong = (None if signatures is None
                        else [sig for sig in signatures if not sig.partial])
        # organisational domains (DMARC's relaxed alignment); "" for a signature without a
        # readable d=, which is aligned with nothing: an identity without a domain is FAIL
        self._signed = {self._psl.org_domain(sig.domain) for sig in signatures or ()}
        self._passed = {self._psl.org_domain(sig.domain) for sig in self._strong or ()
                        if sig.result == "pass"}
        self._dmarc: dict[str, str] = {}

    async def envelope(self) -> Status:
        """Only SPF for its own domain proves the envelope (ruling P22). DKIM does not cover
        MAIL FROM: a user of a shared provider can replay an own signed message with a
        colleague's address there."""
        if not self._envelope:
            return Status.FAIL
        if self._spf is not None and self._spf.result == "pass":
            return Status.PASS
        return await self._unproved(self._envelope)

    async def author(self, domain: str) -> Status:
        if not domain:
            return Status.FAIL
        result = await self.dmarc(domain)
        if result == "pass" or (result == "none" and self._aligned(domain)):
            return Status.PASS
        return await self._unproved(domain)

    def _aligned(self, domain: str) -> bool:
        """Whether the envelope's SPF or a strong signature passed for the domain's
        organisation."""
        org, spf = self._psl.org_domain(domain), self._spf
        return org in self._passed or (
            spf is not None and spf.result == "pass"
            and self._psl.org_domain(spf.domain) == org)

    async def _unproved(self, domain: str) -> Status:
        """NONE when the domain publishes nothing that could have proved the identity, as far
        as that is known; else FAIL."""
        if self._strong is None or self._psl.org_domain(domain) in self._signed:
            return Status.FAIL
        if await self.dmarc(domain) != "none" or not await self._without_spf(domain):
            return Status.FAIL
        return Status.NONE

    async def dmarc(self, domain: str) -> str:
        """The domain's DMARC result; ``temperror`` when its record is not known in time."""
        if domain not in self._dmarc:
            try:
                async with asyncio.timeout_at(self._deadline):
                    found = await evaluate_dmarc(self._dns, self._psl, domain, self._spf,
                                                 self._strong)
                    self._dmarc[domain] = found.result
            except Exception:  # too late, failed or cancelled with the transaction
                self._dmarc[domain] = "temperror"
        return self._dmarc[domain]

    async def _without_spf(self, domain: str) -> bool:
        """Whether the domain is known to publish no SPF record."""
        try:
            async with asyncio.timeout_at(self._deadline):
                answer = await self._dns.query(domain, "TXT")
        except Exception:  # as above
            return False
        if answer.status == "ok":
            return not any(_SPF_RECORD.match(value) for value in answer.values)
        return answer.status in _NO_RECORD
