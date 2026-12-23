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
import unicodedata
from dataclasses import dataclass
from enum import Enum
from urllib.parse import unquote

import idna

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
from asspng.lists.index import ListIndex
from asspng.lists.model import MAX_PATTERN, ListEntry, ListName
from asspng.smtp.address import Address
from asspng.smtp.headers import field_values, fields_named

# --- identities (spec 4.1) -------------------------------------------------------------------

# prvs=<tag>=<local>
_BATV = re.compile(r"prvs=[^=]+=(.+)", re.IGNORECASE | re.ASCII | re.DOTALL)
# SRS0=<hash>=<time>=<domain>=<local>, where the first "=" may be "+" or "-"; SRS1 puts
# <hash>=<host>= and a second such separator in front of the first forwarder's <hash>
_SRS = re.compile(r"srs(?:0|1[=+-][^=]+=[^=]+=)[=+-][^=]+=[^=]+=([^=]+)=(.+)",
                  re.IGNORECASE | re.ASCII | re.DOTALL)
# The start of an SRS address, decodable or not, once its backslashes are removed. A quote may
# stand before it, and a BATV tag, which is empty when it held nothing but backslashes.
_FORWARDED = re.compile(r'"?(?:prvs=[^=]*=)?srs[01][=+-]', re.IGNORECASE | re.ASCII)
_MAILTO = re.compile(r"<[ \t]*mailto:([^<>]*)>", re.IGNORECASE)
# The plain forms of a From: value with one address: "name <address>", where the name may
# hold quoted strings and comments, "address (comment)", and "address <address>", where both
# must be the same. Possessive: linear.
_ADDRESS = r"""[ \t]*([^\s<>()\[\]",;:@\\]++@[^\s<>()\[\]",;:@\\]++)[ \t]*"""
_COMMENT = r"\([^()\\]*+\)"
_AUTHOR = re.compile(rf"""(?:"(?:[^"\\]|\\.)*+"|{_COMMENT}|[^"()<>@\\])*+<{_ADDRESS}>"""
                     rf"|{_ADDRESS}(?:{_COMMENT})?|{_ADDRESS}<{_ADDRESS}>")
# The fields that a message has once (ruling P27); From: has a rule of its own
_SINGLE_FIELDS = ("Subject", "Reply-To", "To", "Cc", "Date", "Sender", "Content-Type",
                  "Content-Transfer-Encoding")
# The only non-ASCII letters whose lower case is or begins with an ASCII one
_ASCII_LOOKALIKE = re.compile("[\u0130\u212a]")


@dataclass(frozen=True)
class Identities:
    """The addresses a message claims to come from, in the form of ``Address.key``; "" for
    one it does not name, or not usably."""

    envelope: str = ""  # decoded (BATV, SRS); "" for the null sender
    raw_envelope: str = ""  # as sent
    author: str = ""  # "" unless From: plainly names exactly one address
    list: str = ""  # "" unless the envelope belongs to the list (``owns_list``)


def without_batv(local: str) -> str:
    """The local part inside a BATV one (``prvs=<tag>=<local>``); any other unchanged."""
    tagged = _BATV.fullmatch(local)
    return tagged[1] if tagged is not None else local


def decode_sender(address: str) -> str:
    """The address that a BATV (``prvs=``) or SRS envelope address stands for; any other
    address, and one that names no usable domain, unchanged."""
    original, _, domain = address.rpartition("@")
    local = without_batv(original)
    forwarded = _SRS.fullmatch(local)
    if forwarded is not None:
        domain, local = forwarded[1], without_batv(forwarded[2])
    if local == original or not usable_domain(domain):
        return address
    return f"{local}@{domain}"


def _normalised(address: str) -> str:
    """``address`` in the form of ``Address.key``, or "" when it has no local part or no
    usable domain, or is longer than any list entry (so a crafted one costs nothing).

    Also "" when only the normalisation makes it this address: the provider that checks its
    users' addresses may have read another one. That is a letter whose lower case is ASCII (the
    Kelvin sign), a final dot, and a domain in compatibility characters (fullwidth letters,
    the ideographic full stop)."""
    local, _, domain = address.rpartition("@")
    if (not local or len(address) > MAX_PATTERN or _ASCII_LOOKALIKE.search(address)
            or domain.endswith(".")):
        return ""
    name = usable_domain(domain)
    if not name or not (domain.isascii() or _plainly_written(domain, name)):
        return ""
    return Address(local, name).key


def _plainly_written(domain: str, name: str) -> bool:
    """Whether the non-ASCII ``domain`` shows what its normalised ``name`` says: the same
    labels, each as it is or decoded."""
    written = unicodedata.normalize("NFC", domain).lower().split(".")
    labels = name.split(".")
    return len(written) == len(labels) and all(
        shown == label or (label.startswith("xn--") and shown == idna.ulabel(label))
        for shown, label in zip(written, labels))


def envelope_identity(sender: Address | None) -> tuple[str, str]:
    """The envelope address as sent and decoded (``Identities``). Needs no header: the
    checks at RCPT use this and never ``identities``."""
    if sender is None:
        return "", ""
    plain = sender.plain
    return sender.key, _normalised(decode_sender(f"{plain.local}@{plain.domain}"))


def envelope_entry(index: ListIndex, envelope: str, raw_envelope: str, mailbox: str,
                   now: float) -> ListEntry | None:
    """The list entry in effect for the envelope sender and one recipient (``mailbox``), from
    its decoded and its sent form (``Identities``): the decoded address's entry, unless that is
    none or an automatic one and the address as sent has a blacklist entry (rulings P29, P33
    and P34). A listed forwarder is thus refused, but a BATV or SRS form never defeats a manual
    entry for the original sender (an exception for a mailbox included); an automatic entry
    ranks below every manual one (spec 3.3). The form as sent never gives trust. The blacklist
    check and the trust rule both read the envelope through this."""
    found = index.effective(envelope, mailbox, now) if envelope else None
    if (found is not None and not found.auto) or not raw_envelope or raw_envelope == envelope:
        return found
    sent = index.effective(raw_envelope, mailbox, now)
    return sent if sent is not None and sent.list is ListName.BLACKLIST else found


def is_forwarded(raw_envelope: str) -> bool:
    """Whether the address as sent is an SRS address, so that SPF speaks for a forwarder and
    not for the sender (ruling P26). The sender chooses what stands in it: it may be one that
    we cannot decode, or that decodes to somebody else. He can also put backslashes anywhere
    in it. Always True when ``decode_sender`` finds another domain in the address."""
    return _FORWARDED.match(raw_envelope.replace("\\", "")) is not None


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
    Both pass, so a header with such a line names no author. Neither does one with a doubled
    field: anyone can put a second one on top of a genuine message."""
    named = authors(txn)
    fields = field_values(header, "From")
    if len(fields) != 1 or b"\nFrom " in b"\n" + header or _doubled(header):
        return ""
    plain = _AUTHOR.fullmatch(fields[0])
    if plain is None:
        return ""
    bracketed, bare, shown, beside = plain.groups()
    author = _normalised(bracketed or bare or beside)
    if shown is not None and _normalised(_unquoted(shown)) != author:
        return ""
    # the other checks must read the same author; they read the shown address, too
    agreed = len(named) <= 2 and all(_normalised(name) in (author, f"'{author}")
                                     for name in named)
    return author if agreed else ""


def _unquoted(text: str) -> str:
    """``text`` without the apostrophes that some mail programs put around a name."""
    return text[1:-1] if len(text) > 2 and text[0] == text[-1] == "'" else text


def _doubled(header: bytes) -> bool:
    """Whether a field that a message has once occurs twice."""
    seen: set[str] = set()
    for name in fields_named(header, _SINGLE_FIELDS):
        if name in seen:
            return True
        seen.add(name)
    return False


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
    whatever their status. It can be True where the DMARC check passed: for trust, partial
    signatures and the SPF pass of a forwarder or a HELO name do not count."""

    envelope: Status
    author: Status
    list: bool
    dmarc_failed: bool


NOTHING_PROVED = Evidence(Status.FAIL, Status.FAIL, list=False, dmarc_failed=True)


def spf_proves(spf: SpfResult | None, envelope: str, raw_envelope: str) -> bool:
    """Whether the SPF result proves the envelope address (``Identities``), for trust and for
    greylisting: only a pass for the sender's own domain does (rulings P22, P24 and P26). A pass
    of a forwarder or of a HELO name would vouch for a forged sender."""
    return (spf is not None and spf.result == "pass" and spf.identity == "mailfrom"
            and bool(envelope) and spf.domain == _domain(envelope)
            and not is_forwarded(raw_envelope))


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
        return NOTHING_PROVED
    proofs = _Proofs(ctx, ids, deadline)
    found = transaction_author_domains(ctx.txn)
    failed = bool(found.malformed)
    if not failed:
        results = [await proofs.dmarc(domain) for domain in found.domains]
        failed = any(result not in ("pass", "none") for result in results)
    envelope = await proofs.envelope()
    author = Status.FAIL if found.malformed else await proofs.author()
    return Evidence(envelope, author, bool(ids.list) and envelope is Status.PASS, failed)


_NO_SPF = SpfResult("none", "", "mailfrom")


class _Proofs:
    """What SPF, DKIM and DNS say about the identities of one transaction (spec 4.1). SPF
    proves the envelope and nothing else, DKIM the author and nothing else. A signature that
    leaves out something the reader sees (``partial``) proves nothing."""

    def __init__(self, ctx: CheckContext, ids: Identities, deadline: float) -> None:
        assert ctx.txn is not None and ctx.services is not None and ctx.lookups is not None
        self._ids = ids
        self._psl = ctx.services.psl
        self._dns = LookupsDns(ctx.lookups, ctx.services.dns, ctx.txn.number)
        self._deadline = deadline
        spf = ctx.txn.auth.spf
        passed = spf is not None and spf.result == "pass"
        # Never DKIM (ruling P22): it does not cover MAIL FROM, so a user of a shared provider
        # can replay an own message with a colleague's address.
        self._envelope_proved = spf_proves(spf, ids.envelope, ids.raw_envelope)
        self._spf = _NO_SPF if passed and not self._envelope_proved else spf
        signatures = ctx.txn.auth.dkim
        self._strong = (None if signatures is None
                        else [sig for sig in signatures if not sig.partial])
        # organisational domains (DMARC's relaxed alignment); "" for a signature without a
        # readable d=, which is aligned with nothing: an identity without a domain is FAIL
        self._signed = {self._psl.org_domain(sig.domain) for sig in signatures or ()}
        self._passed = {self._psl.org_domain(sig.domain) for sig in self._strong or ()
                        if sig.result == "pass"}
        self._dmarc: dict[tuple[str, bool], str] = {}

    async def envelope(self) -> Status:
        if not self._ids.envelope:
            return Status.FAIL
        if self._envelope_proved:
            return Status.PASS
        return await self._unproved(_domain(self._ids.envelope))

    async def author(self) -> Status:
        if not self._ids.author:
            return Status.FAIL
        domain = _domain(self._ids.author)
        # SPF proves the address in MAIL FROM, so it proves the author only when that is the
        # same one (ruling P26): a provider may forward a forgery under a mailbox of its own
        same = self._envelope_proved and self._ids.envelope == self._ids.author
        if same and await self.dmarc(domain) in ("pass", "none"):
            return Status.PASS
        signed = await self.dmarc(domain, signatures_only=True)
        if signed == "pass" or (signed == "none"
                                and self._psl.org_domain(domain) in self._passed):
            return Status.PASS
        return await self._unproved(domain)

    async def _unproved(self, domain: str) -> Status:
        """NONE when the domain publishes nothing that could have proved the identity, as far
        as that is known; else FAIL."""
        if self._strong is None or self._psl.org_domain(domain) in self._signed:
            return Status.FAIL
        if await self.dmarc(domain) != "none" or not await self._without_spf(domain):
            return Status.FAIL
        return Status.NONE

    async def dmarc(self, domain: str, signatures_only: bool = False) -> str:
        """The domain's DMARC result, or the one it would have without SPF
        (``signatures_only``); ``temperror`` when its record is not known in time."""
        key = domain, signatures_only
        if key not in self._dmarc:
            spf = _NO_SPF if signatures_only else self._spf
            try:
                async with asyncio.timeout_at(self._deadline):
                    found = await evaluate_dmarc(self._dns, self._psl, domain, spf,
                                                 self._strong)
                    self._dmarc[key] = found.result
            except Exception:  # too late, failed or cancelled with the transaction
                self._dmarc[key] = "temperror"
        return self._dmarc[key]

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
