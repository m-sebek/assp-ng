# SPDX-License-Identifier: GPL-3.0-or-later
"""The automatic whitelist (lists design, spec 7): whoever a logged-in user writes to becomes
trusted, by that user or, as his settings say, by his domain or the whole server.

``feed_whitelist`` runs once for each message that the MTA accepted. It decides which messages
count and which of their recipients; ``Lists.note_sent`` does the rest. Whatever is in doubt
feeds nothing: a missing entry costs a correspondent his privilege, a wrong one gives it to a
stranger (a visitor who typed an address into a web form, a customer of another domain, a thief
with one stolen password). Everything happens in memory, and no address is logged.
"""
from __future__ import annotations

import contextlib
import logging
import re
from collections.abc import Mapping
from typing import cast

from asspng.checks.base import CheckContext, SessionInfo, TransactionInfo
from asspng.checks.services import CheckServices
from asspng.config.policy import PolicyResolver
from asspng.domains.index import DomainIndex
from asspng.lists.index import ListIndex
from asspng.lists.model import ListName, scopes_of
from asspng.smtp.address import Address, AddressError, normalize_domain
from asspng.smtp.headers import field_values, fields_named

_log = logging.getLogger(__name__)

# The Precedence: of mail that no person sends
_BULK = frozenset({"bulk", "junk", "list", "auto_reply", "auto-reply", "autoreply"})
# Fields that only such mail has, whatever they say
_AUTOMATIC_FIELDS = ("List-Unsubscribe", "X-Autoreply", "X-Autorespond")
# The Content-Type: of receipts and delivery reports. An S/MIME receipt shares its type with
# signed and encrypted mail: there a parameter tells (RFC 2634), outside any quoted string
_REPORTS = frozenset({"multipart/report", "message/disposition-notification"})
_SMIME = frozenset({"application/pkcs7-mime", "application/x-pkcs7-mime"})
_SIGNED_RECEIPT = re.compile(
    r'''(?:"(?:[^"\\]|\\.)*+"|[^"])*?;[ \t]*smime-type[ \t]*=[ \t]*'''
    r'''("?)signed-receipt\1[ \t]*(?:[;(]|\Z)''', re.IGNORECASE | re.ASCII | re.DOTALL)
_WORD = re.compile(r"[a-z0-9!#$%&'*+.^_`{|}~-]+")  # a token of RFC 2045, in lower case
_MAX_VALUE = 998  # so much of a field value is read (RFC 5322 line length)
_PART = re.compile(r"\\.?|[();]|[^\\();]+", re.DOTALL)


def feed_whitelist(ctx: CheckContext, policies: PolicyResolver) -> tuple[str, ...]:
    """Whitelist the external recipients of ``ctx.txn``, a message that the MTA just accepted,
    if it is one that counts; returns the addresses that were handed on. Never raises: an error
    is logged by its type and counted as ``check_error``."""
    txn, services = ctx.txn, ctx.services
    if txn is None or services is None:
        return ()
    try:
        return _feed(ctx, txn, services, policies)
    except Exception as exc:  # the type only: the message may carry an address
        _log.warning("s=%s auto-whitelist failed: %s", ctx.session.session_id,
                     type(exc).__name__)
        with contextlib.suppress(Exception):
            services.health("check_error")
        return ()


def _feed(ctx: CheckContext, txn: TransactionInfo, services: CheckServices,
          policies: PolicyResolver) -> tuple[str, ...]:
    # A message that only test mode let through counts as refused (ruling P37).
    if txn.mail_from is None or txn.warn or txn.would_reject:
        return ()
    domains = services.domains()
    sender = mailbox_of(txn.mail_from)
    if not domains.available or not sender or not _is_local(domains, sender):
        return ()
    # The sender's own settings: the transaction's policy is that of the recipients.
    settings = policies.for_recipient(txn.mail_from).values
    if (not settings["whitelist.auto"] or not _authentic(ctx.session, sender, settings)
            or len(txn.recipients) > cast(int, settings["whitelist.auto_max_recipients"])):
        return ()
    index, now = services.lists.index, ctx.clock()
    if index.redlisted(sender, sender, now) or _is_automatic(txn.header):
        return ()
    # Who will trust the recipients, as the index asks about it (``ListIndex.effective``)
    trusting = {"user": sender, "domain": f"@{domain_of(sender)}", "server": ""}[
        cast(str, settings["whitelist.auto_scope"])]
    addresses = list(dict.fromkeys(
        address for address in map(mailbox_of, txn.recipients)
        if address and not _is_local(domains, address)
        and not _is_barred(index, address, trusting, now)))
    if addresses:
        services.lists.note_sent(scopes_of(trusting)[0], addresses,
                                 cast(int, settings["whitelist.auto_days"]))
    return tuple(addresses)


def _authentic(session: SessionInfo, sender: str, settings: Mapping[str, object]) -> bool:
    """Whether the client may speak for ``sender``: it logged in with an address of the same
    domain. Without a login only a trusted network may, where the sender allows it."""
    if session.auth_user is None:
        return session.trusted and bool(settings["whitelist.auto_trusted"])
    local, _, domain = session.auth_user.partition("@")
    if not local or "@" in domain:
        return False
    try:
        return normalize_domain(domain) == domain_of(sender)
    except AddressError:
        return False


def _is_barred(index: ListIndex, address: str, trusting: str, now: float) -> bool:
    """Whether the recipient ``address`` is on the redlist or blacklist of those who would
    trust it."""
    if index.redlisted(address, trusting, now):
        return True
    entry = index.effective(address, trusting, now)
    return entry is not None and entry.list is ListName.BLACKLIST


# --- addresses --------------------------------------------------------------------------------


def mailbox_of(address: Address) -> str:
    """``Address.key``, or "" for what names no mailbox in a domain: the bare postmaster, an
    address literal and a domain that cannot be normalised."""
    try:
        key = address.key
    except AddressError:
        return ""
    domain = domain_of(key)
    return "" if not domain or domain.startswith("[") else key


def domain_of(key: str) -> str:
    """The domain of an ``Address.key``."""
    return key.rpartition("@")[2]


def _is_local(domains: DomainIndex, key: str) -> bool:
    return domains.local_name(domain_of(key)) is not None


# --- the header -------------------------------------------------------------------------------


def _is_automatic(header: bytes) -> bool:
    """Whether a program or a mailing list sent the message (RFC 3834), or may have: an
    unreadable ``Auto-Submitted`` or ``Precedence`` counts. Every occurrence of a field is read.

    A receipt or a delivery report counts, too (rulings P38 and P39): anybody gets one by
    asking for it, and some mail clients send it over the user's login without asking him. One
    that the client signs or encrypts is not seen: only its body says what it is."""
    return (any(_bare(value) != "no" for value in field_values(header, "Auto-Submitted"))
            or any(_is_bulk(_bare(value)) for value in field_values(header, "Precedence"))
            or any(fields_named(header, _AUTOMATIC_FIELDS))
            or any(map(_is_report, field_values(header, "Content-Type"))))


def _is_bulk(precedence: str) -> bool:
    return precedence in _BULK or _WORD.fullmatch(precedence) is None


def _is_report(content_type: str) -> bool:
    kind = "/".join(part.strip(" \t") for part in _bare(content_type).split("/"))
    return kind in _REPORTS or (kind in _SMIME
                                and _SIGNED_RECEIPT.match(content_type) is not None)


def _bare(value: str) -> str:
    """A field value in lower case, up to its parameters and without comments (they may be
    nested, and a blank takes their place). "" when that cannot be told: a comment does not
    begin or end, or neither the value nor the part before its parameters ends within
    ``_MAX_VALUE`` characters."""
    kept: list[str] = []
    depth = 0
    for part in _PART.findall(value, 0, _MAX_VALUE):
        if part == "(":
            depth += 1
            kept.append(" ")
        elif part == ")":
            depth -= 1
            if depth < 0:
                return ""
        elif not depth:
            if part == ";":  # a boundary may hold anything, also a bracket
                break
            kept.append(part)
    else:
        if depth or len(value) > _MAX_VALUE:
            return ""
    return "".join(kept).strip(" \t").lower()
