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
from asspng.smtp.headers import field_values

_log = logging.getLogger(__name__)

# The word of a Precedence: field that no person sends; "" is an unreadable one
_BULK = frozenset({"", "bulk", "junk", "list", "auto_reply"})
_MAX_VALUE = 998  # a longer field value is not read (RFC 5322 line length)
_COMMENT_PART = re.compile(r"\\.?|[()]|[^\\()]+", re.DOTALL)
_WORD = re.compile(r"[a-z0-9!#$%&'*+.^_`{|}~-]+")  # a token of RFC 2045, in lower case


def feed_whitelist(ctx: CheckContext, policies: PolicyResolver) -> int:
    """Whitelist the external recipients of ``ctx.txn``, a message that the MTA just accepted,
    if it is one that counts; returns how many were handed on. Never raises: an error is logged
    by its type and counted as ``check_error``."""
    txn, services = ctx.txn, ctx.services
    if txn is None or services is None:
        return 0
    try:
        return _feed(ctx, txn, services, policies)
    except Exception as exc:  # the type only: the message may carry an address
        _log.warning("s=%s auto-whitelist failed: %s", ctx.session.session_id,
                     type(exc).__name__)
        with contextlib.suppress(Exception):
            services.health("check_error")
        return 0


def _feed(ctx: CheckContext, txn: TransactionInfo, services: CheckServices,
          policies: PolicyResolver) -> int:
    # A message that only test mode let through counts as refused (ruling P37).
    if txn.mail_from is None or txn.warn or txn.would_reject:
        return 0
    domains = services.domains()
    sender = _mailbox(txn.mail_from)
    if not domains.available or not sender or not _is_local(domains, sender):
        return 0
    # The sender's own settings: the transaction's policy is that of the recipients.
    settings = policies.for_recipient(txn.mail_from).values
    if (not settings["whitelist.auto"] or not _authentic(ctx.session, sender, settings)
            or len(txn.recipients) > cast(int, settings["whitelist.auto_max_recipients"])):
        return 0
    index, now = services.lists.index, ctx.clock()
    if index.redlisted(sender, sender, now) or _is_automatic(txn.header):
        return 0
    # Who will trust the recipients, as the index asks about it (``ListIndex.effective``)
    trusting = {"user": sender, "domain": f"@{_domain(sender)}", "server": ""}[
        cast(str, settings["whitelist.auto_scope"])]
    addresses = list(dict.fromkeys(
        address for address in map(_mailbox, txn.recipients)
        if address and not _is_local(domains, address)
        and not _is_barred(index, address, trusting, now)))
    if addresses:
        services.lists.note_sent(scopes_of(trusting)[0], addresses,
                                 cast(int, settings["whitelist.auto_days"]))
    return len(addresses)


def _authentic(session: SessionInfo, sender: str, settings: Mapping[str, object]) -> bool:
    """Whether the client may speak for ``sender``: it logged in with an address of the same
    domain. Without a login only a trusted network may, where the sender allows it."""
    if session.auth_user is None:
        return session.trusted and bool(settings["whitelist.auto_trusted"])
    local, _, domain = session.auth_user.partition("@")
    if not local or "@" in domain:
        return False
    try:
        return normalize_domain(domain) == _domain(sender)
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


def _mailbox(address: Address) -> str:
    """``Address.key``, or "" for what names no mailbox in a domain: the bare postmaster, an
    address literal and a domain that cannot be normalised."""
    try:
        key = address.key
    except AddressError:
        return ""
    domain = _domain(key)
    return "" if not domain or domain.startswith("[") else key


def _domain(key: str) -> str:
    return key.rpartition("@")[2]


def _is_local(domains: DomainIndex, key: str) -> bool:
    return domains.local_name(_domain(key)) is not None


# --- the header -------------------------------------------------------------------------------


def _is_automatic(header: bytes) -> bool:
    """Whether a program or a mailing list sent the message (RFC 3834), or may have: an
    unreadable field counts. Every occurrence of a field is read."""
    return (any(_word(value) != "no" for value in field_values(header, "Auto-Submitted"))
            or any(_word(value) in _BULK for value in field_values(header, "Precedence"))
            or bool(field_values(header, "List-Unsubscribe")))


def _word(value: str) -> str:
    """The single word of a field value in lower case, without comments (they may be nested)
    and parameters; "" when the value has another form."""
    if len(value) > _MAX_VALUE:
        return ""
    kept: list[str] = []
    depth = 0
    for part in _COMMENT_PART.findall(value):
        if part == "(":
            depth += 1
            kept.append(" ")
        elif part == ")":
            depth -= 1
            if depth < 0:
                return ""
        elif not depth:
            kept.append(part)
    if depth:
        return ""
    word = "".join(kept).partition(";")[0].strip(" \t").lower()
    return word if _WORD.fullmatch(word) else ""
