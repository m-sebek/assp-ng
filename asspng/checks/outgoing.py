# SPDX-License-Identifier: GPL-3.0-or-later
"""Outbound messages (lists design, spec 8.1): what one gets before it goes to the MTA, and what
it leaves behind once the MTA accepted it.

A signed token proves to its bounce that the message came from here. A Message-ID makes its
replies recognisable: the state store remembers who sent it and, when a person wrote it and did
not only pass it on, to which domains. Nothing here stops or changes the delivery, and no address, id or token is
logged.
"""
from __future__ import annotations

import contextlib
import logging
import secrets
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import cast

from asspng.checks.base import CheckContext, TransactionInfo
from asspng.checks.feed import domain_of, mailbox_of
from asspng.checks.services import CheckServices
from asspng.checks.statewait import ask_state
from asspng.replies.ids import own_id
from asspng.replies.sent import remember
from asspng.replies.tokens import day_of
from asspng.smtp.headers import has_field_like

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Outgoing:
    """What an outbound message gets and is remembered by."""

    sender: str  # the ``Address.key`` of the envelope sender
    message_id: str  # what is remembered; "" when the message's own field names no id
    added: bool  # the message has no Message-ID field: it gets one with ``message_id``
    token: str  # "" without a usable key
    # It has ``Resent-*`` fields: the user passed on a message that he did not write. Its author
    # may have chosen the id, so a reply that names it proves nothing (ruling F21).
    resent: bool = False


def outgoing(ctx: CheckContext, header: bytes) -> Outgoing | None:
    """What the message of ``ctx.txn`` with the header block ``header`` gets, or None when it
    is not outbound: its client is authenticated or trusted, its sender is a mailbox in a
    domain and a recipient is external. Never raises: an error is logged by its type and
    counted as ``check_error``, and the message gets nothing."""
    txn, services = ctx.txn, ctx.services
    if txn is None or services is None:
        return None
    try:
        return _outgoing(ctx, txn, services, header)
    except Exception as exc:
        _failed(ctx, services, "an outbound message gets nothing", exc)
        return None


def _outgoing(ctx: CheckContext, txn: TransactionInfo, services: CheckServices, header: bytes
              ) -> Outgoing | None:
    if not (ctx.session.trusted or ctx.session.auth_user) or txn.mail_from is None:
        return None
    sender = mailbox_of(txn.mail_from)
    domains = services.domains()
    # While the local domains are unknown, any recipient may be external.
    if not sender or (domains.available
                      and all(domains.is_local(rcpt.domain) for rcpt in txn.recipients)):
        return None
    message_id = own_id(header)
    added = message_id is None
    if message_id is None:
        message_id = f"{secrets.token_hex(16)}@{services.hostname}"
    return Outgoing(sender, message_id, added,
                    services.tokens.keys.sign(sender, day_of(ctx.clock())),
                    has_field_like(header, "Resent-"))


async def remember_sent(ctx: CheckContext, out: Outgoing, addresses: Sequence[str]) -> None:
    """Remember a message that the MTA accepted: its sender and, unless it was resent, the
    domains of ``addresses``, the recipients that ``feed_whitelist`` handed on. Waits at most a
    second, and never raises: trouble of the state store is counted as ``sent_state``, any other
    error as ``check_error``. Only a cancellation passes."""
    services = ctx.services
    if services is None or not out.message_id:
        return
    try:
        domains = dict.fromkeys(() if out.resent else map(domain_of, addresses))
        days = cast(int, ctx.config.get("replies.days"))
        if not await ask_state(ctx, "outgoing", _remember(ctx, out, domains, days)):
            services.health("sent_state")
    except Exception as exc:
        _failed(ctx, services, "a sent message is not remembered", exc)


async def _remember(ctx: CheckContext, out: Outgoing, domains: Collection[str], days: int
                    ) -> bool:
    """True: ``ask_state`` answers None when the store fails."""
    await remember(ctx.state, out.message_id, out.sender, domains, days)
    return True


def _failed(ctx: CheckContext, services: CheckServices, what: str, exc: Exception) -> None:
    # the type only: the message may carry an address
    _log.warning("s=%s %s: %s", ctx.session.session_id, what, type(exc).__name__)
    with contextlib.suppress(Exception):
        services.health("check_error")
