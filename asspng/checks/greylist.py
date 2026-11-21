# SPDX-License-Identifier: GPL-3.0-or-later
"""Greylisting (spec 4.7): a new client network, sender and recipient triplet is refused with
a temporary error once; a retry after the embargo passes and the triplet is then known until
it has not been used for ``greylist.expiry``. A message rejected as spam expires its triplets.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
from typing import cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.dnsbl import rwl_trust
from asspng.net.ipnet import IPAddress
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply

_log = logging.getLogger(__name__)

_LATER = Reply.of(451, "4.7.1 Please try again later")
_BATV = re.compile(r"^prvs=[^=]*=")
_VERP_DIGITS = re.compile(r"(?<=[+\-=])\d+")
_RWL_EXEMPT = 2  # RWL trust medium and above skips greylisting


def normalize_sender(sender: str) -> str:
    """Lower-case the sender, drop a BATV ``prvs=<tag>=`` prefix and replace the digit runs
    that follow a ``+``, ``-`` or ``=`` in the local part with ``#`` (VERP). The null sender
    stays empty."""
    text = _BATV.sub("", sender.lower())
    local, at, domain = text.rpartition("@")
    if not at:
        local, domain = domain, ""
    return _VERP_DIGITS.sub("#", local) + at + domain


def greylist_key(ip: IPAddress, sender: str, recipient: str, v4: int, v6: int) -> str:
    """The state key of a triplet: ``grey:`` and the SHA-256 of the client network, the
    normalised sender and the recipient."""
    prefix = v4 if ip.version == 4 else v6
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    text = f"{net}|{normalize_sender(sender)}|{recipient.lower()}"
    return "grey:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _sender_text(mail_from: Address | None) -> str:
    return "" if mail_from is None else f"{mail_from.local}@{mail_from.domain}"


def _key(ctx: CheckContext, mail_from: Address | None, rcpt: Address) -> str:
    return greylist_key(
        ctx.session.client_ip, _sender_text(mail_from), str(rcpt),
        cast(int, ctx.config.get("greylist.ipv4_prefix")),
        cast(int, ctx.config.get("greylist.ipv6_prefix")))


class GreylistCheck:
    """Decides per recipient at RCPT. The state hash of a key has ``first`` (time of the first
    attempt) and, once the retry was accepted, ``passed``."""

    name = "greylist"
    phases = frozenset({Phase.RCPT})
    exempt = frozenset({"trusted", "authenticated", "relay"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        txn = ctx.txn
        if txn is None or txn.current_rcpt is None:
            return NEUTRAL
        trust = await rwl_trust(ctx, _rwl_wait_s(ctx))
        if trust is not None and trust >= _RWL_EXEMPT:
            txn.log["grey"] = "exempt"
            return NEUTRAL
        key = _key(ctx, txn.mail_from, txn.current_rcpt)
        now = ctx.clock()
        window = cast(int, ctx.config.get("greylist.window"))
        expiry = cast(int, ctx.config.get("greylist.expiry"))
        embargo = cast(int, ctx.config.get("greylist.embargo"))
        known = await ctx.state.get_hash(key)
        first = _first(known)
        if first is None:  # new (or an unreadable entry): start the cycle
            await ctx.state.update_hash(key, add={}, values={}, defaults={"first": repr(now)},
                                        ttl_s=window)
            txn.log["grey"] = "new"
            return CheckResult(True, temporary=True, reply=_LATER, reason="greylisted")
        if "passed" not in known and now - first < embargo:
            txn.log["grey"] = "early"  # no write: an early retry must not extend the TTL
            return CheckResult(True, temporary=True, reply=_LATER, reason="greylisted")
        await ctx.state.update_hash(key, add={}, values={"passed": "1"}, defaults={},
                                    ttl_s=expiry)
        txn.log["grey"] = "passed"
        return NEUTRAL


def _rwl_wait_s(ctx: CheckContext) -> float:
    """How long greylisting waits for the RWL answers: at most ``checks.rwl.timeout_ms`` and
    half of its own ``checks.greylist.timeout_ms``. A slow allowlist then only loses its
    exemption; a longer wait would let the engine end the check, which skips greylisting."""
    rwl_s = cast(int, ctx.setting("checks.rwl.timeout_ms")) / 1000
    own_s = cast(int, ctx.setting("checks.greylist.timeout_ms")) / 1000
    return min(rwl_s, own_s / 2)


def _first(known: dict[str, str]) -> float | None:
    """The time of the first attempt, or None when the hash is empty or unreadable."""
    try:
        return float(known["first"])
    except (KeyError, ValueError):
        return None


async def expire_on_spam(ctx: CheckContext) -> None:
    """Delete the keys of the transaction's accepted recipients (a message was rejected as
    spam). It runs on the reply path, so it never raises and logs no address."""
    txn = ctx.txn
    session = ctx.session
    if txn is None or not txn.recipients:
        return
    if session.trusted or session.auth_user or session.relay:
        return
    try:
        keys = [_key(ctx, txn.mail_from, rcpt) for rcpt in txn.recipients]
        await ctx.state.delete(*keys)
    except Exception as exc:
        _log.warning("s=%s cannot expire greylist keys: %s", session.session_id,
                     type(exc).__name__)
