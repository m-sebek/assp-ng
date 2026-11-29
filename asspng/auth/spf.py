# SPDX-License-Identifier: GPL-3.0-or-later
"""SPF verification (RFC 7208) with pyspf. ``check_spf`` blocks; run it in the check pool."""
from __future__ import annotations

import asyncio
from functools import partial
from typing import Any, cast

import spf  # type: ignore[import-untyped]

from asspng.auth.results import SpfResult
from asspng.checks.base import Unevaluated
from asspng.checks.pool import CheckPool, PoolBusy, Ticket
from asspng.smtp.address import AddressError, normalize_domain

_RESULTS = frozenset({"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"})
_QUERY_TIME_S = 5.0


def _name(text: str) -> str:
    """A domain as the core normalises it (IDNA 2008 for a non-ASCII one, review N2), or
    lowercased when it does not normalise."""
    name = text.strip().lower()
    if name.isascii():
        return name
    try:
        return normalize_domain(name)
    except AddressError:
        return name


def spf_subject(sender: str, helo: str) -> tuple[str, str]:
    """The domain checked and the identity (``mailfrom`` or ``helo``): the sender's domain,
    or for a null sender the HELO name, a non-ASCII one as its A-labels."""
    domain = _name(sender.rpartition("@")[2]) if "@" in sender else ""
    if domain:
        return domain, "mailfrom"
    return _name(helo), "helo"


def check_spf(ip: str, sender: str, helo: str, *, timeout_s: float) -> SpfResult:
    """Evaluate SPF for the client ``ip``, MAIL FROM ``sender`` ("" for the null sender) and
    HELO name ``helo``. Never raises: pyspf failures are ``temperror``."""
    domain, identity = spf_subject(sender, helo)
    if identity == "helo" and not domain:
        return SpfResult("none", "", "helo")
    if identity == "mailfrom":  # pyspf queries the A-labels of a non-ASCII domain
        mail_from = f"{sender.rpartition('@')[0]}@{domain}"
    else:
        mail_from = f"postmaster@{domain}"
    try:
        checker = cast(Any, spf).check2
        result, _explanation = checker(
            i=ip, s=mail_from, h=helo, timeout=timeout_s,
            querytime=min(timeout_s, _QUERY_TIME_S))
    except Exception:
        return SpfResult("temperror", domain, identity)
    text = str(result).lower()
    return SpfResult(text if text in _RESULTS else "permerror", domain, identity)


# The slack the wait for a running job gives pyspf over its own time limit.
_RUN_SLACK_S = 0.5


async def check_spf_pooled(pool: CheckPool, ip: str, sender: str, helo: str,
                           timeout_s: float, *, net: str = "", ticket: Ticket | None = None,
                           start_s: float | None = None) -> SpfResult:
    """``check_spf`` in ``pool`` (the SPF lane), as a job of client network ``net``
    (``ticket`` follows it). The job must get a thread within ``start_s`` (default
    ``timeout_s``); pyspf then has its own ``timeout_s`` for its DNS work, so a DNS outcome
    (``temperror`` included) never depends on how long the job waited. Raises
    ``Unevaluated`` (ruling R34: our own resources, not DNS) when the pool is full or no
    thread was free in time; a job that ran past pyspf's own limit is ``temperror``."""
    domain, identity = spf_subject(sender, helo)
    job = partial(check_spf, ip, sender, helo, timeout_s=timeout_s)
    ticket = ticket if ticket is not None else Ticket()
    start_s = timeout_s if start_s is None else max(0.0, start_s)
    try:
        return await pool.run(job, timeout_s=start_s + timeout_s + _RUN_SLACK_S,
                              start_s=start_s, net=net, ticket=ticket)
    except PoolBusy:
        raise Unevaluated("the SPF thread pool is full", "spf") from None
    except asyncio.TimeoutError:
        if ticket.started is None:
            raise Unevaluated("no SPF thread was free in time", "spf") from None
        return SpfResult("temperror", domain, identity)
