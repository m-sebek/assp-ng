# SPDX-License-Identifier: GPL-3.0-or-later
"""SPF verification (RFC 7208) with pyspf. ``check_spf`` blocks; run it in the check pool."""
from __future__ import annotations

import asyncio
from functools import partial
from typing import Any, cast

import spf  # type: ignore[import-untyped]

from asspng.auth.results import SpfResult
from asspng.checks.pool import CheckPool, PoolBusy, ShareTimeout, Ticket

_RESULTS = frozenset({"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"})
_QUERY_TIME_S = 5.0


def spf_subject(sender: str, helo: str) -> tuple[str, str]:
    """The domain checked and the identity (``mailfrom`` or ``helo``): the sender's domain,
    or for a null sender the HELO name."""
    domain = sender.rpartition("@")[2].strip().lower() if "@" in sender else ""
    if domain:
        return domain, "mailfrom"
    return helo.strip().lower(), "helo"


def check_spf(ip: str, sender: str, helo: str, *, timeout_s: float) -> SpfResult:
    """Evaluate SPF for the client ``ip``, MAIL FROM ``sender`` ("" for the null sender) and
    HELO name ``helo``. Never raises: pyspf failures are ``temperror``."""
    domain, identity = spf_subject(sender, helo)
    if identity == "helo" and not domain:
        return SpfResult("none", "", "helo")
    mail_from = sender if identity == "mailfrom" else f"postmaster@{domain}"
    try:
        checker = cast(Any, spf).check2
        result, _explanation = checker(
            i=ip, s=mail_from, h=helo, timeout=timeout_s,
            querytime=min(timeout_s, _QUERY_TIME_S))
    except Exception:
        return SpfResult("temperror", domain, identity)
    text = str(result).lower()
    return SpfResult(text if text in _RESULTS else "permerror", domain, identity)


async def check_spf_pooled(pool: CheckPool, ip: str, sender: str, helo: str,
                           timeout_s: float, *, net: str = "",
                           ticket: Ticket | None = None) -> SpfResult:
    """``check_spf`` in the pool, as a job of client network ``net`` (``ticket`` follows
    it). A full pool or a timeout is ``temperror``; a timeout because the job waited for its
    own network's share is self-inflicted (ruling R33): ``none``, no evidence."""
    domain, identity = spf_subject(sender, helo)
    try:
        job = partial(check_spf, ip, sender, helo, timeout_s=timeout_s)
        return await pool.run(job, timeout_s=timeout_s, net=net, ticket=ticket)
    except ShareTimeout:
        return SpfResult("none", domain, identity)
    except (PoolBusy, asyncio.TimeoutError):
        return SpfResult("temperror", domain, identity)
