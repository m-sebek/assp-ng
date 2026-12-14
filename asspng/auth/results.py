# SPDX-License-Identifier: GPL-3.0-or-later
"""Result types of the email authentication evaluators (SPF, DKIM, DMARC)."""
from __future__ import annotations

from dataclasses import dataclass, field

import authres  # type: ignore[import-untyped]
import authres.dmarc  # type: ignore[import-untyped]


@dataclass(frozen=True)
class SpfResult:
    result: str  # pass fail softfail neutral none temperror permerror
    domain: str
    identity: str  # "mailfrom" or "helo"


@dataclass(frozen=True)
class DkimSignature:
    domain: str
    selector: str
    result: str  # pass fail neutral temperror permerror
    # the signature leaves out something the reader sees (``HeaderSignature.partial``), so
    # anyone may have added it to the message; not compared
    partial: bool = field(default=False, compare=False)


@dataclass(frozen=True)
class DmarcResult:
    result: str
    domain: str
    policy: str  # reject quarantine none, or "" when there is no policy
    # why a temperror (``dns``, ``late``, ``timeout``, ``temporary``: an aligned temperror,
    # ``missing``: SPF or DKIM absent) or a fail (``malformed-author``); not compared
    cause: str = field(default="", compare=False)


@dataclass
class AuthResults:
    spf: SpfResult | None = None
    dkim: list[DkimSignature] | None = None
    dmarc: DmarcResult | None = None


def authentication_results(
    authserv_id: str, results: AuthResults, mail_from: str
) -> str | None:
    """Build the Authentication-Results field value (RFC 8601), or None."""
    methods: list[object] = []
    if results.spf is not None:
        spf = results.spf
        if spf.identity == "mailfrom" and mail_from:
            methods.append(authres.SPFAuthenticationResult(
                result=spf.result.lower(), smtp_mailfrom=mail_from))
        else:
            methods.append(authres.SPFAuthenticationResult(
                result=spf.result.lower(), smtp_helo=spf.domain))
    for sig in results.dkim or []:
        methods.append(authres.DKIMAuthenticationResult(
            result=sig.result.lower(),
            header_d=sig.domain, header_s=sig.selector))
    if results.dmarc is not None:
        dmarc = results.dmarc
        methods.append(authres.dmarc.DMARCAuthenticationResult(
            result=dmarc.result.lower(),
            result_comment=f"p={dmarc.policy}" if dmarc.policy else None,
            header_from=dmarc.domain))
    if not methods:
        return None
    header = authres.AuthenticationResultsHeader(
        authserv_id=authserv_id, results=methods)
    return str(header.header_value())
