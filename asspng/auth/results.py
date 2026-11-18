# SPDX-License-Identifier: GPL-3.0-or-later
"""Result types of the email authentication evaluators (SPF, DKIM, DMARC)."""
from __future__ import annotations

from dataclasses import dataclass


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


@dataclass(frozen=True)
class DmarcResult:
    result: str
    domain: str
    policy: str  # reject quarantine none, or "" when there is no policy


@dataclass
class AuthResults:
    spf: SpfResult | None = None
    dkim: list[DkimSignature] | None = None
    dmarc: DmarcResult | None = None
