# SPDX-License-Identifier: GPL-3.0-or-later
"""The production check list: which checks run, in which order (ruling R63).

The application and the session tests both build their engine from ``default_checks``, so
the tests exercise the same checks in the same order as production.
"""
from __future__ import annotations

from asspng.checks.authchecks import DkimCheck, DmarcCheck, SpfCheck
from asspng.checks.backscatter import BackscatterCheck
from asspng.checks.base import Check
from asspng.checks.blacklist import BlacklistCheck, BlacklistIpCheck
from asspng.checks.connection import EarlyTalkerCheck, TlsBonusCheck
from asspng.checks.content import MailLoopCheck, MimeLimitsCheck, SameSubjectCheck
from asspng.checks.dnsbl import DnsblCheck, RwlCheck
from asspng.checks.droplist import DroplistCheck
from asspng.checks.greylist import GreylistCheck
from asspng.checks.helo import HeloForgedCheck, HeloFormatCheck
from asspng.checks.limits import (
    AuthLimitsCheck,
    ConnLimitsCheck,
    SessionLimitsCheck,
    UserRateCheck,
)
from asspng.checks.penalty_box import PenaltyBox, PenaltyBoxCheck
from asspng.checks.ptr import PtrCheck
from asspng.checks.recipient import SpamtrapCheck
from asspng.checks.regexchecks import RegexBlackCheck, RegexBombCheck, RegexHeaderCheck
from asspng.checks.sender import LocalSpoofCheck, SenderDomainCheck
from asspng.checks.services import CheckServices


def default_checks(box: PenaltyBox, services: CheckServices) -> list[Check]:
    """The checks in engine order; ``services`` are what the checks of subproject 2a share.

    The penalty box comes first: a blocked network gets 421 Try again later (spec 5.5), and
    its refused connections neither use the rate counter nor add score. The blacklist refuses a
    sender before greylisting (lists design, spec 6).
    """
    return [PenaltyBoxCheck(box), ConnLimitsCheck(), SessionLimitsCheck(), AuthLimitsCheck(),
            UserRateCheck(), DroplistCheck(), BlacklistIpCheck(), EarlyTalkerCheck(),
            HeloForgedCheck(), SpamtrapCheck(), BlacklistCheck(), GreylistCheck(),
            MailLoopCheck(), HeloFormatCheck(),
            TlsBonusCheck(), RegexHeaderCheck(),
            PtrCheck(), SenderDomainCheck(), SpfCheck(), DkimCheck(), DmarcCheck(),
            LocalSpoofCheck(), DnsblCheck(), RwlCheck(), SameSubjectCheck(),
            MimeLimitsCheck(), RegexBlackCheck(), RegexBombCheck(), BackscatterCheck()]
