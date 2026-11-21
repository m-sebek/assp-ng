# SPDX-License-Identifier: GPL-3.0-or-later
"""HELO checks: a client claiming to be this server, and a malformed HELO name."""
from __future__ import annotations

import re
from typing import cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase, weighted_hit
from asspng.checks.regexfile import name_weight
from asspng.checks.services import CheckServices
from asspng.net.ipnet import IPAddress, parse_ip
from asspng.smtp.replies import Reply

R_FORGED_HELO = Reply.of(554, "5.7.1 Forged HELO")
_FLAG = "helo_forged"
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_MAX_NAME = 253
_MAX_SHOWN = 100


def _shown(name: str) -> str:
    """The HELO name for a reason: control characters replaced, at most 100 characters."""
    clean = "".join(c if c.isprintable() else "?" for c in name[:_MAX_SHOWN])
    return clean + "..." if len(name) > _MAX_SHOWN else clean


def _valid_syntax(name: str) -> bool:
    """Letters, digits, hyphens and dots; labels of 1-63 characters that neither start nor end
    with a hyphen (an underscore is invalid, as in v1)."""
    if not name or len(name) > _MAX_NAME:
        return False
    return all(_LABEL.fullmatch(label) for label in name.split("."))


def _normalize(helo: str) -> str:
    return helo.strip().lower().rstrip(".")


def _literal(name: str) -> IPAddress | None:
    """The address of an address literal (``[192.0.2.1]``, ``[IPv6:2001:db8::1]``)."""
    if not (name.startswith("[") and name.endswith("]")):
        return None
    inner = name[1:-1]
    if inner.lower().startswith("ipv6:"):
        inner = inner[5:]
    try:
        return parse_ip(inner)
    except ValueError:
        return None


def _ours(services: CheckServices, name: str) -> bool:
    if not name:
        return False
    address = _literal(name)
    if address is not None:
        return address in services.listener_addresses
    if name.startswith("["):
        return False
    if name == services.hostname.lower().rstrip("."):
        return True
    return services.domains().is_local(name)  # the index also walks the parent labels


class HeloForgedCheck:
    """The HELO name is one of ours: the proxy's host name, a local domain (or a name below
    one) or one of the addresses the listeners are bound to."""

    name = "helo_forged"
    phases = frozenset({Phase.MAIL})
    exempt = frozenset({"trusted", "authenticated", "relay"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        services = ctx.services
        helo = ctx.session.helo
        if services is None or not helo:
            return NEUTRAL
        name = _normalize(helo)
        if not _ours(services, name):
            return NEUTRAL
        first = _FLAG not in ctx.session.flags
        ctx.session.flags.add(_FLAG)
        return CheckResult(True, reason=f"forged HELO {_shown(name)}", reply=R_FORGED_HELO,
                           skip_ip_score=not first)


class HeloFormatCheck:
    """The HELO name matches ``invalid-helo`` and not ``valid-helo``. The matching rules'
    weights add up; below 1 the check's scores are scaled (``weighted_hit``)."""

    name = "helo_format"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated", "relay"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        services = ctx.services
        helo = ctx.session.helo
        if services is None or not helo:
            return NEUTRAL
        name = _normalize(helo)
        if name.startswith("["):
            address = _literal(name)
            if address is not None and address == ctx.session.client_ip:
                return NEUTRAL
            return CheckResult(True, reason="address literal HELO")
        if not _valid_syntax(name):
            return CheckResult(True, reason="invalid HELO syntax")
        regex = services.regex
        weight = name_weight(regex.get("invalid-helo"), regex.get("valid-helo"), name)
        if weight <= 0:
            return NEUTRAL
        reason = f"invalid HELO {_shown(name)}"
        if weight >= 1:  # the full hit: the engine applies checks.helo_format.*
            return CheckResult(True, reason=reason)
        return weighted_hit(weight, cast(int, ctx.setting("checks.helo_format.msg_score")),
                            cast(int, ctx.setting("checks.helo_format.ip_score")),
                            reason=reason)
