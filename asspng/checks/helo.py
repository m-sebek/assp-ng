# SPDX-License-Identifier: GPL-3.0-or-later
"""HELO checks: a client claiming to be this server, and a malformed HELO name."""
from __future__ import annotations

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.services import CheckServices
from asspng.net.ipnet import IPAddress, parse_ip
from asspng.smtp.replies import Reply

R_FORGED_HELO = Reply.of(554, "5.7.1 Forged HELO")
_REGEX_TIMEOUT_S = 0.05
_FLAG = "helo_forged"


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
        return CheckResult(True, reason=f"forged HELO {name}", reply=R_FORGED_HELO,
                           skip_ip_score=not first)


class HeloFormatCheck:
    """The HELO name matches ``invalid-helo`` and not ``valid-helo``."""

    name = "helo_format"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated", "relay"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        services = ctx.services
        helo = ctx.session.helo
        if services is None or not helo:
            return NEUTRAL
        name = _normalize(helo)
        if _literal(name) == ctx.session.client_ip:
            return NEUTRAL
        if (services.regex.get("invalid-helo").matches_any(name, timeout_s=_REGEX_TIMEOUT_S)
                and not services.regex.get("valid-helo").matches_any(
                    name, timeout_s=_REGEX_TIMEOUT_S)):
            return CheckResult(True, reason=f"invalid HELO {name}")
        return NEUTRAL
