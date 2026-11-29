# SPDX-License-Identifier: GPL-3.0-or-later
"""DNS blocklists (ASSP v1's weighted RBL logic) and the DNS allowlist (DNSWL bonus).

The lookups start at CONNECT (``prefetch``) and the checks decide at HEADER, after DATA.
A relay session (spec 5.4) is looked up at HEADER instead, for the message's originating
address (``ip_for``), as lookups of the transaction; Spamhaus PBL answers are ignored for it,
as Spamhaus requires: an end-user address that sent through its provider is not suspicious.
A blocklist answers inside ``127.0.0.0/8``; some answers are error codes, not listings (for
example Spamhaus answers ``127.255.255.254`` to queries through a public resolver). Error
answers are neutral and raise one alert per zone and hour, so a misconfigured resolver can
never reject mail.
"""
from __future__ import annotations

import functools
import math
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Literal, cast

from asspng.checks.base import (
    NEUTRAL,
    CheckContext,
    CheckResult,
    Phase,
    Unevaluated,
    wait_budget,
)
from asspng.checks.lookups import collect_answers
from asspng.checks.relay import ip_for, net_for
from asspng.net.ipnet import IPAddress, is_private
from asspng.net.lookup import Answer

_ZONE_RE = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+")
_SPAMHAUS = "zen.spamhaus.org"
_DNSWL = "list.dnswl.org"
_ALERT_EVERY_S = 3600.0
_EPSILON = 1e-9


@dataclass(frozen=True)
class Zone:
    name: str
    weight: float
    ipv6: bool


def parse_zones(entries: Sequence[str]) -> list[Zone]:
    """``zone``, ``zone=>weight`` or ``zone=>weight=>v6``; ``ValueError`` names the entry."""
    zones: list[Zone] = []
    for entry in entries:
        parts = [p.strip() for p in entry.split("=>")]
        if len(parts) > 3:
            raise ValueError(f"bad zone entry {entry!r}: too many parts")
        name = parts[0].lower()
        if not _ZONE_RE.fullmatch(name):
            raise ValueError(f"bad zone entry {entry!r}: invalid zone name")
        weight = 1.0
        if len(parts) > 1:
            try:
                weight = float(parts[1])
            except ValueError:
                raise ValueError(f"bad zone entry {entry!r}: weight is not a number") from None
            if not math.isfinite(weight) or weight <= 0:
                raise ValueError(f"bad zone entry {entry!r}: weight must be a finite number "
                                 "above 0")
        if len(parts) == 3 and parts[2] != "v6":
            raise ValueError(f"bad zone entry {entry!r}: the third part must be v6")
        zones.append(Zone(name, weight, len(parts) == 3))
    return zones


@functools.lru_cache(maxsize=32)
def _parsed(entries: tuple[str, ...]) -> tuple[Zone, ...]:
    return tuple(parse_zones(entries))


def zones_of(ctx: CheckContext, key: str) -> tuple[Zone, ...]:
    """The parsed zones of setting ``key`` (cached by the settings tuple)."""
    return _parsed(tuple(cast("Sequence[str]", ctx.setting(key))))


def query_name(ip: IPAddress, zone: str) -> str:
    """The name to query: reversed octets (IPv4) or reversed nibbles (IPv6) under ``zone``."""
    if isinstance(ip, IPv4Address):
        return ".".join(reversed(str(ip).split("."))) + "." + zone
    return ".".join(reversed(ip.exploded.replace(":", ""))) + "." + zone


def _loopback_codes(answers: Sequence[str]) -> list[tuple[int, int, int, int]]:
    found: list[tuple[int, int, int, int]] = []
    for text in answers:
        try:
            address = IPv4Address(text)
        except ValueError:
            continue
        octets = tuple(address.packed)
        if octets[0] == 127:
            found.append((octets[0], octets[1], octets[2], octets[3]))
    return found


def classify(zone: str, answers: Sequence[str]) -> Literal["listed", "error", "clean"]:
    """What the answers of ``zone`` mean. Only ``127.0.0.0/8`` counts and ``127.0.0.1`` never
    lists; an error code outweighs a listing."""
    codes = _loopback_codes(answers)
    listed = False
    for _, b, c, d in codes:
        if zone == _SPAMHAUS:
            if (b, c) == (255, 255) and d >= 252:
                return "error"
            if (b, c) == (0, 0) and 2 <= d <= 11:
                listed = True
        elif zone == _DNSWL:
            if (b, c, d) == (0, 0, 255):
                return "error"
            if b == 0 and (c, d) not in ((0, 0), (0, 1)):
                listed = True
        else:
            if (b, c) == (255, 255):
                return "error"
            if (b, c) == (0, 0) and 2 <= d <= 254:
                listed = True
    return "listed" if listed else "clean"


def is_pbl(zone: str, answers: Sequence[str]) -> bool:
    """Spamhaus PBL answers (``127.0.0.10`` and ``127.0.0.11``): end-user address space."""
    return zone == _SPAMHAUS and any(code[1:] in ((0, 0, 10), (0, 0, 11))
                                     for code in _loopback_codes(answers))


_MEANINGS = {
    (_SPAMHAUS, "127.255.255.252"): "typo in the query name",
    (_SPAMHAUS, "127.255.255.254"): "query made through a public or open resolver",
    (_SPAMHAUS, "127.255.255.255"): "excessive number of queries",
    (_DNSWL, "127.0.0.255"): "query limit exceeded",
}


class DnsblAlerts:
    """Alerts ``dnsbl-error`` at most once per zone and hour."""

    def __init__(self, alert: Callable[[str, str], None], clock: Callable[[], float]) -> None:
        self._alert = alert
        self._clock = clock
        self._last: dict[str, float] = {}

    def error(self, zone: str, code: str) -> None:
        now = self._clock()
        last = self._last.get(zone)
        if last is not None and now - last < _ALERT_EVERY_S:
            return
        self._last[zone] = now
        meaning = _MEANINGS.get((zone, code), "error code from the zone")
        self._alert("dnsbl-error", f"{zone} answered {code} ({meaning}); its answers are "
                    "ignored until the cause is fixed")


# --- lookups ------------------------------------------------------------------------------

def _active(zones: Sequence[Zone], ip: IPAddress) -> list[Zone]:
    """The zones to query for ``ip``: none for private, loopback and link-local addresses
    (they would leak internal addresses and burn the resolver's query quota)."""
    if is_private(ip):
        return []
    return [z for z in zones if ip.version == 4 or z.ipv6]


def _key(ctx: CheckContext, prefix: str, zone: str) -> str:
    """A session lookup, or for a relay session one of the transaction (its message's
    originating address)."""
    if ctx.session.relay:
        return f"t{ctx.txn.number if ctx.txn is not None else 0}:{prefix}:{zone}"
    return f"s:{prefix}:{zone}"


def _prefetch(ctx: CheckContext, trigger: Phase, prefix: str, zones: Sequence[Zone]) -> None:
    if trigger is (Phase.HEADER if ctx.session.relay else Phase.CONNECT):
        _start(ctx, prefix, zones)


def _start(ctx: CheckContext, prefix: str, zones: Sequence[Zone]) -> None:
    """Start the zone queries that are not running or done already. The checks call it too:
    a check that is off in the default policy but on for the recipient was not prefetched,
    since the prefetch at CONNECT sees the default policy (review I6)."""
    if ctx.services is None or ctx.lookups is None:
        return
    ip = ip_for(ctx)
    if ip is None:  # a relayed message without an originating address
        return
    for zone in _active(zones, ip):
        ctx.lookups.start_dns(_key(ctx, prefix, zone.name), ctx.services.dns,
                              query_name(ip, zone.name), "A")


async def _collect(ctx: CheckContext, prefix: str, zones: Sequence[Zone], timeout_s: float,
                   strict: bool = False) -> dict[str, Answer]:
    """The answers that arrived within ``timeout_s``; failed and missing ones are left out
    (their zones count as neutral), and so are those that ended LATE (ruling R36), unless
    ``strict``: an end-of-DATA check is then not evaluated (``Unevaluated``)."""
    lookups = ctx.lookups
    ip = ip_for(ctx)
    if lookups is None or ip is None:
        return {}
    names = [z.name for z in _active(zones, ip)]
    answers = await collect_answers(lookups, [_key(ctx, prefix, n) for n in names],
                                    timeout_s)
    found = {name: a for name, a in zip(names, answers, strict=True) if a is not None}
    late = sorted(name for name, a in found.items() if a.status == "late")
    if late and strict:
        raise Unevaluated(f"the {prefix} lookup of {','.join(late)} ended late")
    return {name: a for name, a in found.items() if a.status != "late"}


def _report_error(ctx: CheckContext, zone: str, answer: Answer) -> None:
    services = ctx.services
    if services is None:
        return
    code = next((v for v in answer.values if v.startswith("127.255.255.")
                 or (zone == _DNSWL and v == "127.0.0.255")), answer.values[0])
    services.dnsbl_alerts.error(zone, code)
    services.health("dnsbl_error")


def _timeout(ctx: CheckContext, check: str) -> float:
    return cast(int, ctx.setting(f"checks.{check}.timeout_ms")) / 1000


# --- checks -------------------------------------------------------------------------------

class DnsblCheck:
    """Weighted blocklist lookups; every listing zone adds ``weight × dnsbl.max_weight``."""

    name = "dnsbl"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        _prefetch(ctx, trigger, "dnsbl", zones_of(ctx, "dnsbl.zones"))

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        zones = zones_of(ctx, "dnsbl.zones")
        _start(ctx, "dnsbl", zones)
        answers = await _collect(ctx, "dnsbl", zones, wait_budget(_timeout(ctx, "dnsbl")),
                                 strict=True)
        max_weight = cast(int, ctx.setting("dnsbl.max_weight"))
        max_hits = cast(int, ctx.setting("dnsbl.max_hits"))
        listing: list[str] = []
        total = 0.0
        for zone in zones:
            answer = answers.get(zone.name)
            if answer is None or answer.status != "ok":
                continue
            values = answer.values
            if ctx.session.relay:  # an originating address: PBL answers do not list it
                values = tuple(v for v in values if not is_pbl(zone.name, [v]))
            verdict = classify(zone.name, values)
            if verdict == "error":
                _report_error(ctx, zone.name, answer)
            elif verdict == "listed":
                listing.append(zone.name)
                total += zone.weight * max_weight
        if not listing:
            return NEUTRAL
        names = ",".join(listing)
        if ctx.txn is not None:
            ctx.txn.log["dnsbl"] = names
        if total + _EPSILON >= max_weight or len(listing) >= max_hits:
            return CheckResult(
                True, msg_score=cast(int, ctx.setting("checks.dnsbl.score_listed")),
                ip_score=cast(int, ctx.setting("checks.dnsbl.ip_score_listed")),
                reason=f"listed in {names}", ip_net=net_for(ctx))
        return CheckResult(
            True, msg_score=cast(int, ctx.setting("checks.dnsbl.score_partial")),
            ip_score=cast(int, ctx.setting("checks.dnsbl.ip_score_partial")),
            score_only=True, reason=f"partially listed in {names}", ip_net=net_for(ctx))


async def _trust(ctx: CheckContext, timeout_s: float | None = None, strict: bool = False
                 ) -> tuple[int, str] | None:
    """The highest trust level (0-3) and its zone over the RWL zones, or None; the answers
    are awaited for ``timeout_s`` (default: ``checks.rwl.timeout_ms`` less a margin, so that
    the rwl check keeps the answers that arrived before the engine ends it). ``strict``: a
    LATE answer is not evaluated (``_collect``)."""
    zones = zones_of(ctx, "rwl.zones")
    wait_s = wait_budget(_timeout(ctx, "rwl")) if timeout_s is None else timeout_s
    answers = await _collect(ctx, "rwl", zones, wait_s, strict)
    best: tuple[int, str] | None = None
    for zone in zones:
        answer = answers.get(zone.name)
        if answer is None or answer.status != "ok":
            continue
        verdict = classify(zone.name, answer.values)
        if verdict == "error":
            _report_error(ctx, zone.name, answer)
            continue
        if verdict != "listed":
            continue
        for _, _, _, last in _loopback_codes(answer.values):
            if last > 3:  # DNSWL trust is 0-3; anything else is not a valid listing
                continue
            trust = last
            if best is None or trust > best[0]:
                best = (trust, zone.name)
    return best


async def rwl_trust(ctx: CheckContext, timeout_s: float | None = None) -> int | None:
    """The highest RWL trust level of the client (in a relay session: of the message's
    originating address), or ``None`` (not listed, no lookups, timeout, a LATE answer or
    error: before DATA lateness reads as before, decision 1). The answers
    are awaited for ``timeout_s`` (default: ``checks.rwl.timeout_ms``). Greylisting uses it
    at RCPT, where the recipient's policy decides: when the ``rwl`` check is on for the
    recipient, the queries start here if the prefetch did not start them; when it is off,
    no new query is made."""
    if ctx.setting("checks.rwl.mode") != "off":
        _start(ctx, "rwl", zones_of(ctx, "rwl.zones"))
    found = await _trust(ctx, timeout_s)
    return None if found is None else found[0]


class RwlCheck:
    """DNS allowlist: a trust level 1-3 earns ``bonus_low``, ``bonus_medium`` or ``bonus_high``."""

    name = "rwl"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        _prefetch(ctx, trigger, "rwl", zones_of(ctx, "rwl.zones"))

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        _start(ctx, "rwl", zones_of(ctx, "rwl.zones"))
        found = await _trust(ctx, strict=True)
        if found is None or found[0] == 0:
            return NEUTRAL
        trust, zone = found
        level = ("low", "medium", "high")[trust - 1]
        bonus = cast(int, ctx.setting(f"checks.rwl.bonus_{level}"))
        if bonus == 0:
            return NEUTRAL
        return CheckResult(False, bonus=bonus, reason=f"RWL trust {trust} ({zone})")
