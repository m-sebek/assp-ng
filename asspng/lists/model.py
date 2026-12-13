# SPDX-License-Identifier: GPL-3.0-or-later
"""List entries, patterns and scopes (pure: no I/O)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv6Network, ip_network

from asspng.auth.psl import PublicSuffixList
from asspng.net.ipnet import IPNetwork, parse_cidr_strict
from asspng.smtp.address import AddressError, is_ldh_domain, normalize_domain, parse_path

SERVER = "server"
MAX_PATTERN = 320  # characters, as list_entry.pattern and .scope hold
MAX_SCOPE = 330
_V4_IN_V6 = 96


class ListName(StrEnum):
    WHITELIST = "whitelist"
    BLACKLIST = "blacklist"
    NOPROCESSING = "noprocessing"
    REDLIST = "redlist"
    WHITELISTIP = "whitelistip"
    BLACKLISTIP = "blacklistip"
    NOPROCESSINGIP = "noprocessingip"
    NODELAYIP = "nodelayip"

    @property
    def is_ip(self) -> bool:
        return self.value.endswith("ip")


EntryKey = tuple[ListName, str, str]


class ListError(ValueError):
    """A refused pattern or scope; the text is shown to the admin."""


@dataclass(frozen=True, slots=True)
class ListEntry:
    list: ListName
    pattern: str
    scope: str
    auto: bool = False
    expires_at: float | None = None

    @property
    def key(self) -> EntryKey:
        return (self.list, self.pattern, self.scope)

    def live(self, now: float) -> bool:
        return self.expires_at is None or self.expires_at > now


@dataclass(frozen=True)
class Loaded:
    entries: list[ListEntry]
    cursor: datetime


@dataclass(frozen=True)
class Changes:
    """``removed`` gives the time of each deletion, or None for an entry that expired."""

    entries: list[ListEntry]
    removed: Mapping[EntryKey, float | None]
    cursor: datetime


@dataclass(frozen=True)
class Sent:
    at: float
    expires_at: float


@dataclass(frozen=True)
class Batch:
    sent: Mapping[tuple[str, str], Sent]
    hits: Mapping[EntryKey, tuple[int, float]]


def parse_pattern(name: ListName, text: str, psl: PublicSuffixList) -> str:
    """The stored form of an admin-typed pattern; raises ListError with a sentence."""
    text = text.strip()
    if name.is_ip:
        return _parse_network(text)
    return _parse_address_pattern(text, psl)


def _parse_network(text: str) -> str:
    try:
        net: IPNetwork = parse_cidr_strict(text)
    except ValueError:
        raise ListError(
            "Not an IP address or network: write an address such as 203.0.113.7 or a network "
            "such as 203.0.113.0/24 with no host bits set.") from None
    if isinstance(net, IPv6Network) and net.network_address.ipv4_mapped is not None \
            and net.prefixlen >= _V4_IN_V6:
        net = ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - _V4_IN_V6}")
    if net.prefixlen == 0:
        raise ListError("A network with prefix length 0 would match every address.")
    return str(net)


def _parse_address_pattern(text: str, psl: PublicSuffixList) -> str:
    if len(text) > MAX_PATTERN:
        raise ListError(f"The pattern is longer than {MAX_PATTERN} characters.")
    if not text or any(c.isspace() or ord(c) < 32 or c in "<>" for c in text):
        raise ListError("Not an address pattern: use user@domain, @domain or @.domain.")
    if text.startswith("@"):
        dotted = text.startswith("@.")
        domain = _clean_domain(text[2:] if dotted else text[1:], psl, whole=True)
        stored = f"@.{domain}" if dotted else f"@{domain}"
    else:
        try:
            addr = parse_path(f"<{text}>")
            if addr is None or not addr.domain or f"{addr.local}@{addr.domain}" != text:
                raise AddressError("not a plain mailbox")
            domain = _clean_domain(addr.domain, psl, whole=False)
            stored = addr.key
        except AddressError:
            raise ListError(
                "Not an address pattern: use user@domain, @domain or @.domain.") from None
    if len(stored) > MAX_PATTERN:
        raise ListError(f"The pattern is longer than {MAX_PATTERN} characters.")
    return stored


def _clean_domain(domain: str, psl: PublicSuffixList, whole: bool) -> str:
    try:
        name = normalize_domain(domain)
    except AddressError:
        name = ""
    if not name or not is_ldh_domain(name):
        raise ListError("The domain is not a valid host name.")
    if whole and name == psl.public_suffix(name):
        raise ListError("A public suffix such as com or co.uk cannot be listed as a whole.")
    return name


def address_patterns(address: str) -> list[str]:
    """Every pattern covering a normalised address, most specific first. Cheap: no
    normalisation, one string slice per label."""
    at = address.rfind("@")
    domain = address[at + 1:]
    if not domain:
        return [address]
    result = [address, f"@{domain}"]
    while True:
        result.append(f"@.{domain}")
        dot = domain.find(".")
        if dot < 0:
            return result
        domain = domain[dot + 1:]


def covers(name: ListName, outer: str, inner: str) -> bool:
    """Whether pattern ``outer`` covers everything pattern ``inner`` covers."""
    if outer == inner:
        return True
    if name.is_ip:
        a, b = ip_network(outer), ip_network(inner)
        return a.version == b.version and b.subnet_of(a)  # type: ignore[arg-type]
    outer_at, inner_at = outer.rfind("@"), inner.rfind("@")
    if outer_at:  # a full address covers only itself
        return False
    outer_domain, inner_domain = outer[1:], inner[inner_at + 1:]
    if outer_domain.startswith("."):
        base = outer_domain[1:]
        inner_name = inner_domain.lstrip(".")
        return inner_name == base or inner_name.endswith("." + base)
    return inner_at >= 0 and not inner_domain.startswith(".") and inner_domain == outer_domain


def scopes_of(mailbox: str) -> tuple[str, ...]:
    """The scopes that apply to a normalised mailbox, narrowest first."""
    at = mailbox.rfind("@")
    domain = mailbox[at + 1:] if at >= 0 else ""
    if not domain:
        return (SERVER,)
    if at == 0:
        return (f"domain:{domain}", SERVER)
    return (f"user:{mailbox}", f"domain:{domain}", SERVER)


def scope_within(outer: str, inner: str) -> bool:
    """Whether scope ``outer`` includes scope ``inner``."""
    if outer == inner or outer == SERVER:
        return True
    if outer.startswith("domain:") and inner.startswith("user:"):
        return inner.rsplit("@", 1)[-1] == outer[len("domain:"):]
    return False
