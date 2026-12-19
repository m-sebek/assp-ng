# SPDX-License-Identifier: GPL-3.0-or-later
"""Which list entry is in effect, answered from memory (pure: no I/O).

Addresses and mailboxes are passed in as ``Address.key`` gives them, IP addresses as
``parse_ip`` does; nothing is normalised here. Entries carry stored patterns
(``parse_pattern``). The index is used from one thread.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from ipaddress import ip_network

from asspng.lists.model import SERVER, EntryKey, ListEntry, ListName, scopes_of
from asspng.net.ipnet import IPAddress

# In the order in which they win within one scope and pattern (spec 3.3).
_ADDRESS_LISTS = (ListName.BLACKLIST, ListName.NOPROCESSING, ListName.WHITELIST)
_NETWORK_LISTS = (ListName.BLACKLISTIP, ListName.NOPROCESSINGIP, ListName.WHITELISTIP)
_TRUSTED_NETWORKS = (ListName.NOPROCESSINGIP, ListName.WHITELISTIP)

_REMEMBERED = 16  # addresses; a message names at most four
_Network = tuple[int, int, int]  # IP version, prefix length, the network's leading bits


class _Sizes:
    """The distinct sizes of the stored patterns, largest first: only these are looked up."""

    def __init__(self) -> None:
        self._counts: Counter[int] = Counter()
        self.ordered: list[int] = []

    def add(self, size: int) -> None:
        self._counts[size] += 1
        if self._counts[size] == 1:
            self.ordered = sorted(self._counts, reverse=True)

    def remove(self, size: int) -> None:
        self._counts[size] -= 1
        if not self._counts[size]:
            del self._counts[size]
            self.ordered = sorted(self._counts, reverse=True)


class ListIndex:
    """All entries of all lists.

    One flat dictionary holds them: most mailboxes have few entries, and a dictionary per
    mailbox would cost more than the entries in it. Networks are few and are also kept by
    their leading bits, each with its entries by list and scope.
    """

    def __init__(self, entries: Iterable[ListEntry] = ()) -> None:
        self._entries: dict[EntryKey, ListEntry] = {}
        self._parents: Counter[str] = Counter()  # the entries of each "@.domain" pattern
        self._suffixes = _Sizes()  # lengths of the domains of these patterns
        self._patterns: dict[str, list[str]] = {}  # of the addresses asked for last
        self._networks: dict[_Network, dict[tuple[ListName, str], ListEntry]] = {}
        self._prefixes = {4: _Sizes(), 6: _Sizes()}
        for entry in entries:
            self.put(entry)

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[ListEntry]:
        return list(self._entries.values())

    def get(self, key: EntryKey) -> ListEntry | None:
        return self._entries.get(key)

    def put(self, entry: ListEntry) -> None:
        """Add an entry, or replace the one with the same key."""
        key = entry.key
        network = _network(entry.pattern) if entry.list.is_ip else None
        self.drop(key)  # also frees the old key, whose strings are copies of the new ones
        self._entries[key] = entry
        if network is not None:
            if network not in self._networks:
                self._networks[network] = {}
                self._prefixes[network[0]].add(network[1])
            self._networks[network][entry.list, entry.scope] = entry
        elif entry.pattern.startswith("@."):
            self._parents[entry.pattern] += 1
            if self._parents[entry.pattern] == 1:
                self._suffixes.add(len(entry.pattern) - 2)
                self._patterns.clear()

    def drop(self, key: EntryKey) -> None:
        """Remove an entry; an unknown key is ignored."""
        if self._entries.pop(key, None) is None:
            return
        name, pattern, scope = key
        if name.is_ip:
            network = _network(pattern)
            del self._networks[network][name, scope]
            if not self._networks[network]:
                del self._networks[network]
                self._prefixes[network[0]].remove(network[1])
        elif pattern.startswith("@."):
            self._parents[pattern] -= 1
            if not self._parents[pattern]:
                del self._parents[pattern]
                self._suffixes.remove(len(pattern) - 2)
                self._patterns.clear()

    def effective(self, address: str, mailbox: str, now: float) -> ListEntry | None:
        """The blacklist, noprocessing or whitelist entry in effect for a sender (spec 3.3).

        ``mailbox`` is the recipient, ``"@domain"`` for a domain scope or ``""`` for the
        server scope."""
        return self._address_entry(_ADDRESS_LISTS, address, mailbox, now)

    def effective_ip(self, ip: IPAddress, mailbox: str, now: float) -> ListEntry | None:
        """The same for an IP address and the three IP lists."""
        return self._network_entry(_NETWORK_LISTS, ip, mailbox, now)

    def redlisted(self, address: str, mailbox: str, now: float) -> bool:
        return self._address_entry((ListName.REDLIST,), address, mailbox, now) is not None

    def nodelay(self, ip: IPAddress, mailbox: str, now: float) -> ListEntry | None:
        """The nodelayip entry in effect; the other IP lists do not matter to it."""
        return self._network_entry((ListName.NODELAYIP,), ip, mailbox, now)

    def vouched(self, ip: IPAddress, now: float) -> bool:
        """Whether the server scope trusts this client, whoever the recipient is."""
        entry = self.effective_ip(ip, "", now)
        return entry is not None and entry.list in _TRUSTED_NETWORKS

    def has_narrower_ip(self, ip: IPAddress, now: float) -> bool:
        """Whether some domain or mailbox has a live whitelistip or noprocessingip entry."""
        return any(name in _TRUSTED_NETWORKS and scope != SERVER and entry.live(now)
                   for found in self._containing(ip)
                   for (name, scope), entry in found.items())

    def _address_entry(self, names: tuple[ListName, ...], address: str, mailbox: str,
                       now: float) -> ListEntry | None:
        patterns = self._covering(address)
        return _first((self._entries.get((name, pattern, scope))
                       for scope in scopes_of(mailbox) for pattern in patterns for name in names),
                      now)

    def _network_entry(self, names: tuple[ListName, ...], ip: IPAddress, mailbox: str,
                       now: float) -> ListEntry | None:
        networks = self._containing(ip)
        return _first((found.get((name, scope))
                       for scope in scopes_of(mailbox) for found in networks for name in names),
                      now)

    def _covering(self, address: str) -> list[str]:
        """The patterns that cover an address, most specific first, of the parent domains only
        those that some entry has, and only those of a stored length are tried: a name with 126
        labels costs no more than a short one. The patterns are remembered until the stored
        parent domains change, because a message asks for the same few addresses for each of
        its recipients."""
        known = self._patterns.get(address)
        if known is not None:
            return known
        domain = address[address.rfind("@") + 1:]
        patterns = [address, f"@{domain}"]
        for size in self._suffixes.ordered:
            start = len(domain) - size
            if start == 0 or (start > 0 and domain[start - 1] == "."):
                parent = f"@.{domain[start:]}"
                if parent in self._parents:
                    patterns.append(parent)
        if len(self._patterns) >= _REMEMBERED:
            self._patterns.clear()
        self._patterns[address] = patterns
        return patterns

    def _containing(self, ip: IPAddress) -> list[dict[tuple[ListName, str], ListEntry]]:
        """The entries of each stored network that contains ``ip``, longest prefix first."""
        version, bits, value = ip.version, ip.max_prefixlen, int(ip)
        found = (self._networks.get((version, size, value >> (bits - size)))
                 for size in self._prefixes[version].ordered)
        return [entries for entries in found if entries is not None]


def _network(pattern: str) -> _Network:
    net = ip_network(pattern)
    return net.version, net.prefixlen, int(net.network_address) >> (
        net.max_prefixlen - net.prefixlen)


def _first(entries: Iterable[ListEntry | None], now: float) -> ListEntry | None:
    """The first live manual entry, or else the first live automatic one."""
    automatic = None
    for entry in entries:
        if entry is not None and entry.live(now):
            if not entry.auto:
                return entry
            if automatic is None:
                automatic = entry
    return automatic
