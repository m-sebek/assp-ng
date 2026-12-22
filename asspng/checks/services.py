# SPDX-License-Identifier: GPL-3.0-or-later
"""What the checks share across sessions, built for each configuration (reload).

The DNS resolver, the check thread pool, the SPF thread pool, the DKIM worker pool and the
regex worker pool live as long as the application; the rest follows the configuration.
Sessions get the services through ``SessionDeps`` and the checks through
``CheckContext.services``.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.psl import PublicSuffixList
from asspng.checks.dnsbl import DnsblAlerts
from asspng.checks.droplist import DropList
from asspng.checks.pool import CheckPool
from asspng.checks.regex_pool import RegexPool
from asspng.checks.regexfile import RegexLibrary
from asspng.config.model import ListenerConfig
from asspng.domains.index import DomainIndex
from asspng.lists.live import Lists
from asspng.net.dns import PtrResolver
from asspng.net.ipnet import IPAddress, parse_ip
from asspng.net.lookup import Dns
from asspng.replies.tokens import Tokens


@dataclass
class CheckServices:
    """``pool`` runs the blocking check work in threads (the message parse), ``spf_pool``
    evaluates SPF in threads of its own (ruling R34: pyspf waits for DNS in its thread, so it
    never takes the others'), ``dkim`` verifies DKIM in worker processes (ruling R31) and
    ``regex_pool`` searches the content checks' regex files in worker processes (ruling R39).
    ``domains()`` is the current local domain index, ``hostname``
    the proxy's own name,
    ``listener_addresses`` the specific addresses its listeners are bound to, ``alert(event,
    message)`` sends an alert and ``health(event)`` counts a health event; ``regex`` is the
    configuration's regex file library and ``droplist`` the Spamhaus DROP list (owned and
    reloaded by the application) and ``dnsbl_alerts`` the DNSBL error alert limiter (also owned
    by the application, so it survives configuration reloads). ``ptr`` is the core's
    forward-confirming PTR resolver, the one sessions use for their client; the checks use it
    for the originating address of relayed mail (spec 5.4). ``lists`` holds the address and IP
    lists (owned by the application as well: unwritten entries survive a reload). ``tokens``
    are the keys of the thread tokens; a reload replaces them after it built the checks, so a
    check asks for them each time."""

    dns: Dns
    pool: CheckPool
    spf_pool: CheckPool
    dkim: DkimPool
    regex_pool: RegexPool
    psl: PublicSuffixList
    domains: Callable[[], DomainIndex]
    hostname: str
    listener_addresses: frozenset[IPAddress]
    alert: Callable[[str, str], None]
    health: Callable[[str], None]
    regex: RegexLibrary
    droplist: DropList
    dnsbl_alerts: DnsblAlerts
    ptr: PtrResolver
    lists: Lists = field(default_factory=Lists)
    tokens: Tokens = Tokens()


def listener_addresses(listeners: Iterable[ListenerConfig]) -> frozenset[IPAddress]:
    """The bind addresses of the listeners' enabled families; the unspecified ones (0.0.0.0,
    ::) name no address of their own and are left out."""
    found: set[IPAddress] = set()
    for listener in listeners:
        for enabled, text in ((listener.ipv4, listener.bind4), (listener.ipv6, listener.bind6)):
            if not enabled:
                continue
            address = parse_ip(text)
            if not address.is_unspecified:
                found.add(address)
    return frozenset(found)
