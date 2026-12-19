# SPDX-License-Identifier: GPL-3.0-or-later
"""Spamhaus DROP ("Don't Route Or Peer"): networks that must never connect.

``assp-ng droplist update`` downloads the list into ``<paths.cache>/droplist.json``; the proxy
reloads that file when it changes. A connection from a listed network is refused at CONNECT; a
message relayed from one by a relay network (spec 5.4) is refused at HEADER.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import time
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Any, cast

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.relay import ip_for, net_for
from asspng.config.model import ConfigSnapshot
from asspng.net.ipnet import IPAddress
from asspng.proxy.session_util import config_text
from asspng.smtp.replies import Reply

_log = logging.getLogger(__name__)

# Source: https://www.spamhaus.org/blocklists/do-not-route-or-peer/ (JSON lines, one object
# with a "cidr" key per network and a final {"type": "metadata", ...} line); checked 2026-11-20.
DROP_V4_URL = "https://www.spamhaus.org/drop/drop_v4.json"
DROP_V6_URL = "https://www.spamhaus.org/drop/drop_v6.json"
FETCH_TIMEOUT_S = 30
FETCH_DEADLINE_S = 60
MAX_BODY_BYTES = 8 * 1024 * 1024
MIN_NETWORKS = 100
STALE_AFTER_S = 7 * 86400
STALE_ALERT_EVERY_S = 86400

R_DROPLIST = Reply.of(554, "5.7.1 Access denied")


def droplist_path(config: ConfigSnapshot) -> Path:
    return Path(config_text(config, "paths.cache")) / "droplist.json"


class DropList:
    """An immutable set of networks; ``updated`` is the modification time of its file."""

    def __init__(self, networks: list[IPv4Network | IPv6Network], updated: float = 0.0) -> None:
        self.updated = updated
        self._by_prefix: dict[tuple[int, int], set[int]] = {}
        for net in networks:
            self._by_prefix.setdefault((net.version, net.prefixlen), set()).add(
                int(net.network_address))
        self._prefixes = {4: sorted(p for v, p in self._by_prefix if v == 4),
                          6: sorted(p for v, p in self._by_prefix if v == 6)}
        self._count = len(networks)
        self._warned = False

    @classmethod
    def empty(cls) -> DropList:
        return cls([])

    @classmethod
    def load(cls, path: Path) -> DropList:
        """Read the file; ``ValueError`` (or ``OSError``) when it is missing or malformed."""
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            texts = data["networks"]
            if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
                raise ValueError("networks must be a list of strings")
            networks = [ip_network(t, strict=True) for t in texts]
            updated = path.stat().st_mtime
        except (json.JSONDecodeError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise ValueError(f"bad drop list file: {type(exc).__name__}") from None
        return cls(networks, updated)

    def __len__(self) -> int:
        return self._count

    def contains(self, ip: IPAddress) -> bool:
        bits = ip.max_prefixlen
        value = int(ip)
        for prefix in self._prefixes[ip.version]:
            host_bits = bits - prefix
            if (value >> host_bits) << host_bits in self._by_prefix[(ip.version, prefix)]:
                return True
        return False

    def reload_if_changed(self, path: Path) -> DropList:
        """The list read from ``path`` when its mtime differs; ``self`` when unchanged or
        unreadable (a warning is logged once per list)."""
        try:
            if path.stat().st_mtime == self.updated:
                return self
            return DropList.load(path)
        except (OSError, ValueError) as exc:
            if not self._warned:
                self._warned = True
                _log.warning("drop list %s not reloaded: %s", path, type(exc).__name__)
            return self


class DroplistCheck:
    """A client on the Spamhaus DROP list, checked at CONNECT unless the lists vouch for the
    client (lists design, spec 5.4). A relay session is checked at HEADER instead, for each
    message's originating address (neutral when it is unknown)."""

    name = "droplist"
    phases = frozenset({Phase.CONNECT, Phase.HEADER})
    exempt = frozenset({"trusted"})

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        services = ctx.services
        relay = ctx.session.relay
        if services is None or phase is not (Phase.HEADER if relay else Phase.CONNECT):
            return NEUTRAL
        if ctx.session.vouched and not relay:
            return NEUTRAL
        ip = ip_for(ctx)
        if ip is None or not services.droplist.contains(ip):
            return NEUTRAL
        who = "originating" if relay else "client"
        return CheckResult(True, reason=f"{who} network on Spamhaus DROP", reply=R_DROPLIST,
                           ip_net=net_for(ctx))


class StaleWatch:
    """Alerts ``droplist-stale`` when the list is older than 7 days, at most once per 24 h."""

    def __init__(self, alert: Callable[[str, str], None], clock: Callable[[], float]) -> None:
        self._alert = alert
        self._clock = clock
        self._last = -float(STALE_ALERT_EVERY_S)
        self._warned_missing = False

    def check(self, droplist: DropList) -> None:
        if not droplist.updated:  # never loaded: the check is neutral, nothing to alert about
            if not self._warned_missing:
                self._warned_missing = True
                _log.warning("no Spamhaus DROP data yet: run assp-ng droplist update")
            return
        now = self._clock()
        if now - droplist.updated <= STALE_AFTER_S:
            return
        if now - self._last < STALE_ALERT_EVERY_S:
            return
        self._last = now
        self._alert("droplist-stale", "the Spamhaus DROP list has not been updated for more "
                    "than 7 days; check the assp-ng-droplist timer")


# --- download and file format (assp-ng droplist update) ---------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The pinned URLs answer directly: any redirect is a failure."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        raise OSError("unexpected redirect")


def fetch_text(url: str, opener: Any = None, *, clock: Callable[[], float] = time.monotonic
               ) -> str:
    """Download ``url`` (HTTPS only, no redirects) and return its text; raises ``OSError`` on
    failure, when the body exceeds 8 MiB or the whole download takes more than 60 s."""
    if not url.startswith("https://"):
        raise OSError("only https URLs are fetched")
    if opener is None:
        opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "assp-ng"})
    deadline = clock() + FETCH_DEADLINE_S
    body = bytearray()
    with opener.open(request, timeout=FETCH_TIMEOUT_S) as response:
        while True:
            chunk = cast(bytes, response.read(65536))
            if not chunk:
                break
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                raise OSError("response too large")
            if clock() > deadline:
                raise OSError("download too slow")
    return bytes(body).decode("utf-8")


def parse_drop_lines(text: str) -> list[str]:
    """The CIDRs of a Spamhaus JSON-lines list; strict: ``ValueError`` on any bad line."""
    found: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            raise ValueError(f"line {number} is not JSON") from None
        if not isinstance(obj, dict):
            raise ValueError(f"line {number} is not an object")
        if obj.get("type") == "metadata":
            continue
        cidr = obj.get("cidr")
        if not isinstance(cidr, str):
            raise ValueError(f"line {number} has no cidr")
        try:
            found.append(str(ip_network(cidr, strict=True)))
        except ValueError:
            raise ValueError(f"line {number} has an invalid network") from None
    return found


def render(networks: list[str], now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).replace(microsecond=0).isoformat()
    return json.dumps({"updated": stamp, "networks": networks}) + "\n"


def write_atomic(path: Path, text: str, owner: tuple[int, int] | None) -> None:
    """Write ``text`` to ``path`` via a temporary file in the same directory (mode 0644)."""
    fd, tmp = tempfile.mkstemp(prefix=".droplist.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        if owner is not None:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
