# SPDX-License-Identifier: GPL-3.0-or-later
"""Builders of the application's components from a configuration snapshot."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import os
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.psl import PublicSuffixList
from asspng.checks.base import CheckContext
from asspng.checks.dnsbl import DnsblAlerts
from asspng.checks.droplist import DropList
from asspng.checks.engine import CheckEngine
from asspng.checks.penalty_box import PenaltyBox
from asspng.checks.pool import CheckPool
from asspng.checks.regex_pool import RegexPool
from asspng.checks.registry import default_checks
from asspng.checks.services import CheckServices, listener_addresses
from asspng.checks.trust import Trust
from asspng.config.errors import ConfigError
from asspng.config.model import ConfigSnapshot, ListenerConfig
from asspng.config.policy import PolicyResolver
from asspng.db.lists import ListRepository
from asspng.db.migrate import HEAD_REVISION, current_revision
from asspng.db.repository import DatabaseDomainSource
from asspng.domains.index import DomainEntry, DomainIndex, load_snapshot
from asspng.domains.refresher import DomainHolder, DomainRefresher
from asspng.lists.live import Lists
from asspng.lists.model import Batch, Loaded
from asspng.lists.refresher import ListRefresher, use_list_snapshot
from asspng.log.debug import DebugLog, DebugRules
from asspng.net.dns import PtrResolver
from asspng.net.lookup import Dns
from asspng.proxy.backend import Backend, SmtpBackend
from asspng.proxy.buffer import purge_spool
from asspng.proxy.session_util import config_int, config_seconds, config_text
from asspng.replies.keyfile import first_enabled
from asspng.replies.tokens import Tokens
from asspng.service.alerts import Alerter
from asspng.service.app_tasks import Alerts
from asspng.state.controller import StateController, StateMode
from asspng.state.memory_store import MemoryStore
from asspng.state.redis_store import RedisStore

_log = logging.getLogger("asspng.service")

SNAPSHOT_FILE = "local-domains.json"
LIST_SNAPSHOT_FILE = "lists.json"
TOKEN_RECORD_FILE = "tokens.json"


@dataclass(frozen=True)
class Runtime:
    """What a reload replaces as a whole; each session keeps the one it started with."""

    config: ConfigSnapshot
    policies: PolicyResolver
    penalty_box: PenaltyBox
    engine: CheckEngine
    services: CheckServices


def build_runtime(config: ConfigSnapshot, state: StateController, clock: Callable[[], float],
                  on_check_error: Callable[[str, BaseException], None],
                  services: CheckServices,
                  on_check_timeout: Callable[[str, BaseException], None] | None = None
                  ) -> Runtime:
    """Policies, penalty box and check engine of ``config``; ``services`` are the check
    services built for it (``build_services``). The engine reports failed checks to
    ``on_check_error`` and checks that timed out or found the pool full to
    ``on_check_timeout``."""
    number = partial(config_int, config)
    box = PenaltyBox(
        state, threshold=number("penalty_box.threshold"),
        score_cap=number("penalty_box.score_cap"), score_ttl_s=number("penalty_box.score_ttl"),
        ladder_s=_durations(config, "penalty_box.ladder"),
        history_s=number("penalty_box.history"), clock=clock)

    async def add_ip_score(ctx: CheckContext, points: int, reason: str,
                           net: str) -> None:
        await box.add_score(net, points, reason)

    return Runtime(config, PolicyResolver(config), box,
                   CheckEngine(default_checks(box, services), add_ip_score, on_check_error,
                               on_check_timeout, trust=Trust()),
                   services)


def build_services(config: ConfigSnapshot, *, dns: Dns, pool: CheckPool,
                   spf_pool: CheckPool, dkim: DkimPool, regex_pool: RegexPool,
                   psl: PublicSuffixList, domains: Callable[[], DomainIndex],
                   alert: Callable[[str, str], None],
                   health: Callable[[str], None],
                   dnsbl_alerts: DnsblAlerts,
                   ptr: PtrResolver,
                   droplist: DropList | None = None,
                   lists: Lists | None = None,
                   tokens: Tokens | None = None) -> CheckServices:
    """The check services of ``config`` around the application's DNS resolver, check pool,
    SPF pool, DKIM and regex worker pools, public suffix list, PTR resolver and lists (they
    live as long as the application). ``tokens`` come from ``open_tokens``."""
    return CheckServices(dns=dns, pool=pool, spf_pool=spf_pool, dkim=dkim,
                         regex_pool=regex_pool, psl=psl,
                         domains=domains,
                         hostname=config_text(config, "hostname"),
                         listener_addresses=listener_addresses(config.listeners),
                         alert=alert, health=health, regex=config.regex,
                         droplist=droplist or DropList.empty(), dnsbl_alerts=dnsbl_alerts,
                         ptr=ptr, lists=lists or Lists(), tokens=tokens or Tokens())


def open_tokens(config: ConfigSnapshot, now: float, running: Tokens = Tokens()) -> Tokens:
    """The token keys of ``config`` and the time tokens were first enabled, which a record in the
    cache directory keeps; a reload passes the ``running`` tokens, for when there is no record.
    Without a usable key the record goes: mail leaves without a token, so the next key starts a
    new grace period. Reads and writes files; never raises."""
    record = Path(config_text(config, "paths.cache")) / TOKEN_RECORD_FILE
    keys = config.token_keys
    if keys:
        return Tokens(keys, first_enabled(record, keys, now, running))
    _log.warning("no usable token keys (%s): outgoing mail gets no token and bounces are not "
                 "judged", keys.problem)
    try:
        record.unlink(missing_ok=True)
    except OSError as exc:
        _log.warning("cannot remove %s: %s", record, type(exc).__name__)
    return Tokens()


def build_state(config: ConfigSnapshot, clock: Callable[[], float],
                on_change: Callable[[StateMode, StateMode, str], None]
                ) -> tuple[RedisStore, StateController]:
    """The Redis store and the degraded-mode controller around it (spec 6)."""
    number = partial(config_int, config)
    redis = RedisStore(config_text(config, "redis.url"), config_text(config, "redis.key_prefix"),
                       number("redis.op_timeout_ms") / 1000)
    state = StateController(
        redis, MemoryStore(number("state.memory_max_entries"), clock),
        failures_to_degrade=number("state.failures_to_degrade"),
        unreachable_s=config_seconds(config, "state.unreachable_to_degrade_s"),
        strict=config_text(config, "state.on_redis_failure") == "tempfail",
        clock=clock, on_change=on_change)
    return redis, state


def build_alerter(config: ConfigSnapshot) -> Alerter:
    text = partial(config_text, config)
    return Alerter(email=text("alerts.email"), webhook=text("alerts.webhook"),
                   smtp_server=text("alerts.smtp_server"),
                   min_interval_s=config_int(config, "alerts.min_interval"), clock=time.time,
                   instance=text("instance"), sender=f"assp-ng@{text('hostname')}")


def build_debug(config: ConfigSnapshot, clock: Callable[[], float],
                on_full: Callable[[], None]) -> tuple[DebugRules, DebugLog]:
    """The debug rules (kept in ``paths.run``) and the debug log; ``on_full`` runs on the
    log's writer thread."""
    number = partial(config_int, config)
    rules = DebugRules(
        Path(config_text(config, "paths.run")) / "debug-rules.json", clock,
        default_s=number("debug.default_duration"), max_s=number("debug.max_duration"),
        max_all_s=number("debug.max_duration_all"))
    log = DebugLog(Path(config_text(config, "paths.log_dir")) / "debug.log",
                   number("debug.max_size_mb") * 1024 * 1024, on_full)
    return rules, log


def smtp_backend(config: ConfigSnapshot, listener: ListenerConfig) -> Backend:
    """The real backend connection to the listener's MTA."""
    return SmtpBackend(listener.backend_host, listener.backend_port,
                       connect_timeout_s=config_seconds(config, "timeouts.backend_connect"),
                       banner_timeout_s=config_seconds(config, "timeouts.backend_banner"))


def prepare_directories(config: ConfigSnapshot) -> None:
    """Create the spool (0700), cache and run directories; empty the spool (spec 9)."""
    spool = Path(config_text(config, "paths.spool"))
    spool.mkdir(mode=0o700, parents=True, exist_ok=True)
    for key in ("paths.cache", "paths.run"):
        Path(config_text(config, key)).mkdir(parents=True, exist_ok=True)
    purged = purge_spool(spool)
    if purged:
        _log.info("removed %d leftover spool files", purged)


def host_port(config: ConfigSnapshot, key: str) -> tuple[str, int]:
    """A ``host:port`` or ``[ipv6]:port`` setting; ``ConfigError`` when malformed."""
    text = config_text(config, key)
    host, sep, port = text.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not sep or not host or not port.isdigit() or int(port) > 65535:
        raise ConfigError(f"{key} {text!r} must look like host:port or [ipv6]:port")
    return host, int(port)


def journal_wanted() -> bool:
    """True when stderr is the journal stream systemd connected (``JOURNAL_STREAM``)."""
    try:
        st = os.fstat(sys.stderr.fileno())
        if os.environ.get("JOURNAL_STREAM") != f"{st.st_dev}:{st.st_ino}":
            return False
        return importlib.util.find_spec("systemd.journal") is not None
    except (OSError, ValueError, AttributeError, ImportError):
        return False


def _durations(config: ConfigSnapshot, key: str) -> tuple[int, ...]:
    value = config.get(key)
    if not isinstance(value, tuple) or not all(isinstance(v, int) for v in value):
        raise TypeError(f"setting {key} is not a list of durations")
    return value


class _SchemaMismatch(Exception):
    """The database has another schema revision; nothing is read from it or written to it."""


class SchemaGate:
    """The check that the database has the schema of this version, which the local domains and
    the lists share: the server is asked, and a mismatch alerted, once.

    The revision is read at start. When the database is unreachable then, it is read before the
    first statement instead, in the thread that runs it. A mismatch stands until a restart.
    """

    def __init__(self, alerts: Alerts) -> None:
        self._alerts = alerts
        self._url = ""  # set by the first ``matches``
        self._unchecked = False  # set by ``matches``, cleared by ``check`` in a thread
        self._mismatch: str | None = None  # the alert message, once a mismatch is found
        self._alerted = False

    async def matches(self, url: str) -> bool:
        """At start: whether the database may be used, as far as that is known. An unreachable
        one may: its user retries, calls ``check`` first and has a snapshot."""
        if not self._url:
            self._url = url
            try:
                await asyncio.to_thread(self._read)
            except _SchemaMismatch:
                self._report()
            except Exception as exc:
                _log.warning("cannot read the database schema revision: %s; it is checked "
                             "before the first load", type(exc).__name__)
                self._unchecked = True
        return self._mismatch is None

    def check(self) -> None:
        """Before a statement, in its thread: raises ``_SchemaMismatch``, or the error of a
        database that is still unreachable. Two threads that get here together find the same."""
        if self._mismatch is not None:
            raise _SchemaMismatch
        if self._unchecked:
            self._read()
            self._unchecked = False

    def load_failed(self, down_s: float) -> None:
        """Raise the alert for a failed load: the outage, or (once) the mismatch."""
        if self._mismatch is None:
            self._alerts.database_down(down_s)
        elif not self._alerted:
            self._report()

    def _read(self) -> None:
        revision = current_revision(self._url)
        if revision != HEAD_REVISION:
            self._mismatch = (
                f"database schema revision {revision or 'none'} does not match "
                f"{HEAD_REVISION}; local domains and lists come from their snapshots until "
                "'assp-ng db upgrade' has run and the service is restarted")
            raise _SchemaMismatch

    def _report(self) -> None:
        assert self._mismatch is not None
        self._alerted = True
        _log.error("%s", self._mismatch)
        self._alerts.send("schema-mismatch", self._mismatch)


class LocalDomains:
    """The local domains of the relay decision (spec 5.8): from the database, kept fresh by
    ``refresher``, or without a usable database from the snapshot; with neither they are
    unavailable. ``holder`` is what the sessions ask."""

    def __init__(self, config: ConfigSnapshot, alerts: Alerts,
                 gate: SchemaGate | None = None) -> None:
        self.holder = DomainHolder()
        self.db_ok = True
        self.refresher: DomainRefresher | None = None
        self._config = config
        self._gate = gate or SchemaGate(alerts)
        self._source: DatabaseDomainSource | None = None

    async def start(self) -> None:
        """Load the domains; ``refresher`` is set when the database is usable."""
        config = self._config
        snapshot = Path(config_text(config, "paths.cache")) / SNAPSHOT_FILE
        url = config_text(config, "database.url")
        if not url or not await self._gate.matches(url):
            self.db_ok = not url
            await self._load_snapshot(snapshot)
            return
        self._source = DatabaseDomainSource(url)
        self.refresher = DomainRefresher(
            partial(self._load, self._source), self.holder, snapshot,
            config_int(config, "domains.refresh_interval_s"), self._on_db_down)
        await self.refresher.refresh()

    def close(self) -> None:
        if self._source is not None:
            self._source.close()

    async def _load_snapshot(self, path: Path) -> None:
        entries = await asyncio.to_thread(load_snapshot, path)
        if entries is None:
            _log.warning("no local domains (no database and no snapshot at %s): mail for "
                         "them is deferred", path)
            return
        self.holder.index = DomainIndex(entries)
        self.holder.origin = "snapshot"
        _log.info("local domains loaded from the snapshot (%d entries)", len(entries))

    def _load(self, source: DatabaseDomainSource) -> list[DomainEntry]:
        """The refresher's loader; runs in a worker thread. A schema mismatch fails every
        load, so the refresher keeps the snapshot, as when the mismatch is found at start."""
        self._gate.check()
        entries = source.load()
        self.db_ok = True
        return entries

    def _on_db_down(self, down_s: float) -> None:
        self.db_ok = False
        self._gate.load_failed(down_s)


class ProxyLists:
    """The address and IP lists (lists design 3.4). ``lists`` is what the checks ask, the same
    object for every configuration; ``refresher`` keeps it and the database in step. Without a
    usable database there is no refresher: with another schema the entries come from the
    snapshot, and with no database configured the lists start empty."""

    def __init__(self, config: ConfigSnapshot, alerts: Alerts, gate: SchemaGate, *,
                 publish: Callable[[], Awaitable[None]], count: Callable[[str], None],
                 clock: Callable[[], float] = time.time) -> None:
        self.lists = Lists(clock=clock, on_drop=count)
        self.refresher: ListRefresher | None = None
        self._config = config
        self._gate = gate
        self._publish = publish
        self._count = count  # an event for the health counters
        self._repo: ListRepository | None = None

    async def start(self) -> None:
        """Load the entries; ``refresher`` is set when the database is usable."""
        config = self._config
        url = config_text(config, "database.url")
        if not url:
            return
        snapshot = Path(config_text(config, "paths.cache")) / LIST_SNAPSHOT_FILE
        if not await self._gate.matches(url):
            await use_list_snapshot(self.lists, snapshot)
            return
        self._repo = _GatedListRepository(url, config_text(config, "instance"), self._gate)
        self.refresher = ListRefresher(self._repo, self.lists, snapshot, self._gate.load_failed,
                                       self._publish, self._count)
        await self.refresher.refresh()

    async def close(self) -> None:
        """Write what still waits, for at most 5 s. The loops have been stopped."""
        if self.refresher is not None:
            await self.refresher.close()
        if self._repo is not None:
            self._repo.close()
        lost = self.lists.unwritten()
        if lost:
            _log.warning("%d list changes were not written to the database and are lost", lost)


class _GatedListRepository(ListRepository):
    """The repository as the refresher uses it: the schema is checked first. (``changes`` only
    follows a successful ``load``.)"""

    def __init__(self, url: str, instance: str, gate: SchemaGate) -> None:
        super().__init__(url, instance)
        self._gate = gate

    def load(self) -> Loaded:
        self._gate.check()
        return super().load()

    def write(self, batch: Batch) -> int:
        self._gate.check()
        return super().write(batch)

    def purge(self) -> int:
        self._gate.check()
        return super().purge()
