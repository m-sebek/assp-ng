# SPDX-License-Identifier: GPL-3.0-or-later
"""Application helpers (``app_tasks``, ``app_build``): loops, alerts, memory watch, health
counters, control commands, the reload change report and the component builders."""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import logging
import os
import sqlite3
import sys
import time
from collections.abc import Coroutine, Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.psl import PublicSuffixList
from asspng.checks.base import CheckContext, Phase, SessionInfo
from asspng.checks.dnsbl import DnsblAlerts
from asspng.checks.pool import CheckPool
from asspng.checks.regex_pool import RegexPool
from asspng.checks.services import CheckServices
from asspng.checks.trust import Trust
from asspng.config.loader import load_config
from asspng.config.model import CertificateConfig, ConfigSnapshot
from asspng.config.policy import PolicyResolver
from asspng.config.registry import Level
from asspng.config.settings import REGISTRY
from asspng.proxy.connections import ConnectionTracker
from asspng.log.debug import DebugRules
from asspng.service.alerts import Alerter
from asspng.db.lists import ListRepository
from asspng.db.migrate import HEAD_REVISION, upgrade
from asspng.db.repository import DomainRepository
from asspng.domains.index import DomainIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.lists.refresher import load_list_snapshot, save_list_snapshot
from asspng.replies.keyfile import KEY_FILE, render_token_keys
from asspng.replies.tokens import TokenKey, TokenKeys, Tokens
from asspng.service import app_build
from asspng.service.app_build import (
    LocalDomains,
    ProxyLists,
    SchemaGate,
    build_runtime,
    build_services,
    host_port,
    journal_wanted,
    open_tokens,
)
from asspng.service.app_tasks import (
    AlertingHealth,
    Alerts,
    RESTART_KEYS,
    MemoryWatch,
    close_writer,
    config_changes,
    control_handlers,
    pin_restart_keys,
    run_every,
    supervise,
)
from asspng.service.health import HealthState
from asspng.service.memory import MemoryGuard
from asspng.state.controller import StateController, StateMode
from asspng.state.memory_store import MemoryStore
from tests.support.fake_dns import FakeDns, FakePtrResolver


class RecordingAlerter(Alerter):
    def __init__(self) -> None:
        super().__init__(email="", webhook="", smtp_server="127.0.0.1:25", min_interval_s=1800,
                         clock=time.time, instance="t")
        self.sent: list[tuple[str, str]] = []

    async def notify(self, event: str, message: str) -> bool:
        self.sent.append((event, message))
        return True


@pytest.fixture
def alerts() -> tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]]:
    alerter = RecordingAlerter()
    tasks: list[asyncio.Task[Any]] = []

    def spawn(coro: Coroutine[Any, Any, object]) -> None:
        tasks.append(asyncio.ensure_future(coro))

    return Alerts(alerter, spawn), alerter, tasks


async def settle(tasks: list[asyncio.Task[Any]]) -> None:
    await asyncio.gather(*tasks)


# --- loops -------------------------------------------------------------------------------------


async def test_run_every_survives_errors(caplog: pytest.LogCaptureFixture) -> None:
    calls: list[int] = []

    async def job() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("secret detail")

    task = asyncio.create_task(run_every("tick", 0.01, job, immediately=True))
    while len(calls) < 3:
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert "tick failed: RuntimeError" in caplog.text
    assert "secret detail" not in caplog.text


async def test_run_every_waits_first_unless_immediately() -> None:
    calls: list[int] = []

    async def job() -> None:
        calls.append(1)

    task = asyncio.create_task(run_every("tick", 10, job))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert calls == []


async def test_supervise_restarts_after_an_error(caplog: pytest.LogCaptureFixture) -> None:
    runs: list[int] = []

    async def run() -> None:
        runs.append(1)
        if len(runs) == 1:
            raise OSError("boom")

    await asyncio.wait_for(supervise("bus", run, retry_s=0.01), 2)
    assert len(runs) == 2
    assert "bus failed: OSError; restarting" in caplog.text


async def test_close_writer_aborts_a_stuck_close() -> None:
    class Stuck:
        aborted = False

        def __init__(self) -> None:
            self.transport = self

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            await asyncio.Event().wait()

        def abort(self) -> None:
            self.aborted = True

    writer = Stuck()
    await close_writer(writer, 0.01)  # type: ignore[arg-type]
    assert writer.aborted


# --- alerts ------------------------------------------------------------------------------------


@pytest.mark.parametrize("old,new,event", [
    (StateMode.NORMAL, StateMode.DEGRADED, "state-degraded"),
    (StateMode.DEGRADED, StateMode.NORMAL, "state-normal"),
    (StateMode.DEGRADED, StateMode.TEMPFAIL, "state-tempfail"),
    (StateMode.NORMAL, StateMode.TEMPFAIL, "state-tempfail"),
    (StateMode.TEMPFAIL, StateMode.NORMAL, None),
])
async def test_state_change_alerts(
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]],
    old: StateMode, new: StateMode, event: str | None,
) -> None:
    sender, alerter, tasks = alerts
    sender.state_changed(old, new, "why")
    await settle(tasks)
    assert [e for e, _ in alerter.sent] == ([event] if event else [])


async def test_database_and_certificate_alerts(
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]]
) -> None:
    sender, alerter, tasks = alerts
    sender.database_down(299)
    sender.database_down(300)
    sender.certificates({"far": 14, "near": 13})
    sender.certificates({"far": 60})
    await settle(tasks)
    assert [e for e, _ in alerter.sent] == ["database-down", "certificate-expiry"]
    assert alerter.sent[1][1].endswith("near: 13 days")


async def test_alerting_health_alerts_on_the_third_failure_in_a_row(
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]]
) -> None:
    sender, alerter, tasks = alerts
    health = AlertingHealth(HealthState(), sender.backend_down)
    results = [health.backend_result("inbound", ok) for ok in
               (False, False, True, False, False, False, False)]
    health.record("accepted")
    await settle(tasks)
    assert results == [1, 2, 0, 1, 2, 3, 4]
    assert alerter.sent == [("backend-down-inbound",
                             "the backend of listener inbound failed 3 times in a row")]


class FakeGuard(MemoryGuard):
    def __init__(self) -> None:
        super().__init__(1)
        self.over = False

    def over_limit(self) -> bool:
        return self.over


async def test_memory_watch_alerts_once_per_crossing_and_tempfails_when_degraded(
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]]
) -> None:
    sender, alerter, tasks = alerts
    state = StateController(MemoryStore(10, time.time), MemoryStore(10, time.time),
                            clock=time.time, on_change=lambda old, new, reason: None)
    guard = FakeGuard()
    watch = MemoryWatch(guard, 360, state, sender)
    watch.check()
    guard.over = True
    watch.check()
    watch.check()
    assert state.mode is StateMode.NORMAL  # over the limit, but Redis is fine
    state._switch(StateMode.DEGRADED, "test")
    watch.check()
    assert state.mode is StateMode.TEMPFAIL
    guard.over = False
    watch.check()
    guard.over = True
    watch.check()
    await settle(tasks)
    assert [e for e, _ in alerter.sent] == ["memory-limit", "memory-limit"]


# --- control commands --------------------------------------------------------------------------


@pytest.fixture
def handlers(tmp_path: Path) -> dict[str, Any]:
    rules = DebugRules(tmp_path / "rules.json", time.time, default_s=60, max_s=600,
                       max_all_s=120)
    return control_handlers(rules, lambda: {"status": "ok"})


async def test_debug_commands(handlers: dict[str, Any]) -> None:
    first = await handlers["debug.on"]({"kind": "from", "value": "A@Example.org"})
    assert (first["kind"], first["value"], first["headers"]) == ("from", "a@example.org", False)
    second = await handlers["debug.on"]({"kind": "all", "duration_s": 60, "headers": True})
    assert await handlers["debug.list"]({}) == [first, second]
    assert await handlers["debug.off"]({"id": "nope"}) == {"removed": 0}
    assert await handlers["debug.off"]({"id": first["id"]}) == {"removed": 1}
    assert await handlers["debug.off"]({"all": True}) == {"removed": 1}
    assert await handlers["status"]({}) == {"status": "ok"}


@pytest.mark.parametrize("command,args,message", [
    ("debug.on", {"kind": "planet"}, "unknown rule kind"),
    ("debug.on", {}, "unknown rule kind"),
    ("debug.on", {"kind": "ip", "value": 7}, "value must be of type str"),
    ("debug.on", {"kind": "ip", "value": "1.2.3.4", "duration_s": True}, "duration_s must be"),
    ("debug.on", {"kind": "ip", "value": "1.2.3.4", "headers": "yes"}, "headers must be"),
    ("debug.on", {"kind": "all", "duration_s": 3600}, "exceeds the maximum"),
    ("debug.on", {"kind": "ip", "value": "not-an-ip"}, ""),
    ("debug.off", {}, "give the rule id or all"),
    ("debug.off", {"id": 5}, "id must be of type str"),
])
async def test_debug_command_errors(handlers: dict[str, Any], command: str,
                                    args: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        await handlers[command](args)


# --- reload report -----------------------------------------------------------------------------


def test_config_changes(etc_dir: Path) -> None:
    old = load_config(etc_dir)
    (etc_dir / "default.toml").write_text("[scoring]\nlimit = 60\n")
    (etc_dir / "domain.d").mkdir()
    (etc_dir / "domain.d" / "example.com.toml").write_text("testmode = true\n")
    new = load_config(etc_dir)
    new = dataclasses.replace(
        new, system={**new.system, "redis.url": "redis://elsewhere/0", "timeouts.command": 9},
        listeners=(dataclasses.replace(new.listeners[0], port=2525),),
        certificates=(CertificateConfig("main", ("a.test",), Path("/c"), Path("/k")),))
    changes = config_changes(old, new)
    assert changes == [
        (f"redis.url changed in {etc_dir / 'assp-ng.toml'} (system)", "restart required"),
        (f"timeouts.command changed in {etc_dir / 'assp-ng.toml'} (system)", ""),
        (f"[[listener]] changed in {etc_dir / 'assp-ng.toml'} (system)", "restart required"),
        (f"[[tls.certificate]] changed in {etc_dir / 'assp-ng.toml'} (system)", ""),
        (f"scoring.limit changed in {etc_dir / 'default.toml'} (recipient)", ""),
        (f"testmode changed in {etc_dir / 'domain.d' / 'example.com.toml'} (recipient)", ""),
    ]
    assert "elsewhere" not in repr(changes)  # values are never shown
    assert config_changes(new, new) == []


def test_changed_token_keys_are_reported_without_a_detail(etc_dir: Path) -> None:
    old = load_config(etc_dir)
    keys = TokenKeys((TokenKey("0123abcd", 1_797_933_600, b"\x5e" * 32),))
    new = dataclasses.replace(old, token_keys=keys)
    # the same id and date: only the secret differs
    other = dataclasses.replace(old, token_keys=TokenKeys((
        dataclasses.replace(keys.keys[0], secret=b"\x5f" * 32),)))
    assert config_changes(old, new) == config_changes(new, other) == [("token-keys changed", "")]
    assert config_changes(new, new) == []


def test_spool_change_needs_a_restart(etc_dir: Path) -> None:
    """C8: the spool directory is created (0700) and emptied only at start."""
    old = load_config(etc_dir)
    new = dataclasses.replace(old, system={**old.system, "paths.spool": "/srv/other-spool"})
    assert config_changes(old, new) == [
        (f"paths.spool changed in {etc_dir / 'assp-ng.toml'} (system)", "restart required")]


def test_restart_keys_are_system_settings() -> None:
    assert all(REGISTRY.get(key).level is Level.SYSTEM for key in RESTART_KEYS)
    # ruling R33: the pools' admission is built at start, with the pools
    assert {"checks.dkim.per_network", "checks.pool.per_network", "checks.spf.threads",
            "checks.spf.queue", "checks.spf.per_network", "checks.regex.processes",
            "checks.regex.per_network"} <= RESTART_KEYS


def test_pin_restart_keys_keeps_the_running_values(etc_dir: Path) -> None:
    """C8: a reload changes new sessions only in what does not need a restart."""
    running = load_config(etc_dir)
    changed = {key: f"/changed/{key}" for key in RESTART_KEYS}
    loaded = dataclasses.replace(running, system={
        **running.system, **changed, "hostname": "new.example"})
    pinned = pin_restart_keys(running, loaded)
    assert {key: pinned.get(key) for key in RESTART_KEYS} == {
        key: running.get(key) for key in RESTART_KEYS}
    assert pinned.get("hostname") == "new.example"
    assert dataclasses.replace(pinned, system=loaded.system) == loaded  # nothing else changes
    with pytest.raises(TypeError):
        pinned.system["paths.spool"] = "/x"  # type: ignore[index]
    assert len(config_changes(running, loaded)) == len(RESTART_KEYS) + 1  # still reported


# --- builders ----------------------------------------------------------------------------------


@pytest.mark.parametrize("text,expected", [
    ("127.0.0.1:8025", ("127.0.0.1", 8025)),
    ("[::1]:8025", ("::1", 8025)),
    ("localhost:0", ("localhost", 0)),
])
def test_host_port(etc_dir: Path, text: str, expected: tuple[str, int]) -> None:
    config = load_config(etc_dir)
    config = dataclasses.replace(config, system={**config.system, "health.listen": text})
    assert host_port(config, "health.listen") == expected


@pytest.mark.parametrize("text", ["8025", ":8025", "host:", "host:http", "host:70000"])
def test_host_port_errors(etc_dir: Path, text: str) -> None:
    config = load_config(etc_dir)
    config = dataclasses.replace(config, system={**config.system, "health.listen": text})
    with pytest.raises(Exception, match="must look like host:port"):
        host_port(config, "health.listen")


def test_journal_only_when_stderr_is_the_journal_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JOURNAL_STREAM", "0:0")
    assert journal_wanted() is False
    monkeypatch.delenv("JOURNAL_STREAM")
    assert journal_wanted() is False
    st = os.fstat(sys.stderr.fileno())
    monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino}")
    assert journal_wanted() is True  # python3-systemd is a dependency


@pytest.fixture
def check_pool() -> Iterator[CheckPool]:
    pool = CheckPool(1, 0)
    yield pool
    pool.close()


def check_services(config: ConfigSnapshot, pool: CheckPool,
                   ptr: FakePtrResolver | None = None,
                   spf_pool: CheckPool | None = None,
                   tokens: Tokens | None = None) -> CheckServices:
    return build_services(config, dns=FakeDns(), pool=pool, spf_pool=spf_pool or pool,
                          dkim=cast(DkimPool, None), regex_pool=cast(RegexPool, None),
                          psl=PublicSuffixList.parse("com\n"),
                          domains=lambda: DomainIndex([]), alert=lambda event, message: None,
                          health=lambda event: None,
                          dnsbl_alerts=DnsblAlerts(lambda event, message: None, time.time),
                          ptr=ptr or FakePtrResolver(), tokens=tokens)


def test_built_services_follow_the_configuration(etc_dir: Path, check_pool: CheckPool) -> None:
    config = load_config(etc_dir)
    first = config.listeners[0]
    listeners = (
        dataclasses.replace(first, bind4="192.0.2.25", bind6="2001:db8::25"),
        # IPv6 off: its address does not count; 0.0.0.0 names no address of its own.
        dataclasses.replace(first, name="other", ipv6=False, bind6="2001:db8::99"),
    )
    config = dataclasses.replace(config, listeners=listeners,
                                 system={**config.system, "hostname": "mx.example"})
    resolver = FakePtrResolver()
    lane = CheckPool(1, 0)
    try:
        services = check_services(config, check_pool, resolver, lane)
    finally:
        lane.close()
    assert services.spf_pool is lane  # SPF's own lane (ruling R34)
    assert services.ptr is resolver  # the core's PTR resolver, for relayed mail (spec 5.4)
    assert services.hostname == "mx.example"
    assert services.listener_addresses == {ipaddress.ip_address("192.0.2.25"),
                                           ipaddress.ip_address("2001:db8::25")}
    assert services.pool is check_pool


def tokens_config(etc_dir: Path, tmp_path: Path) -> tuple[ConfigSnapshot, Path]:
    """The configuration with its cache directory, and the grace record in it."""
    cache = tmp_path / "cache"
    cache.mkdir()
    config = load_config(etc_dir)
    return (dataclasses.replace(config, system={**config.system, "paths.cache": str(cache)}),
            cache / "tokens.json")


def test_open_tokens(etc_dir: Path, tmp_path: Path, check_pool: CheckPool,
                     caplog: pytest.LogCaptureFixture) -> None:
    keys = TokenKeys((TokenKey("0123abcd", 1_797_933_600, b"\x5e" * 32),))
    (etc_dir / KEY_FILE).write_text(render_token_keys(keys))
    config, record = tokens_config(etc_dir, tmp_path)
    tokens = open_tokens(config, 1_797_933_700.5)
    assert tokens == Tokens(keys, 1_797_933_700.5)
    assert open_tokens(config, 1_797_999_999.0) == tokens  # from the record
    assert record.is_file() and caplog.records == []
    assert check_services(config, check_pool).tokens == Tokens()
    assert check_services(config, check_pool, tokens=tokens).tokens is tokens


@pytest.mark.parametrize("content,problem", [
    (None, "missing"), ("nonsense-secret\n", "line 1 is malformed")])
def test_open_tokens_without_a_usable_key(
        etc_dir: Path, tmp_path: Path, content: str | None, problem: str,
        caplog: pytest.LogCaptureFixture) -> None:
    if content is not None:
        (etc_dir / KEY_FILE).write_text(content)
    config, record = tokens_config(etc_dir, tmp_path)
    record.write_text('{"since": 1, "keys": ["0123abcd"]}')
    for _ in range(2):  # the second time there is no record to remove
        caplog.clear()
        assert open_tokens(config, 1_797_933_700.0) == Tokens()
        assert not record.exists()
        assert [(r.levelno, r.getMessage()) for r in caplog.records] == [(
            logging.WARNING, f"no usable token keys ({problem}): outgoing mail gets no token and "
                             "bounces are not judged")]


def test_reloads_end_the_grace_period_also_without_a_record(
        etc_dir: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """The cache directory cannot be written: the running process knows the date."""
    start = 1_797_933_600.0
    (etc_dir / KEY_FILE).write_text(render_token_keys(
        TokenKeys((TokenKey("0123abcd", int(start), b"\x5e" * 32),))))
    config, record = tokens_config(etc_dir, tmp_path)
    record.parent.rmdir()
    tokens = open_tokens(config, start)
    for day in (0, 10, 20):
        tokens = open_tokens(config, start + day * 86400, tokens)
        assert tokens.since == start
    assert not tokens.in_grace(start + 20 * 86400)
    assert len(caplog.records) == 4 and "cannot write" in caplog.text


def test_open_tokens_never_raises(etc_dir: Path, tmp_path: Path,
                                  caplog: pytest.LogCaptureFixture) -> None:
    config, record = tokens_config(etc_dir, tmp_path)
    record.mkdir()  # cannot be unlinked
    assert open_tokens(config, 1_797_933_700.0) == Tokens()
    assert len(caplog.records) == 2
    assert "cannot remove" in caplog.text and str(record) in caplog.text


async def test_built_engine_scores_the_penalty_box(etc_dir: Path,
                                                   check_pool: CheckPool) -> None:
    config = load_config(etc_dir)
    config = dataclasses.replace(config, system={**config.system, "limits.net.concurrent": 1})
    state = StateController(MemoryStore(100, time.time), MemoryStore(100, time.time),
                            clock=time.time, on_change=lambda old, new, reason: None)
    errors: list[str] = []
    services = check_services(config, check_pool)
    runtime = build_runtime(config, state, time.time, lambda name, exc: errors.append(name),
                            services)
    assert runtime.services is services
    client = ipaddress.ip_address("1.2.3.4")
    connections = ConnectionTracker()
    for _ in range(2):
        connections.acquire("1.2.3.4/32")
    info = SessionInfo(
        session_id="s", client_ip=client, net_key="1.2.3.4/32",
        listener=config.listeners[0], tls_version=None, auth_user=None, helo=None,
        trusted=False, exempt=False, messages=0, protocol_errors=0, invalid_recipients=0)
    ctx = CheckContext(session=info, txn=None, config=config,
                       default_policy=PolicyResolver(config).default_policy(),
                       sender_policy=None, state=state, clock=time.time,
                       connections=connections)
    decision = await runtime.engine.run_phase(Phase.CONNECT, ctx)
    assert decision.reply is not None and decision.reply.code == 421  # too many connections
    status = await runtime.penalty_box.status("1.2.3.4/32")
    assert status.score == 5  # checks.conn_limits.ip_score
    assert errors == []
    assert runtime.policies.default_policy().values["scoring.limit"] == 50


def test_built_engine_has_the_trust_gate(etc_dir: Path, check_pool: CheckPool) -> None:
    """The class the session tests run with; a reload builds it anew."""
    config = load_config(etc_dir)
    state = StateController(MemoryStore(100, time.time), MemoryStore(100, time.time),
                            clock=time.time, on_change=lambda old, new, reason: None)
    runtime = build_runtime(config, state, time.time, lambda name, exc: None,
                            check_services(config, check_pool))
    assert type(runtime.engine._trust) is Trust


async def test_built_engine_reports_timeouts_apart_from_errors(
        etc_dir: Path, check_pool: CheckPool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review I7: a check that times out reaches on_check_timeout, not on_check_error."""
    from asspng.checks.limits import ConnLimitsCheck

    async def slow(self: object, ctx: CheckContext, phase: Phase) -> object:
        raise TimeoutError
    monkeypatch.setattr(ConnLimitsCheck, "run", slow)
    config = load_config(etc_dir)
    state = StateController(MemoryStore(100, time.time), MemoryStore(100, time.time),
                            clock=time.time, on_change=lambda old, new, reason: None)
    errors: list[str] = []
    timeouts: list[str] = []
    runtime = build_runtime(config, state, time.time, lambda name, exc: errors.append(name),
                            check_services(config, check_pool),
                            lambda name, exc: timeouts.append(name))
    info = SessionInfo(
        session_id="s", client_ip=ipaddress.ip_address("1.2.3.4"), net_key="1.2.3.4/32",
        listener=config.listeners[0], tls_version=None, auth_user=None, helo=None,
        trusted=False, exempt=False, messages=0, protocol_errors=0, invalid_recipients=0)
    ctx = CheckContext(session=info, txn=None, config=config,
                       default_policy=PolicyResolver(config).default_policy(),
                       sender_policy=None, state=state, clock=time.time,
                       connections=ConnectionTracker())
    await runtime.engine.run_phase(Phase.CONNECT, ctx)
    assert (errors, timeouts) == ([], ["conn_limits"])


def test_alerts_log_state_changes(caplog: pytest.LogCaptureFixture) -> None:
    sent: list[object] = []

    def spawn(coro: Coroutine[Any, Any, object]) -> None:
        sent.append(coro)
        coro.close()

    caplog.set_level(logging.INFO, logger="asspng.service")
    Alerts(RecordingAlerter(), spawn).state_changed(StateMode.NORMAL, StateMode.DEGRADED, "x")
    assert "state mode NORMAL -> DEGRADED: x" in caplog.text
    assert len(sent) == 1


# --- local domains: the schema check -------------------------------------------------------


def domains_config(etc_dir: Path, tmp_path: Path, url: str) -> ConfigSnapshot:
    config = load_config(etc_dir)
    cache = tmp_path / "cache"
    cache.mkdir()
    return dataclasses.replace(config, system={**config.system, "database.url": url,
                                               "paths.cache": str(cache)})


def create_database(path: Path, revision: str) -> str:
    """A migrated SQLite database with one domain, stamped with ``revision``."""
    path.parent.mkdir(exist_ok=True)
    url = f"sqlite:///{path}"
    upgrade(url)
    repo = DomainRepository(url, "t")
    repo.add("db.test", include_subdomains=False, note=None, actor="t")
    repo.close()
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE alembic_version SET version_num = ?", (revision,))
    return url


async def test_schema_is_checked_when_an_unreachable_database_comes_back(
    etc_dir: Path, tmp_path: Path,
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]],
) -> None:
    # Unreachable at start, the schema check could not run. It must run before the first load,
    # not be skipped for good: here the database comes back with another schema revision.
    sender, alerter, tasks = alerts
    path = tmp_path / "db" / "domains.sqlite"
    domains = LocalDomains(domains_config(etc_dir, tmp_path, f"sqlite:///{path}"), sender)
    await domains.start()  # the directory does not exist yet: unreachable
    assert domains.refresher is not None and domains.holder.origin == "none"
    create_database(path, "9999")
    for _ in range(2):
        await domains.refresher.refresh()
        await settle(tasks)
        assert domains.holder.origin == "none"  # never loaded from the mismatched schema
        assert domains.db_ok is False
    assert [event for event, _ in alerter.sent] == ["schema-mismatch"]  # once
    domains.close()


async def test_database_that_comes_back_with_the_head_schema_is_used(
    etc_dir: Path, tmp_path: Path,
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]],
) -> None:
    sender, alerter, tasks = alerts
    path = tmp_path / "db" / "domains.sqlite"
    domains = LocalDomains(domains_config(etc_dir, tmp_path, f"sqlite:///{path}"), sender)
    await domains.start()
    assert domains.refresher is not None
    create_database(path, HEAD_REVISION)
    await domains.refresher.refresh()
    await settle(tasks)
    assert domains.holder.origin == "db" and domains.db_ok is True
    assert domains.holder().is_local("db.test")
    assert alerter.sent == []
    domains.close()


# --- the schema check that domains and lists share -----------------------------------------


async def test_the_schema_is_read_once_at_start(
    tmp_path: Path, alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each look at an unreachable server can take 5 s: domains and lists share one."""
    sender, alerter, tasks = alerts
    looks: list[str] = []

    def unreachable(url: str) -> str:
        looks.append(url)
        raise OSError("mysql://user:secret@db")
    monkeypatch.setattr(app_build, "current_revision", unreachable)
    gate = SchemaGate(sender)
    assert await gate.matches("db-url") and await gate.matches("db-url")
    assert looks == ["db-url"]
    with pytest.raises(OSError):
        gate.check()
    monkeypatch.setattr(app_build, "current_revision", lambda url: HEAD_REVISION)
    gate.check()
    monkeypatch.setattr(app_build, "current_revision", unreachable)
    gate.check()  # known to match: not asked again
    await settle(tasks)
    assert alerter.sent == []


@pytest.mark.parametrize("at_start", [True, False])
async def test_a_schema_mismatch_is_alerted_once(
    at_start: bool, alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sender, alerter, tasks = alerts

    def unreachable(url: str) -> str:
        raise OSError
    gate = SchemaGate(sender)
    if not at_start:
        monkeypatch.setattr(app_build, "current_revision", unreachable)
        assert await gate.matches("db-url") is True
        gate.load_failed(400.0)
    monkeypatch.setattr(app_build, "current_revision", lambda url: "0001")
    if at_start:
        assert await gate.matches("db-url") is False
        assert await gate.matches("db-url") is False
    for _ in range(2):
        with pytest.raises(app_build._SchemaMismatch):
            gate.check()
        gate.load_failed(400.0)
    await settle(tasks)
    assert [event for event, _ in alerter.sent] == \
        ([] if at_start else ["database-down"]) + ["schema-mismatch"]
    assert "0001" in alerter.sent[-1][1]


# --- the lists of the proxy ----------------------------------------------------------------


SPAM = ListEntry(ListName.BLACKLIST, "@spam.example", "server")


@dataclasses.dataclass
class ListsEnv:
    lists: ProxyLists
    url: str
    snapshot: Path
    alerter: RecordingAlerter
    tasks: list[asyncio.Task[Any]]
    published: list[str]

    def repository(self) -> ListRepository:
        return ListRepository(self.url, "cli")


@pytest.fixture
def lists_env(etc_dir: Path, tmp_path: Path,
              alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]]) -> ListsEnv:
    sender, alerter, tasks = alerts
    path = tmp_path / "db" / "lists.sqlite"
    config = domains_config(etc_dir, tmp_path, f"sqlite:///{path}")
    published: list[str] = []

    async def publish() -> None:
        published.append("lists-changed")
    lists = ProxyLists(config, sender, SchemaGate(sender), publish=publish,
                       count=lambda event: None)
    return ListsEnv(lists, f"sqlite:///{path}", tmp_path / "cache" / "lists.json", alerter,
                    tasks, published)


def add_spam(env: ListsEnv) -> None:
    repo = env.repository()
    repo.add(*SPAM.key, note=None, expires_at=None, actor="t")
    repo.close()


async def test_lists_come_from_the_database(lists_env: ListsEnv, tmp_path: Path) -> None:
    create_database(tmp_path / "db" / "lists.sqlite", HEAD_REVISION)
    add_spam(lists_env)
    live = lists_env.lists.lists
    assert isinstance(live, Lists) and live.origin == "none"
    await lists_env.lists.start()
    assert (live.origin, live.index.entries()) == ("db", [SPAM])
    assert lists_env.lists.lists is live  # the checks hold it across reloads
    assert load_list_snapshot(lists_env.snapshot) == [SPAM]
    await lists_env.lists.close()


async def test_lists_without_a_database(
    etc_dir: Path, tmp_path: Path,
    alerts: tuple[Alerts, RecordingAlerter, list[asyncio.Task[Any]]],
) -> None:
    sender, alerter, tasks = alerts
    config = domains_config(etc_dir, tmp_path, "")
    save_list_snapshot(tmp_path / "cache" / "lists.json", [SPAM])

    async def publish() -> None:
        raise AssertionError
    lists = ProxyLists(config, sender, SchemaGate(sender), publish=publish,
                       count=lambda event: None)
    await lists.start()
    assert (lists.refresher, lists.lists.origin, len(lists.lists.index)) == (None, "none", 0)
    await lists.close()
    await settle(tasks)
    assert alerter.sent == []


async def test_lists_of_another_schema_come_from_the_snapshot(
    lists_env: ListsEnv, tmp_path: Path
) -> None:
    create_database(tmp_path / "db" / "lists.sqlite", "0001")
    save_list_snapshot(lists_env.snapshot, [SPAM])
    await lists_env.lists.start()
    lists = lists_env.lists
    assert (lists.refresher, lists.lists.origin) == (None, "snapshot")
    assert lists.lists.index.entries() == [SPAM]
    await lists.close()
    await settle(lists_env.tasks)
    assert [event for event, _ in lists_env.alerter.sent] == ["schema-mismatch"]


async def test_no_list_statement_runs_before_the_schema_check(
    lists_env: ListsEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unreachable at start, the database comes back with another schema."""
    lists = lists_env.lists
    await lists.start()
    assert lists.refresher is not None and lists.lists.origin == "none"
    create_database(tmp_path / "db" / "lists.sqlite", "9999")

    ran: list[str] = []
    for name in ("load", "write", "purge"):
        monkeypatch.setattr(ListRepository, name, lambda *args, name=name: ran.append(name))
    lists.lists.note_sent("user:a@b.sk", ["c@d.sk"], 365)
    await lists.refresher.flush()
    await lists.refresher.refresh()
    with pytest.raises(app_build._SchemaMismatch):
        await lists.refresher.purge()
    assert ran == []
    assert (lists.lists.origin, lists.lists.unwritten()) == ("none", 1)
    await lists.close()
    await settle(lists_env.tasks)
    assert [event for event, _ in lists_env.alerter.sent] == ["schema-mismatch"]


async def test_closing_the_lists_writes_what_waits(
    lists_env: ListsEnv, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    create_database(tmp_path / "db" / "lists.sqlite", HEAD_REVISION)
    await lists_env.lists.start()
    lists_env.lists.lists.note_sent("user:a@b.sk", [f"p{i}@d.sk" for i in range(1500)], 365)
    await lists_env.lists.close()
    repo = lists_env.repository()
    assert len(repo.load().entries) == 1500
    repo.close()
    assert lists_env.published == ["lists-changed"]
    assert "lost" not in caplog.text


async def test_what_cannot_be_written_at_the_end_is_logged(
    lists_env: ListsEnv, caplog: pytest.LogCaptureFixture
) -> None:
    await lists_env.lists.start()  # unreachable
    lists_env.lists.lists.note_sent("user:a@b.sk", ["c@d.sk", "e@d.sk"], 365)
    lists_env.lists.lists.note_hit(SPAM)
    await lists_env.lists.close()
    assert "3 list changes were not written to the database and are lost" in caplog.text
    assert "c@d.sk" not in caplog.text
