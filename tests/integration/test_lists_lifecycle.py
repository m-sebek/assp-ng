# SPDX-License-Identifier: GPL-3.0-or-later
"""The lists in the real ``Application``, with a real Redis and SQLite (lists design 3.4, 10)."""
from __future__ import annotations

import asyncio
import contextlib
import sqlite3
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import redis

from asspng.db.lists import ListRepository
from asspng.domains.index import DomainEntry, save_snapshot
from asspng.domains.refresher import EVENT_DOMAINS_CHANGED
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.lists.refresher import EVENT_LISTS_CHANGED, save_list_snapshot
from asspng.service.app import Application
from tests.support.e2e import LOCAL_DOMAIN, Env, deliver, free_port, wait_until
from tests.support.fake_mta import FakeMta
from tests.support.redis_server import RedisServer

SPAM = ListEntry(ListName.BLACKLIST, "@spam.example", "server")
JANO = f"user:jano@{LOCAL_DOMAIN}"


@pytest.fixture
def repo(env: Env) -> Iterator[ListRepository]:
    """The command line's view of the proxy's database."""
    repository = ListRepository(str(env.system["database.url"]), "cli")
    yield repository
    repository.close()


@pytest.fixture
def publish(env: Env, redis_server: RedisServer) -> Iterator[Callable[[str], None]]:
    client = redis.Redis.from_url(redis_server.url)
    yield lambda event: client.publish(f"{env.system['redis.key_prefix']}events", event)
    client.close()


def add(repo: ListRepository, entry: ListEntry) -> None:
    repo.add(*entry.key, note=None, expires_at=entry.expires_at, actor="test")


def lists_of(app: Application) -> Lists:
    assert app._runtime is not None
    return app._runtime.services.lists


async def subscribed(env: Env, redis_server: RedisServer) -> None:
    client = redis.Redis.from_url(redis_server.url)
    channel = f"{env.system['redis.key_prefix']}events"
    try:
        await wait_until(lambda: dict(client.pubsub_numsub(channel))[channel.encode()] == 1)
    finally:
        client.close()


async def test_a_new_entry_is_in_the_running_index_within_two_seconds(
    env: Env, repo: ListRepository, redis_server: RedisServer, publish: Callable[[str], None]
) -> None:
    app = await env.start()
    lists = lists_of(app)
    assert (lists.origin, len(lists.index)) == ("db", 0)
    await subscribed(env, redis_server)
    add(repo, SPAM)
    publish(EVENT_LISTS_CHANGED)
    await wait_until(lambda: lists.index.get(SPAM.key) == SPAM, timeout=2)
    snapshot = app._health_snapshot()
    assert snapshot["lists"] == {"source": "db", "count": 1}
    repo.remove(*SPAM.key, actor="test")
    publish(EVENT_LISTS_CHANGED)
    await wait_until(lambda: len(lists.index) == 0, timeout=2)


async def test_a_reload_keeps_the_lists(env: Env, repo: ListRepository) -> None:
    add(repo, SPAM)
    app = await env.start()
    before = app._runtime
    lists = lists_of(app)
    assert await app.reload() is True
    assert app._runtime is not before and lists_of(app) is lists
    assert lists.index.entries() == [SPAM]


async def test_a_restart_without_the_database_serves_the_snapshot(
    env: Env, repo: ListRepository, tmp_path: Path
) -> None:
    add(repo, SPAM)
    await env.start()
    await env.stop()
    env.system["database.url"] = f"sqlite:///{tmp_path / 'missing' / 'db.sqlite'}"
    app = await env.start()
    lists = lists_of(app)
    assert (lists.origin, lists.index.entries()) == ("snapshot", [SPAM])
    snapshot = app._health_snapshot()
    assert snapshot["lists"] == {"source": "snapshot", "count": 1}
    assert snapshot["status"] == "degraded"
    async with env.dialog() as c:
        assert (await deliver(c)).code == 250


async def test_shutdown_writes_the_queued_entries(env: Env, repo: ListRepository) -> None:
    app = await env.start()
    lists_of(app).note_sent(JANO, ["partner@firma.sk"], 365)
    await env.stop()
    [entry] = repo.load().entries
    assert (entry.key, entry.auto) == ((ListName.WHITELIST, "partner@firma.sk", JANO), True)


async def test_a_queued_entry_reaches_the_other_instances(
    env: Env, repo: ListRepository, redis_server: RedisServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("asspng.service.app._LIST_FLUSH_S", 0.1)
    app = await env.start()
    lists = lists_of(app)
    client = redis.Redis.from_url(redis_server.url, decode_responses=True)
    other = client.pubsub(ignore_subscribe_messages=True)
    heard: list[str] = []

    def listen() -> bool:
        message = other.get_message()
        if message is not None:
            heard.append(message["data"])
        return bool(heard)
    try:
        other.subscribe(f"{env.system['redis.key_prefix']}events")
        other.get_message(timeout=1)
        lists.note_sent(JANO, ["partner@firma.sk"], 365)
        await wait_until(listen)
    finally:
        other.close()
        client.close()
    assert heard == ["lists-changed"]
    assert [entry.pattern for entry in repo.load().entries] == ["partner@firma.sk"]
    assert (lists.unwritten(), len(lists.index)) == (0, 1)


async def test_without_redis_changes_arrive_by_the_periodic_read(
    env: Env, repo: ListRepository, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("asspng.service.app._LIST_REFRESH_S", 0.1)
    env.system["redis.url"] = f"redis://127.0.0.1:{free_port()}/0"  # nothing listens there
    app = await env.start()
    add(repo, SPAM)
    await wait_until(lambda: lists_of(app).index.entries() == [SPAM])


async def test_a_new_subscription_reads_what_was_missed(
    env: Env, repo: ListRepository, redis_server: RedisServer
) -> None:
    app = await env.start()
    await subscribed(env, redis_server)
    add(repo, SPAM)
    await app._on_subscribed()  # the bus calls it after every reconnect
    await wait_until(lambda: lists_of(app).index.entries() == [SPAM])


async def test_expired_entries_are_purged_at_start(env: Env, repo: ListRepository) -> None:
    """Not only a day later: a service that restarts every night would never do it."""
    add(repo, SPAM)
    add(repo, ListEntry(ListName.BLACKLIST, "@old.example", "server", expires_at=1e9))
    database = str(env.system["database.url"]).removeprefix("sqlite:///")

    def stored() -> list[str]:
        with contextlib.closing(sqlite3.connect(database)) as conn:
            return [pattern for pattern, in conn.execute("SELECT pattern FROM list_entry")]
    assert len(stored()) == 2
    await env.start()
    await wait_until(lambda: stored() == ["@spam.example"])


async def test_an_older_schema_leaves_domains_and_lists_on_their_snapshots(env: Env) -> None:
    save_snapshot(env.cache / "local-domains.json", [DomainEntry("snapshot.test", False)])
    save_list_snapshot(env.cache / "lists.json", [SPAM])
    database = str(env.system["database.url"]).removeprefix("sqlite:///")
    with sqlite3.connect(database) as conn:
        conn.execute("UPDATE alembic_version SET version_num = '0001'")
    alerts = FakeMta()
    _, port = await alerts.start()
    env.enable_alerts(port)
    try:
        app = await env.start()
        snapshot = app._health_snapshot()
        assert snapshot["domains"] == {"source": "snapshot", "count": 1}
        assert snapshot["lists"] == {"source": "snapshot", "count": 1}
        assert lists_of(app).index.entries() == [SPAM]
        assert snapshot["status"] == "degraded"
        await wait_until(lambda: len(alerts.messages) > 0)
        await env.stop()
    finally:
        await alerts.stop()
    [(_, _, message)] = alerts.messages
    assert b"Subject: [ASSP-NG e2e] schema-mismatch" in message
    # the alerter would hold back a second one: the log shows that there was none
    assert env.log_text("assp-ng.log").count("database schema revision 0001") == 1


async def test_a_slow_list_refresh_does_not_delay_the_domains(
    env: Env, redis_server: RedisServer, publish: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch
) -> None:
    """The relay decision depends on the domains, which share the event bus with the lists."""
    app = await env.start()
    await subscribed(env, redis_server)
    lists, domains = app._lists.refresher, app._domains.refresher
    assert lists is not None and domains is not None
    release = asyncio.Event()
    reached: list[str] = []

    async def slow() -> None:
        reached.append("lists")
        await release.wait()

    async def refresh() -> None:
        reached.append("domains")
    monkeypatch.setattr(lists, "refresh", slow)
    monkeypatch.setattr(domains, "refresh", refresh)
    publish(EVENT_LISTS_CHANGED)
    await wait_until(lambda: "lists" in reached)
    publish(EVENT_DOMAINS_CHANGED)
    await wait_until(lambda: "domains" in reached, timeout=2)
    release.set()


async def test_dropped_changes_are_counted_in_health(env: Env) -> None:
    app = await env.start()
    lists = lists_of(app)
    for i in range(21):  # the queue holds 20 000
        lists.note_sent(JANO, [f"p{i}-{j}@firma.sk" for j in range(1000)], 365)
    lists.note_hit(SPAM)
    counters = app._health_snapshot()["counters"]
    assert isinstance(counters, dict)
    assert counters["lists_dropped_entries"] == 1000
    assert counters["lists_dropped_hits"] == 1
    started = time.monotonic()
    await env.stop()  # at most 5 s for the last flush, and some for the rest
    assert time.monotonic() - started < 15
