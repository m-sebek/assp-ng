# SPDX-License-Identifier: GPL-3.0-or-later
"""The token keys in the real ``Application``, and what the memory of sent messages costs in a
real Redis (lists design 8.1)."""
from __future__ import annotations

import asyncio
import os
import signal
import stat
import time
from pathlib import Path

import pytest
import redis

from asspng.cli.main import main
from asspng.replies.keyfile import KEY_FILE, load_token_keys
from asspng.replies.sent import find, remember
from asspng.replies.tokens import Tokens, day_of
from asspng.service.app import Application
from asspng.state.redis_store import RedisStore
from tests.support.e2e import LOCAL_DOMAIN, Env, deliver, wait_until
from tests.support.redis_server import RedisServer

JANO = f"jano@{LOCAL_DOMAIN}"
WARNING = "no usable token keys (missing): outgoing mail gets no token and bounces are not judged"


async def token(env: Env, command: str) -> None:
    """``assp-ng token <command>`` as the administrator runs it."""
    argv = ["--config-dir", str(env.etc), "token", command]
    assert await asyncio.to_thread(main, argv) == 0


async def sighup(env: Env) -> None:
    """Reload as ``systemctl reload`` does, and wait until it is done."""
    def reloads() -> int:
        return env.log_text("assp-ng.log").count("configuration reloaded")
    before = reloads()
    os.kill(os.getpid(), signal.SIGHUP)
    await wait_until(lambda: reloads() > before)


def tokens_of(app: Application) -> Tokens:
    assert app._runtime is not None
    return app._runtime.services.tokens


async def test_the_running_services_have_the_key_of_the_file(env: Env) -> None:
    await token(env, "init")
    before = time.time()
    tokens = tokens_of(await env.start())
    assert tokens.keys == load_token_keys(env.etc / KEY_FILE) and tokens.keys
    assert before <= tokens.since <= time.time() and tokens.in_grace(time.time())
    assert stat.S_IMODE((env.cache / "tokens.json").stat().st_mode) == 0o640
    await env.stop()
    assert tokens_of(await env.start()) == tokens  # the date outlives a restart


async def test_a_rotated_key_signs_after_sighup_and_the_old_one_verifies(env: Env) -> None:
    await token(env, "init")
    app = await env.start()
    before = tokens_of(app)
    [old] = before.keys.keys
    today = day_of(time.time())
    earlier = before.keys.sign(JANO, today)
    await token(env, "rotate")
    await sighup(env)
    after = tokens_of(app)
    new = after.keys.keys[0]
    assert after.keys.sign(JANO, today).startswith(f"v1.{new.id}.") and new.id != old.id
    assert after.keys.proves(earlier, JANO, today)
    assert after.since == before.since
    await env.stop()
    log = env.log_text("assp-ng.log")
    assert "token-keys changed" in log and "no usable token keys" not in log
    assert old.secret.hex() not in log and new.secret.hex() not in log


async def test_a_reload_without_a_usable_record_keeps_the_date(env: Env) -> None:
    await token(env, "init")
    app = await env.start()
    before = tokens_of(app)
    record = env.cache / "tokens.json"
    record.unlink()
    record.mkdir()  # neither read nor replaced
    assert await app.reload() is True
    assert tokens_of(app) == before
    await env.stop()
    assert "cannot write" in env.log_text("assp-ng.log")


async def test_without_the_file_the_proxy_keeps_serving(env: Env) -> None:
    await token(env, "init")
    app = await env.start()
    (env.etc / KEY_FILE).unlink()
    await sighup(env)
    assert bool(tokens_of(app).keys) is False
    assert not (env.cache / "tokens.json").exists()
    async with env.dialog() as c:
        assert (await deliver(c)).code == 250
    assert await app.reload() is True  # still missing: said again, but nothing changed
    await env.stop()
    log = env.log_text("assp-ng.log")
    assert (log.count(WARNING), log.count("token-keys changed")) == (2, 1)


async def test_a_start_without_the_file(env: Env) -> None:
    app = await env.start()
    assert tokens_of(app) == Tokens()
    async with env.dialog() as c:
        assert (await deliver(c)).code == 250
    await env.stop()
    assert env.log_text("assp-ng.log").count(WARNING) == 1


@pytest.mark.parametrize("broken", ["default.toml", "certificate"])
async def test_a_refused_reload_keeps_the_keys_and_the_date(env: Env, broken: str) -> None:
    env.use_tls()
    await token(env, "init")
    app = await env.start()
    before = tokens_of(app)
    record = (env.cache / "tokens.json").read_bytes()
    (env.etc / KEY_FILE).unlink()
    await token(env, "init")  # other keys, which would start a new grace period
    if broken == "certificate":
        env.cert.unlink()  # found only by the last step that can refuse a configuration
    else:
        (env.etc / "default.toml").write_text("[scoring]\nlimit = -5\n", encoding="utf-8")
    assert await app.reload() is False
    assert tokens_of(app) is before
    assert (env.cache / "tokens.json").read_bytes() == record


async def test_the_size_of_the_memory(tmp_path: Path) -> None:
    """10 000 messages, each to one other domain. ``pytest -s`` prints the figure that
    docs/performance.md has."""
    count = 10_000
    server = RedisServer(tmp_path)
    server.start()
    client = redis.Redis.from_url(server.url)
    store = RedisStore(server.url, "asspng:", 5.0)

    async def sent(number: int) -> None:
        await remember(store, f"{number}@mail.example.com", JANO, [f"partner{number}.example"], 90)

    async def used() -> int:
        """Without the connections of the store, which take more than the messages."""
        await store.close()
        await wait_until(lambda: client.info("clients")["connected_clients"] == 1)
        memory: int = client.info("memory")["used_memory"]
        return memory
    try:
        await sent(0)  # the script stays in Redis and is not what is measured
        client.flushdb()
        before = await used()
        for start in range(0, count, 100):
            await asyncio.gather(*map(sent, range(start, start + 100)))
        each = (await used() - before) / count
        assert client.dbsize() == count
        assert (await find(store, ["1@mail.example.com"])).to(JANO, "partner1.example")
        print(f"{each:.0f} bytes per message, Redis {client.info('server')['redis_version']}")
        assert 50 < each < 1000
    finally:
        await store.close()
        client.close()
        server.stop()
