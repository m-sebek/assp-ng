# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R39: the regex worker processes start with the application (each compiles the
configuration's rule files at once) and stop on shutdown; their number changes only on a
restart, and a reload's rule files reach the workers with the next job."""
from __future__ import annotations

import multiprocessing
import time

from asspng.checks.base import WAIT_MARGIN_S
from tests.support.dkim_workers import alive
from tests.support.e2e import Env, wait_until


async def test_the_workers_start_with_the_application_and_stop_on_shutdown(env: Env) -> None:
    env.system["checks.regex.processes"] = 2
    app = await env.start()
    assert app._runtime is not None
    pids = app._runtime.services.regex_pool.pids()
    assert len(pids) == 2 and all(alive(pid) for pid in pids)
    assert set(pids).isdisjoint(app._runtime.services.dkim.pids())
    await env.stop()
    await wait_until(lambda: not any(alive(pid) for pid in pids))
    assert multiprocessing.active_children() == []


async def test_the_process_count_changes_only_on_restart(env: Env) -> None:
    env.system["checks.regex.processes"] = 1
    app = await env.start()
    assert app._runtime is not None
    pids = app._runtime.services.regex_pool.pids()
    env.system["checks.regex.processes"] = 3
    env.write()
    assert await app.reload() is True
    assert app._runtime.services.regex_pool.pids() == pids
    assert app.config.get("checks.regex.processes") == 1  # pinned until a restart
    key = "checks.regex.processes"
    line = f"{key} changed in {env.etc / 'assp-ng.toml'} (system): restart required"
    await wait_until(lambda: line in env.log_text("assp-ng.log"))


async def test_a_reload_gives_the_workers_the_new_rules(env: Env) -> None:
    (env.etc / "regex").mkdir(exist_ok=True)
    (env.etc / "regex" / "black.txt").write_text("viagra\n", encoding="utf-8")
    app = await env.start()
    assert app._runtime is not None

    async def lines(text: str) -> list[list[int]]:
        assert app._runtime is not None
        services = app._runtime.services
        end = time.monotonic() + 2.0
        job = await services.regex_pool.search(
            services.regex, [("black", (text,))], timeout_s=0.25, max_hits=3,
            deadline=end - 2 * WAIT_MARGIN_S, wait_s=2.0 - WAIT_MARGIN_S)
        return [[rule.line for rule in hits.rules] for hits in job.files]

    assert await lines("cheap viagra at the casino") == [[1]]
    (env.etc / "regex" / "black.txt").write_text("# edited\ncasino\nviagra=>2\n",
                                                 encoding="utf-8")
    assert await app.reload() is True
    # ruling R39b: the idle workers got the new rules at the reload, before any job
    pool, version = app._runtime.services.regex_pool, app._runtime.services.regex.version
    assert all(version in held.versions for held in pool._held.values())
    assert await lines("cheap viagra at the casino") == [[2, 3]]
