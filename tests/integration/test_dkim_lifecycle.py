# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R31: the DKIM worker processes start with the application and stop on shutdown;
their number changes only on a restart."""
from __future__ import annotations

import multiprocessing

from tests.support.dkim_workers import alive
from tests.support.e2e import Env, wait_until


async def test_the_workers_start_with_the_application_and_stop_on_shutdown(env: Env) -> None:
    env.system["checks.dkim.processes"] = 2
    app = await env.start()
    assert app._runtime is not None
    pids = app._runtime.services.dkim.pids()
    assert len(pids) == 2 and all(alive(pid) for pid in pids)
    await env.stop()
    await wait_until(lambda: not any(alive(pid) for pid in pids))
    assert multiprocessing.active_children() == []


async def test_the_process_count_changes_only_on_restart(env: Env) -> None:
    env.system["checks.dkim.processes"] = 1
    app = await env.start()
    assert app._runtime is not None
    pids = app._runtime.services.dkim.pids()
    env.system["checks.dkim.processes"] = 3
    env.write()
    assert await app.reload() is True
    assert app._runtime.services.dkim.pids() == pids
    assert app.config.get("checks.dkim.processes") == 1  # pinned until a restart
    key = "checks.dkim.processes"
    line = f"{key} changed in {env.etc / 'assp-ng.toml'} (system): restart required"
    # The log is written by a queued writer thread: wait for the line instead of reading once.
    await wait_until(lambda: line in env.log_text("assp-ng.log"))
