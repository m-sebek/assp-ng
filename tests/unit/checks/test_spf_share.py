# SPDX-License-Identifier: GPL-3.0-or-later
"""SPF and the per-network admission. Ruling R33: a session has at most one SPF job
outstanding (jobs outlive their transactions: RSET only stops waiting for them). Ruling R34
replaced R33's self-inflicted "none": an SPF job the proxy could not run in time, whoever's
load held it back, is not evaluated (``Unevaluated``, maillog ``spf=unevaluated``), and so is
a new transaction's SPF while the previous job still runs."""
from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
import spf  # type: ignore[import-untyped]

from asspng.auth.results import SpfResult
from asspng.checks.authchecks import SpfCheck
from asspng.checks.base import Phase, Unevaluated
from asspng.checks.pool import CheckPool
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.unit.checks.test_spf_check import env, run

NET = "203.0.113.7/32"


@pytest.fixture
def release() -> Iterator[threading.Event]:
    event = threading.Event()
    yield event
    event.set()


def hanging_spf(monkeypatch: pytest.MonkeyPatch, release: threading.Event) -> list[str]:
    """pyspf whose DNS hangs until ``release`` for the domain hang.example; the others
    fail. Returns the domains evaluated."""
    calls: list[str] = []

    def check2(**kwargs: str) -> tuple[str, str]:
        calls.append(kwargs["s"])
        if kwargs["s"].endswith("@hang.example"):
            release.wait(10)
            return "temperror", ""
        return "fail", ""
    monkeypatch.setattr(spf, "check2", check2)
    return calls


async def test_a_session_has_one_spf_job_outstanding(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch,
        release: threading.Event) -> None:
    """The review's MAIL/RSET probe: each MAIL started an SPF job that outlived its
    transaction, so one session filled the pool. A session still runs one job at a time:
    the next transaction's SPF, while the previous job still runs, starts no job and is not
    evaluated (R33 answered "none", a score evasion: review B1)."""
    calls = hanging_spf(monkeypatch, release)
    pool = CheckPool(8, 8)
    try:
        e = env(etc_dir, fake_clock, pool, "x@hang.example", **{"checks.spf.timeout_ms": 300})
        e.session.net_key = NET
        assert (await run(e)).hit is False
        assert e.txn.auth.spf == SpfResult("temperror", "hang.example", "mailfrom")
        assert e.ctx.lookups is not None
        for number, sender in ((2, "y@hang.example"), (3, "z@bank.example")):
            e.ctx.lookups.cancel(f"t{e.txn.number}:")  # RSET: the transaction ends
            e.txn.number, e.txn.auth.spf, e.txn.spf_ticket = number, None, None
            local, _, domain = sender.partition("@")
            e.txn.mail_from = Address(local, domain)
            with pytest.raises(Unevaluated, match="previous SPF job") as info:
                await run(e)
            assert info.value.field == "spf"
            assert e.txn.auth.spf is None
        assert calls == ["x@hang.example"]  # no further job
        release.set()  # the first job ends: the next transaction evaluates again
        await asyncio.sleep(0.05)
        e.ctx.lookups.cancel(f"t{e.txn.number}:")
        e.txn.number, e.txn.auth.spf = 4, None
        r = await run(e)
        assert r.hit and e.txn.auth.spf == SpfResult("fail", "bank.example", "mailfrom")
    finally:
        pool.close()


@pytest.mark.parametrize("holder_net", [NET, "198.51.100.9/32"],
                         ids=["own-network", "other-network"])
async def test_spf_held_back_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch,
        release: threading.Event, holder_net: str) -> None:
    """R33: "none" when the session's own network held the pool, "temperror" when others
    did. Ruling R34: either way the proxy could not run it, which is no DNS outcome."""
    hanging_spf(monkeypatch, release)
    pool = CheckPool(4 if holder_net == NET else 1, 8, per_network=1)
    holder = asyncio.ensure_future(pool.run(release.wait, 10, timeout_s=10, net=holder_net))
    try:
        e = env(etc_dir, fake_clock, pool, "a@bank.example", **{"checks.spf.timeout_ms": 400})
        e.session.net_key = NET
        with pytest.raises(Unevaluated, match="no SPF thread"):
            await run(e)
        assert e.txn.auth.spf is None and "spf" not in e.txn.log
    finally:
        release.set()
        await holder
        pool.close()


async def test_the_spf_job_counts_for_the_sessions_network(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    pool = CheckPool(2, 2)
    real = pool.run

    async def spy(fn: object, *args: object, timeout_s: float, net: str = "",
                  **kwargs: object) -> object:
        seen.append(net)
        return await real(fn, *args, timeout_s=timeout_s, net=net, **kwargs)  # type: ignore
    monkeypatch.setattr(pool, "run", spy)
    monkeypatch.setattr(spf, "check2", lambda **k: ("pass", ""))
    try:
        e = env(etc_dir, fake_clock, pool)
        e.session.net_key = NET
        check = SpfCheck()
        check.prefetch(e.ctx, Phase.MAIL)
        await check.run(e.ctx, Phase.HEADER)
        assert seen == [NET]
    finally:
        pool.close()
