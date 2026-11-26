# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33, part 3: SPF and the per-network admission. A session has at most one SPF job
outstanding (jobs outlive their transactions: RSET only stops waiting for them); a new
transaction's SPF while the previous one still runs is self-inflicted, and so is an SPF job
that waited for its own network's share of the pool. Self-inflicted is "none" (no evidence),
not the neutral temperror kept for our DNS trouble and other networks' load."""
from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
import spf  # type: ignore[import-untyped]

from asspng.auth.results import SpfResult
from asspng.checks.authchecks import SpfCheck
from asspng.checks.base import Phase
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
    transaction, so one session filled the pool. Now the next transaction's SPF, while the
    previous job still runs, is none at once and starts no job."""
    calls = hanging_spf(monkeypatch, release)
    pool = CheckPool(8, 8)
    try:
        e = env(etc_dir, fake_clock, pool, "x@hang.example", **{"checks.spf.timeout_ms": 100})
        e.session.net_key = NET
        assert (await run(e)).hit is False
        assert e.txn.auth.spf == SpfResult("temperror", "hang.example", "mailfrom")
        assert e.ctx.lookups is not None
        for number, sender in ((2, "y@hang.example"), (3, "z@bank.example")):
            e.ctx.lookups.cancel(f"t{e.txn.number}:")  # RSET: the transaction ends
            e.txn.number, e.txn.auth.spf = number, None
            local, _, domain = sender.partition("@")
            e.txn.mail_from = Address(local, domain)
            await run(e)
            assert e.txn.auth.spf == SpfResult("none", domain, "mailfrom")
        assert calls == ["x@hang.example"]  # no further job
        release.set()  # the first job ends: the next transaction evaluates again
        await asyncio.sleep(0.05)
        e.ctx.lookups.cancel(f"t{e.txn.number}:")
        e.txn.number, e.txn.auth.spf = 4, None
        r = await run(e)
        assert r.hit and e.txn.auth.spf == SpfResult("fail", "bank.example", "mailfrom")
    finally:
        pool.close()


async def test_spf_held_back_by_its_own_network_is_none(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch,
        release: threading.Event) -> None:
    hanging_spf(monkeypatch, release)
    pool = CheckPool(4, 8, per_network=1)
    holder = asyncio.ensure_future(pool.run(release.wait, 10, timeout_s=10, net=NET))
    try:
        e = env(etc_dir, fake_clock, pool, "a@bank.example", **{"checks.spf.timeout_ms": 200})
        e.session.net_key = NET
        await run(e)
        assert e.txn.auth.spf == SpfResult("none", "bank.example", "mailfrom")
        assert e.txn.log["spf"] == "none"
    finally:
        release.set()
        await holder
        pool.close()


async def test_spf_held_back_by_other_networks_stays_temperror(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch,
        release: threading.Event) -> None:
    hanging_spf(monkeypatch, release)
    pool = CheckPool(1, 8, per_network=1)
    holder = asyncio.ensure_future(pool.run(release.wait, 10, timeout_s=10,
                                            net="198.51.100.9/32"))
    try:
        e = env(etc_dir, fake_clock, pool, "a@bank.example", **{"checks.spf.timeout_ms": 200})
        e.session.net_key = NET
        await run(e)
        assert e.txn.auth.spf == SpfResult("temperror", "bank.example", "mailfrom")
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
