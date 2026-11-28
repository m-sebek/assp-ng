# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33, part 1: DKIM key lookups leave the workers. The check reads the signatures
from the header block, looks their keys up on the event loop through the session's
``Lookups`` and the core resolver (they show in the debug tap), and submits the job only
after the lookups finished or the DKIM DNS budget expired; the worker gets the records."""
from __future__ import annotations

import dataclasses
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from asspng.auth.results import DkimSignature
from asspng.checks import authchecks
from asspng.checks.base import NEUTRAL, Phase, Unevaluated
from asspng.checks.lookups import Lookups
from asspng.checks.pool import CheckPool
from asspng.net.lookup import Answer
from tests.conftest import FakeClock
from tests.support.dkim_keys import sign
from tests.unit.checks.test_dkim_check import DKIM_POOLS, MSG, PRIV, TXT, Spy, env, run


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


@pytest.fixture(autouse=True)
def _close_dkim_pools() -> Iterator[None]:
    yield
    while DKIM_POOLS:
        DKIM_POOLS.pop().close()


def signed(*selectors: str, domain: str = "example.com") -> bytes:
    message = MSG
    for selector in reversed(selectors):  # the first selector ends on top
        message = sign(message, domain, selector, PRIV)
    return message


def tapped(e: Any) -> list[tuple[str, str]]:
    lines: list[tuple[str, str]] = []
    e.ctx.lookups = Lookups(lambda direction, text: lines.append((direction, text)))
    return lines


async def test_keys_are_looked_up_through_the_core_resolver(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed("s"))
    e.dns.set("s._domainkey.example.com", "TXT", [TXT.decode()])
    lines = tapped(e)
    r = await run(e)
    assert r.bonus == -5
    assert e.txn.auth.dkim == [DkimSignature("example.com", "s", "pass")]
    assert ("s._domainkey.example.com", "TXT") in e.dns.calls
    assert [text for _, text in lines if text.startswith("TXT s._domainkey.example.com ok")]


@pytest.mark.parametrize("answer, result", [
    (Answer("nxdomain"), "permerror"), (Answer("nodata"), "permerror"),
    (Answer("error"), "temperror"),
])
async def test_the_answer_decides_the_result(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        answer: Answer, result: str) -> None:
    """No record is the sender's error (permerror); a lookup that fails is genuine DNS
    trouble (temperror), as when the worker looked the keys up itself."""
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed("s"))
    e.dns.set("s._domainkey.example.com", "TXT", answer)
    await run(e)
    assert e.txn.auth.dkim == [DkimSignature("example.com", "s", result)]


async def test_a_name_that_is_no_domain_name_is_not_queried(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    field = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=a..b; h=from; bh=A; b=A\r\n"
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, field + MSG)
    await run(e)
    assert e.txn.auth.dkim == [DkimSignature("example.com", "a..b", "permerror")]
    assert not [name for name, rdtype in e.dns.calls if rdtype == "TXT"]


async def test_the_job_waits_for_the_lookups_or_the_dns_budget(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A key lookup that never answers holds no worker: the job is submitted once the
    other lookups are in and the DKIM DNS budget expired, with the answers found; the
    hanging one is a temperror in the worker."""
    message = sign(signed("fast"), "other.example", "hang", PRIV)  # rank 2: not aligned
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, message, **{"checks.dkim.timeout_ms": 1000})
    e.dns.set("fast._domainkey.example.com", "TXT", [TXT.decode()])
    e.dns.set("hang._domainkey.other.example", "TXT", [TXT.decode()])
    e.dns.delays["hang._domainkey.other.example"] = 3600.0
    spy = Spy()
    assert e.ctx.services is not None
    monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
    started = time.monotonic()
    await run(e)
    [call] = spy.calls
    waited = spy.at[0] - started
    budget = 1.0 * authchecks.DKIM_KEYS_SHARE
    assert budget - 0.02 <= waited < budget + 0.2, waited
    assert call["keys"] == {"fast._domainkey.example.com": TXT}
    assert call["signatures"] == [(1, "example.com", "fast"), (0, "other.example", "hang")]
    assert e.ctx.lookups is not None
    e.ctx.lookups.cancel_all()  # the transaction ends: so does the hanging query


@pytest.mark.parametrize("rank", ["aligned", "unaligned"])
async def test_a_key_lookup_pending_at_the_budget_is_lateness(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, rank: str) -> None:
    """Ruling R35 (review C1(b)): the resolver ends every query within ``timeouts.dns``
    (3 s), shorter than the keys budget (a quarter of 15 s), so a lookup still pending when
    the budget ends is the proxy's own lateness: not evaluated for a local or aligned
    signature; one of another domain stays temperror. (A lookup that ended with an error is
    DNS trouble: temperror, below.)"""
    domain = "example.com" if rank == "aligned" else "other.example"
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed("late", domain=domain),
               **{"checks.dkim.timeout_ms": 4400})  # keys budget 1.1 s
    e.ctx.config = dataclasses.replace(e.ctx.config, system={
        **e.ctx.config.system, "timeouts.dns": 1})  # the resolver's lifetime: 1 s
    e.dns.lifetime_s = None  # held by our lateness: the answer comes after the budget
    e.dns.set(f"late._domainkey.{domain}", "TXT", [TXT.decode()])
    e.dns.delays[f"late._domainkey.{domain}"] = 1.5
    if rank == "aligned":
        with pytest.raises(Unevaluated, match="key lookup"):
            await run(e)
    else:
        assert await run(e) == NEUTRAL
        assert e.txn.auth.dkim == [DkimSignature(domain, "late", "temperror")]
    assert e.ctx.lookups is not None
    e.ctx.lookups.cancel_all()


async def test_a_pending_lookup_within_the_resolvers_lifetime_is_dns_trouble(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """A keys budget below ``timeouts.dns`` (a lowered DKIM budget) can end while the
    resolver still waits for the sender's name servers: that is a DNS outcome, temperror."""
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed("slow"),
               **{"checks.dkim.timeout_ms": 400})  # keys budget 0.1 s < timeouts.dns 3 s
    e.dns.set("slow._domainkey.example.com", "TXT", [TXT.decode()])
    e.dns.delays["slow._domainkey.example.com"] = 0.5
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dkim == [DkimSignature("example.com", "slow", "temperror")]
    assert e.ctx.lookups is not None
    e.ctx.lookups.cancel_all()


async def test_fast_lookups_submit_the_job_at_once(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed("a", "b"),
               **{"checks.dkim.timeout_ms": 4000})
    for selector in ("a", "b"):
        e.dns.set(f"{selector}._domainkey.example.com", "TXT", [TXT.decode()])
    spy = Spy()
    assert e.ctx.services is not None
    monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
    started = time.monotonic()
    await run(e)
    assert spy.at[0] - started < 0.2


async def test_signatures_the_worker_cannot_change_need_no_worker(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a key record, or over the R29 bounds, a signature is permerror whatever the
    worker does: such a message is not submitted at all."""
    padded = (b"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s; h=from"
              + b" " * 70 + b"; bh=A; b=A\r\n")
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, padded + signed("nokey"))
    spy = Spy()
    assert e.ctx.services is not None
    monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
    r = await run(e)
    assert spy.calls == []
    assert e.txn.auth.dkim == [DkimSignature("example.com", "s", "permerror"),
                               DkimSignature("example.com", "nokey", "permerror")]
    assert r.hit and e.txn.log["dkim"] == "fail"


async def test_an_unsigned_message_needs_neither_parse_nor_worker(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    e, buf = env(etc_dir, fake_clock, pool, tmp_path, MSG)
    spy = Spy()
    assert e.ctx.services is not None
    monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
    opened: list[object] = []
    real_open = buf.open_reader
    buf.open_reader = lambda: opened.append(1) or real_open()  # type: ignore[method-assign]
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dkim == [] and spy.calls == [] and opened == []
    assert e.ctx.lookups is not None
    check = authchecks.DkimCheck()
    assert check.name == "dkim" and Phase.HEADER in check.phases
