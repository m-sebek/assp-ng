# SPDX-License-Identifier: GPL-3.0-or-later
"""DkimCheck: prefetch at HEADER over a private reader, scoring."""
from __future__ import annotations

import asyncio
import dataclasses
import io
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature
from asspng.checks.authchecks import DkimCheck, _signature_priority
from asspng.checks.base import NEUTRAL, WAIT_MARGIN_S, CheckResult, Phase, Unevaluated
from asspng.checks.pool import CheckPool
from asspng.checks.sender import sender_domains
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.net.lookup import Answer
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.support.dkim_keys import rsa_key, sign
from tests.support.dkim_workers import slow_verification, thread_pool, verify_message
from tests.support.fake_dns import FakeDns
from tests.unit.checks.test_dnsbl import DnsblEnv, make

MSG = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: hi\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nHello world\r\n")
PRIV, TXT = rsa_key(2048)
PSL = PublicSuffixList.parse("com\nnet\norg\nexample\n")
SIGNED = sign(MSG, "example.com", "sel", PRIV)


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


DKIM_POOLS: list[DkimPool] = []


@pytest.fixture(autouse=True)
def _close_dkim_pools() -> Iterator[None]:
    yield
    while DKIM_POOLS:
        DKIM_POOLS.pop().close()


def env(etc_dir: Path, clock: FakeClock, pool: CheckPool, tmp_path: Path, message: bytes,
        *, dkim: DkimPool | None = None, **policy: object) -> tuple[DnsblEnv, MessageBuffer]:
    """The check's environment: ``pool`` parses the message, ``dkim`` (default: two thread
    workers) verifies it."""
    e = make(etc_dir, clock, {}, policy=policy or None)
    assert e.ctx.services is not None
    if dkim is None:
        dkim = thread_pool(2, 2)
        DKIM_POOLS.append(dkim)
    e.ctx.services = dataclasses.replace(e.ctx.services, pool=pool, dkim=dkim, psl=PSL)
    buf = MessageBuffer(BufferBudget(1_000_000), tmp_path, 100_000, 1_000_000)
    buf.write(message)
    e.txn.message = buf
    return e, buf


def key_dns(monkeypatch: pytest.MonkeyPatch, txt: bytes | None = TXT) -> None:
    """Every DKIM key name answers ``txt`` (None: NXDOMAIN) through the check's resolver."""
    real = FakeDns._answer

    def answer(self: FakeDns, name: str, rdtype: str) -> Answer:
        if rdtype == "TXT" and "._domainkey." in name:
            return Answer("ok", (txt.decode(),)) if txt is not None else Answer("nxdomain")
        return real(self, name, rdtype)
    monkeypatch.setattr(FakeDns, "_answer", answer)


async def run(e: DnsblEnv) -> CheckResult:
    check = DkimCheck()
    check.prefetch(e.ctx, Phase.HEADER)
    return await check.run(e.ctx, Phase.HEADER)


async def test_pass_is_bonus(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                             tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign(MSG, "example.com", "sel", PRIV))
    r = await run(e)
    assert not r.hit and r.bonus == -5 and r.reason == "DKIM pass for example.com"
    assert e.txn.auth.dkim == [DkimSignature("example.com", "sel", "pass")]
    assert e.txn.log["dkim"] == "pass(example.com)"


async def test_fail_scores(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                           tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    signed = sign(MSG, "example.com", "sel", PRIV).replace(b"Hello", b"Jello")
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
    r = await run(e)
    assert r.hit and (r.msg_score, r.ip_score) == (5, 0)
    assert r.reason == "DKIM signature invalid"
    assert e.txn.log["dkim"] == "fail"


async def test_any_pass_wins(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                             tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    good = sign(MSG, "example.com", "good", PRIV)
    bad = b"DKIM-Signature: v=1; garbage\r\n" + good
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, bad)
    r = await run(e)
    assert not r.hit and r.bonus == -5
    # the signature aligned with From: (example.com) is verified first (ruling R28)
    assert [s.result for s in e.txn.auth.dkim or []] == ["pass", "permerror"]
    assert e.txn.log["dkim"] == "pass(example.com)"


async def test_unsigned_is_neutral_and_stored_empty(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, MSG)
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dkim == [] and e.txn.log["dkim"] == "none"


async def test_max_signatures_setting(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                      tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    signed = sign(sign(sign(MSG, "a.example", "s", PRIV), "b.example", "s", PRIV),
                  "c.example", "s", PRIV)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
    e.ctx.config = dataclasses.replace(e.ctx.config, system={
        **e.ctx.config.system, "checks.dkim.max_signatures": 2})
    await run(e)
    assert len(e.txn.auth.dkim or []) == 2


async def test_reader_is_private_and_closed(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    e, buf = env(etc_dir, fake_clock, pool, tmp_path, sign(MSG, "example.com", "sel", PRIV))
    readers: list[Any] = []
    real_open = buf.open_reader
    loop_thread = threading.get_ident()
    opened_on: list[int] = []

    def spy() -> Any:
        opened_on.append(threading.get_ident())
        r = real_open()
        readers.append(r)
        return r
    buf.open_reader = spy  # type: ignore[method-assign]
    await run(e)
    # one reader, for DKIM: the authors that order the signatures come from the header
    # block on the event loop, not from the parse (ruling R34)
    assert opened_on == [loop_thread] and len(readers) == 1
    assert all(r.closed for r in readers)


async def test_pool_busy_is_not_evaluated_and_closes_reader(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    release = threading.Event()
    slow_verification(monkeypatch, 5.0, b"s=blocker;", release)
    busy = thread_pool(1, 0)
    DKIM_POOLS.append(busy)
    first = asyncio.ensure_future(verify_message(
        busy, sign(MSG, "example.com", "blocker", PRIV),
        {"blocker._domainkey.example.com": TXT}, timeout_s=10.0))
    await asyncio.sleep(0.05)
    try:
        e, buf = env(etc_dir, fake_clock, pool, tmp_path, sign(MSG, "example.com", "s", PRIV),
                     dkim=busy)
        readers: list[Any] = []
        real_open = buf.open_reader
        buf.open_reader = lambda: readers.append(real_open()) or readers[-1]  # type: ignore
        with pytest.raises(Unevaluated, match="could not run or end") as info:  # R34
            await run(e)
        assert info.value.field == "dkim"
        assert e.txn.auth.dkim is None
        assert readers and all(r.closed for r in readers)
    finally:
        release.set()
        await first


async def test_timeout_is_neutral_but_evaluated(etc_dir: Path, fake_clock: FakeClock,
                                                pool: CheckPool, tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """A job out of time records its signatures as temperror (neutral, ruling R27); since
    re-review N1 it never leaves the result unset, which DMARC would read as no evidence."""
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign(MSG, "example.com", "s", PRIV),
               **{"checks.dkim.timeout_ms": 300})
    e.dns.set("s._domainkey.example.com", "TXT", [TXT.decode()])
    e.dns.delays["s._domainkey.example.com"] = 2.0
    assert await run(e) == NEUTRAL
    assert e.txn.auth.dkim == [DkimSignature("example.com", "s", "temperror")]
    assert e.txn.log["dkim"] == "temperror"


async def test_nothing_prefetched_is_neutral(etc_dir: Path, fake_clock: FakeClock,
                                             pool: CheckPool, tmp_path: Path) -> None:
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, MSG)
    assert await DkimCheck().run(e.ctx, Phase.HEADER) == NEUTRAL


async def test_temperror_only_is_neutral(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                         tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R27: our resolver's trouble with every key scores nothing (no message or IP
    score), but the signatures stay recorded for DMARC and the header."""
    signed = sign(sign(MSG, "example.com", "a", PRIV), "example.org", "b", PRIV)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
    for name in ("a._domainkey.example.com", "b._domainkey.example.org"):
        e.dns.set(name, "TXT", Answer("error"))  # our resolver's trouble
    assert await run(e) == NEUTRAL
    assert [s.result for s in e.txn.auth.dkim or []] == ["temperror", "temperror"]
    assert e.txn.log["dkim"] == "temperror"


async def test_temperror_with_a_failing_signature_still_fails(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    signed = sign(sign(MSG, "example.com", "down", PRIV), "example.com", "up", PRIV)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed.replace(b"Hello", b"Jello"))
    e.dns.set("down._domainkey.example.com", "TXT", Answer("error"))
    e.dns.set("up._domainkey.example.com", "TXT", [TXT.decode()])
    r = await run(e)
    assert r.hit and (r.msg_score, r.ip_score) == (5, 0)
    assert sorted(s.result for s in e.txn.auth.dkim or []) == ["fail", "temperror"]
    assert e.txn.log["dkim"] == "fail"


async def test_unreadable_message_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A read error is "not evaluated" (ruling R34: Unevaluated), never "no signatures"
    ([]): DMARC and local_spoof must not take it as definitive."""
    key_dns(monkeypatch)
    e, buf = env(etc_dir, fake_clock, pool, tmp_path, sign(MSG, "example.com", "s", PRIV))

    class Broken(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            raise OSError("disk error")
    readers: list[Broken] = []
    buf.open_reader = lambda: readers.append(Broken(MSG)) or readers[-1]  # type: ignore
    with pytest.raises(Unevaluated):
        await run(e)
    assert e.txn.auth.dkim is None
    assert readers and readers[0].closed


@pytest.mark.parametrize("cut", ["aligned", "unaligned"])
async def test_a_deadline_that_cuts_aligned_evidence_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, cut: str) -> None:
    """Ruling R34: the job's deadline cut a signature of rank 0 or 1 (here aligned with
    From:, example.com) before its result: not evaluated. A cut signature of rank 2 (another
    domain) stays temperror, as DNS trouble does."""
    key_dns(monkeypatch)
    slow_verification(monkeypatch, 5.0, b"s=slow;")
    domain = "example.com" if cut == "aligned" else "other.example"
    signed = sign(sign(MSG, domain, "slow", PRIV), "example.com", "fast", PRIV)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed, **{"checks.dkim.timeout_ms": 1500})
    if cut == "aligned":
        with pytest.raises(Unevaluated, match="cut a local or aligned signature"):
            await run(e)
        assert e.txn.auth.dkim is None
        return
    r = await run(e)
    assert not r.hit and r.bonus == -5  # the aligned signature passed, the other was cut
    assert e.txn.auth.dkim == [DkimSignature("example.com", "fast", "pass"),
                               DkimSignature("other.example", "slow", "temperror")]


async def test_an_unsigned_message_is_evaluated_whatever_the_pool(
        etc_dir: Path, fake_clock: FakeClock, tmp_path: Path) -> None:
    """DKIM without signatures needs no worker: never "not evaluated" (ruling R34)."""
    busy = CheckPool(1, 0)
    workers = thread_pool(1, 0)
    DKIM_POOLS.append(workers)
    try:
        e, _ = env(etc_dir, fake_clock, busy, tmp_path, MSG, dkim=workers)
        assert await run(e) == NEUTRAL
        assert e.txn.auth.dkim == [] and e.txn.log["dkim"] == "none"
    finally:
        busy.close()


def test_signature_priority_local_then_aligned_then_others(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """Ruling R28b: signatures covering a local domain first (as local_spoof reads it), then
    those aligned with From:, then the rest."""
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, MSG)
    assert e.ctx.services is not None
    index = DomainIndex([DomainEntry("example.com", False), DomainEntry("mail.ours.org", False)])
    e.ctx.services = dataclasses.replace(e.ctx.services, domains=lambda: index)
    e.txn.mail_from = Address("ceo", "mail.ours.org")
    local = [d for d in sender_domains(e.ctx, ["boss@attacker.org"]) if index.is_local(d)]
    rank = _signature_priority(e.ctx.services, ["attacker.org"], local)
    assert [rank(d) for d in ("example.com", "ours.org", "mail.ours.org")] == [0, 0, 0]
    assert [rank(d) for d in ("attacker.org", "slow.attacker.org")] == [1, 1]
    assert [rank(d) for d in ("sub.example.com", "other.net", "org", "")] == [2, 2, 2, 2]
    no_author = _signature_priority(e.ctx.services, [], [])
    assert [no_author(d) for d in ("example.com", "attacker.org")] == [0, 2]
    # ruling R34: a signature is rank 1 when it aligns with any author domain
    two = _signature_priority(e.ctx.services, ["attacker.org", "bank.net"], [])
    assert [two(d) for d in ("attacker.org", "mail.bank.net", "other.net")] == [1, 1, 2]


class Spy:
    """``DkimPool.verify`` that records its arguments and returns no signatures."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.at: list[float] = []

    async def __call__(self, reader: Any, **kwargs: Any) -> list[DkimSignature]:
        self.calls.append(kwargs)
        self.at.append(time.monotonic())
        reader.close()
        return []


async def test_the_job_ends_two_margins_before_the_budget(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-review M1: the job's deadline is two margins, and the wait for it one margin,
    before the check's budget (as the regex checks do), so its results beat the engine."""
    key_dns(monkeypatch)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, SIGNED, **{"checks.dkim.timeout_ms": 1000})
    spy = Spy()
    assert e.ctx.services is not None
    monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
    started = time.monotonic()
    await run(e)
    budget_end = started + 1.0
    [call] = spy.calls
    assert budget_end - 2 * WAIT_MARGIN_S - 0.05 <= call["deadline"]
    assert call["deadline"] <= budget_end - 2 * WAIT_MARGIN_S + 0.01
    assert call["timeout_s"] == 1.0


async def test_the_limits_come_from_the_settings(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    signed = MSG
    for n in range(5):
        signed = sign(signed, "example.com", f"s{n}", PRIV)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
    e.ctx.config = dataclasses.replace(e.ctx.config, system={
        **e.ctx.config.system, "checks.dkim.max_signatures": 3,
        "checks.dkim.max_body_variants": 4})
    spy = Spy()
    assert e.ctx.services is not None
    monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
    await run(e)
    [call] = spy.calls
    assert (len(call["signatures"]), call["max_body_variants"]) == (3, 4)


async def test_the_key_lookups_never_wait_for_the_parse(
        etc_dir: Path, fake_clock: FakeClock, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R34 (review M2's first point): the authors that rank the signatures come from
    the header block on the event loop, so the key lookups start at HEADER and the job is
    submitted at once, even while the check pool (which runs the parse) is full."""
    key_dns(monkeypatch)
    busy = CheckPool(1, 0)
    release = threading.Event()
    blocker = asyncio.ensure_future(busy.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        e, _ = env(etc_dir, fake_clock, busy, tmp_path, SIGNED,
                   **{"checks.dkim.timeout_ms": 1000})
        spy = Spy()
        assert e.ctx.services is not None
        monkeypatch.setattr(e.ctx.services.dkim, "verify", spy)
        started = time.monotonic()
        assert await run(e) == NEUTRAL
        assert spy.at and spy.at[0] - started < 0.1
        assert e.txn.parsed is None and busy.overflows == 0
    finally:
        release.set()
        await blocker
        busy.close()
