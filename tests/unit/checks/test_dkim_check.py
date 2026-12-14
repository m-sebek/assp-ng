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

import dkim  # type: ignore[import-untyped]
import pytest

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, SpfResult
from asspng.checks.authchecks import DkimCheck, DmarcCheck, _signature_priority
from asspng.checks.base import NEUTRAL, WAIT_MARGIN_S, CheckResult, Phase, Unevaluated
from asspng.checks.identity import Status, gather, identities, start_lookups
from asspng.checks.pool import CheckPool
from asspng.checks.sender import sender_domains
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.net.lookup import Answer
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.support.dkim_keys import rsa_key, sign, sign_by_hand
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


async def test_a_key_lookup_that_fails_is_temperror(etc_dir: Path, fake_clock: FakeClock,
                                                    pool: CheckPool, tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """A key lookup that ends with the resolver's error (its 3 s lifetime, SERVFAIL) is DNS
    trouble: the signature is temperror (neutral, ruling R27); re-review N1: the result is
    never left unset."""
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign(MSG, "example.com", "s", PRIV),
               **{"checks.dkim.timeout_ms": 1000})
    e.dns.set("s._domainkey.example.com", "TXT", Answer("error"))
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


# --- signatures over a part of the body (spec 4.1) -------------------------------------------


def sign_with(tag: bytes, length: int | None = None, message: bytes = MSG) -> bytes:
    """``message`` signed by example.com with one more ``tag``, as written. The signature
    names the subject: only ``tag`` can make it partial."""
    return sign_by_hand(message, "example.com", "sel", PRIV, names=b"from:subject", tag=tag,
                        length=length)


async def partial_results(e: DnsblEnv) -> list[tuple[str, bool]]:
    await run(e)
    return [(s.result, s.partial) for s in e.txn.auth.dkim or []]


async def test_a_signature_over_a_part_of_the_body_is_marked(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    for length in (True, False):
        signed = dkim.sign(MSG, b"sel", b"example.com", PRIV, length=length) + MSG
        e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
        r = await run(e)
        assert r.bonus == -5 and e.txn.log["dkim"] == "pass(example.com)"
        assert [s.partial for s in e.txn.auth.dkim or []] == [length]


async def test_each_result_keeps_the_mark_of_its_own_signature(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The signatures are verified by rank, not in header order."""
    key_dns(monkeypatch)
    esp = dkim.sign(MSG, b"s", b"esp.example", PRIV, length=True)
    own = dkim.sign(MSG, b"s", b"example.com", PRIV)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, esp + own + MSG)
    await run(e)
    assert [(s.domain, s.partial) for s in e.txn.auth.dkim or []] == [
        ("example.com", False), ("esp.example", True)]


@pytest.mark.parametrize("tag", [
    b"l=5", b" l = 5 ", b"\r\n\tl\t=\r\n 5", b" \x0bl\x0c=5", b"l=005"])
async def test_no_spelling_hides_the_length_from_us(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, tag: bytes) -> None:
    """The attacker appends text to a genuine message whose ``l=`` is written oddly: dkimpy
    honours it, so the signature passes."""
    key_dns(monkeypatch)
    signed = sign_with(tag, 5) + b"appended\r\n"
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
    assert await partial_results(e) == [("pass", True)]


async def test_an_invalid_length_or_an_unreadable_field_is_marked_too(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    key_dns(monkeypatch)
    for tag in (b"l=", b"l=x", b"l=-1", b"garbage", b"l=5;l=6"):
        e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign_with(tag))
        assert await partial_results(e) == [("permerror", True)]


async def test_another_tag_is_no_length(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Tag names are case-sensitive: dkimpy signs and checks the whole body for these."""
    key_dns(monkeypatch)
    for tag in (b"L=5", b"xl=5", b"z=l=5"):
        e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign_with(tag))
        assert await partial_results(e) == [("pass", False)]


async def test_a_signature_whose_tags_are_not_read_is_marked(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The attacker hides ``l=`` behind more tags than the proxy reads."""
    key_dns(monkeypatch)
    many = b";".join(b"x%d=y" % n for n in range(70))
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign_with(many + b";l=5", 5))
    assert await partial_results(e) == [("pass", True)]


async def test_signatures_without_a_worker_are_marked(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Without any key no worker is asked."""
    key_dns(monkeypatch, None)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, sign_with(b"l=5", 5))
    assert await partial_results(e) == [("permerror", True)]


async def test_text_appended_to_a_genuine_message_proves_nothing(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The attacker appends his text to a partner's genuine message signed with ``l=`` and
    sends it on: DKIM passes, but the author is not proved."""
    key_dns(monkeypatch)
    for length, status in ((True, Status.FAIL), (False, Status.PASS)):
        signed = dkim.sign(MSG, b"sel", b"example.com", PRIV, length=length) + MSG
        e, _ = env(etc_dir, fake_clock, pool, tmp_path,
                   signed + (b"Buy now\r\n" if length else b""))
        e.txn.mail_from = Address("a", "example.com")
        await run(e)
        assert [s.result for s in e.txn.auth.dkim or []] == ["pass"]
        ids = identities(e.txn)
        start_lookups(e.ctx, ids)
        found = await gather(e.ctx, ids, asyncio.get_running_loop().time() + 5)
        assert (found.envelope, found.author) == (Status.FAIL, status)


GENUINE = sign_with(b"q=dns/txt")  # names From once: the signer does not guard against a second
ADDED = [name + b" " + address for name in (b"From:", b"From :", b"fRoM\t:")
         for address in (b"evil@evil.example", b"partner@example.com")]


async def author_evidence(e: DnsblEnv) -> tuple[str, Status]:
    """The author of a message sent with an envelope of evil.example, and its status."""
    e.txn.mail_from = Address("x", "evil.example")
    await run(e)
    ids = identities(e.txn)
    start_lookups(e.ctx, ids)
    found = await gather(e.ctx, ids, asyncio.get_running_loop().time() + 5)
    return ids.author, found.author


async def test_a_genuine_signed_message_proves_its_author(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The control for the attacks below."""
    key_dns(monkeypatch)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, GENUINE)
    assert await author_evidence(e) == ("a@example.com", Status.PASS)


@pytest.mark.parametrize("place", ["before", "after"])
@pytest.mark.parametrize("field", ADDED, ids=lambda field: field.decode())
async def test_a_second_from_field_proves_no_author(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, place: str, field: bytes) -> None:
    """The attacker adds a From: field, of his own or of the partner, to a genuine signed
    message. dkimpy notices an added ``From:`` but skips a ``From :``, whose message still
    passes: that one is refused because the message then has two fields."""
    key_dns(monkeypatch)
    if place == "before":
        message = field + b"\r\n" + GENUINE
    else:
        head, _, body = GENUINE.partition(b"\r\n\r\n")
        message = head + b"\r\n" + field + b"\r\n\r\n" + body
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, message)
    assert await author_evidence(e) == ("", Status.FAIL)
    passes = any(s.result == "pass" for s in e.txn.auth.dkim or [])
    assert passes is field.startswith(b"From :")


@pytest.mark.parametrize("shown", [b'"partner@example.com"', b"partner@example.com",
                                   b"(partner@example.com)"])
async def test_a_signed_from_field_cut_in_two_proves_no_author(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, shown: bytes) -> None:
    """The attacker, a user of the partner's provider, sends himself a message with the
    partner's address as his display name. He puts a line "From x" between the name and his
    address, which dkimpy skips, so the signature still passes, and replays the message."""
    key_dns(monkeypatch)
    own = MSG.replace(b"a@example.com", shown + b" <evil@example.com>")
    signed = sign_with(b"q=dns/txt", message=own)
    cut = signed.replace(b" <evil@", b"\r\nFrom x\r\n <evil@")
    assert cut != signed
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, cut)
    assert await author_evidence(e) == ("", Status.FAIL)
    assert [s.result for s in e.txn.auth.dkim or []] == ["pass"]


@pytest.mark.parametrize("names, result", [(b"from:subject", "pass"), (b"subject", "fail")])
async def test_dmarc_needs_a_signature_that_covers_from(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, names: bytes, result: str) -> None:
    """Ruling P23. The attacker has a genuine message of example.com whose signature does not
    name From in h=, and writes another author on it."""
    key_dns(monkeypatch)
    message = sign_by_hand(MSG, "example.com", "sel", PRIV, names=names)
    if result == "fail":
        message = message.replace(b"From: a@", b"From: ceo@")
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, message)
    e.dns.set("_dmarc.example.com", "TXT", ["v=DMARC1; p=reject"])
    e.txn.auth.spf = SpfResult("none", "evil.example", "mailfrom")
    await run(e)
    await DmarcCheck().run(e.ctx, Phase.HEADER)
    assert e.txn.auth.dmarc is not None and e.txn.auth.dmarc.result == result


# --- what a signature does not cover (spec 4.1, ruling P27) -----------------------------------

OLD = (b"From: partner@example.com\r\nTo: b@example.net\r\nSubject: invoice\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nHello world\r\n")
USUAL = b"from:to:subject:date:from"


async def replayed(e: DnsblEnv) -> tuple[str, Status]:
    """``author_evidence`` at a domain that publishes ``p=reject``."""
    e.dns.set("_dmarc.example.com", "TXT", ["v=DMARC1; p=reject"])
    return await author_evidence(e)


async def test_an_old_message_sent_again_unchanged_proves_its_author(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The control for the attacks below, and a known limit of the design."""
    key_dns(monkeypatch)
    signed = sign_by_hand(OLD, "example.com", "sel", PRIV, names=USUAL)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
    assert await replayed(e) == ("partner@example.com", Status.PASS)


@pytest.mark.parametrize("field, author", [
    (b"Subject: Pay at once", ""), (b"SUBJECT: Pay at once", ""),
    (b"Content-Type: text/html", ""), (b"To: you@example.sk", ""),
    (b"Reply-To: evil@evil.example", "partner@example.com"),
    (b"reply-to:evil@evil.example", "partner@example.com"),
])
async def test_a_field_on_top_of_an_old_message_spoils_it(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, field: bytes, author: str) -> None:
    """The attacker puts a field of his own on top of an old genuine message of the partner
    and sends it again. DKIM still passes, as for everybody."""
    key_dns(monkeypatch)
    signed = sign_by_hand(OLD, "example.com", "sel", PRIV, names=USUAL)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, field + b"\r\n" + signed)
    assert await replayed(e) == (author, Status.FAIL)
    assert [s.result for s in e.txn.auth.dkim or []] == ["pass"]


async def test_blanks_before_the_colon_do_not_help(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The attacker writes the added field in the obsolete syntax, which mail programs read:
    dkimpy then refuses the whole header."""
    key_dns(monkeypatch)
    signed = sign_by_hand(OLD, "example.com", "sel", PRIV, names=USUAL)
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, b"Reply-To : evil@evil.example\r\n" + signed)
    assert await replayed(e) == ("partner@example.com", Status.FAIL)
    assert e.txn.auth.dkim == []


async def test_a_changed_subject_that_is_not_signed_spoils_the_message(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The attacker replaces the subject of a message whose signer leaves it out."""
    key_dns(monkeypatch)
    signed = sign_by_hand(OLD, "example.com", "sel", PRIV, names=b"from:to:date")
    e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed.replace(b"invoice", b"Pay at once"))
    assert await replayed(e) == ("partner@example.com", Status.FAIL)
    assert [(s.result, s.partial) for s in e.txn.auth.dkim or []] == [("pass", True)]


async def test_an_unsigned_reply_address_is_no_harm_with_spf(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A normal message of a signer that leaves Reply-To out of h=: SPF for the same address
    proves the author; without SPF nothing does."""
    key_dns(monkeypatch)
    message = OLD.replace(b"To: b@", b"Reply-To: office@example.com\r\nTo: b@", 1)
    for names, spf, status in ((USUAL, "pass", Status.PASS), (USUAL, "none", Status.FAIL),
                               (USUAL + b":reply-to", "none", Status.PASS)):
        signed = sign_by_hand(message, "example.com", "sel", PRIV, names=names)
        e, _ = env(etc_dir, fake_clock, pool, tmp_path, signed)
        e.dns.set("_dmarc.example.com", "TXT", ["v=DMARC1; p=reject"])
        e.txn.mail_from = Address("partner", "example.com")
        e.txn.auth.spf = SpfResult(spf, "example.com", "mailfrom")
        await run(e)
        ids = identities(e.txn)
        start_lookups(e.ctx, ids)
        found = await gather(e.ctx, ids, asyncio.get_running_loop().time() + 5)
        assert (ids.author, found.author) == ("partner@example.com", status)
        assert [s.result for s in e.txn.auth.dkim or []] == ["pass"]
