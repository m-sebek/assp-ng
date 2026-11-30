# SPDX-License-Identifier: GPL-3.0-or-later
"""LocalSpoofCheck: a local domain in the envelope sender or From: needs SPF or DKIM."""
from __future__ import annotations

import asyncio
import dataclasses
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, SpfResult
from asspng.checks.base import NEUTRAL, CheckResult, Phase, Unevaluated
from asspng.checks.pool import CheckPool
from asspng.checks.sender import LocalSpoofCheck
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from asspng.smtp.address import Address
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import DnsblEnv, make

PSL = PublicSuffixList.parse("com\nsk\n")
INDEX = DomainIndex([DomainEntry("example.com", True)])


@pytest.fixture
def pool() -> Iterator[CheckPool]:
    p = CheckPool(2, 2)
    yield p
    p.close()


_EVALUATED: list[DkimSignature] = []  # the default: both checks ran and found nothing


def env(etc_dir: Path, clock: FakeClock, pool: CheckPool, tmp_path: Path, sender: str,
        from_header: str | None, spf: SpfResult | None | str = "none",
        dkim: list[DkimSignature] | None = _EVALUATED) -> DnsblEnv:
    """``spf`` is a result, a result text for the envelope domain (default: ``none``, SPF ran
    and published nothing) or None (SPF not evaluated); ``dkim`` None means not evaluated."""
    if isinstance(spf, str):
        spf = SpfResult(spf, sender.rpartition("@")[2], "mailfrom")
    e = make(etc_dir, clock, {})
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(
        e.ctx.services, pool=pool, psl=PSL, domains=lambda: INDEX)
    local, _, domain = sender.partition("@")
    e.txn.mail_from = Address(local, domain)
    header = f"From: {from_header}\r\n" if from_header is not None else ""
    buf = MessageBuffer(BufferBudget(1_000_000), tmp_path, 100_000, 1_000_000)
    buf.write(f"{header}To: b@example.net\r\nSubject: hi\r\n\r\nHello\r\n".encode())
    e.txn.message = buf
    e.txn.auth.spf = spf
    e.txn.auth.dkim = None if dkim is None else list(dkim)
    return e


async def run(e: DnsblEnv) -> CheckResult:
    return await LocalSpoofCheck().run(e.ctx, Phase.HEADER)


def spf(result: str, domain: str = "example.com", identity: str = "mailfrom") -> SpfResult:
    return SpfResult(result, domain, identity)


def sig(domain: str, result: str = "pass") -> DkimSignature:
    return DkimSignature(domain, "sel", result)


def test_attributes() -> None:
    check = LocalSpoofCheck()
    assert check.name == "local_spoof" and check.phases == {Phase.HEADER}
    assert check.exempt == {"trusted", "authenticated"}


async def test_forged_envelope(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                               tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", "a@other.sk")
    r = await run(e)
    assert r.hit and r.reason == "unauthenticated local sender domain example.com"
    assert (r.msg_score, r.ip_score) == (0, 0)  # the engine applies checks.local_spoof.*


async def test_forged_from_only(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "Boss <boss@Example.COM>")
    r = await run(e)
    assert r.hit and r.reason == "unauthenticated local sender domain example.com"


async def test_spf_pass_authenticates(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                      tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", "a@example.com", spf("pass"))
    assert await run(e) == NEUTRAL


async def test_spf_pass_for_helo_identity_does_not(etc_dir: Path, fake_clock: FakeClock,
                                                   pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None,
            spf("pass", identity="helo"))
    assert (await run(e)).hit


async def test_spf_pass_does_not_cover_from_domain(etc_dir: Path, fake_clock: FakeClock,
                                                   pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com",
            spf("pass", domain="other.sk"))
    assert (await run(e)).hit


async def test_dkim_pass_authenticates(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                       tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com",
            dkim=[sig("example.com")])
    assert await run(e) == NEUTRAL


async def test_dkim_parent_in_same_org_authenticates_subdomain(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@mail.example.com",
            dkim=[sig("example.com")])
    assert await run(e) == NEUTRAL


async def test_dkim_tld_does_not_authenticate(etc_dir: Path, fake_clock: FakeClock,
                                              pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com",
            dkim=[sig("com")])
    assert (await run(e)).hit


async def test_dkim_fail_does_not_authenticate(etc_dir: Path, fake_clock: FakeClock,
                                               pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com",
            dkim=[sig("example.com", "fail")])
    assert (await run(e)).hit


async def test_external_domains_ignored(etc_dir: Path, fake_clock: FakeClock, pool: CheckPool,
                                        tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@elsewhere.com")
    assert await run(e) == NEUTRAL


async def test_null_sender_and_no_domain_from_ignored(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "", "postmaster")
    e.txn.mail_from = None
    assert await run(e) == NEUTRAL


async def test_temperror_spf_is_a_tempfail(etc_dir: Path, fake_clock: FakeClock,
                                           pool: CheckPool, tmp_path: Path) -> None:
    """Ruling R37a: a local author without an authenticating pass and a temperror input is
    the R34 451 (before: neutral, review R36 C1 route C)."""
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None, spf("temperror"))
    with pytest.raises(Unevaluated, match="example.com"):
        await run(e)


async def test_temperror_dkim_is_a_tempfail(etc_dir: Path, fake_clock: FakeClock,
                                            pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@mail.example.com",
            dkim=[sig("example.com", "temperror")])
    with pytest.raises(Unevaluated, match="mail.example.com"):
        await run(e)


async def test_a_pass_decides_before_a_temperror(etc_dir: Path, fake_clock: FakeClock,
                                                 pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None, spf("pass"),
            dkim=[sig("example.com", "temperror")])
    assert await run(e) == NEUTRAL
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com",
            dkim=[sig("example.com", "temperror"), sig("example.com")])
    assert await run(e) == NEUTRAL


@pytest.mark.parametrize("sender,from_header", [
    ("a@example.com", None), ("a@other.sk", "a@example.com"), ("a@example.com", "b@example.com")])
async def test_dkim_that_did_not_run_is_neutral(etc_dir: Path, fake_clock: FakeClock,
                                                pool: CheckPool, tmp_path: Path, sender: str,
                                                from_header: str | None) -> None:
    """Review I3: DKIM off or exempt proves nothing, for the envelope domain and for a From:
    domain alike (the engine records that it did not run)."""
    e = env(etc_dir, fake_clock, pool, tmp_path, sender, from_header, spf("fail"), dkim=None)
    e.txn.skipped.add("dkim")
    assert await run(e) == NEUTRAL


async def test_a_missing_dkim_result_is_not_evaluated_by_default(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """Ruling R35 (review C1(b)): DKIM absent without a record that it did not run (a check
    that ended late) is not evaluated, never neutral."""
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None, spf("fail"), dkim=None)
    with pytest.raises(Unevaluated):
        await run(e)


@pytest.mark.parametrize("sender,from_header", [
    ("a@example.com", None), ("a@other.sk", "a@example.com")])
async def test_dkim_the_proxy_could_not_evaluate_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path, sender: str,
        from_header: str | None) -> None:
    """Ruling R34: DKIM missing because of the proxy's own resources (recorded by the
    engine) is no neutral evidence for a local domain: the check is not evaluated."""
    e = env(etc_dir, fake_clock, pool, tmp_path, sender, from_header, spf("fail"), dkim=None)
    e.txn.unevaluated["dkim"] = "no worker in time"
    with pytest.raises(Unevaluated, match="example.com"):
        await run(e)


async def test_spf_the_proxy_could_not_evaluate_is_not_evaluated(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None, spf=None)
    e.txn.unevaluated["spf"] = "no SPF thread was free in time"
    with pytest.raises(Unevaluated):
        await run(e)


async def test_an_authenticating_pass_decides_without_the_missing_evidence(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """SPF passed for the envelope domain: DKIM's missing evidence cannot change that; a
    definitive forgery of another local domain still hits."""
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None, "pass", dkim=None)
    e.txn.unevaluated["dkim"] = "no worker in time"
    assert await run(e) == NEUTRAL
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com", spf=None)
    e.txn.unevaluated["spf"] = "no SPF thread was free in time"
    assert (await run(e)).hit  # DKIM evaluated without a signature, From: is local


async def test_the_from_addresses_need_no_thread(
        etc_dir: Path, fake_clock: FakeClock, tmp_path: Path) -> None:
    """Ruling R34: the authors come from the header block on the event loop; with the
    check pool full a forged local From: still hits, and any author counts."""
    busy = CheckPool(1, 0)
    release = threading.Event()
    blocker = asyncio.ensure_future(busy.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        e = env(etc_dir, fake_clock, busy, tmp_path, "a@other.sk",
                "x@other.sk, boss@example.com")
        r = await run(e)
        assert r.hit and r.reason == "unauthenticated local sender domain example.com"
        assert busy.overflows == 0
    finally:
        release.set()
        await blocker
        busy.close()


async def test_spf_not_evaluated_is_neutral_for_the_envelope_domain(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """SPF off or exempt, or a relayed message without an originating address (Task 25 M2):
    the engine or the SPF check records that it did not run."""
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", None, spf=None)
    e.txn.skipped.add("spf")
    assert await run(e) == NEUTRAL


async def test_spf_not_evaluated_still_hits_an_unsigned_from_domain(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    """SPF never covers the From: domain; DKIM evaluated without a signature is definitive."""
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", "a@example.com", spf=None)
    e.txn.skipped.add("spf")
    assert (await run(e)).hit


@pytest.mark.parametrize("result", ["fail", "softfail", "neutral", "none", "permerror"])
async def test_definitive_forgery_still_hits(etc_dir: Path, fake_clock: FakeClock,
                                             pool: CheckPool, tmp_path: Path,
                                             result: str) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", "a@example.com", result,
            dkim=[sig("example.com", "fail"), sig("other.sk")])
    r = await run(e)
    assert r.hit and r.reason == "unauthenticated local sender domain example.com"


async def test_first_unauthenticated_in_order_and_no_services(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path) -> None:
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@example.com", "a@mail.example.com",
            spf("pass"))
    r = await run(e)
    assert r.reason == "unauthenticated local sender domain mail.example.com"
    e.ctx.services = None
    assert await run(e) == NEUTRAL


async def test_a_raw_utf8_local_author_among_many_is_found_without_idna(
        etc_dir: Path, fake_clock: FakeClock, pool: CheckPool, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R36 (review C1(a)): with more than ten distinct author domains no non-ASCII
    one is normalised; ruling R37b: such a set is malformed, and a local domain among it is
    found by its skeleton (no IDNA call) and can never be authenticated: a hit."""
    from asspng.checks import message
    index = DomainIndex([DomainEntry("example.com", True), DomainEntry("xn--bnk-qla.sk", True)])
    many = ", ".join([f"a@\u00f6{n}.sk" for n in range(12)] + ["boss@mail.b\u00e4nk.sk"])
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", many)
    assert e.ctx.services is not None
    e.ctx.services = dataclasses.replace(e.ctx.services, domains=lambda: index)
    real = message.normalize_domain

    def ascii_only(name: str) -> str:
        assert name.isascii(), name
        return real(name)
    monkeypatch.setattr(message, "normalize_domain", ascii_only)
    res = await run(e)
    assert res.hit and res.reason == "malformed author of the local domain xn--bnk-qla.sk"


@pytest.mark.parametrize("from_header", ["a@exa\u200dmple.com", "a@example.com\u200f",
                                         "a@example\u00a0.com",
                                         "a@other.sk, b@x..example, c@example.com"])
async def test_a_malformed_local_author_is_a_hit(etc_dir: Path, fake_clock: FakeClock,
                                                 pool: CheckPool, tmp_path: Path,
                                                 from_header: str) -> None:
    """Review R36 C2: ``exa`` ZWJ ``mple.com`` was dropped by the reader and never scored.
    Ruling R37b: a malformed author set's local domain, found by skeleton, is a hit, even
    with a covering pass (such an author can never be authenticated)."""
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", from_header,
            dkim=[sig("example.com")])
    res = await run(e)
    assert res.hit and res.reason == "malformed author of the local domain example.com"


async def test_more_than_64_authors_is_a_hit(etc_dir: Path, fake_clock: FakeClock,
                                             pool: CheckPool, tmp_path: Path) -> None:
    """At most 64 distinct raw author domains are skeleton-checked; more is a hit
    (``too-many-authors``), whoever they are."""
    many = ", ".join(f"a@d{n}.other.sk" for n in range(65))
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", many)
    res = await run(e)
    assert res.hit and res.reason == "too-many-authors: more than 64 author domains"
    few = ", ".join(f"a@d{n}.other.sk" for n in range(64))
    e = env(etc_dir, fake_clock, pool, tmp_path, "a@other.sk", few)
    assert await run(e) == NEUTRAL
