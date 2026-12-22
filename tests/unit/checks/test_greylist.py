# SPDX-License-Identifier: GPL-3.0-or-later
"""Greylisting: sender normalisation, keys, the triplet state flow, what the lists exempt and
expire on spam."""
from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import logging
import time
from pathlib import Path

import pytest

from asspng.auth.results import SpfResult
from asspng.checks import greylist
from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase, Unevaluated
from asspng.checks.dnsbl import RwlCheck
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.greylist import GreylistCheck, expire_on_spam, greylist_key, normalize_sender
from asspng.checks.lookups import Lookups
from asspng.lists.index import ListIndex
from asspng.lists.live import Lists
from asspng.net.ipnet import parse_ip
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_blacklist import entry
from tests.unit.checks.test_dnsbl import REV, DnsblEnv, Records, make

LATER = Reply.of(451, "4.7.1 Please try again later")
NET_KEY_IP = "8.8.4.4"  # the client address of the shared test environment


def env(etc_dir: Path, clock: FakeClock, sender: str = "alice@remote.example",
        rcpt: str = "bob@example.com", records: Records | None = None,
        **system: object) -> DnsblEnv:
    e = make(etc_dir, clock, records, **system)
    set_envelope(e, sender, rcpt)
    return e


def set_envelope(e: DnsblEnv, sender: str, rcpt: str) -> None:
    local, _, domain = sender.partition("@")
    e.txn.mail_from = Address(local, domain) if sender else None
    rl, _, rd = rcpt.partition("@")
    e.txn.current_rcpt = Address(rl, rd)
    e.txn.log.clear()


async def run(e: DnsblEnv) -> CheckResult:
    return await GreylistCheck().run(e.ctx, Phase.RCPT)


def test_check_attributes() -> None:
    c = GreylistCheck()
    assert c.name == "greylist" and c.phases == {Phase.RCPT}
    assert c.exempt == {"trusted", "authenticated", "relay"}


@pytest.mark.parametrize("sender,expected", [
    ("", ""),
    ("Alice@Example.COM", "alice@example.com"),
    ("prvs=1234abc=bob@example.com", "bob@example.com"),
    ("PRVS=tag=Bob@example.com", "bob@example.com"),
    ("bounce-123-456@lists.example", "bounce-#-#@lists.example"),
    ("user+77@example.com", "user+#@example.com"),
    ("a=12=34@example.com", "a=#=#@example.com"),
    ("news12@example.com", "news12@example.com"),
    ("user-12ab@example.com", "user-#ab@example.com"),
    ("bounce-123@x1-2.example", "bounce-#@x1-2.example"),
    ("noatsign-5", "noatsign-#"),
    ("@@weird==", "@@weird=="),
])
def test_normalize_sender(sender: str, expected: str) -> None:
    assert normalize_sender(sender) == expected


def test_greylist_key_format_and_networks() -> None:
    key = greylist_key(parse_ip("192.0.2.77"), "a@b.example", "Bob@Example.com", 24, 64)
    digest = hashlib.sha256(b"192.0.2.0/24|a@b.example|bob@example.com").hexdigest()
    assert key == f"grey:{digest}"
    assert key == greylist_key(parse_ip("192.0.2.5"), "a@b.example", "bob@example.com", 24, 64)
    assert key != greylist_key(parse_ip("192.0.3.5"), "a@b.example", "bob@example.com", 24, 64)
    v6a = greylist_key(parse_ip("2001:db8:1:2::1"), "a@b.example", "bob@example.com", 24, 64)
    v6b = greylist_key(parse_ip("2001:db8:1:2:ffff::9"), "a@b.example", "bob@example.com", 24, 64)
    v6c = greylist_key(parse_ip("2001:db8:1:3::1"), "a@b.example", "bob@example.com", 24, 64)
    assert v6a == v6b != v6c


async def test_new_key_is_greylisted(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    r = await run(e)
    assert r == CheckResult(True, temporary=True, reply=LATER, reason="greylisted")
    assert e.txn.log["grey"] == "new"
    assert len(await e.store.keys("grey:*")) == 1


async def test_early_retry_is_refused_without_extending(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(240)
    e.txn.log.clear()
    r = await run(e)
    assert r.hit and r.temporary and r.reply == LATER
    assert e.txn.log["grey"] == "early"
    (key,) = await e.store.keys("grey:*")
    assert await e.store.ttl(key) == 28 * 3600 - 240  # the early retry did not touch the TTL


async def test_retry_after_embargo_passes(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(360)
    assert await run(e) == NEUTRAL
    assert e.txn.log["grey"] == "passed"
    (key,) = await e.store.keys("grey:*")
    assert await e.store.ttl(key) == 36 * 86400


async def test_retry_after_the_window_starts_a_new_cycle(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(29 * 3600)
    r = await run(e)
    assert r.hit and e.txn.log["grey"] == "new"


async def test_passed_key_lives_36_days_from_last_use(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(360)
    await run(e)
    fake_clock.advance(30 * 86400)
    assert await run(e) == NEUTRAL  # still passed, and its TTL is refreshed
    fake_clock.advance(35 * 86400)
    assert await run(e) == NEUTRAL
    fake_clock.advance(37 * 86400)
    assert (await run(e)).hit and e.txn.log["grey"] == "new"


async def test_same_network_shares_the_key(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(360)
    e.session.client_ip = parse_ip("8.8.4.200")  # same /24
    assert await run(e) == NEUTRAL
    e.session.client_ip = parse_ip("8.8.5.1")  # another /24
    assert (await run(e)).hit


async def test_ipv6_64_shares_the_key(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    e.session.client_ip = parse_ip("2001:db8:1:2::1")
    await run(e)
    fake_clock.advance(360)
    e.session.client_ip = parse_ip("2001:db8:1:2::ffff")
    assert await run(e) == NEUTRAL
    e.session.client_ip = parse_ip("2001:db8:1:3::1")
    assert (await run(e)).hit


async def test_prefix_settings_are_used(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, **{"greylist.ipv4_prefix": 16})
    await run(e)
    fake_clock.advance(360)
    e.session.client_ip = parse_ip("8.8.200.1")
    assert await run(e) == NEUTRAL


async def test_verp_and_batv_variants_share_a_key(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, sender="bounce-111-222@lists.example")
    await run(e)
    fake_clock.advance(360)
    set_envelope(e, "prvs=0042abcd=BOUNCE-333-444@lists.example", "bob@example.com")
    assert await run(e) == NEUTRAL
    assert e.txn.log["grey"] == "passed"


async def test_quotes_do_not_start_a_new_triplet(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, sender="alice@remote.example")
    await run(e)
    fake_clock.advance(360)
    set_envelope(e, '"alice"@remote.example', '"bob"@example.com')
    assert await run(e) == NEUTRAL
    assert e.txn.log["grey"] == "passed"


async def test_null_sender_is_greylisted(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock, sender="")
    assert (await run(e)).hit and e.txn.log["grey"] == "new"
    fake_clock.advance(360)
    assert await run(e) == NEUTRAL


async def test_recipient_is_part_of_the_key(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(360)
    set_envelope(e, "alice@remote.example", "Other@example.com")
    assert (await run(e)).hit
    set_envelope(e, "alice@remote.example", "BOB@example.com")
    assert await run(e) == NEUTRAL  # case-insensitive


@pytest.mark.parametrize("trust,exempt", [(0, False), (1, False), (2, True), (3, True)])
async def test_rwl_trust_medium_and_high_are_exempt(
        etc_dir: Path, fake_clock: FakeClock, trust: int, exempt: bool) -> None:
    e = env(etc_dir, fake_clock, records={(f"{REV}.list.dnswl.org", "A"): [f"127.0.5.{trust}"]})
    RwlCheck().prefetch(e.ctx, Phase.CONNECT)
    r = await run(e)
    if exempt:
        assert r == NEUTRAL and e.txn.log["grey"] == "exempt"
        assert await e.store.keys("grey:*") == []
    else:
        assert r.hit and e.txn.log["grey"] == "new"


async def test_a_slow_allowlist_does_not_stop_greylisting(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    # By default the RWL check may take 3 s and greylisting 1 s: greylisting waits for the
    # RWL answers half its time and then decides without them, before the engine's timeout.
    e = env(etc_dir, fake_clock, records={(f"{REV}.list.dnswl.org", "A"): ["127.0.5.3"]})
    e.dns.delay_s = 5.0
    errors: list[tuple[str, BaseException]] = []

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        pass

    engine = CheckEngine([RwlCheck(), GreylistCheck()], sink,
                         lambda name, exc: errors.append((name, exc)))
    engine.prefetch(Phase.CONNECT, e.ctx)
    assert e.ctx.lookups is not None
    try:
        decision = await engine.run_phase(Phase.RCPT, e.ctx)
    finally:
        e.ctx.lookups.cancel_all()
    assert decision.outcome is Outcome.TEMPFAIL and decision.reply == LATER
    assert errors == [] and e.txn.log["grey"] == "new"


async def test_store_error_propagates(etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)

    async def boom(key: str) -> dict[str, str]:
        raise OSError("down")

    e.store.get_hash = boom  # type: ignore[method-assign]
    with pytest.raises(OSError):
        await run(e)  # the engine turns a check error into a pass


# --- the lists (lists design, spec 5.4) -------------------------------------------------------

PARTNER = "partner@firma.sk"
BOB = "bob@example.com"
PASS = SpfResult("pass", "firma.sk", "mailfrom")
SPF_LOOKUP = "t1:spf"  # what SpfCheck starts at MAIL for the transaction


class AskedLookups(Lookups):
    """Session lookups that record which results were waited for."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    async def get(self, key: str) -> object:
        self.asked.append(key)
        return await super().get(key)


class ListEnv:
    """Mail from ``sender`` to ``BOB`` with these list entries. ``spf`` is what the SPF lookup
    started at MAIL gives after ``spf_s``; None: SPF is off, so none was started."""

    def __init__(self, etc_dir: Path, clock: FakeClock, *entries: str, sender: str = PARTNER,
                 spf: SpfResult | Exception | None = PASS, spf_s: float = 0.0,
                 records: Records | None = None, policy: dict[str, object] | None = None
                 ) -> None:
        self.env = make(etc_dir, clock, records, policy)
        set_envelope(self.env, sender, BOB)
        self.txn = self.env.txn
        self.lists = Lists(clock=clock.now)
        for text in entries:
            self.lists.index.put(entry(text))
        assert self.env.ctx.services is not None
        self.env.ctx.services = dataclasses.replace(self.env.ctx.services, lists=self.lists)
        self.lookups = self.env.ctx.lookups = AskedLookups()
        self._spf, self._spf_s = spf, spf_s
        if spf is not None:
            self.lookups.start(SPF_LOOKUP, self._evaluate)

    async def _evaluate(self) -> object:
        await asyncio.sleep(self._spf_s)
        if isinstance(self._spf, Exception):
            raise self._spf
        return self._spf

    async def run(self) -> str:
        """Run the check; the maillog field, once the result agrees with it."""
        try:
            result = await run(self.env)
        finally:
            self.lookups.cancel_all()
        grey = self.txn.log["grey"]
        if grey in ("listed", "exempt"):
            assert result == NEUTRAL and await self.env.store.keys("grey:*") == []
        else:
            assert result == CheckResult(True, temporary=True, reply=LATER, reason="greylisted")
        return grey


@pytest.mark.parametrize("text,trust,grey", [
    ("nodelayip 8.8.4.0/24 server", True, "listed"),
    ("nodelayip 8.8.4.0/24 server", False, "listed"),  # no trust: it only skips this check
    ("nodelayip 8.8.4.0/24 user:bob@example.com", True, "listed"),
    ("nodelayip 8.8.4.0/24 user:eva@example.com", True, "new"),
    ("nodelayip 8.8.5.0/24 server", True, "new"),
    ("whitelistip 8.8.4.4/32 server", True, "listed"),
    ("whitelistip 8.8.4.4/32 domain:example.com", True, "listed"),
    ("whitelistip 8.8.4.4/32 domain:other.example", True, "new"),
    ("whitelistip 8.8.4.4/32 server", False, "new"),
    ("noprocessingip 8.8.4.4/32 server", True, "listed"),
    ("noprocessingip 8.8.4.4/32 server", False, "new"),
    ("blacklistip 8.8.4.4/32 server", True, "new"),
])
async def test_a_listed_network_is_not_greylisted(
        etc_dir: Path, fake_clock: FakeClock, text: str, trust: bool, grey: str) -> None:
    env = ListEnv(etc_dir, fake_clock, text, sender="alice@remote.example",
                  policy={"trust.enabled": trust})
    assert await env.run() == grey
    assert SPF_LOOKUP not in env.lookups.asked


async def test_a_nodelayip_entry_counts_a_hit_for_each_recipient(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    """Nothing else counts it: an admin could take an entry without hits for an unused one. The
    other lists are counted when trust is settled after DATA."""
    used = entry("nodelayip 8.8.4.0/24 server")
    env = ListEnv(etc_dir, fake_clock, "nodelayip 8.8.4.0/24 server",
                  "nodelayip 8.8.0.0/16 server", "whitelistip 8.8.4.4/32 server")
    for _ in range(2):
        assert await env.run() == "listed"
    batch = env.lists.take()
    assert batch is not None
    assert {key: count for key, (count, _) in batch.hits.items()} == {used.key: 2}
    white = ListEnv(etc_dir, fake_clock, "whitelistip 8.8.4.4/32 server",
                    "nodelayip 8.8.4.0/24 user:eva@example.com")
    assert await white.run() == "listed"
    assert white.lists.take() is None


class Untouched(ListIndex):
    """An index that nobody may ask."""

    def _refuse(self, *args: object) -> None:
        raise AssertionError("the lists were asked")

    nodelay = effective_ip = effective = _refuse  # type: ignore[assignment]


async def test_empty_lists_and_trust_that_is_off_cost_nothing(
        etc_dir: Path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(sender: Address | None) -> tuple[str, str]:
        raise AssertionError("the envelope was decoded")

    monkeypatch.setattr(greylist, "envelope_identity", refuse)
    empty = ListEnv(etc_dir, fake_clock)
    empty.lists.index = Untouched()
    assert await empty.run() == "new"
    off = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server",
                  policy={"trust.enabled": False})
    assert await off.run() == "new"


async def test_a_listed_network_waits_for_no_lookup(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, "whitelistip 8.8.4.4/32 server",
                  f"whitelist {PARTNER} server")
    assert await env.run() == "listed"
    assert env.lookups.asked == []


async def test_the_narrower_network_entry_is_in_effect(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, "whitelistip 8.8.4.4/32 server",
                  f"blacklistip 8.8.0.0/16 user:{BOB}")
    assert await env.run() == "new"


@pytest.mark.parametrize("text,grey", [
    (f"whitelist {PARTNER} user:{BOB}", "listed"),
    ("whitelist @firma.sk domain:example.com", "listed"),
    (f"auto whitelist {PARTNER} user:{BOB}", "listed"),
    (f"noprocessing {PARTNER} server", "listed"),
    (f"whitelist {PARTNER} user:eva@example.com", "new"),  # another recipient's entry
    ("whitelist other@firma.sk server", "new"),
    (f"blacklist {PARTNER} server", "new"),
    (f"redlist {PARTNER} server", "new"),
])
async def test_a_listed_sender_with_an_spf_pass_is_not_greylisted(
        etc_dir: Path, fake_clock: FakeClock, text: str, grey: str) -> None:
    env = ListEnv(etc_dir, fake_clock, text)
    assert await env.run() == grey
    assert (SPF_LOOKUP in env.lookups.asked) is (grey == "listed")


async def test_without_an_entry_nothing_waits_for_spf(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, spf_s=5.0)
    started = time.monotonic()
    assert await env.run() == "new"
    assert time.monotonic() - started < scaled(0.2)
    assert SPF_LOOKUP not in env.lookups.asked


async def test_an_envelope_entry_needs_trust_enabled(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server",
                  policy={"trust.enabled": False})
    assert await env.run() == "new"
    assert SPF_LOOKUP not in env.lookups.asked


@pytest.mark.parametrize("spf", [
    SpfResult("fail", "firma.sk", "mailfrom"),
    SpfResult("softfail", "firma.sk", "mailfrom"),
    SpfResult("none", "firma.sk", "mailfrom"),
    SpfResult("temperror", "firma.sk", "mailfrom"),
    SpfResult("pass", "firma.sk", "helo"),
    SpfResult("pass", "mail.firma.sk", "mailfrom"),
    Unevaluated("no SPF thread was free in time", "spf"),
    OSError("down"),
])
async def test_without_an_spf_pass_for_its_domain_a_listed_sender_is_greylisted(
        etc_dir: Path, fake_clock: FakeClock, spf: SpfResult | Exception) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server", spf=spf)
    assert await env.run() == "new"


async def test_spf_that_was_not_started_at_mail_is_not_started(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server", spf=None)
    started = time.monotonic()
    assert await env.run() == "new"
    assert time.monotonic() - started < scaled(0.2)  # nothing to wait for
    with pytest.raises(KeyError):
        await env.lookups.get(SPF_LOOKUP)


@pytest.mark.parametrize("sender,spf_domain,grey", [
    ("prvs=0042abcd=partner@firma.sk", "firma.sk", "listed"),
    # SPF speaks for the forwarder, whatever it passes for (ruling P26)
    ("SRS0=aBcD=XY=firma.sk=partner@fwd.sk", "fwd.sk", "new"),
    ("SRS0=aBcD=XY=firma.sk=partner@firma.sk", "firma.sk", "new"),
])
async def test_the_decoded_sender_counts_but_never_an_srs_address(
        etc_dir: Path, fake_clock: FakeClock, sender: str, spf_domain: str, grey: str) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server", sender=sender,
                  spf=SpfResult("pass", spf_domain, "mailfrom"))
    assert await env.run() == grey
    # What cannot prove the sender is not waited for either.
    assert (SPF_LOOKUP in env.lookups.asked) is (grey == "listed")


@pytest.mark.parametrize("white,grey", [("whitelist", "listed"), ("auto whitelist", "new")])
async def test_a_blacklist_entry_for_the_address_as_sent_gives_way_to_manual_ones_only(
        etc_dir: Path, fake_clock: FakeClock, white: str, grey: str) -> None:
    """Rulings P33 and P34: the envelope is read as the blacklist and trust read it."""
    tagged = "prvs=0042abcd=partner@firma.sk"
    env = ListEnv(etc_dir, fake_clock, f"{white} {PARTNER} user:{BOB}",
                  f"blacklist {tagged} server", sender=tagged)
    assert await env.run() == grey


async def test_the_null_sender_has_no_entry(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, "whitelist @firma.sk server", sender="")
    assert await env.run() == "new"
    assert SPF_LOOKUP not in env.lookups.asked


async def test_spf_and_the_allowlist_are_waited_for_side_by_side(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server", spf_s=0.3)
    env.env.dns.delay_s = 0.3
    started = time.monotonic()
    assert await env.run() == "listed"
    assert time.monotonic() - started < scaled(0.5)  # of the check's 1 s


async def test_a_pending_spf_lookup_does_not_stop_greylisting(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    # Both answers never come: the two waits share the bound of the allowlist alone, half the
    # check's time, so the check decides itself before the engine ends (and skips) it.
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server", spf_s=30.0,
                  policy={"checks.greylist.timeout_ms": 600})
    env.env.dns.delay_s = 30.0
    problems: list[str] = []

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        pass

    engine = CheckEngine([GreylistCheck()], sink, lambda name, exc: problems.append(name),
                         lambda name, exc: problems.append(name))
    try:
        decision = await engine.run_phase(Phase.RCPT, env.env.ctx)
    finally:
        env.lookups.cancel_all()
    assert (decision.outcome, decision.reply) == (Outcome.TEMPFAIL, LATER)
    assert env.txn.log["grey"] == "new" and problems == []


async def test_an_spf_answer_counts_after_a_slow_allowlist(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server",
                  policy={"checks.greylist.timeout_ms": 200})
    env.env.dns.delay_s = 30.0  # the allowlist uses up the whole wait
    assert await env.run() == "listed"


async def test_an_allowlisted_client_does_not_wait_for_spf(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    env = ListEnv(etc_dir, fake_clock, f"whitelist {PARTNER} server", spf_s=30.0,
                  records={(f"{REV}.list.dnswl.org", "A"): ["127.0.5.3"]})
    assert await env.run() == "exempt"
    assert SPF_LOOKUP not in env.lookups.asked


# --- expire on spam ---------------------------------------------------------------------------


async def test_expire_on_spam_deletes_the_recipients_keys(
        etc_dir: Path, fake_clock: FakeClock) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    fake_clock.advance(360)
    await run(e)
    set_envelope(e, "alice@remote.example", "carol@example.com")
    await run(e)  # carol's key stays: carol was not accepted
    e.txn.recipients = [Address("bob", "example.com")]
    e.txn.current_rcpt = None
    assert len(await e.store.keys("grey:*")) == 2
    await expire_on_spam(e.ctx)
    assert await e.store.keys("grey:*") == [greylist_key(
        parse_ip(NET_KEY_IP), "alice@remote.example", "carol@example.com", 24, 64)]


async def test_expire_on_spam_skips_exempt_sessions_and_never_raises(
        etc_dir: Path, fake_clock: FakeClock, caplog: pytest.LogCaptureFixture) -> None:
    e = env(etc_dir, fake_clock)
    await run(e)
    e.txn.recipients = [Address("bob", "example.com")]
    e.session.auth_user = "alice"
    await expire_on_spam(e.ctx)
    assert len(await e.store.keys("grey:*")) == 1
    e.session.auth_user = None

    async def boom(*keys: str) -> int:
        raise OSError("down")

    e.store.delete = boom  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        await expire_on_spam(e.ctx)
    assert "bob" not in caplog.text and "example.com" not in caplog.text
