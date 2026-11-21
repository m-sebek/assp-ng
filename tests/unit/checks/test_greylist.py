# SPDX-License-Identifier: GPL-3.0-or-later
"""Greylisting: sender normalisation, keys, the triplet state flow and expire on spam."""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path

import pytest

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.dnsbl import RwlCheck
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.greylist import GreylistCheck, expire_on_spam, greylist_key, normalize_sender
from asspng.net.ipnet import parse_ip
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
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
