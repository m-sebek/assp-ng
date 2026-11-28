# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R35 (review C1(b), probe ``test_probe_stall.py``): lateness is never evidence. An
event-loop stall across a check's own wait and the engine's made the engine's TimeoutError
a plain "error": SPF (or DKIM) was absent from the transaction and from its unevaluated
checks, so DMARC was a neutral temperror and a p=reject spoof was delivered (250) under the
default score action and under the policy action. The stall is scheduled here with a
blocking sleep on the event loop, as a slow on-loop step of another session would cause."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
import spf  # type: ignore[import-untyped]

from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_exhaustion_routes import UNCHECKED, spoof_of
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    OTHER,
    OTHER_PEER,
    RCPT,
    SELECTOR,
    Start,
    envelope,
    greylist_round,
    layer,
    plain,
    records,
    start,
)
from tests.support.dkim_workers import slow_verification
from tests.support.fake_dns import FakeDns

PRODUCTION = {"pool.threads": 8, "pool.queue": 64}


async def send_with_a_stall(proxy: object, helo: str, author: str, message: bytes,
                            stall: tuple[float, float] | None) -> Reply:
    """``message`` from ``author``; ``stall`` = (after, seconds): the event loop is blocked
    that long, that soon after the end of data was sent."""
    async with proxy.dialog() as c:  # type: ignore[attr-defined]
        assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        if stall is not None:
            after, seconds = stall
            asyncio.get_running_loop().call_later(after, time.sleep, seconds)
        return await c.reply(timeout=30.0)


def expected(action: str, stalled: bool) -> int:
    if stalled:
        return UNCHECKED.code
    return 550 if action == "policy" else 554


@pytest.mark.parametrize("stalled", [False, True], ids=["control", "stall"])
@pytest.mark.parametrize("action", ["score", "policy"])
async def test_a_stall_across_the_spf_waits_tempfails(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, action: str, stalled: bool) -> None:
    """pyspf's lookup of the bank's SPF record takes 0.3 s; the loop is blocked from 0.1 s
    to 1.4 s after the end of data, past SPF's own wait (0.95 s) and the engine's (1 s)."""
    policy = 'dmarc.action = "policy"\n' if action == "policy" else ""
    layer(etc_dir, "user.d", RCPT, policy + "checks.spf.timeout_ms = 1000\n")
    proxy = await start(OTHER_PEER, dns=FakeDns(records()), config=PRODUCTION)
    original = spf.DNSLookup  # the harness's hook to the fake DNS

    def slow(name: str, qtype: str, strict: bool = True, timeout: float = 20) -> object:
        if qtype == "TXT" and name.rstrip(".").lower() == BANK:
            time.sleep(0.3)
        return original(name, qtype, strict, timeout)
    monkeypatch.setattr(spf, "DNSLookup", slow)
    helo, author = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, author)
    reply = await send_with_a_stall(proxy, helo, author, plain(author),
                                    (0.1, 1.3) if stalled else None)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply.code == expected(action, stalled), (reply, record.extra)
    if stalled:
        assert record.extra["spf"] == "unevaluated" and record.result == "tempfailed"


@pytest.mark.parametrize("stalled", [False, True], ids=["control", "stall"])
@pytest.mark.parametrize("action", ["score", "policy"])
async def test_a_stall_across_the_dkim_waits_tempfails(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, action: str, stalled: bool) -> None:
    """The forged aligned bank signature takes 0.3 s in its worker; the loop is blocked from
    0.1 s to 1.7 s after the end of data, past DKIM's own wait (1.45 s) and the engine's
    (1.5 s)."""
    policy = 'dmarc.action = "policy"\n' if action == "policy" else ""
    layer(etc_dir, "user.d", RCPT, policy + "checks.dkim.timeout_ms = 1500\n")
    slow_verification(monkeypatch, 0.3, f"s={SELECTOR};".encode())
    proxy = await start(OTHER_PEER, dns=FakeDns(records()), config=PRODUCTION)
    helo = f"mx.{OTHER}"
    author, spoof = spoof_of("spoofed-bank")
    await greylist_round(proxy, fake_clock, helo, author)
    reply = await send_with_a_stall(proxy, helo, author, spoof,
                                    (0.1, 1.6) if stalled else None)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply.code == expected(action, stalled), (reply, record.extra)
    if stalled:
        assert record.extra["dkim"] == "unevaluated" and record.result == "tempfailed"
