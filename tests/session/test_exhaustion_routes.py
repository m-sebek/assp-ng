# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33: load that a sender can create must not make DKIM, SPF or the parse "not
evaluated" for its own spoof (DMARC and local_spoof fail open on that). The review of R31
probed three routes through the whole proxy; each probe is a regression test here.

- The busy DKIM pool (C1): tiny messages whose key lookups hang held every DKIM worker.
- The CPU route (C2): forged signatures cost a body hash each, cut by CPU contention.
- The shared check pool: one session's MAIL/RSET cycles with hanging SPF filled it.
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    LOCAL,
    OTHER,
    OTHER_PEER,
    RCPT,
    SELECTOR,
    Start,
    bank_key,
    envelope,
    greylist_round,
    header_of,
    layer,
    plain,
    records,
    start,
)
from tests.support.dkim_keys import sign
from tests.support.dkim_workers import process_pool
from tests.support.fake_dns import FakeDns

SLOW = "slow.attacker.example"  # its name servers never answer
HANG_S = 3600.0
REJECTS = Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message")


def hanging_keys() -> FakeDns:
    """The test records; the key lookups under ``SLOW`` never answer."""
    dns = FakeDns(records())
    for selector in ("a", "b"):
        dns.delays[f"{selector}._domainkey.{SLOW}"] = HANG_S
    return dns


def holder() -> bytes:
    """A tiny message whose two signatures' key lookups never answer: before ruling R33 it
    held one DKIM worker for the whole budget, at no CPU cost."""
    key, _ = bank_key()
    message = plain(f"x@{SLOW}", "hold")
    for selector in ("a", "b"):
        message = sign(message, SLOW, selector, key)
    return message


def spoof_of(target: str) -> tuple[str, bytes]:
    """The spoof's author and message: a forged From:-aligned bank signature (the real
    selector, an altered body), or a forged local sender without a signature."""
    if target == "spoofed-bank":
        author = f"service@{BANK}"
        key, _ = bank_key()
        return author, sign(plain(author), BANK, SELECTOR, key).replace(
            b"your statement", b"YOUR statement")
    author = f"carol@{LOCAL}"
    return author, plain(author, "Lunch")


async def assert_caught(proxy: object, target: str, reply: Reply) -> None:
    """N1's requirement: 550 under the policy action, or local_spoof scored."""
    if target == "spoofed-bank":
        assert reply == REJECTS, reply
        return
    assert reply.code == 250, reply
    [wire] = [m for m in proxy.fake.messages if b"Lunch" in m]  # type: ignore[attr-defined]
    [score] = [f for f in header_of(wire) if f.startswith(b"X-ASSP-NG-Score: ")]
    assert b"local_spoof=20" in score, score


@pytest.mark.parametrize("processes", [4, 1])
@pytest.mark.parametrize("target", ["spoofed-bank", "forged-local-sender"])
async def test_hanging_key_lookups_hold_no_dkim_worker(
        start: Start, etc_dir: Path, fake_clock: FakeClock, target: str,  # noqa: F811
        processes: int) -> None:
    """Review C1 (probe ``test_probe_busy_pool.py``): ``processes`` sessions from one network
    each sent a tiny message whose key lookups hang, holding every worker process for the
    whole DKIM budget; the spoof sent next waited in the queue past its deadline, so DKIM was
    "not evaluated": the spoofed bank got 250 with dmarc=temperror and the forged local
    sender no local_spoof. Real workers at the production defaults."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    pool = process_pool(processes=processes, queue=64)
    proxy = await start(OTHER_PEER, dkim=pool, dns=hanging_keys())
    helo = f"mx.{OTHER}"
    author, spoof = spoof_of(target)
    await greylist_round(proxy, fake_clock, helo, f"x@{SLOW}")
    await greylist_round(proxy, fake_clock, helo, author)
    dialogs = [proxy.dialog() for _ in range(processes + 1)]
    clients = [await d.__aenter__() for d in dialogs]
    try:
        for c in clients[:-1]:
            assert await envelope(c, helo, f"x@{SLOW}") == Reply.of(250, "2.0.0 Ok")
            assert (await c.send("DATA")).code == 354
        assert await envelope(clients[-1], helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await clients[-1].send("DATA")).code == 354
        for c in clients[:-1]:
            await c.send_raw(holder() + b".\r\n")
        await asyncio.sleep(0.02)
        started = time.monotonic()
        await clients[-1].send_raw(spoof + b".\r\n")
        reply = await clients[-1].reply(timeout=60.0)
        took = time.monotonic() - started
        for c in clients[:-1]:
            await c.reply(timeout=60.0)
    finally:
        for d in dialogs:
            await d.__aexit__(None, None, None)
    await proxy.wait_sessions(timeout=60.0)
    await assert_caught(proxy, target, reply)
    # the spoof's own lookups answer at once: it does not wait for the holders' budget
    assert took < 2.0, took
    held = [r for r in proxy.maillog if r.txn is not None and r.extra.get("dkim") == "temperror"]
    assert len(held) == processes  # the holders' own signatures: temperror, neutral
