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
import base64
import hashlib
import time
from pathlib import Path

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
import pytest

import asspng.auth.dkim
from asspng.auth.dkim import body_hash

from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    LOCAL,
    OTHER,
    OTHER_PEER,
    QUEUED,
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
from tests.support.contention import sharing_one_cpu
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


# --- review C2: the CPU route -------------------------------------------------------------

OURS = "ours"  # the selector of our own published key for LOCAL


def cpu_route(author: str, body_bytes: int) -> bytes:
    """The reviewer's ``cpu_route.py`` message for ``author``: four forged signatures of our
    local domain with our own selector (ranked first), each with the correct bh= of one of
    two relaxed variants so dkimpy went on to hash the header, h= of 64 absent names, a
    216 KiB header of minimal fields, the forged aligned bank signature last, and a body of
    empty lines (its relaxed canonical form is empty: the bh= of any run of empty lines)."""
    names = b":".join(b"n%02d" % i for i in range(64))
    bh = {alg: base64.b64encode(body_hash(b"\r\n" * 8, dkim.canonicalization.Relaxed, hasher,
                                          None))
          for alg, hasher in ((b"rsa-sha256", hashlib.sha256), (b"rsa-sha1", hashlib.sha1))}

    def forged(domain: str, selector: str, alg: bytes) -> bytes:
        return (b"DKIM-Signature: v=1; a=" + alg + b"; c=relaxed/relaxed; d="
                + domain.encode() + b"; s=" + selector.encode() + b"; h=" + names
                + b"; bh=" + bh[alg] + b"; b=AAAA\r\n")
    sigs = b"".join(forged(LOCAL, OURS, alg) for alg in (
        b"rsa-sha256", b"rsa-sha1", b"rsa-sha256", b"rsa-sha256"))
    sigs += forged(BANK, SELECTOR, b"rsa-sha256")
    head = (sigs + f"From: {author}\r\nTo: {RCPT}\r\nSubject: Statement\r\n".encode()
            + b"a:\r\n" * 55000)
    return head + b"\r\n" + b"\r\n" * (body_bytes // 2)


def with_our_key() -> FakeDns:
    _, txt = bank_key()
    return FakeDns({**records(), (f"{OURS}._domainkey.{LOCAL}", "TXT"): [txt.decode()]})


@pytest.mark.parametrize("target", ["spoofed-bank", "forged-local-sender"])
async def test_the_cpu_route_through_the_proxy_on_a_shared_cpu(
        start: Start, etc_dir: Path, fake_clock: FakeClock, target: str,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Review C2 (probe ``cpu_route.py`` and the repository's N1 test pinned next to a CPU
    hog): on half a core the aligned forged signature was cut to temperror at the default
    budget, so the spoofed bank got 250 and the forged local sender no local_spoof. A real
    worker sharing its CPU with a CPU-bound process, the default budget, a 48 MiB body."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    pool = process_pool()
    proxy = await start(OTHER_PEER, dkim=pool, dns=with_our_key())
    proxy.fake.replies["DATA"] = QUEUED  # type: ignore[attr-defined]  # no 48 MiB copy
    author = f"service@{BANK}" if target == "spoofed-bank" else f"carol@{LOCAL}"
    helo = f"mx.{OTHER}"
    await greylist_round(proxy, fake_clock, helo, author)
    message = cpu_route(author, 48 * 1024 * 1024)
    with sharing_one_cpu(pool.pids()):
        async with proxy.dialog() as c:
            assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
            assert (await c.send("DATA")).code == 354
            await c.send_raw(message + b".\r\n")
            reply = await c.reply(timeout=120.0)
    await proxy.wait_sessions(timeout=60.0)
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    assert record.extra["dkim"] == "fail"  # no signature is left temperror
    if target == "spoofed-bank":
        assert reply == REJECTS, reply
        assert record.extra["dmarc"] == "fail(reject)"
    else:
        assert reply == QUEUED, reply
        # local_spoof's IP score (20) is the only one this message earns (as in the e2e
        # test of a spoofed local sender); the wire copy is not kept here
        assert (await proxy.box.status("5.6.7.8/32")).score == 20


async def test_forged_signatures_cost_no_body_hash_through_the_proxy(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Review M3: the N1 session test was a race against a budget. Counted instead: forged
    signatures with our own selector and a different l= each, then the forged aligned one,
    cost no body hash at all (thread workers, in this process)."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    hashed: list[object] = []
    real = asspng.auth.dkim.body_hash

    def counting(*args: object, **kwargs: object) -> bytes:
        hashed.append(args[3])
        return real(*args, **kwargs)  # type: ignore[arg-type]
    monkeypatch.setattr(asspng.auth.dkim, "body_hash", counting)
    proxy = await start(OTHER_PEER, dns=with_our_key(),
                        config={"checks.dkim.max_signatures": 8})
    author = f"service@{BANK}"
    helo = f"mx.{OTHER}"
    await greylist_round(proxy, fake_clock, helo, author)
    forged = b"".join(
        b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + LOCAL.encode()
        + b"; s=" + OURS.encode() + b"; l=%d; h=from; bh=AAAA; b=AAAA\r\n" % n
        for n in range(1, 8))
    forged += (b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + BANK.encode()
               + b"; s=" + SELECTOR.encode() + b"; h=from; bh=AAAA; b=AAAA\r\n")
    async with proxy.dialog() as c:
        assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(forged + plain(author) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions()
    assert reply == REJECTS
    record = proxy.maillog[-1]
    assert record.extra["dkim"] == "fail" and record.extra["dmarc"] == "fail(reject)"
    assert hashed == []
