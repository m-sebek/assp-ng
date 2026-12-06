# SPDX-License-Identifier: GPL-3.0-or-later
"""Regex checks in a session: a pathological pattern must not stall other sessions."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

from asspng.checks.engine import R_UNCHECKED
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.smtp.replies import Reply
from tests.session.conftest import PUBLIC_PEER, FakeBackend, StartProxy

SLOW = "(a|aa)+$"  # exponential on a long run of "a" that does not end the text
MESSAGE = (b"From: alice@remote.example\r\nTo: bob@example.com\r\nSubject: Hello\r\n\r\n"
           + b"a" * 40 + b"b\r\n")


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False)])


def slow_regex(etc_dir: Path) -> None:
    (etc_dir / "regex").mkdir(exist_ok=True)
    (etc_dir / "regex" / "black.txt").write_text(SLOW + "\n", encoding="utf-8")
    (etc_dir / "default.toml").write_text(
        'checks.regex_black.timeout_ms = 6000\nchecks.regex_black.mode = "block"\n',
        encoding="utf-8")


async def test_catastrophic_pattern_does_not_stall_another_session(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    slow_regex(etc_dir)
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER, domains=local,
                             config={"regex.search_timeout_ms": 3000})
    async with proxy.dialog() as a, proxy.dialog() as b:
        await a.expect_banner()
        assert (await a.send("EHLO client.example")).code == 250
        assert (await a.send("MAIL FROM:<alice@remote.example>")).code == 250
        assert (await a.send("RCPT TO:<bob@example.com>")).code == 250
        assert (await a.send("DATA")).code == 354
        started = time.monotonic()
        await a.send_raw(MESSAGE + b".\r\n")
        await asyncio.sleep(0.3)  # the search of session A is under way
        await b.expect_banner()
        asked = time.monotonic()
        assert (await b.send("EHLO other.example", timeout=1.0)).code == 250
        assert time.monotonic() - asked < 1.0
        assert time.monotonic() - started < 2.0  # A's search is still running
        assert "regex_timeout" not in proxy.health.events  # and has not timed out yet
        reply = await a.reply(timeout=10.0)
        assert time.monotonic() - started >= 2.0, "the pattern is not slow enough for this test"
    await proxy.wait_sessions()
    if reply == R_UNCHECKED:
        # On a heavily loaded host a check can still overrun its wait: ruling R34's 451 (not
        # evaluated), never a stalled session and never a delivered message.
        record = proxy.maillog[-1]
        assert record.result == "tempfailed" and "unevaluated" in record.extra.values(), record
        return
    assert reply == Reply.of(250, "2.0.0 Ok: queued as FAKE1")  # a timeout is neutral
    assert proxy.health.events.count("regex_timeout") == 1
