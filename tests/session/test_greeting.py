# SPDX-License-Identifier: GPL-3.0-or-later
"""The GREETING phase: a client that talks before the banner (early talker)."""

from __future__ import annotations

import logging

from asspng.smtp.replies import R_BYE, Reply
from tests.session.conftest import (
    PUBLIC_NET,
    PUBLIC_PEER,
    FakeBackend,
    StartProxy,
    debug_file_text,
    tap_spy,
)

EARLY = Reply.of(554, "5.7.1 Misbehaved SMTP session (EarlyTalker)")


async def test_client_talking_before_the_banner_gets_554_and_ip_score(
        proxy_with: StartProxy) -> None:
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER,
                             config={"checks.early_talker.wait_ms": 200})
    async with proxy.dialog() as c:
        await c.send_raw(b"EHLO x\r\n")
        assert await c.reply() == EARLY
        await c.expect_closed()
    await proxy.wait_sessions()
    assert (await proxy.box.status(PUBLIC_NET)).score == 20
    assert [r.result for r in proxy.maillog] == ["rejected"]


async def test_polite_client_gets_the_banner(proxy_with: StartProxy) -> None:
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER,
                             config={"checks.early_talker.wait_ms": 50})
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert await c.send("QUIT") == R_BYE
    await proxy.wait_sessions()
    assert (await proxy.box.status(PUBLIC_NET)).score == 0


async def test_early_bytes_are_never_logged(
        proxy_with: StartProxy, caplog: logging.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER,
                             config={"checks.early_talker.wait_ms": 200})
    texts = tap_spy(proxy)
    async with proxy.dialog() as c:
        await c.send_raw(b"AUTH PLAIN c2VjcmV0cGFzc3dvcmQ=\r\n")
        assert await c.reply() == EARLY
        await c.expect_closed()
    await proxy.wait_sessions()
    assert "c2VjcmV0" not in caplog.text
    assert not any("c2VjcmV0" in t or "AUTH" in t for t in texts)
    assert "c2VjcmV0" not in debug_file_text(proxy)
