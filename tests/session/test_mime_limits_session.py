# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages whose structure passes a limit, in whole SMTP dialogues (message reading design, 5)."""
from __future__ import annotations

from pathlib import Path
from typing import cast

import pytest

from asspng.smtp.headers import field_values
from asspng.smtp.replies import Reply
from asspng.tls.store import CertificateStore
from tests.session.conftest import FakeBackend, Proxy, StartProxy
from tests.session.test_feed_session import OTHER, submission
from tests.session.test_session_envelope import USER
from tests.session.test_trust_session import PARTNER, QUEUED, REJECTED, WHITE, send, shown, start
from tests.support.fake_dns import FakeDns

REFUSED = Reply.of(554, "5.6.0 Message structure is too complex")
HEAD = f"From: {PARTNER}\r\nSubject: invoice\r\n".encode()


def nested(levels: int, text: bytes = b"Hello Jano") -> bytes:
    return HEAD + b"".join(
        b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (level, level)
        for level in range(levels)) + b"\r\n" + text + b"\r\n"


def score(proxy: Proxy) -> str:
    [wire] = cast(FakeBackend, proxy.fake).messages
    return " ".join(field_values(wire, "X-ASSP-NG-Score"))


async def test_a_message_at_the_limit_is_delivered(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, dns=FakeDns({}))
    reply, _ = await send(proxy, PARTNER, nested(100))
    assert reply == QUEUED and "mime_limits" not in score(proxy)


async def test_a_message_above_a_limit_is_refused_for_good(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, dns=FakeDns({}))
    reply, record = await send(proxy, PARTNER, nested(101))
    assert reply == REFUSED and record.result == "rejected"
    assert cast(FakeBackend, proxy.fake).messages == []


async def test_score_mode_delivers_it_with_points(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, dns=FakeDns({}), layer={"checks.mime_limits.mode": "score"})
    reply, _ = await send(proxy, PARTNER, nested(101))
    assert reply == QUEUED
    assert score(proxy) == "40 (mime_limits=40)"


async def test_the_rules_see_the_text_behind_the_limit(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    (etc_dir / "regex").mkdir(exist_ok=True)
    (etc_dir / "regex" / "black.txt").write_text("cheap pills\n", encoding="utf-8")
    proxy = await start(proxy_with, dns=FakeDns({}), layer={"checks.mime_limits.mode": "monitor"})
    reply, _ = await send(proxy, PARTNER, nested(150, b"Cheap pills"))
    assert reply == REJECTED


async def test_a_trusted_sender_is_refused_too(proxy_with: StartProxy) -> None:
    """Nobody could read his message to the end."""
    proxy = await start(proxy_with, WHITE)
    reply, record = await send(proxy, PARTNER, nested(101))
    assert reply == REFUSED and shown(record)["trust"].startswith("whitelist")


async def test_a_logged_in_user_is_not_checked(proxy_with: StartProxy,
                                               cert_store: CertificateStore) -> None:
    proxy = await submission(proxy_with, cert_store)
    reply, _ = await send(proxy, USER, nested(101), [OTHER], login=True)
    assert reply == QUEUED


@pytest.mark.parametrize("structure", [
    b"Content-Type: multipart/mixed; boundary=B\r\n\r\n" + b"--B\r\n\r\nx\r\n" * 1001,
    b"Content-Type: text/plain" + b"; a=b" * 1001 + b"\r\n\r\nx\r\n",
], ids=["parts", "parameters"])
async def test_the_other_limits(proxy_with: StartProxy, structure: bytes) -> None:
    proxy = await start(proxy_with, dns=FakeDns({}))
    reply, _ = await send(proxy, PARTNER, HEAD + structure)
    assert reply == REFUSED
