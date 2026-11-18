# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the FakeDns test double."""

from __future__ import annotations

import asyncio
import time

from asspng.net.lookup import Answer
from tests.support.fake_dns import FakeDns


async def test_sequence_answer_and_missing() -> None:
    d = FakeDns({("Example.ORG", "a"): ["192.0.2.1"], ("x.org", "TXT"): Answer("error")})
    assert await d.query("example.org.", "A") == Answer("ok", ("192.0.2.1",))
    assert await d.query("x.org", "TXT") == Answer("error")
    assert await d.query("nope.org", "A") == Answer("nxdomain")
    assert d.calls == [("example.org.", "A"), ("x.org", "TXT"), ("nope.org", "A")]


async def test_set_and_delay() -> None:
    d = FakeDns(delay_s=0.05)
    d.set("a.org", "MX", ["10 mx.a.org"])
    start = time.monotonic()
    assert await d.query("a.org", "MX") == Answer("ok", ("10 mx.a.org",))
    assert time.monotonic() - start >= 0.04
    d.set("a.org", "MX", Answer("nodata"))
    assert await asyncio.wait_for(d.query("a.org", "MX"), 1) == Answer("nodata")
