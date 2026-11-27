# SPDX-License-Identifier: GPL-3.0-or-later
"""The message parse and the per-network admission. R33 gave a parse held back by its own
network's share the "header view" (evaluated without evidence: the content checks found
nothing, review B5). Ruling R34: a parse the proxy could not run in time, whoever's load held
it back, is not evaluated (``Unevaluated``, maillog ``content=unevaluated``). The header
view, read on the event loop, still gives the ``From:`` and ``Received`` fields."""
from __future__ import annotations

import asyncio
import io
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest

from asspng.checks.message import (
    FALLBACK_FROM_BYTES,
    ParsedMessage,
    header_view,
    parse_message,
    parsed,
)
from asspng.checks.base import Unevaluated
from asspng.checks.pool import CheckPool
from tests.unit.checks.test_message import make_ctx

NET = "192.0.2.1/32"  # make_ctx's session network
HEADER = (b"Received: from a (a [1.2.3.4]) by mx.example.com; Thu, 19 Nov 2026\r\n"
          b"From: Service <Service@Bank.Example.NET>\r\nTo: bob@example.com\r\n"
          b"Subject: Your statement\r\n")


async def hold_share(pool: CheckPool, net: str) -> tuple[threading.Event, asyncio.Future[Any]]:
    gate = threading.Event()
    held = asyncio.ensure_future(pool.run(gate.wait, 5, timeout_s=10, net=net))
    await asyncio.sleep(0.02)
    return gate, held


@pytest.mark.parametrize("holder", [NET, "198.51.100.1/32"],
                         ids=["own-network", "other-network"])
async def test_a_held_back_parse_is_not_evaluated(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, holder: str) -> None:
    import asspng.checks.message as message_mod
    monkeypatch.setattr(message_mod, "PARSE_TIMEOUT_S", 0.2)
    pool = CheckPool(4 if holder == NET else 1, 4, per_network=1)
    ctx, buf, readers = make_ctx(tmp_path, pool)
    ctx.txn.header = HEADER
    gate, held = await hold_share(pool, holder)
    try:
        with pytest.raises(Unevaluated) as info:
            await parsed(cast(Any, ctx))
        assert info.value.field == "content"
        assert ctx.txn.parsed is None  # no header view in its place
        assert readers and all(r.closed for r in readers)
    finally:
        gate.set()
        await held
        ctx.lookups.cancel_all()
        pool.close()
        buf.close()


def test_the_header_view_reads_from_as_the_parse_does() -> None:
    """The same addresses as the full parse for ordinary From: fields."""
    for header in (HEADER,
                   b"From: a@b.example,\r\n c@d.example\r\nSubject: x\r\n",
                   b"FROM: \"x@evil.example\" <ceo@bank.example>\r\n",
                   b"From: a@b.example\r\nfrom: c@d.example\r\n",
                   b"From: (comment @x.example) a@b.example\r\n",
                   b"Subject: no author\r\n"):
        view = header_view(header)
        full = parse_message(io.BytesIO(header + b"\r\nbody\r\n"), 100)
        assert (view.from_fields, view.from_addresses) == (full.from_fields,
                                                           full.from_addresses), header


def test_a_long_from_is_read_by_its_domains_only() -> None:
    """getaddresses on 256 KiB took up to 0.4 s here: on the event loop, a From: longer than
    FALLBACK_FROM_BYTES is read only for the domains of its addresses."""
    long = (b"From: \"" + b"x" * FALLBACK_FROM_BYTES + b"\" <ceo@bank.example>\r\n")
    view = header_view(long)
    assert view.from_fields == 1 and view.from_addresses == ("ceo@bank.example",)
    two = b"From: " + b" " * FALLBACK_FROM_BYTES + b"a@b.example, c@d.example\r\n"
    assert header_view(two).from_addresses == ("a@b.example", "c@d.example")


def test_the_header_view_is_cheap_on_the_event_loop() -> None:
    header = b"a:\r\n" * 60000 + b"From: " + b"(" * 3000 + b"x@y.example\r\n"
    best = min(_timed(header) for _ in range(3))
    assert best < 0.03, best


def _timed(header: bytes) -> float:
    started = time.perf_counter()
    assert isinstance(header_view(header), ParsedMessage)
    return time.perf_counter() - started
