# SPDX-License-Identifier: GPL-3.0-or-later
"""The message parse and the per-network admission. R33 gave a parse held back by its own
network's share the "header view" (evaluated without evidence: the content checks found
nothing, review B5). Ruling R34: a parse the proxy could not run in time, whoever's load held
it back, is not evaluated (``Unevaluated``, maillog ``content=unevaluated``). The authors are
read from the header block on the event loop (``test_authors.py``), never from the parse."""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any, cast

import pytest

from asspng.checks.message import parsed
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
