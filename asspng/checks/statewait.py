# SPDX-License-Identifier: GPL-3.0-or-later
"""The bounded wait for the state store: the engine sets no time limit (ruling P21). All waits of
one message that go through ``ask_state`` share one second, however often it asks (ruling F9).

``same_subject`` does not go through it and waits for up to its own timeout. So a store that hangs
can delay a reply or a bounce by about two seconds in all (ruling F25).
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable
from typing import TypeVar

from asspng.checks.base import CheckContext

STATE_WAIT_S = 1.0  # for all operations of one transaction together
_T = TypeVar("_T")


async def ask_state(ctx: CheckContext, who: str, operation: Awaitable[_T], *,
                    wait_s: float | None = None) -> _T | None:
    """The answer of the state store, or None when it fails or takes too long: its trouble
    says nothing about the message, so that is no error. ``who`` names the module of
    ``asspng.checks`` that asks; the line is logged as that module's.

    The operation has the time that the earlier ones of the transaction left; without a
    transaction, all of it. It is started also when nothing is left: a store that answers
    without waiting, as the fallback memory does, then still answers. ``wait_s`` limits this
    wait further, for a check that must end before the engine ends it (ruling F1).

    The waits of one transaction must follow one another, never overlap: a wait is counted when
    it ends, so one that starts while another still runs does not know of it and gets that time
    again. The message could then wait here for longer than a second."""
    txn, clock = ctx.txn, asyncio.get_running_loop().time
    left = STATE_WAIT_S if txn is None else STATE_WAIT_S - txn.state_waited_s
    if wait_s is not None:
        left = min(left, wait_s)
    started = clock()
    try:
        async with asyncio.timeout(max(0.0, left)):
            return await operation
    except Exception as exc:  # the type only: the message may carry the key
        logging.getLogger(f"asspng.checks.{who}").info(
            "s=%s %s: the state store failed: %s", ctx.session.session_id, who,
            type(exc).__name__)
        return None
    finally:  # also when it is cancelled
        if txn is not None:
            txn.state_waited_s += clock() - started
