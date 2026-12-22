# SPDX-License-Identifier: GPL-3.0-or-later
"""The bounded wait for the state store: the engine sets no time limit (ruling P21), and the
store's trouble must not delay a message by more than a second.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable
from typing import TypeVar

from asspng.checks.base import CheckContext

STATE_WAIT_S = 1.0  # for one operation of the state store
_T = TypeVar("_T")


async def ask_state(ctx: CheckContext, who: str, operation: Awaitable[_T]) -> _T | None:
    """The answer of the state store, or None when it fails or takes too long: its trouble
    says nothing about the message, so that is no error. ``who`` names the module of
    ``asspng.checks`` that asks; the line is logged as that module's."""
    try:
        async with asyncio.timeout(STATE_WAIT_S):
            return await operation
    except Exception as exc:  # the type only: the message may carry the key
        logging.getLogger(f"asspng.checks.{who}").info(
            "s=%s %s: the state store failed: %s", ctx.session.session_id, who,
            type(exc).__name__)
        return None
