# SPDX-License-Identifier: GPL-3.0-or-later
"""The wait for the state store: one second for all questions about one message (ruling F9)."""
from __future__ import annotations

import asyncio
import dataclasses
import time
from pathlib import Path

import pytest

from asspng.checks import statewait
from asspng.checks.base import CheckContext, TransactionInfo
from asspng.checks.statewait import ask_state
from asspng.state.base import StateError, StateStore
from asspng.state.controller import StateController
from asspng.state.memory_store import MemoryStore
from tests.unit.checks.test_engine import Env


@pytest.fixture
def ctx(etc_dir: Path) -> CheckContext:
    return Env(etc_dir).ctx


def message(ctx: CheckContext) -> TransactionInfo:
    assert ctx.txn is not None
    return ctx.txn


async def hangs() -> str:
    await asyncio.Event().wait()
    return "never"


async def answers(after_s: float) -> str:
    await asyncio.sleep(after_s)
    return "yes"


async def test_all_waits_of_a_message_take_one_second_together(ctx: CheckContext) -> None:
    started = time.monotonic()
    assert await ask_state(ctx, "trust", hangs()) is None
    assert await ask_state(ctx, "outgoing", hangs()) is None
    assert 0.95 <= time.monotonic() - started < 1.9  # with a second for each it would be 2
    assert message(ctx).state_waited_s >= 0.95


async def test_a_question_gets_what_the_others_left(ctx: CheckContext) -> None:
    message(ctx).state_waited_s = 0.8
    started = time.monotonic()
    assert await ask_state(ctx, "trust", hangs()) is None
    assert 0.15 <= time.monotonic() - started < 0.95


@pytest.mark.parametrize("controlled", [False, True], ids=["memory", "controller"])
async def test_a_store_that_answers_without_waiting_answers_always(
        ctx: CheckContext, controlled: bool) -> None:
    """The fallback memory, after Redis took all the time."""
    store: StateStore = MemoryStore(10, lambda: 0.0)
    if controlled:
        store = StateController(store, MemoryStore(10, lambda: 0.0), clock=lambda: 0.0,
                                on_change=lambda old, new, reason: None)
    await store.set_hash("a", {"b": "1"}, None)
    message(ctx).state_waited_s = 5.0
    assert await ask_state(ctx, "trust", hangs()) is None
    assert await ask_state(ctx, "trust", store.get_hash("a")) == {"b": "1"}


async def test_a_caller_can_wait_for_less(ctx: CheckContext) -> None:
    """A check that must end before the engine ends it (ruling F1)."""
    for wait_s in (0.1, 0.0, -1.0):
        started = time.monotonic()
        assert await ask_state(ctx, "backscatter", hangs(), wait_s=wait_s) is None
        assert max(0.0, wait_s) - 0.01 <= time.monotonic() - started < 0.9
    assert 0.09 <= message(ctx).state_waited_s < 0.9  # the others have the rest
    message(ctx).state_waited_s = 0.9
    started = time.monotonic()
    assert await ask_state(ctx, "backscatter", hangs(), wait_s=5.0) is None  # never for more
    assert time.monotonic() - started < 0.9


async def test_the_next_message_has_the_full_time_again(
        ctx: CheckContext, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(statewait, "STATE_WAIT_S", 0.5)
    first = message(ctx)
    ctx.txn = dataclasses.replace(first)  # a message of its own, which has not waited yet
    first.state_waited_s = 0.5
    assert await ask_state(ctx, "trust", answers(0.01)) == "yes"
    ctx.txn = first
    assert await ask_state(ctx, "trust", answers(0.01)) is None


async def test_questions_at_the_same_time_are_all_counted(ctx: CheckContext) -> None:
    assert await asyncio.gather(
        ask_state(ctx, "trust", answers(0.1)), ask_state(ctx, "trust", answers(0.05)),
        ask_state(ctx, "trust", answers(0.1))) == ["yes"] * 3
    assert message(ctx).state_waited_s >= 0.24


async def test_a_wait_that_fails_or_is_cancelled_counts(ctx: CheckContext) -> None:
    async def fails() -> None:
        await asyncio.sleep(0.05)
        raise StateError("down")
    assert await ask_state(ctx, "trust", fails()) is None
    waited = message(ctx).state_waited_s
    assert waited >= 0.045
    task = asyncio.create_task(ask_state(ctx, "trust", hangs()))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert message(ctx).state_waited_s >= waited + 0.045


async def test_without_a_message_each_question_has_its_own_time(
        ctx: CheckContext, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(statewait, "STATE_WAIT_S", 0.1)
    ctx.txn = None
    started = time.monotonic()
    for _ in range(3):
        assert await ask_state(ctx, "trust", hangs()) is None
    assert time.monotonic() - started >= 0.28
