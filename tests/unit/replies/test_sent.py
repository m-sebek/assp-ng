# SPDX-License-Identifier: GPL-3.0-or-later
from collections.abc import Sequence

import pytest

from asspng.replies.sent import UNKNOWN, Sent, find, mark, remember
from asspng.state import MemoryStore
from tests.conftest import FakeClock

DAY = 86400


@pytest.fixture
def state(fake_clock: FakeClock) -> MemoryStore:
    return MemoryStore(max_entries=100, clock=fake_clock.now)


def test_marks() -> None:
    assert mark("1@example.sk") == "bMUWdSezgDKRgJIq-K-rgQ"
    assert mark("1@example.sk", "jano@example.sk") == "EOQbnO-G0Tob66MqwrNtPA"
    assert mark("1@example.sk", "jano@example.sk", "firma.sk") == "eWUtyDBK23GjVng_9y3wNg"


def test_a_mark_of_any_surrogates() -> None:
    # Decoding with another charset (utf-7) gives surrogates that stand for no byte.
    ids = ["\ud800@x", "\ud800\udcff@x", "\udcff@x"]
    marks = [mark(message_id) for message_id in ids]
    assert [len(m) for m in marks] == [22] * 3 and len(set(marks)) == 3
    assert len(mark("\ud800\udcff@x", "jano@example.sk", "firma.sk")) == 22


async def test_one_odd_id_does_not_lose_the_others(state: MemoryStore) -> None:
    await remember(state, "1@x", "jano@example.sk", [], 90)
    assert (await find(state, ["\ud800@x", "1@x"])).by("jano@example.sk")


async def test_one_id_holds_a_thousand_marks(state: MemoryStore) -> None:
    domains = [f"d{n}.sk" for n in range(999)]
    await remember(state, "1@x", "jano@example.sk", domains, 90)
    await remember(state, "1@x", "eva@example.sk", [], 90)  # the 1001st mark
    sent = await find(state, ["1@x"])
    assert len(sent.found["1@x"]) == 1000
    assert sent.by("jano@example.sk") and not sent.by("eva@example.sk")


async def test_the_sender_is_the_last_mark_to_be_lost(state: MemoryStore) -> None:
    domains = [f"d{n}.sk" for n in range(1000)]
    await remember(state, "1@x", "jano@example.sk", domains, 90)
    sent = await find(state, ["1@x"])
    assert sent.by("jano@example.sk")
    assert sent.to("jano@example.sk", "d998.sk") and not sent.to("jano@example.sk", "d999.sk")


async def test_senders_and_recipients_add_up(state: MemoryStore) -> None:
    await remember(state, "1@x", "jano@example.sk", ["firma.sk"], 90)
    await remember(state, "1@x", "jano@example.sk", ["other.sk"], 90)
    await remember(state, "1@x", "eva@example.sk", [], 90)
    sent = await find(state, ["0@x", "1@x"])
    assert sent.complete and list(sent.found) == ["1@x"]
    assert sent.by("jano@example.sk") and sent.by("eva@example.sk")
    assert not sent.by("x@example.sk")
    assert sent.to("jano@example.sk", "firma.sk") and sent.to("jano@example.sk", "other.sk")
    assert not sent.to("eva@example.sk", "firma.sk")
    assert not sent.to("jano@example.sk", "third.sk")


async def test_an_id_proves_only_its_own_marks(state: MemoryStore) -> None:
    await remember(state, "1@x", "jano@example.sk", ["firma.sk"], 90)
    await remember(state, "2@x", "eva@example.sk", [], 90)
    sent = await find(state, ["1@x", "2@x"])
    assert sent.by("jano@example.sk") and sent.by("eva@example.sk")
    assert not sent.to("eva@example.sk", "firma.sk")
    assert not (await find(state, ["2@x"])).by("jano@example.sk")


async def test_the_days_are_the_ttl_and_each_message_renews_it(
        state: MemoryStore, fake_clock: FakeClock) -> None:
    await remember(state, "1@x", "jano@example.sk", [], 90)
    [key] = await state.keys("*")
    assert key == f"sent:{mark('1@x')}"
    assert await state.ttl(key) == 90 * DAY
    fake_clock.advance(10 * DAY)
    await remember(state, "1@x", "eva@example.sk", [], 90)
    assert await state.ttl(key) == 90 * DAY
    fake_clock.advance(90 * DAY + 1)
    assert (await find(state, ["1@x"])).found == {}


async def test_nothing_is_stored_in_the_clear(state: MemoryStore) -> None:
    await remember(state, "1@x", "jano@example.sk", ["firma.sk"], 90)
    stored: list[str] = []
    for key in await state.keys("*"):
        stored.append(key)
        for name, value in (await state.get_hash(key)).items():
            stored += [name, value]
    assert len(stored) == 5  # the key, two field names and their values
    for clear in ("jano", "example", "firma", "1@x"):
        assert not [text for text in stored if clear in text]


async def test_an_id_with_bytes_that_are_not_utf8(state: MemoryStore) -> None:
    message_id = b"\xff\xfe@x".decode("utf-8", "surrogateescape")
    await remember(state, message_id, "jano@example.sk", ["firma.sk"], 90)
    sent = await find(state, [message_id])
    assert sent.to("jano@example.sk", "firma.sk")


async def test_no_ids_ask_nothing() -> None:
    class Untouchable(MemoryStore):
        async def find_hashes(
                self, keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
            raise AssertionError("asked")

    sent = await find(Untouchable(max_entries=1, clock=lambda: 0.0), [])
    assert sent == Sent() and sent.complete


async def test_an_incomplete_answer_is_passed_on(state: MemoryStore) -> None:
    class Incomplete(MemoryStore):
        async def find_hashes(
                self, keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
            return [{} for _ in keys], False

    assert await find(Incomplete(max_entries=1, clock=lambda: 0.0), ["1@x"]) == UNKNOWN
    assert not UNKNOWN.complete and not UNKNOWN.by("jano@example.sk")
