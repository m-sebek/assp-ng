# SPDX-License-Identifier: GPL-3.0-or-later
"""Behaviour contract shared by every ``StateStore`` implementation.

A test module subclasses ``StoreContract`` and provides a ``store_env`` fixture. Tests that
need time to pass call ``env.advance`` (fake clock for ``MemoryStore``, real sleep for Redis),
so windows and TTLs here are 1-2 seconds and no exact-millisecond boundaries are asserted.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import pytest

from asspng.state import StateStore, StateTypeError


@dataclass(slots=True)
class StoreEnv:
    store: StateStore
    advance: Callable[[float], Awaitable[None]]
    kind: str


class StoreContract:
    async def test_is_state_store(self, store_env: StoreEnv) -> None:
        assert isinstance(store_env.store, StateStore)

    async def test_incr_window_expires_after_window(self, store_env: StoreEnv) -> None:
        s = store_env.store
        assert await s.incr_window("rl:a", 2) == 1
        assert await s.incr_window("rl:a", 2) == 2
        assert await s.get("rl:a") == "2"
        await store_env.advance(2.1)
        assert await s.get("rl:a") is None
        assert await s.incr_window("rl:a", 2) == 1

    async def test_incr_window_ttl_not_extended(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr_window("k", 2)
        await store_env.advance(1.2)
        assert await s.incr_window("k", 2) == 2
        await store_env.advance(1.0)  # 2.2 s since creation: gone unless the TTL was extended
        assert await s.get("k") is None
        assert await s.incr_window("k", 2) == 1

    async def test_incr_refreshes_ttl(self, store_env: StoreEnv) -> None:
        s = store_env.store
        assert await s.incr("k", 2) == 1
        await store_env.advance(1.0)
        assert await s.incr("k", 2) == 2
        assert await s.ttl("k") == 2
        assert await s.get("k") == "2"

    async def test_incr_without_ttl_persists(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr("k", 10)
        assert await s.incr("k", None) == 2
        assert await s.ttl("k") is None
        assert await s.get("k") == "2"

    async def test_incr_window_on_persistent_key_adds_no_expiry(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr("k", None)
        assert await s.incr_window("k", 10) == 2
        assert await s.ttl("k") is None

    async def test_incr_window_sets_ttl_once(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr_window("k", 10)
        await s.incr_window("k", 99)
        assert await s.ttl("k") == 10

    async def test_hash_roundtrip_and_replace(self, store_env: StoreEnv) -> None:
        s = store_env.store
        assert await s.get_hash("h") == {}
        await s.set_hash("h", {"a": "1", "b": "2"}, 5)
        await s.set_hash("h", {"c": "3"}, 5)
        assert await s.get_hash("h") == {"c": "3"}
        assert await s.ttl("h") == 5
        await s.set_hash("p", {"a": "1"}, None)
        assert await s.ttl("p") is None
        assert await s.ttl("missing") is None

    async def test_hash_expires(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, 1)
        assert await s.ttl("h") == 1
        await store_env.advance(1.1)
        assert await s.get_hash("h") == {}
        assert await s.ttl("h") is None

    async def test_set_hash_replaces_ttl(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, 5)
        await s.set_hash("h", {"a": "2"}, None)
        assert await s.ttl("h") is None

    async def test_set_hash_empty_deletes_key(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, None)
        await s.set_hash("h", {}, 5)
        assert await s.keys("*") == []
        assert await s.get_hash("h") == {}
        await s.set_hash("never", {}, None)
        assert await s.keys("*") == []

    async def test_type_mismatch_raises(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, None)
        await s.incr("c", None)
        with pytest.raises(StateTypeError):
            await s.get("h")
        with pytest.raises(StateTypeError):
            await s.incr("h", None)
        with pytest.raises(StateTypeError):
            await s.incr_window("h", 5)
        with pytest.raises(StateTypeError):
            await s.get_hash("c")

    async def test_incr_on_hash_has_no_side_effects(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, None)
        with pytest.raises(StateTypeError):
            await s.incr("h", 5)
        assert await s.get_hash("h") == {"a": "1"}
        assert await s.ttl("h") is None

    async def test_type_mismatch_leaves_hash_intact(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, None)
        with pytest.raises(StateTypeError):
            await s.incr_window("h", 5)
        assert await s.get_hash("h") == {"a": "1"}
        assert await s.ttl("h") is None

    async def test_keys_glob(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr("pb:1.2.3.0", None)
        await s.incr("pb:block:1.2.3.0", None)
        await s.incr("rl:x:y", None)
        assert sorted(await s.keys("pb:*")) == ["pb:1.2.3.0", "pb:block:1.2.3.0"]
        assert await s.keys("pb:??.2.3.0") == []
        assert await s.keys("pb:?.2.3.0") == ["pb:1.2.3.0"]
        assert await s.keys("nomatch*") == []
        assert sorted(await s.keys("*")) == ["pb:1.2.3.0", "pb:block:1.2.3.0", "rl:x:y"]

    async def test_delete_counts_existing_keys(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr("a", None)
        await s.incr("b", None)
        assert await s.delete("a", "b", "zzz") == 2
        assert await s.get("a") is None
        assert await s.delete("a") == 0

    async def test_ping_and_publish(self, store_env: StoreEnv) -> None:
        assert await store_env.store.ping() is None
        assert await store_env.store.publish("events", "hello") is None

    async def test_update_hash_adds_sets_and_fills_missing_fields(
            self, store_env: StoreEnv) -> None:
        s = store_env.store
        assert await s.update_hash("h", add={"n": 2}, values={"a": "x"},
                                   defaults={"f": "1"}, ttl_s=10) == {"n": 2}
        assert await s.update_hash("h", add={"n": 3, "m": 1}, values={"a": "y"},
                                   defaults={"f": "2"}, ttl_s=10) == {"n": 5, "m": 1}
        assert await s.get_hash("h") == {"n": "5", "m": "1", "a": "y", "f": "1"}
        ttl = await s.ttl("h")
        assert ttl is not None and 9 <= ttl <= 10

    async def test_update_hash_refreshes_the_ttl(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.update_hash("h", add={"n": 1}, values={}, defaults={}, ttl_s=2)
        await store_env.advance(1.2)
        await s.update_hash("h", add={"n": 1}, values={}, defaults={}, ttl_s=2)
        await store_env.advance(1.2)
        assert await s.get_hash("h") == {"n": "2"}
        await store_env.advance(1.0)
        assert await s.get_hash("h") == {}

    async def test_update_hash_without_ttl_persists(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, 5)
        await s.update_hash("h", add={"n": 1}, values={}, defaults={}, ttl_s=None)
        assert await s.ttl("h") is None

    async def test_update_hash_on_another_type_has_no_side_effects(
            self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.incr("c", 5)
        with pytest.raises(StateTypeError):
            await s.update_hash("c", add={"n": 1}, values={"a": "x"}, defaults={}, ttl_s=100)
        assert await s.get("c") == "1"
        ttl = await s.ttl("c")
        assert ttl is not None and ttl <= 5

    async def test_update_hash_on_a_non_integer_field_has_no_side_effects(
            self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"n": "abc"}, None)
        with pytest.raises(StateTypeError):
            await s.update_hash("h", add={"n": 1}, values={"a": "x"}, defaults={}, ttl_s=100)
        assert await s.get_hash("h") == {"n": "abc"}
        assert await s.ttl("h") is None

    async def test_update_hash_with_nothing_to_add(self, store_env: StoreEnv) -> None:
        s = store_env.store
        assert await s.update_hash("h", add={}, values={"a": "1"}, defaults={}, ttl_s=10) == {}
        assert await s.get_hash("h") == {"a": "1"}

    async def test_find_hashes(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("a", {"x": "1"}, None)
        await s.set_hash("b", {"y": "2", "z": "3"}, None)
        assert await s.find_hashes(["a", "missing", "b"]) == (
            [{"x": "1"}, {}, {"y": "2", "z": "3"}], True)
        assert await s.find_hashes([]) == ([], True)

    async def test_find_hashes_of_another_type_raises(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("a", {"x": "1"}, None)
        await s.incr("c", None)
        with pytest.raises(StateTypeError):
            await s.find_hashes(["a", "c"])

    async def test_update_hash_stops_adding_values_at_max_fields(
            self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.update_hash("h", add={}, values={"a": "1", "b": "1"}, defaults={}, ttl_s=10,
                            max_fields=3)
        await s.update_hash("h", add={}, values={"c": "1", "d": "1", "a": "2"}, defaults={},
                            ttl_s=10, max_fields=3)
        assert await s.get_hash("h") == {"a": "2", "b": "1", "c": "1"}
        await s.update_hash("h", add={}, values={"e": "1", "b": "2"}, defaults={}, ttl_s=10,
                            max_fields=2)  # already above the limit
        assert await s.get_hash("h") == {"a": "2", "b": "2", "c": "1"}
        await s.update_hash("h", add={}, values={"e": "1"}, defaults={}, ttl_s=10)
        assert len(await s.get_hash("h")) == 4

    async def test_update_hash_at_max_fields_renews_the_ttl(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.update_hash("h", add={}, values={"a": "1"}, defaults={}, ttl_s=2, max_fields=1)
        await store_env.advance(1.2)
        await s.update_hash("h", add={}, values={"b": "1"}, defaults={}, ttl_s=2, max_fields=1)
        await store_env.advance(1.2)
        assert await s.get_hash("h") == {"a": "1"}

    async def test_max_fields_limits_values_only(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.set_hash("h", {"a": "1"}, None)
        assert await s.update_hash("h", add={"n": 1}, values={"b": "1"}, defaults={"f": "1"},
                                   ttl_s=None, max_fields=1) == {"n": 1}
        assert await s.get_hash("h") == {"a": "1", "n": "1", "f": "1"}

    async def test_max_fields_zero_creates_no_key(self, store_env: StoreEnv) -> None:
        s = store_env.store
        await s.update_hash("h", add={}, values={"a": "1"}, defaults={}, ttl_s=10, max_fields=0)
        assert await s.keys("*") == []
