# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-session keyed lookup registry."""
from __future__ import annotations

import asyncio
import gc
import re

import pytest

from asspng.checks.lookups import Lookups
from asspng.log.debug import DNS
from asspng.net.lookup import Answer
from tests.support.fake_dns import FakeDns


class Hang:
    """Factories of lookups that wait until cancelled, recording the cancelled keys."""

    def __init__(self) -> None:
        self.cancelled: list[str] = []

    def __call__(self, key: str) -> asyncio.Future[object]:
        async def wait() -> object:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                self.cancelled.append(key)
                raise
            return None  # pragma: no cover

        return asyncio.ensure_future(wait())


def value(result: object) -> asyncio.Future[object]:
    future: asyncio.Future[object] = asyncio.get_running_loop().create_future()
    future.set_result(result)
    return future


async def settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


async def test_start_is_idempotent() -> None:
    lookups = Lookups()
    calls: list[str] = []

    async def first() -> object:
        calls.append("first")
        return 1

    async def second() -> object:
        calls.append("second")
        return 2

    lookups.start("s:x", first)
    lookups.start("s:x", second)
    assert await lookups.get("s:x") == 1
    assert await lookups.get("s:x") == 1
    assert calls == ["first"]


async def test_dns_lookup_writes_one_tap_line() -> None:
    lines: list[tuple[str, str]] = []
    lookups = Lookups(tap=lambda direction, text: lines.append((direction, text)))
    dns = FakeDns({("mail.example", "A"): ["192.0.2.1", "192.0.2.2"]})
    lookups.start_dns("s:a", dns, "mail.example", "A")
    lookups.start_dns("s:a", dns, "mail.example", "A")  # already started: no second query
    lookups.start_dns("s:none", dns, "none.example", "MX")
    assert await lookups.get("s:a") == Answer("ok", ("192.0.2.1", "192.0.2.2"))
    assert await lookups.get("s:a") == Answer("ok", ("192.0.2.1", "192.0.2.2"))
    assert await lookups.get("s:none") == Answer("nxdomain")
    assert dns.calls == [("mail.example", "A"), ("none.example", "MX")]
    assert [direction for direction, _ in lines] == [DNS, DNS]
    texts = sorted(text for _, text in lines)
    assert re.fullmatch(r"A mail\.example ok 192\.0\.2\.1,192\.0\.2\.2 ms=\d+\.\d", texts[0])
    assert re.fullmatch(r"MX none\.example nxdomain ms=\d+\.\d", texts[1])


async def test_dns_lookup_without_tap_still_answers() -> None:
    lookups = Lookups()
    lookups.start_dns("s:a", FakeDns({("a.example", "TXT"): ["v=spf1 -all"]}), "a.example",
                      "TXT")
    assert await lookups.get("s:a") == Answer("ok", ("v=spf1 -all",))


async def test_failed_dns_lookup_taps_the_error_type() -> None:
    class BrokenDns:
        async def query(self, name: str, rdtype: str) -> Answer:
            raise ValueError("unsupported")

    lines: list[str] = []
    lookups = Lookups(tap=lambda direction, text: lines.append(f"{direction} {text}"))
    lookups.start_dns("s:a", BrokenDns(), "a.example", "SRV")
    with pytest.raises(ValueError):
        await lookups.get("s:a")
    assert len(lines) == 1
    assert re.fullmatch(r"DNS SRV a\.example failed: ValueError ms=\d+\.\d", lines[0])


async def test_get_unknown_key_raises() -> None:
    lookups = Lookups()
    with pytest.raises(KeyError):
        await lookups.get("s:never")


async def test_cancel_prefix_cancels_only_matching() -> None:
    hang = Hang()
    lookups = Lookups()
    for key in ("t1:a", "t1:b", "t11:a", "t2:a", "s:a"):
        lookups.start(key, lambda key=key: hang(key))
    lookups.start("t2:done", lambda: value("ok"))
    await settle()
    lookups.cancel("t1:")
    await settle()
    assert set(hang.cancelled) == {"t1:a", "t1:b"}
    for key in ("t1:a", "t1:b"):  # gone: a cancelled lookup was never started
        with pytest.raises(KeyError):
            await lookups.get(key)
    assert await lookups.get("t2:done") == "ok"
    lookups.cancel_all()
    await settle()
    assert set(hang.cancelled) == {"s:a", "t1:a", "t1:b", "t11:a", "t2:a"}
    with pytest.raises(KeyError):
        await lookups.get("t2:done")


async def test_cancelled_key_can_start_again() -> None:
    hang = Hang()
    lookups = Lookups()
    lookups.start("t1:a", lambda: hang("t1:a"))
    lookups.cancel("t1:")
    lookups.start("t1:a", lambda: value(5))
    assert await lookups.get("t1:a") == 5


async def test_exception_is_reraised_on_get() -> None:
    lookups = Lookups()

    async def failing() -> object:
        raise RuntimeError("lookup failed")

    def failing_at_once() -> asyncio.Future[object]:
        raise LookupError("no input")

    lookups.start("s:a", failing)
    lookups.start("s:b", failing_at_once)  # raises in the task, not in start
    for _ in range(2):  # every caller sees the failure
        with pytest.raises(RuntimeError, match="lookup failed"):
            await lookups.get("s:a")
    with pytest.raises(LookupError, match="no input"):
        await lookups.get("s:b")


async def test_unretrieved_failure_is_not_reported(caplog: pytest.LogCaptureFixture) -> None:
    lookups = Lookups()

    async def failing() -> object:
        raise RuntimeError("lookup failed")

    lookups.start("s:a", failing)
    await settle()
    del lookups  # not cancel_all: cancelling a finished task would hide its failure, too
    gc.collect()
    assert "never retrieved" not in caplog.text


async def test_a_waiting_check_timing_out_leaves_the_lookup_running() -> None:
    lookups = Lookups()
    release = asyncio.Event()

    async def slow() -> object:
        await release.wait()
        return "late"

    lookups.start("s:slow", slow)
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.01):
            await lookups.get("s:slow")
    release.set()
    assert await lookups.get("s:slow") == "late"  # the shared lookup was not cancelled


async def test_lookup_cancelled_while_awaited_is_not_a_cancellation_of_the_caller() -> None:
    hang = Hang()
    lookups = Lookups()
    lookups.start("t1:a", lambda: hang("t1:a"))
    waiter = asyncio.ensure_future(lookups.get("t1:a"))
    await settle()
    lookups.cancel("t1:")
    with pytest.raises(KeyError):
        await waiter
