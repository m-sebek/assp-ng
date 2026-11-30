# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the asynchronous DNS wrapper, using a stub dnspython resolver."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest
from dns.rdtypes.ANY.CNAME import CNAME
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.PTR import PTR
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA

from asspng.net.lookup import Answer, AsyncDns

IN = dns.rdataclass.IN


class StubResolver:
    """Maps (qname, rdtype) to a list of rdata or an exception; records the call kwargs."""

    def __init__(self, table: dict[tuple[str, str], Any]) -> None:
        self.table = table
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def resolve(self, qname: Any, rdtype: str, **kw: Any) -> Any:
        self.calls.append((str(qname), rdtype, kw))
        result = self.table.get((str(qname).lower(), rdtype), dns.resolver.NXDOMAIN())
        if isinstance(result, BaseException):
            raise result
        return result


def make(table: dict[tuple[str, str], Any]) -> tuple[AsyncDns, StubResolver]:
    stub = StubResolver(table)
    return AsyncDns(2.0, resolver=stub), stub  # type: ignore[arg-type]


def mx(pref: int, host: str) -> MX:
    return MX(IN, dns.rdatatype.MX, pref, dns.name.from_text(host))


async def test_a_records() -> None:
    d, _ = make({("example.org.", "A"): [A(IN, dns.rdatatype.A, "192.0.2.1")],
                 ("example.org.", "AAAA"): [AAAA(IN, dns.rdatatype.AAAA, "2001:db8::1")]})
    assert await d.query("example.org", "A") == Answer("ok", ("192.0.2.1",))
    assert await d.query("example.org", "AAAA") == Answer("ok", ("2001:db8::1",))


async def test_ptr_values_lowercased() -> None:
    d, _ = make({("1.2.0.192.in-addr.arpa.", "PTR"):
                 [PTR(IN, dns.rdatatype.PTR, dns.name.from_text("Host.Example.ORG."))]})
    assert await d.query("1.2.0.192.in-addr.arpa", "PTR") == Answer("ok", ("host.example.org",))


async def test_mx_sorted_by_preference_and_lowercased() -> None:
    d, _ = make({("example.org.", "MX"): [mx(20, "B.Example.org."), mx(10, "A.Example.org.")]})
    assert await d.query("example.org", "MX") == Answer(
        "ok", ("10 a.example.org", "20 b.example.org"))


async def test_null_mx() -> None:
    d, _ = make({("example.org.", "MX"): [mx(0, ".")]})
    assert await d.query("example.org", "MX") == Answer("ok", ("0 .",))


async def test_txt_strings_are_joined() -> None:
    d, _ = make({("example.org.", "TXT"): [
        TXT(IN, dns.rdatatype.TXT, [b"v=spf1 ", b"-all"]),
        TXT(IN, dns.rdatatype.TXT, [b"caf\xc3\xa9", b"\xff"]),
    ]})
    ans = await d.query("example.org", "TXT")
    assert ans == Answer("ok", ("v=spf1 -all", "café�"))


async def test_other_rdata_types_are_ignored() -> None:
    cname = CNAME(IN, dns.rdatatype.CNAME, dns.name.from_text("x.example.org."))
    d, _ = make({("example.org.", "A"): [cname, A(IN, dns.rdatatype.A, "192.0.2.1")]})
    assert await d.query("example.org", "A") == Answer("ok", ("192.0.2.1",))


async def test_nxdomain_and_noanswer_statuses() -> None:
    d, _ = make({("gone.example.org.", "A"): dns.resolver.NXDOMAIN(),
                 ("empty.example.org.", "A"): dns.resolver.NoAnswer()})
    assert await d.query("gone.example.org", "A") == Answer("nxdomain")
    assert await d.query("empty.example.org", "A") == Answer("nodata")


@pytest.mark.parametrize("exc", [
    dns.exception.Timeout(), dns.resolver.NoNameservers(), dns.resolver.LifetimeTimeout(),
    dns.exception.DNSException(),
])
async def test_timeout_and_servfail_are_errors(exc: Exception) -> None:
    d, _ = make({("example.org.", "A"): exc})
    assert await d.query("example.org", "A") == Answer("error")


async def test_name_is_queried_absolute() -> None:
    d, stub = make({})
    await d.query("example.org", "A")
    await d.query("example.org.", "txt")
    assert [(c[0], c[1]) for c in stub.calls] == [("example.org.", "A"), ("example.org.", "TXT")]
    assert stub.calls[0][2] == {"lifetime": 2.0, "search": False}


async def test_unsupported_rdtype_raises() -> None:
    d, _ = make({})
    with pytest.raises(ValueError):
        await d.query("example.org", "SRV")


class LifetimeResolver:
    """A resolver double whose query ends with LifetimeTimeout ``lifetime`` after it
    started, whatever happens meanwhile: one timer, no attempts and no second name server
    (dnspython's real behaviour is tested over loopback servers below)."""

    async def resolve(self, qname: Any, rdtype: str, *, lifetime: float, **kw: Any) -> Any:
        import asyncio
        await asyncio.sleep(lifetime)
        raise dns.resolver.LifetimeTimeout(timeout=lifetime, errors=[])


async def test_a_lifetime_expiry_during_a_stall_is_late(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R36 (review C1(b)): the resolver's own timer turned an event-loop stall into
    a DNS "error". A lifetime whose window held 100 ms of stall is the status ``late``; an
    on-time expiry stays ``error``."""
    import asyncio
    import time
    from asspng.net import looplag
    lag = looplag.LoopLag()
    monkeypatch.setattr(looplag, "LOOP_LAG", lag)
    lag.start()
    try:
        resolver = AsyncDns(0.2, resolver=LifetimeResolver())  # type: ignore[arg-type]
        assert await resolver.query("example.org", "TXT") == Answer("error")
        asyncio.get_running_loop().call_later(0.05, time.sleep, 0.4)
        assert await resolver.query("example.org", "TXT") == Answer("late")
    finally:
        await lag.stop()


async def test_two_name_servers_and_a_stall_just_past_the_deadline_are_late() -> None:
    """Review R36 C1: with two name servers dnspython's attempt timer ends the query and
    ``LifetimeTimeout`` is raised in the same task step, before the heartbeat records the
    stall: the expiry read as ``error``. The monitor now counts the stall in progress: the
    status is ``late`` (a diagnostic since R37a). Real ``AsyncDns``, loopback servers only."""
    import asyncio
    import time

    from asspng.net import looplag
    from tests.support.loopback_dns import LoopbackDns, stalled_at
    saved, looplag.LOOP_LAG = looplag.LOOP_LAG, looplag.LoopLag()
    looplag.LOOP_LAG.start()
    dns_ = LoopbackDns({("k._domainkey.bank.example", "TXT"): ["v=DKIM1; p=AAAA"]},
                       {"k._domainkey.bank.example": 0.05}, servers=2, lifetime_s=1.5)
    dns_.core._resolver.timeout = 1.0  # the attempt timer: 1 s of the 1.5 s lifetime
    try:
        loop = asyncio.get_running_loop()
        for after in (0.02, 0.05, 0.08):
            started = time.monotonic()
            loop.call_later(0.01, stalled_at, started, 1.5 + after)
            answer = await dns_.query("k._domainkey.bank.example", "TXT")
            assert answer == Answer("late"), (after, answer)
            await asyncio.sleep(0.2)
        assert await dns_.query("k._domainkey.bank.example", "TXT") == Answer(
            "ok", ("v=DKIM1; p=AAAA",))
    finally:
        dns_.close()
        await looplag.LOOP_LAG.stop()
        looplag.LOOP_LAG = saved


@pytest.mark.parametrize("servers", [1, 2])
async def test_a_lame_name_server_without_a_stall_is_an_error_not_late(servers: int) -> None:
    """The LATE diagnostic must not fire on an on-time loop: dnspython raises
    ``LifetimeTimeout`` after its own backoff (0.1-0.2 s past the lifetime with one or two
    lame servers), so the time it raised is no measure of the loop's lateness; only a stall
    over the lifetime is (R37 measurement: route A's never-answering key was noted ``late``
    without any stall)."""
    from asspng.net import looplag
    from tests.support.loopback_dns import NEVER, LoopbackDns
    saved, looplag.LOOP_LAG = looplag.LOOP_LAG, looplag.LoopLag()
    looplag.LOOP_LAG.start()
    dns_ = LoopbackDns({}, {"never._domainkey.example.org": NEVER}, servers=servers,
                       lifetime_s=1.0)
    dns_.core._resolver.timeout = 0.6
    try:
        assert await dns_.query("never._domainkey.example.org", "TXT") == Answer("error")
    finally:
        dns_.close()
        await looplag.LOOP_LAG.stop()
        looplag.LOOP_LAG = saved
