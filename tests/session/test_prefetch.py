# SPDX-License-Identifier: GPL-3.0-or-later
"""The session's prefetch points and the lifetime of its lookups."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

import pytest

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.smtp.replies import R_BYE, Reply
from tests.session.conftest import PUBLIC_PEER, FakeBackend, StartProxy
from tests.support.fake_dns import FakeDns
from tests.support.smtp_client import SmtpDialog

OK = Reply.of(250, "2.0.0 Ok")
QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
MESSAGE = b"Subject: hello\r\n\r\nbody\r\n"


class Recorder:
    """Records the engine's prefetch calls as ``(trigger, txn number)``; with ``hang`` it
    starts a lookup that waits until cancelled (``s:hang`` before MAIL, ``t<n>:hang`` in a
    transaction) and records the started and the cancelled keys. Borrows the session_limits
    settings."""

    name = "session_limits"
    phases: frozenset[Phase] = frozenset({Phase.MAIL})
    exempt: frozenset[str] = frozenset()

    def __init__(self, *, hang: bool = False, start_in_mail: bool = False) -> None:
        self.hang = hang
        self.start_in_mail = start_in_mail  # also start t<n>:mail while MAIL is checked
        self.calls: list[tuple[Phase, int | None]] = []
        self.contexts: list[CheckContext] = []
        self.message_buffered: list[bool] = []
        self.backend_connected: list[bool] = []
        self.backend: FakeBackend | None = None
        self.started: list[str] = []
        self.cancelled: list[str] = []

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        txn = ctx.txn
        self.calls.append((trigger, None if txn is None else txn.number))
        self.contexts.append(ctx)
        if trigger is Phase.CONNECT and self.backend is not None:
            self.backend_connected.append(self.backend.connected.is_set())
        if trigger is Phase.HEADER:
            self.message_buffered.append(txn is not None and txn.message is not None)
        if self.hang and ctx.lookups is not None and trigger is not Phase.HEADER:
            self._start(ctx, "s:hang" if txn is None else f"t{txn.number}:hang")

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        if self.start_in_mail and ctx.txn is not None:
            self._start(ctx, f"t{ctx.txn.number}:mail")
        return NEUTRAL

    def _start(self, ctx: CheckContext, key: str) -> None:
        assert ctx.lookups is not None
        ctx.lookups.start(key, lambda: self._wait(key))

    async def _wait(self, key: str) -> object:
        self.started.append(key)
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled.append(key)
            raise
        return None


def local_domains() -> Callable[[], DomainIndex]:
    index = DomainIndex([DomainEntry("example.com", False)])
    return lambda: index


async def wait_until(condition: Callable[[], bool], timeout: float = 2.0) -> None:
    async with asyncio.timeout(timeout):
        while not condition():
            await asyncio.sleep(0.01)


async def greet(c: SmtpDialog) -> None:
    await c.expect_banner()
    assert (await c.send("EHLO client.example")).code == 250


async def deliver(c: SmtpDialog) -> None:
    assert await c.send("MAIL FROM:<alice@remote.example>") == OK
    assert await c.send("RCPT TO:<bob@example.com>") == OK
    assert (await c.send("DATA")).code == 354
    await c.send_raw(MESSAGE + b".\r\n")
    assert await c.reply() == QUEUED


async def test_prefetch_called_at_connect_mail_and_data(proxy_with: StartProxy) -> None:
    recorder = Recorder()
    fake = FakeBackend()
    recorder.backend = fake
    proxy = await proxy_with(fake, domains=local_domains(), checks=[recorder])
    async with proxy.dialog() as c:
        await greet(c)
        assert recorder.calls == [(Phase.CONNECT, None)]
        await deliver(c)
        await deliver(c)
        assert await c.send("QUIT") == R_BYE
    await proxy.wait_sessions()
    assert recorder.calls == [(Phase.CONNECT, None), (Phase.MAIL, 1), (Phase.HEADER, 1),
                              (Phase.MAIL, 2), (Phase.HEADER, 2)]
    assert recorder.backend_connected == [False]  # before the backend: lookups run meanwhile
    assert recorder.message_buffered == [True, True]
    services = proxy.deps.services
    assert all(ctx.services is services for ctx in recorder.contexts)
    lookups = recorder.contexts[0].lookups
    assert lookups is not None
    assert all(ctx.lookups is lookups for ctx in recorder.contexts)  # one per session
    assert proxy.check_errors == []


async def test_no_prefetch_for_a_refused_connection(proxy_with: StartProxy) -> None:
    recorder = Recorder()
    proxy = await proxy_with(FakeBackend(), checks=[recorder], memory_over_limit=lambda: True)
    async with proxy.dialog() as c:
        assert (await c.reply()).code == 421
    await proxy.wait_sessions()
    assert recorder.calls == []


async def test_refused_mail_gets_no_prefetch_and_its_lookups_end(
        proxy_with: StartProxy) -> None:
    recorder = Recorder(start_in_mail=True)
    refused = Reply.of(550, "5.1.0 Sender rejected")
    fake = FakeBackend(replies={"MAIL": refused})
    proxy = await proxy_with(fake, domains=local_domains(), checks=[recorder])
    async with proxy.dialog() as c:
        await greet(c)
        assert await c.send("MAIL FROM:<alice@remote.example>") == refused
        [ctx] = recorder.contexts  # the CONNECT prefetch only
        lookups = ctx.lookups
        assert lookups is not None
        with pytest.raises(KeyError):  # started in the MAIL phase, cancelled on refusal
            async with asyncio.timeout(1):
                await lookups.get("t1:mail")
        assert await c.send("QUIT") == R_BYE
    await proxy.wait_sessions()
    assert recorder.calls == [(Phase.CONNECT, None)]


async def test_transaction_lookups_cancelled_on_rset(proxy_with: StartProxy) -> None:
    recorder = Recorder(hang=True)
    proxy = await proxy_with(FakeBackend(), domains=local_domains(), checks=[recorder])
    async with proxy.dialog() as c:
        await greet(c)
        assert await c.send("MAIL FROM:<alice@remote.example>") == OK
        await wait_until(lambda: recorder.started == ["s:hang", "t1:hang"])
        assert await c.send("RSET") == OK
        await wait_until(lambda: recorder.cancelled == ["t1:hang"])
        assert await c.send("MAIL FROM:<alice@remote.example>") == OK
        await wait_until(lambda: "t2:hang" in recorder.started)
        assert (await c.send("EHLO client.example")).code == 250  # implies RSET
        await wait_until(lambda: recorder.cancelled == ["t1:hang", "t2:hang"])
        await deliver(c)  # a delivered message ends its transaction
        await wait_until(lambda: recorder.cancelled == ["t1:hang", "t2:hang", "t3:hang"])
        assert await c.send("NOOP") == OK
        assert "s:hang" not in recorder.cancelled  # the session's lookups stay
        assert await c.send("QUIT") == R_BYE
    await proxy.wait_sessions()
    await wait_until(lambda: "s:hang" in recorder.cancelled)
    assert proxy.check_errors == []


# --- review I6: off in the default policy, on for a domain ---------------------------------

def domain_layer(etc_dir: Path, text: str) -> None:
    (etc_dir / "domain.d").mkdir(exist_ok=True)
    (etc_dir / "domain.d" / "example.com.toml").write_text(text, encoding="utf-8")


async def send_message(c: SmtpDialog, sender: str = "alice@remote.example") -> Reply:
    await greet(c)
    assert await c.send(f"MAIL FROM:<{sender}>") == OK
    assert await c.send("RCPT TO:<bob@example.com>") == OK
    assert (await c.send("DATA")).code == 354
    await c.send_raw(MESSAGE + b".\r\n")
    return await c.reply()


async def test_dnsbl_enabled_for_a_domain_only_rejects_a_listed_client(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    domain_layer(etc_dir, 'checks.dnsbl.mode = "block"\n')
    dns = FakeDns({("4.3.2.1.zen.spamhaus.org", "A"): ["127.0.0.2"]})
    fake = FakeBackend()
    proxy = await proxy_with(fake, peer=PUBLIC_PEER, domains=local_domains(), dns=dns,
                             default_layer={"checks.dnsbl.mode": "off"})
    async with proxy.dialog() as c:
        assert await send_message(c) == Reply.of(554, "5.7.1 Rejected by policy")
    await proxy.wait_sessions()
    assert fake.messages == [] and proxy.check_errors == []
    assert proxy.maillog[-1].extra["dnsbl"] == "zen.spamhaus.org"


async def test_spf_and_sender_domain_enabled_for_a_domain_only_score(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    domain_layer(etc_dir, 'checks.spf.mode = "score"\nchecks.sender_domain.mode = "score"\n')
    sender = "alice@remote.example.org"  # a known TLD: the outcome needs the DNS answers
    dns = FakeDns({("remote.example.org", "TXT"): ["v=spf1 -all"],
                   ("remote.example.org", "A"): ["192.0.2.1"]})  # no MX
    fake = FakeBackend()
    proxy = await proxy_with(fake, peer=PUBLIC_PEER, domains=local_domains(), dns=dns)
    async with proxy.dialog() as c:
        assert await send_message(c, sender) == QUEUED
    await proxy.wait_sessions()
    [wire] = fake.messages
    assert b"X-ASSP-NG-Score: 40 (sender_domain=10; spf=30)" in wire  # no_mx 10, fail 30
    assert proxy.maillog[-1].extra["spf"] == "fail" and proxy.check_errors == []


async def test_rwl_enabled_for_a_domain_only_exempts_from_greylisting(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    domain_layer(etc_dir, 'checks.greylist.mode = "block"\nchecks.rwl.mode = "score"\n')
    dns = FakeDns({("4.3.2.1.list.dnswl.org", "A"): ["127.0.5.3"]})  # high trust
    proxy = await proxy_with(FakeBackend(), peer=PUBLIC_PEER, domains=local_domains(),
                             dns=dns, default_layer={"checks.rwl.mode": "off"})
    async with proxy.dialog() as c:
        await greet(c)
        assert await c.send("MAIL FROM:<alice@remote.example>") == OK
        assert await c.send("RCPT TO:<bob@example.com>") == OK  # not 451: exempt
        assert await c.send("QUIT") == R_BYE
    await proxy.wait_sessions()
    assert proxy.maillog[-1].extra["grey"] == "exempt" and proxy.check_errors == []


async def test_all_lookups_cancelled_when_the_client_disconnects(
        proxy_with: StartProxy) -> None:
    recorder = Recorder(hang=True)
    proxy = await proxy_with(FakeBackend(), domains=local_domains(), checks=[recorder])
    async with proxy.dialog() as c:
        await greet(c)
        assert await c.send("MAIL FROM:<alice@remote.example>") == OK
        await wait_until(lambda: recorder.started == ["s:hang", "t1:hang"])
    await proxy.wait_sessions()
    await wait_until(lambda: sorted(recorder.cancelled) == ["s:hang", "t1:hang"])
    assert proxy.maillog[-1].result == "disconnected"
