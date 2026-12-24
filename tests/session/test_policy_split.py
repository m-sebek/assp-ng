# SPDX-License-Identifier: GPL-3.0-or-later
"""Which recipients share a transaction (core design 4.11): for a logged-in user and a trusted
network only the settings that apply to their mail split it."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

import pytest

from asspng.checks.base import CheckContext
from asspng.checks.coverage import CHECK_ROWS
from asspng.config.registry import Level
from asspng.config.settings import REGISTRY
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.smtp.replies import R_POLICY_SPLIT, Reply
from asspng.tls.store import CertificateStore
from tests.session.conftest import HARNESS_OFF, PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.session.test_backscatter_session import FORGED, delivered, fields
from tests.session.test_feed_session import EVA, OTHER, log_in, submission, write
from tests.session.test_session_envelope import OK, USER, rcpt_lines, write_layer
from tests.session.test_trust_session import QUEUED, mail
from tests.support.smtp_client import SmtpDialog

ANN = "ann@example.com"
LOGIN, TRUSTED, RELAY, STRANGER = "login", "trusted network", "relay network", "stranger"
NETWORK_FILES = {TRUSTED: "trusted-networks.txt", RELAY: "relay-networks.txt"}
Start = Callable[..., Awaitable[Proxy]]
own_clients = pytest.mark.parametrize("client", [LOGIN, TRUSTED])


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.org", False), DomainEntry("example.com", False)])


@pytest.fixture
def start(proxy_with: StartProxy, cert_store: CertificateStore, etc_dir: Path) -> Start:
    """A proxy for one kind of client; ``setting`` is the domain layer of example.org."""
    async def started(client: str, setting: str, **kwargs: object) -> Proxy:
        write_layer(etc_dir, "domain.d", "example.org", setting + "\n")
        if client in NETWORK_FILES:
            (etc_dir / NETWORK_FILES[client]).write_text("1.2.3.4\n", encoding="utf-8")
        if client == LOGIN:
            return await submission(proxy_with, cert_store, domains=local, **kwargs)
        return await proxy_with(FakeBackend(), peer=PUBLIC_PEER, domains=local, **kwargs)
    return started


async def greet(c: SmtpDialog, client: str) -> None:
    if client == LOGIN:
        await log_in(c)
        return
    await c.expect_banner()
    assert (await c.send("EHLO mail.sender.example")).code == 250


async def replies(proxy: Proxy, client: str, rcpts: Sequence[str]) -> list[Reply]:
    """The replies to the recipients of one message."""
    async with proxy.dialog() as c:
        await greet(c, client)
        assert await c.send(f"MAIL FROM:<{USER}>") == OK
        return [await c.send(f"RCPT TO:<{rcpt}>") for rcpt in rcpts]


@own_clients
@pytest.mark.parametrize("setting", [
    'checks.backscatter.mode = "block"', "checks.spf.score_fail = 99",
    'dmarc.action = "policy"', "trust.enabled = false", "trust.bonus = 5"])
async def test_a_setting_that_does_not_apply_to_own_mail_does_not_split_it(
        start: Start, client: str, setting: str) -> None:
    """Ruling F24: a user writes to a colleague and to somebody outside in one message."""
    proxy = await start(client, setting)
    assert await replies(proxy, client, [EVA, OTHER]) == [OK, OK]
    assert rcpt_lines(proxy.fake) == [f"RCPT TO:<{rcpt}>".encode() for rcpt in (EVA, OTHER)]


@own_clients
@pytest.mark.parametrize("setting", [
    "testmode = true", "scoring.limit = 60", 'scoring.warn_subject_tag = "[SPAM]"',
    'checks.mail_loop.mode = "score"'])
async def test_a_setting_that_applies_to_own_mail_splits_it(
        start: Start, client: str, setting: str) -> None:
    proxy = await start(client, setting)
    assert await replies(proxy, client, [EVA, OTHER]) == [OK, R_POLICY_SPLIT]
    assert rcpt_lines(proxy.fake) == [f"RCPT TO:<{EVA}>".encode()]


@own_clients
async def test_both_kinds_of_settings_in_one_message(
        start: Start, etc_dir: Path, client: str) -> None:
    write_layer(etc_dir, "domain.d", "example.com",
                'testmode = true\nchecks.backscatter.mode = "block"\n')
    proxy = await start(client, 'checks.backscatter.mode = "block"')
    assert await replies(proxy, client, [EVA, OTHER, ANN, EVA]) == [OK, OK, R_POLICY_SPLIT, OK]


@pytest.mark.parametrize("client", [STRANGER, RELAY])
@pytest.mark.parametrize("setting", [
    'checks.backscatter.mode = "block"', 'checks.helo_format.mode = "block"',
    "trust.enabled = false", "testmode = true"])
async def test_every_setting_splits_the_mail_of_other_clients(
        start: Start, client: str, setting: str) -> None:
    proxy = await start(client, setting)
    assert await replies(proxy, client, [EVA, ANN]) == [OK, R_POLICY_SPLIT]
    assert rcpt_lines(proxy.fake) == [f"RCPT TO:<{EVA}>".encode()]


@own_clients
@pytest.mark.parametrize("rcpts", [(EVA, OTHER), (OTHER, EVA)])
async def test_the_first_recipient_does_not_decide_for_the_others(
        start: Start, client: str, rcpts: tuple[str, str]) -> None:
    """A message that ``block`` would refuse for eva is delivered to both, unmarked."""
    proxy = await start(client, 'checks.backscatter.mode = "block"')
    async with proxy.dialog() as c:
        await greet(c, client)
        assert await write(c, rcpts, message=FORGED) == QUEUED
    for name in ("X-ASSP-NG-Warning", "X-ASSP-NG-Score", "X-ASSP-NG-Test"):
        assert fields(delivered(proxy), name) == []


@own_clients
async def test_own_mail_reads_no_setting_in_which_its_recipients_may_differ(
        start: Start, client: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The rule leaves out what the exempt checks and the trust gate read. With every check on,
    a message that all of them would look at must not read any of it. (The engine reads the
    four settings that every check has before it sees that the check is exempt.)"""
    read: set[str] = set()
    setting = CheckContext.setting

    def recorded(ctx: CheckContext, key: str) -> object:
        read.add(key)
        return setting(ctx, key)

    monkeypatch.setattr(CheckContext, "setting", recorded)
    proxy = await start(client, "", default_layer=dict.fromkeys(HARNESS_OFF, "score"))
    async with proxy.dialog() as c:
        await greet(c, client)
        message = mail(USER, "In-Reply-To: <0@forged.example>", "Auto-Submitted: auto-replied")
        assert await write(c, [EVA, OTHER], message=message) == QUEUED
    common = {f"checks.{check}.{name}" for check in CHECK_ROWS
              for name in ("mode", "msg_score", "ip_score", "timeout_ms")}
    [session] = proxy.sessions
    left_out = {key for key in read if REGISTRY.get(key).level is Level.RECIPIENT
                and not proxy.deps.engine.concerns(key, session._info)}
    assert {"testmode", "scoring.limit", "scoring.warn"} <= read
    assert left_out <= common
