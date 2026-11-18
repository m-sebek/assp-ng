# SPDX-License-Identifier: GPL-3.0-or-later
"""Connection checks: early talker and TLS bonus."""
from __future__ import annotations

from pathlib import Path

from asspng.checks.base import Phase
from asspng.checks.connection import EarlyTalkerCheck, TlsBonusCheck
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.unit.checks.test_limits import Env


async def test_early_talker_hit(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = Env(etc_dir, fake_clock)
    env.session.early_data = True
    check = EarlyTalkerCheck()
    res = await check.run(env.ctx, Phase.GREETING)
    assert res.hit
    assert res.reply == Reply.of(554, "5.7.1 Misbehaved SMTP session (EarlyTalker)")
    assert check.name == "early_talker"
    assert check.phases == {Phase.GREETING}
    assert check.exempt == {"trusted", "relay"}


async def test_early_talker_polite_client(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = Env(etc_dir, fake_clock)
    assert not (await EarlyTalkerCheck().run(env.ctx, Phase.GREETING)).hit


async def test_tls_bonus_value(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = Env(etc_dir, fake_clock)
    env.session.tls_version = "TLSv1.3"
    check = TlsBonusCheck()
    res = await check.run(env.ctx, Phase.HEADER)
    assert not res.hit and res.bonus == -10 and res.reason == "TLS"
    assert check.name == "tls_bonus"
    assert check.phases == {Phase.HEADER}
    assert check.exempt == {"trusted", "authenticated"}


async def test_tls_bonus_plain_session_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = Env(etc_dir, fake_clock)
    res = await TlsBonusCheck().run(env.ctx, Phase.HEADER)
    assert not res.hit and res.bonus == 0
