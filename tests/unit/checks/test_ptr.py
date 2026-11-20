# SPDX-License-Identifier: GPL-3.0-or-later
"""The reverse DNS (PTR) check."""
from __future__ import annotations

from pathlib import Path

from asspng.checks.base import Phase
from asspng.checks.ptr import PtrCheck
from asspng.net.dns import PtrResult
from tests.conftest import FakeClock
from tests.unit.checks.test_helo import make_helo_env
from tests.unit.checks.test_limits import Env


def env_with(etc_dir: Path, clock: FakeClock, ptr: PtrResult | None) -> Env:
    env = make_helo_env(etc_dir, clock, None)
    env.session.ptr = ptr
    return env


async def test_missing_ptr(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult(None, False))
    check = PtrCheck()
    res = await check.run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (10, 10)
    assert res.reason == "no PTR record"
    assert check.name == "ptr" and check.phases == {Phase.HEADER}
    assert check.exempt == {"trusted", "authenticated"}  # relays: tests/unit/checks/test_relay.py


async def test_unconfirmed_is_generic(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult(None, False, "mail.example.com"))
    res = await PtrCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (15, 15)
    assert res.reason == "unconfirmed PTR mail.example.com"


async def test_dynamic_name_is_generic(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult("dsl-1-2-3-4.dyn.example", False))
    res = await PtrCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (15, 15)
    assert res.reason == "generic PTR dsl-1-2-3-4.dyn.example"


async def test_good_name_passes(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult("mail.example.com", False))
    assert not (await PtrCheck().run(env.ctx, Phase.HEADER)).hit


async def test_temporary_and_unknown_are_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    for ptr in (PtrResult(None, True), PtrResult(None, True, "x.example.com"), None):
        env = env_with(etc_dir, fake_clock, ptr)
        assert not (await PtrCheck().run(env.ctx, Phase.HEADER)).hit
