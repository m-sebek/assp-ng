# SPDX-License-Identifier: GPL-3.0-or-later
"""The reverse DNS (PTR) check."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from asspng.checks.base import NEUTRAL, Phase
from asspng.checks.ptr import PtrCheck
from asspng.checks.regexfile import RegexFile, RegexLibrary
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


@pytest.mark.parametrize("name", ["host123.provider.example", "ns3015.ip-51-68-1.eu"])
async def test_one_weak_label_scores_half(etc_dir: Path, fake_clock: FakeClock,
                                          name: str) -> None:
    """Review I9: the "weaker" rules of invalid-ptr.txt weigh 0.5; one alone is not a
    generic name at full score (common hosting names)."""
    env = env_with(etc_dir, fake_clock, PtrResult(name, False))
    res = await PtrCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (8, 8)  # round(15 x 0.5)
    assert res.score_only and res.reason == f"generic PTR {name}"


async def test_two_weak_labels_add_up_to_a_generic_name(etc_dir: Path,
                                                        fake_clock: FakeClock) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult("ip-1-2-3.host.example", False))
    res = await PtrCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and (res.msg_score, res.ip_score) == (15, 15) and not res.score_only


@pytest.mark.parametrize("rules,expected", [
    ("host=>0.2\n", None),  # round(15 x 0.2) = 3 for the message and the IP score
    ("host=>0.02\n", "neutral"),  # rounds to 0: neutral
    ("host=>-1\nprovider=>0.5\n", "neutral"),  # a sum of 0 or less
    ("host=>0.5\n", "valid"),  # any valid-ptr rule still exempts the name
])
async def test_weights_scale_the_outcome(etc_dir: Path, fake_clock: FakeClock, rules: str,
                                         expected: str | None) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult("host1.provider.example", False))
    assert env.ctx.services is not None
    valid = "provider\n" if expected == "valid" else ""
    env.ctx.services.regex = RegexLibrary({
        "invalid-ptr": RegexFile.parse("invalid-ptr", rules)[0],
        "valid-ptr": RegexFile.parse("valid-ptr", valid)[0]})
    res = await PtrCheck().run(env.ctx, Phase.HEADER)
    if expected is None:
        assert res.hit and (res.msg_score, res.ip_score) == (3, 3)
    else:
        assert res == NEUTRAL


async def test_a_scaled_ip_score_of_zero_adds_none(etc_dir: Path, fake_clock: FakeClock,
                                                   ) -> None:
    env = env_with(etc_dir, fake_clock, PtrResult("host1.example", False))
    assert env.ctx.services is not None and env.txn.policy is not None
    env.ctx.services.regex = RegexLibrary({
        "invalid-ptr": RegexFile.parse("invalid-ptr", "host=>0.2\n")[0]})
    env.txn.policy = dataclasses.replace(env.txn.policy, values={
        **env.txn.policy.values, "checks.ptr.ip_score_generic": 1})
    res = await PtrCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and res.msg_score == 3 and res.ip_score == 0 and res.skip_ip_score


async def test_temporary_and_unknown_are_neutral(etc_dir: Path, fake_clock: FakeClock) -> None:
    for ptr in (PtrResult(None, True), PtrResult(None, True, "x.example.com"), None):
        env = env_with(etc_dir, fake_clock, ptr)
        assert not (await PtrCheck().run(env.ctx, Phase.HEADER)).hit
