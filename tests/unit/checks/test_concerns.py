# SPDX-License-Identifier: GPL-3.0-or-later
"""Which recipient-level settings can matter for a session's mail (core design 4.11)."""
from __future__ import annotations

from pathlib import Path

import pytest

from asspng.checks.engine import CheckEngine
from asspng.checks.penalty_box import PenaltyBox
from asspng.checks.registry import default_checks
from asspng.config.settings import REGISTRY
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import make
from tests.unit.checks.test_engine import Env, Stub

SPLITTING = {s.key for s in REGISTRY.all() if s.fingerprint}
# Written out: a new setting that splits the mail of logged-in users belongs in the guide
# ("Settings for one domain or mailbox"), too.
OWN_MAIL = {
    "testmode", "scoring.limit", "scoring.warn", "scoring.add_header",
    "scoring.warn_subject_tag", "checks.mail_loop.mode", "checks.mail_loop.msg_score",
    "checks.mail_loop.ip_score", "checks.mail_loop.timeout_ms"}


@pytest.fixture
def engine(etc_dir: Path, fake_clock: FakeClock) -> CheckEngine:
    """An engine with the production checks."""
    env = make(etc_dir, fake_clock)
    box = PenaltyBox(env.store, threshold=50, score_cap=100, score_ttl_s=3600,
                     ladder_s=[60], history_s=3600, clock=env.ctx.clock)
    assert env.ctx.services is not None
    return Env(etc_dir).engine(*default_checks(box, env.ctx.services))


@pytest.mark.parametrize("client,concerned", [
    ("login", OWN_MAIL), ("trusted", OWN_MAIL), ("trusted relay", OWN_MAIL),
    ("relay", SPLITTING), ("stranger", SPLITTING)])
def test_the_settings_that_concern_a_client(
        etc_dir: Path, engine: CheckEngine, client: str, concerned: set[str]) -> None:
    session = Env(etc_dir).session
    session.auth_user = "alice@example.org" if client == "login" else None
    session.trusted = "trusted" in client
    session.relay = "relay" in client
    assert {key for key in SPLITTING if engine.concerns(key, session)} == concerned


@pytest.mark.parametrize("exempt,concerned", [
    ({"authenticated"}, False), ({"trusted"}, True), (set(), True)])
def test_a_check_concerns_the_sessions_that_it_runs_for(
        etc_dir: Path, exempt: set[str], concerned: bool) -> None:
    env = Env(etc_dir)
    env.session.auth_user = "alice@example.org"
    engine = env.engine(Stub("spf", exempt=frozenset(exempt)))
    assert engine.concerns("checks.spf.score_fail", env.session) is concerned


def test_a_setting_of_no_known_check_concerns_everybody(etc_dir: Path) -> None:
    """What nobody assigned splits: a needless 452, never a verdict by another's setting."""
    env = Env(etc_dir)
    env.session.auth_user = "alice@example.org"
    engine = env.engine(Stub("spf", exempt=frozenset({"authenticated"})))
    for key in ("checks.dnsbl.mode", "dmarc.action", "testmode"):
        assert engine.concerns(key, env.session)
