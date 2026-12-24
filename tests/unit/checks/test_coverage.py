# SPDX-License-Identifier: GPL-3.0-or-later
"""The table of spec 5.3: what each trust level covers."""
from __future__ import annotations

from pathlib import Path

import pytest

from asspng.checks.coverage import (
    ABUSE_CHECKS,
    CHECK_ROWS,
    Effect,
    Level,
    Row,
    effect,
    floor_points,
)
from asspng.checks.penalty_box import PenaltyBox
from asspng.checks.registry import default_checks
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import make

C, S, T = Effect.COUNTS, Effect.SCORES, Effect.TAKEN
LEVELS = (Level.NONE, Level.BONUS, Level.WHITELIST, Level.NOPROCESSING, Level.NETWORK)
# Copied from spec 5.3, with the column of "no trust" in front.
TABLE = [
    (Row.REPUTATION, ("dnsbl", "same_subject"), (C, C, T, T, T)),
    (Row.CONTENT, ("regex_black", "regex_bomb", "regex_header"), (C, C, S, T, T)),
    (Row.TECHNICAL, ("ptr", "helo_format", "sender_domain", "early_talker", "droplist"),
     (C, C, C, T, T)),
    (Row.AUTHENTICATION, ("spf", "dkim", "dmarc", "local_spoof"), (C, C, C, C, T)),
    (Row.PROTECTED, ("helo_forged", "spamtrap", "mail_loop", "blacklist", "blacklistip",
                     "conn_limits", "session_limits", "auth_limits", "user_rate", "penalty_box",
                     "backscatter", "mime_limits"),
     (C, C, C, C, C)),
]


def test_every_registered_check_has_a_row(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = make(etc_dir, fake_clock)
    box = PenaltyBox(env.store, threshold=50, score_cap=100, score_ttl_s=3600,
                     ladder_s=[60], history_s=3600, clock=env.ctx.clock)
    assert env.ctx.services is not None
    names = [check.name for check in default_checks(box, env.ctx.services)]
    assert set(names) == set(CHECK_ROWS)


@pytest.mark.parametrize("row,checks,effects", TABLE)
def test_effect_table(row: Row, checks: tuple[str, ...], effects: tuple[Effect, ...]) -> None:
    for check in checks:
        assert CHECK_ROWS[check] is row
        assert tuple(effect(check, level) for level in LEVELS) == effects, check


def test_levels_are_ordered_as_the_columns() -> None:
    """Several recipients get the lowest level (spec 4.3), so the order is part of it."""
    assert sorted(Level) == list(LEVELS)


def test_checks_outside_the_table_are_protected() -> None:
    named = {check for _, checks, _ in TABLE for check in checks}
    rest = set(CHECK_ROWS) - named
    assert rest == {"tls_bonus", "rwl", "greylist"}
    assert {CHECK_ROWS[check] for check in rest} == {Row.PROTECTED}


def test_an_unknown_check_is_protected() -> None:
    assert [effect("brand_new", level) for level in LEVELS] == [C] * 5


def test_abuse_checks_are_those_of_spec_5_5() -> None:
    assert ABUSE_CHECKS == {"conn_limits", "session_limits", "auth_limits", "user_rate",
                            "penalty_box", "droplist", "blacklistip"}


REASONS = [("dnsbl: listed", 50), ("regex_header: spammy", 20), ("ptr: generic", 10),
           ("spf: fail", 15), ("spf: pass", -5), ("local_spoof: x@y", 7),
           ("mail_loop: 30 hops", 3), ("brand_new: x: y", 2), ("trust: whitelist", -30)]


@pytest.mark.parametrize("level,points", [
    (Level.BONUS, 27), (Level.WHITELIST, 27), (Level.NOPROCESSING, 27), (Level.NETWORK, 5)])
def test_floor_points(level: Level, points: int) -> None:
    """The positive points of the last two rows; an address entry never covers SPF, DKIM,
    DMARC and local_spoof, a network entry does."""
    assert floor_points(REASONS, level) == points


def test_floor_points_need_the_whole_check_name() -> None:
    assert floor_points([("dnsbl_spf: x", 4), ("dnsbl: spf: x", 8)], Level.WHITELIST) == 4
