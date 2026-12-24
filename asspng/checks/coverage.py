# SPDX-License-Identifier: GPL-3.0-or-later
"""What each trust level covers: the table of spec 5.3 (pure, no imports from the checks).

A check belongs to one row; the row and the level give the effect of its hits. A new check
belongs to ``PROTECTED`` unless its author places it elsewhere, and a test demands a row for
every registered check.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum, IntEnum


class Level(IntEnum):
    """How far a message is trusted, in the order of the columns of spec 5.3."""

    NONE = 0
    BONUS = 1
    WHITELIST = 2
    NOPROCESSING = 3
    NETWORK = 4  # ``noprocessingip``: the admin vouches for the machine itself


class Effect(Enum):
    """What becomes of a check's hit."""

    COUNTS = "counts"  # as without trust
    SCORES = "scores"  # a rejection becomes the check's points
    TAKEN = "taken"  # taken back: no points, rejection, mark or IP score


class Row(Enum):
    REPUTATION = "reputation"
    CONTENT = "content"
    TECHNICAL = "technical"
    AUTHENTICATION = "authentication"
    PROTECTED = "protected"


CHECK_ROWS: Mapping[str, Row] = {
    "dnsbl": Row.REPUTATION,
    "same_subject": Row.REPUTATION,
    "regex_black": Row.CONTENT,
    "regex_bomb": Row.CONTENT,
    "regex_header": Row.CONTENT,
    "ptr": Row.TECHNICAL,
    "helo_format": Row.TECHNICAL,
    "sender_domain": Row.TECHNICAL,
    "early_talker": Row.TECHNICAL,
    "droplist": Row.TECHNICAL,
    "spf": Row.AUTHENTICATION,
    "dkim": Row.AUTHENTICATION,
    "dmarc": Row.AUTHENTICATION,
    "local_spoof": Row.AUTHENTICATION,
    "helo_forged": Row.PROTECTED,
    "spamtrap": Row.PROTECTED,
    "mail_loop": Row.PROTECTED,
    "blacklist": Row.PROTECTED,
    "blacklistip": Row.PROTECTED,
    "conn_limits": Row.PROTECTED,
    "session_limits": Row.PROTECTED,
    "auth_limits": Row.PROTECTED,
    "user_rate": Row.PROTECTED,
    "penalty_box": Row.PROTECTED,
    "backscatter": Row.PROTECTED,
    "mime_limits": Row.PROTECTED,
    # Not in the table of the spec: they only give bonuses or act before DATA.
    "tls_bonus": Row.PROTECTED,
    "rwl": Row.PROTECTED,
    "greylist": Row.PROTECTED,
}

_C, _S, _T = Effect.COUNTS, Effect.SCORES, Effect.TAKEN
# One column per level: none, bonus, whitelist, noprocessing, noprocessing (network).
_EFFECTS: Mapping[Row, tuple[Effect, ...]] = {
    Row.REPUTATION: (_C, _C, _T, _T, _T),
    Row.CONTENT: (_C, _C, _S, _T, _T),
    Row.TECHNICAL: (_C, _C, _C, _T, _T),
    Row.AUTHENTICATION: (_C, _C, _C, _C, _T),
    Row.PROTECTED: (_C, _C, _C, _C, _C),
}

# Their hits are abuse, not a message's content: they score a protected network too (spec 5.5).
ABUSE_CHECKS = frozenset({"conn_limits", "session_limits", "auth_limits", "user_rate",
                          "penalty_box", "droplist", "blacklistip"})


def _row(check: str) -> Row:
    return CHECK_ROWS.get(check, Row.PROTECTED)


def effect(check: str, level: Level) -> Effect:
    """What ``level`` does with a hit of ``check``; an unknown check is protected."""
    return _EFFECTS[_row(check)][level]


def check_of(note: str) -> str:
    """The check that left ``note`` (``"<check>: <reason>"``) on the message."""
    return note.split(": ", 1)[0]


def floor_points(reasons: Sequence[tuple[str, int]], level: Level) -> int:
    """The points that the trust bonus must leave: the positive ones of authentication and
    protected checks that ``level`` does not cover (spec 5.3)."""
    return sum(points for note, points in reasons
               if points > 0 and _row(check_of(note)) in (Row.AUTHENTICATION, Row.PROTECTED)
               and effect(check_of(note), level) is Effect.COUNTS)
