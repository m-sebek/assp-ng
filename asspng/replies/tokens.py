# SPDX-License-Identifier: GPL-3.0-or-later
"""Signed thread tokens (pure): ``v1.<key id>.<day>.<mac>``.

The token of an outbound message proves to its bounce that one mailbox sent it on one day,
without anything stored.
"""

import base64
import hashlib
import hmac
import re
from dataclasses import dataclass, field

TOKEN_FIELD = "X-ASSP-NG-Thread-Token"
VALID_DAYS = 14
GRACE_S = 14 * 86400

_DAY_S = 86400
_MAX_AHEAD_DAYS = 1  # the clock of the instance that signed may be ahead
_MAC_BYTES = 16
_MAX_FOUND = 50
# Explicit ASCII classes and bounded repeats: linear, and no other digits or letters pass.
_TOKEN = re.compile(r"(?<![A-Za-z0-9.])v1\.([a-z0-9]{1,16})\.([0-9]{1,6})\.([A-Z2-7]{26})"
                    r"(?![A-Za-z0-9])")


def day_of(now: float) -> int:
    """Days since 1970-01-01 UTC."""
    return int(now // _DAY_S)


@dataclass(frozen=True)
class TokenKey:
    id: str
    created: int
    secret: bytes = field(repr=False)


def _signed(key: TokenKey, mailbox: str, day: int) -> str:
    # surrogatepass: a mailbox may carry bytes that are not UTF-8 as surrogates.
    data = f"{mailbox}|{day}".encode("utf-8", "surrogatepass")
    digest = hmac.new(key.secret, data, hashlib.sha256).digest()[:_MAC_BYTES]
    mac = base64.b32encode(digest).decode("ascii").rstrip("=")
    return f"v1.{key.id}.{day}.{mac}"


@dataclass(frozen=True)
class TokenKeys:
    keys: tuple[TokenKey, ...] = ()  # the newest first
    problem: str = ""                # why there is none

    def __bool__(self) -> bool:
        """Whether a key is usable."""
        return bool(self.keys)

    def sign(self, mailbox: str, day: int) -> str:
        """The token of ``mailbox`` (an ``Address.key``), or ``""`` without a key."""
        return _signed(self.keys[0], mailbox, day) if self.keys else ""

    def proves(self, token: str, mailbox: str, day: int) -> bool:
        """Whether ``token`` was signed for ``mailbox`` by one of the keys and is valid on
        ``day``. Never raises for any token text."""
        match = _TOKEN.fullmatch(token)
        if match is None:
            return False
        key_id, signed_day = match.group(1), int(match.group(2))
        if not -_MAX_AHEAD_DAYS <= day - signed_day <= VALID_DAYS:
            return False
        return any(key.id == key_id
                   and hmac.compare_digest(token, _signed(key, mailbox, signed_day))
                   for key in self.keys)


@dataclass(frozen=True)
class Tokens:
    keys: TokenKeys = TokenKeys()
    since: float = 0.0  # when tokens were first enabled

    def in_grace(self, now: float) -> bool:
        """Whether older mail without a token may still bounce."""
        return now - self.since < GRACE_S


def tokens_in(text: str) -> list[str]:
    """The first 50 distinct look-alikes of a token in ``text``."""
    found: dict[str, None] = {}
    for match in _TOKEN.finditer(text):
        found[match.group(0)] = None
        if len(found) == _MAX_FOUND:
            break
    return list(found)
