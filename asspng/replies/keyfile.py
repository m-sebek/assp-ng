# SPDX-License-Identifier: GPL-3.0-or-later
"""The file with the secret token keys and its rotation, and the record of when tokens were
first enabled.

One key per line, ``<id> <created> <secret>``; ``#`` starts a comment line. No text of the
file ever appears in a message of this module.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from asspng.domains.index import write_snapshot
from asspng.replies.tokens import VALID_DAYS, TokenKey, TokenKeys, Tokens

_log = logging.getLogger(__name__)

KEY_FILE = "token-keys"
# How long an old key stays after the key that follows it was made (ruling F22). It signs until
# the reload, which ``token rotate --no-reload`` leaves to the administrator. When that comes at
# most RELOAD_DAYS later, all its tokens have expired before it is dropped.
KEEP_DAYS = 30
RELOAD_DAYS = KEEP_DAYS - VALID_DAYS - 1  # a token is valid until the end of its last day
KEEP_S = KEEP_DAYS * 86400

_ID_BYTES = 4
_SECRET_BYTES = 32
_TIME = "%Y-%m-%dT%H:%M:%SZ"
# No year below 1000: strftime would write it back without the leading zeros.
_LINE = re.compile(r"([a-z0-9]{1,16})[ \t]+"
                   r"([1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)[ \t]+"
                   r"([0-9a-fA-F]{64})")
_HEADER = """\
# ASSP-NG token keys. They sign the thread token of outbound mail, which proves to a bounce
# that the message was sent from here.
# SECRET: whoever reads this file can forge such tokens.
# Proxies that share mail need the same file.
# One key per line: <id> <created> <secret>. 'assp-ng token rotate' adds a new key.
"""


def load_token_keys(path: Path) -> TokenKeys:
    """The keys of ``path``, the newest first, or no key and the reason. Never raises."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return TokenKeys((), "missing")
    except (OSError, UnicodeError) as exc:
        return TokenKeys((), f"cannot be read ({type(exc).__name__})")
    keys: list[TokenKey] = []
    ids: set[str] = set()
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key = _parse(line)
        if key is None:
            return TokenKeys((), f"line {number} is malformed")
        if key.id in ids:
            return TokenKeys((), f"line {number} repeats a key id")
        ids.add(key.id)
        keys.append(key)
    if not keys:
        return TokenKeys((), "it holds no key")
    # A stable sort of the reversed list: of equal times the later line is the newer key.
    return TokenKeys(tuple(sorted(reversed(keys), key=lambda k: k.created, reverse=True)))


def _parse(line: str) -> TokenKey | None:
    match = _LINE.fullmatch(line)
    if match is None:
        return None
    try:
        created = datetime.strptime(match.group(2), _TIME).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return TokenKey(match.group(1), int(created.timestamp()), bytes.fromhex(match.group(3)))


def time_text(seconds: int) -> str:
    """A time as the key file writes it."""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(_TIME)


def render_token_keys(keys: TokenKeys) -> str:
    """The file content. The newest key is written last, so equal times keep their order."""
    lines = [f"{k.id} {time_text(k.created)} {k.secret.hex()}\n" for k in reversed(keys.keys)]
    return _HEADER + "".join(lines)


def rotated(keys: TokenKeys, now: int) -> TokenKeys:
    """A new key first, then the old ones without those whose successor is older than
    KEEP_S: no token that such a key signed is still valid, if the proxy was reloaded within
    RELOAD_DAYS of the rotation.

    ``now`` must not be before the date of the newest key: the new key would get that date
    instead of its own, and a later rotation could drop its predecessor too early.
    """
    old = keys.keys
    kept = tuple(key for n, key in enumerate(old)
                 if n == 0 or now - old[n - 1].created <= KEEP_S)
    taken = {key.id for key in old}
    key_id = secrets.token_hex(_ID_BYTES)
    while key_id in taken:
        key_id = secrets.token_hex(_ID_BYTES)
    # When the clock went back, the new key gets the date of the newest one: with its own it
    # would sort behind that key, which would go on signing.
    created = max(now, old[0].created) if old else now
    return TokenKeys((TokenKey(key_id, created, secrets.token_bytes(_SECRET_BYTES)), *kept))


def first_enabled(path: Path, keys: TokenKeys, now: float, running: Tokens = Tokens()) -> float:
    """When tokens were first enabled: the start of the grace period.

    The record at ``path`` says it, or else ``running``, the tokens before a reload: the record
    may be impossible to write. Either counts only while the key that signed last, its first one,
    is still in ``keys``; without it the tokens under way are worthless, and the grace period
    starts ``now``. The record is kept up to date. Never raises.
    """
    ids = [key.id for key in keys.keys]
    recorded, known = _read_record(path, now)
    if known == ids:
        return recorded
    since = now
    if known and known[0] in ids:
        since = recorded
    elif running.keys and running.keys.keys[0].id in ids:
        since = min(running.since, now)  # not in the future, as for the record
    try:
        write_snapshot(path, lambda file: json.dump({"since": since, "keys": ids}, file))
    except OSError as exc:
        _log.warning("cannot write %s (%s): a restart may start the grace period of the thread "
                     "tokens anew", path, type(exc).__name__)
    return since


def _read_record(path: Path, now: float) -> tuple[float, list[str]]:
    """The time and the key ids of the record; ``now`` and no id when it is unusable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return now, []
    match data:
        case {"since": int() | float() as since, "keys": list(ids)} if (
                not isinstance(since, bool) and 0 <= since <= now
                and all(isinstance(key_id, str) for key_id in ids)):
            return float(since), ids
    return now, []
