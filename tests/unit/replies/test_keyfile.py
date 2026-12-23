# SPDX-License-Identifier: GPL-3.0-or-later
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from asspng.config import editor
from asspng.replies.keyfile import (KEEP_S, KEY_FILE, RELOAD_DAYS, first_enabled,
                                    load_token_keys, render_token_keys, rotated)
from asspng.replies.tokens import TokenKey, TokenKeys, Tokens, day_of

DAY = 86400
T0 = 1_797_933_600  # 2026-12-22T10:00:00Z
SECRET = "5ec4e7" + "ab" * 29


def key(key_id: str, created: int) -> TokenKey:
    return TokenKey(key_id, created, bytes.fromhex(SECRET))


def load(tmp_path: Path, text: str) -> TokenKeys:
    path = tmp_path / KEY_FILE
    path.write_text(text)
    return load_token_keys(path)


def line(key_id: str = "0123abcd", created: str = "2026-12-22T10:00:00Z",
         secret: str = SECRET) -> str:
    return f"{key_id} {created} {secret}\n"


@pytest.mark.parametrize("keys", [
    (key("0000000b", T0 + DAY), key("0000000a", T0)),
    (key("0000000b", T0), key("0000000a", T0)),  # the same second keeps its order
])
def test_round_trip(tmp_path: Path, keys: tuple[TokenKey, ...]) -> None:
    text = render_token_keys(TokenKeys(keys))
    assert text.startswith("#") and "secret" in text and "same file" in text
    assert load(tmp_path, text) == TokenKeys(keys)


def test_the_written_line_has_the_documented_form() -> None:
    text = render_token_keys(TokenKeys((key("0123abcd", T0),)))
    assert [ln for ln in text.splitlines() if not ln.startswith("#")] == [line().rstrip()]


def test_the_newest_key_comes_first_whatever_the_order_of_the_lines(tmp_path: Path) -> None:
    old = line("aaaa", "2026-01-01T00:00:00Z")
    mid = line("bbbb", "2026-06-01T00:00:00Z")
    new = line("cccc", "2026-12-01T00:00:00Z")
    for text in (old + mid + new, new + old + mid, mid + new + old):
        assert [k.id for k in load(tmp_path, text).keys] == ["cccc", "bbbb", "aaaa"]


def test_of_equal_times_the_later_line_is_newer(tmp_path: Path) -> None:
    assert [k.id for k in load(tmp_path, line("aaaa") + line("bbbb")).keys] == ["bbbb", "aaaa"]


def test_comments_and_blank_lines_are_skipped(tmp_path: Path) -> None:
    keys = load(tmp_path, "# c\n\n  # d\r\n" + line())
    assert keys.problem == "" and keys.keys[0] == key("0123abcd", T0)


@pytest.mark.parametrize("bad", [
    f"0123abcd {SECRET}",
    f"0123abcd 2026-12-22T10:00:00Z {SECRET} extra",
    f"0123ABCD 2026-12-22T10:00:00Z {SECRET}",
    f"{'a' * 17} 2026-12-22T10:00:00Z {SECRET}",
    f"0123abcd 2026-13-22T10:00:00Z {SECRET}",
    f"0123abcd 0999-12-22T10:00:00Z {SECRET}",  # would be written back as "999-..."
    f"0123abcd 2026-12-22 {SECRET}",
    f"0123abcd 2026-12-22T10:00:00Z {SECRET[:-2]}",
    f"0123abcd 2026-12-22T10:00:00Z {SECRET[:-1]}g",
    f"0123abcd 2026-12-22T10:00:00Z {SECRET} # trailing",
])
def test_one_malformed_line_makes_the_file_unusable(tmp_path: Path, bad: str) -> None:
    keys = load(tmp_path, "# c\n" + line("ffff") + bad + "\n")
    assert keys == TokenKeys((), "line 3 is malformed")
    assert not keys


def test_a_repeated_id(tmp_path: Path) -> None:
    keys = load(tmp_path, line("aaaa") + line("aaaa", "2026-01-01T00:00:00Z"))
    assert keys == TokenKeys((), "line 2 repeats a key id")


def test_no_key(tmp_path: Path) -> None:
    assert load(tmp_path, "# only a comment\n") == TokenKeys((), "it holds no key")


def test_missing_and_unreadable_files(tmp_path: Path) -> None:
    assert load_token_keys(tmp_path / KEY_FILE) == TokenKeys((), "missing")
    assert load_token_keys(tmp_path) == TokenKeys((), "cannot be read (IsADirectoryError)")
    (tmp_path / KEY_FILE).write_bytes(b"\xff\xfe\n")
    assert load_token_keys(tmp_path / KEY_FILE) == TokenKeys(
        (), "cannot be read (UnicodeDecodeError)")


def test_rotation_keeps_keys_while_their_tokens_live() -> None:
    keys = TokenKeys((key("0000000b", T0 + 10 * DAY), key("0000000a", T0)))
    later = rotated(keys, T0 + 39 * DAY)
    assert later.keys[1:] == keys.keys and later.keys[0].created == T0 + 39 * DAY
    later = rotated(keys, T0 + 41 * DAY)
    assert later.keys[1:] == keys.keys[:1]  # its successor is 31 days old


def test_a_late_reload_costs_no_token() -> None:
    """After ``token rotate --no-reload`` the old key signs until the reload."""
    old = TokenKeys((key("0000000a", T0 - 100 * DAY),))
    new = rotated(old, T0)
    token = old.sign("jano@example.sk", day_of(T0 + 3 * DAY))  # just before the reload
    again = T0 + 15 * DAY + 2 * 3600
    assert rotated(new, again).proves(token, "jano@example.sk", day_of(again))


@pytest.mark.parametrize("rotated_at", [T0, T0 - 10 * 3600, T0 + 14 * 3600 - 1],
                         ids=["10:00", "00:00", "23:59:59"])
def test_a_key_is_dropped_only_when_its_tokens_have_expired(rotated_at: int) -> None:
    """Also those of the last day on which the reload may come."""
    old = TokenKeys((key("0000000a", T0 - 100 * DAY),))
    new = rotated(old, rotated_at)
    signed = day_of(rotated_at) + RELOAD_DAYS
    token = old.sign("jano@example.sk", signed)
    dropped = rotated_at + KEEP_S + 1
    assert rotated(new, dropped - 1).keys[1:] == new.keys
    assert rotated(new, dropped).keys[1:] == new.keys[:1]
    assert not old.proves(token, "jano@example.sk", day_of(dropped))


def test_a_successor_exactly_at_the_limit_keeps_the_key() -> None:
    keys = TokenKeys((key("0000000b", T0), key("0000000a", T0 - DAY)))
    assert len(rotated(keys, T0 + KEEP_S).keys) == 3
    assert len(rotated(keys, T0 + KEEP_S + 1).keys) == 2


def test_the_earliest_year_survives_a_round_trip(tmp_path: Path) -> None:
    keys = load(tmp_path, line(created="1000-01-01T00:00:00Z"))
    assert keys and load(tmp_path, render_token_keys(keys)) == keys


def test_a_clock_that_went_back_drops_no_key_whose_successor_may_be_new() -> None:
    keys = TokenKeys((key("0000000c", T0 + 40 * DAY), key("0000000b", T0 + 20 * DAY),
                      key("0000000a", T0)))
    assert rotated(keys, T0 + 30 * DAY).keys[1:] == keys.keys  # the successors: -10, 10 days old
    assert rotated(keys, T0 - DAY).keys[1:] == keys.keys


def test_a_new_key(monkeypatch: pytest.MonkeyPatch) -> None:
    ids = iter(["0000000a", "0000000b"])
    monkeypatch.setattr("secrets.token_hex", lambda n: next(ids))
    keys = rotated(TokenKeys((key("0000000a", T0),)), T0 + DAY)
    assert keys.keys[0].id == "0000000b"  # never one the file holds already
    assert len(keys.keys[0].secret) == 32 and keys.keys[0].secret != keys.keys[1].secret


def test_a_clock_that_went_back_still_makes_the_new_key_the_newest(tmp_path: Path) -> None:
    keys = rotated(TokenKeys((key("0000000a", T0),)), T0 - DAY)
    assert load(tmp_path, render_token_keys(keys)).keys == keys.keys
    assert keys.keys[1].id == "0000000a"


def test_write_secret_is_private_and_keeps_no_backup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / KEY_FILE
    path.write_text("old")
    path.chmod(0o666)
    modes: list[int] = []
    real = os.fsync

    def fsync(fd: int) -> None:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            modes.append(stat.S_IMODE(os.fstat(fd).st_mode))
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    editor.write_secret(path, "new")
    assert path.read_text() == "new" and modes == [0o640]
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert path.stat().st_gid == tmp_path.stat().st_gid
    assert [p.name for p in tmp_path.iterdir()] == [KEY_FILE]


# --- the grace record ---------------------------------------------------------------------------


def test_the_first_start_begins_the_grace_period(tmp_path: Path) -> None:
    record = tmp_path / "tokens.json"
    keys = TokenKeys((key("0000000a", T0),))
    assert first_enabled(record, keys, T0 + 0.5) == T0 + 0.5
    assert json.loads(record.read_text()) == {"since": T0 + 0.5, "keys": ["0000000a"]}
    assert stat.S_IMODE(record.stat().st_mode) == 0o640
    written = record.stat()
    assert first_enabled(record, keys, T0 + 5 * DAY) == T0 + 0.5
    assert record.stat().st_ino == written.st_ino  # nothing changed: not written again
    assert [p.name for p in tmp_path.iterdir()] == ["tokens.json"]


def test_rotation_keeps_the_date(tmp_path: Path) -> None:
    record = tmp_path / "tokens.json"
    keys = TokenKeys((key("0000000a", T0),))
    first_enabled(record, keys, T0)
    for day in (20, 40, 60):  # the third rotation leaves no key of the first record
        keys = rotated(keys, T0 + day * DAY)
        assert first_enabled(record, keys, T0 + day * DAY) == T0
        assert json.loads(record.read_text()) == {"since": T0, "keys": [k.id for k in keys.keys]}
    assert "0000000a" not in record.read_text()


def test_replaced_keys_start_a_new_grace_period(tmp_path: Path) -> None:
    record = tmp_path / "tokens.json"
    first_enabled(record, TokenKeys((key("0000000a", T0),)), T0)
    keys = TokenKeys((key("0000000b", T0 + 9 * DAY),))
    assert first_enabled(record, keys, T0 + 9 * DAY) == T0 + 9 * DAY
    assert json.loads(record.read_text()) == {"since": T0 + 9 * DAY, "keys": ["0000000b"]}


A, B, C = key("0000000a", T0), key("0000000b", T0 + DAY), key("0000000c", T0 + 2 * DAY)


@pytest.mark.parametrize("keys", [
    (C, A),  # the file of another proxy was copied over
    (A,),  # an old backup was restored
])
def test_without_the_key_that_signed_a_new_grace_period_starts(
        tmp_path: Path, keys: tuple[TokenKey, ...]) -> None:
    """What B signed a minute ago can no longer be verified, although A is still there."""
    record = tmp_path / "tokens.json"
    first_enabled(record, TokenKeys((A,)), T0)
    assert first_enabled(record, TokenKeys((B, A)), T0 + DAY) == T0  # a normal rotation
    now = T0 + 3 * DAY
    running = Tokens(TokenKeys((B, A)), T0)
    assert first_enabled(record, TokenKeys(keys), now, running) == now
    assert json.loads(record.read_text()) == {"since": now, "keys": [k.id for k in keys]}


def test_several_rotations_between_two_reloads_keep_the_date(tmp_path: Path) -> None:
    record = tmp_path / "tokens.json"
    first_enabled(record, TokenKeys((A,)), T0)
    assert first_enabled(record, TokenKeys((C, B, A)), T0 + 3 * DAY) == T0


@pytest.mark.parametrize("keys,since,expected", [
    ((B, A), T0, T0),
    ((C, B), T0, T0),  # rotated
    ((C, A), T0, T0 + 9 * DAY),  # the key that signed is gone
    ((B, A), T0 + 10 * DAY, T0 + 9 * DAY),  # the clock was ahead
])
def test_the_running_date_replaces_a_missing_record(
        tmp_path: Path, keys: tuple[TokenKey, ...], since: int, expected: int) -> None:
    record = tmp_path / "tokens.json"
    running = Tokens(TokenKeys((B, A)), since)
    assert first_enabled(record, TokenKeys(keys), T0 + 9 * DAY, running) == expected
    assert json.loads(record.read_text()) == {"since": expected, "keys": [k.id for k in keys]}


def test_without_running_keys_there_is_no_running_date(tmp_path: Path) -> None:
    assert first_enabled(tmp_path / "tokens.json", TokenKeys((A,)), T0, Tokens()) == T0


@pytest.mark.parametrize("text", [
    "", "not json", "\xff", "[" * 100_000, "null", "[]", "{}",
    '{"since": 1}', '{"keys": ["0000000a"]}',
    '{"since": "1", "keys": ["0000000a"]}', '{"since": true, "keys": ["0000000a"]}',
    '{"since": null, "keys": ["0000000a"]}', '{"since": NaN, "keys": ["0000000a"]}',
    '{"since": -Infinity, "keys": ["0000000a"]}', '{"since": Infinity, "keys": ["0000000a"]}',
    f'{{"since": -1{"0" * 400}, "keys": ["0000000a"]}}',
    '{"since": 1, "keys": "0000000a"}', '{"since": 1, "keys": ["0000000a", 7]}',
    '{"since": 1, "keys": [["0000000a"]]}', '{"since": 1, "keys": []}',
    f'{{"since": {T0 + 1}, "keys": ["0000000a"]}}',  # the future
])
def test_a_damaged_record_starts_a_new_grace_period(tmp_path: Path, text: str) -> None:
    record = tmp_path / "tokens.json"
    record.write_text(text, encoding="latin-1")
    assert first_enabled(record, TokenKeys((key("0000000a", T0),)), T0) == T0
    assert json.loads(record.read_text()) == {"since": T0, "keys": ["0000000a"]}


def test_an_unwritable_record_is_no_error(tmp_path: Path,
                                          caplog: pytest.LogCaptureFixture) -> None:
    record = tmp_path / "missing" / "tokens.json"
    assert first_enabled(record, TokenKeys((key("0000000a", T0),)), T0) == T0
    [entry] = caplog.records
    assert entry.levelno == logging.WARNING and "FileNotFoundError" in entry.getMessage()


def test_a_date_survives_when_the_new_ids_cannot_be_written(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    record = tmp_path / "tokens.json"
    keys = TokenKeys((key("0000000a", T0),))
    first_enabled(record, keys, T0)
    before = record.read_bytes()

    def full(fd: int) -> None:
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(os, "fsync", full)
    assert first_enabled(record, rotated(keys, T0 + DAY), T0 + DAY) == T0
    assert record.read_bytes() == before and len(caplog.records) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["tokens.json"]
