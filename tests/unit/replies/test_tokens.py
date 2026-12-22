# SPDX-License-Identifier: GPL-3.0-or-later
import time

import pytest

from asspng.replies.tokens import (
    GRACE_S,
    TOKEN_FIELD,
    VALID_DAYS,
    TokenKey,
    TokenKeys,
    Tokens,
    day_of,
    tokens_in,
)
from tests.support.timing import scaled

KEY = TokenKey("k1", 0, bytes(range(32)))
TOKEN = "v1.k1.20809.MZFL44RB6OIXFSPMFQUXOAMEKI"
MAC = "MZFL44RB6OIXFSPMFQUXOAMEKI"


def test_the_token_format() -> None:
    assert TokenKeys((KEY,)).sign("jano@example.sk", 20809) == TOKEN
    assert day_of(1797897600.0) == 20809          # 2026-12-22 00:00 UTC
    assert day_of(1797897600.0 - 1) == 20808
    assert TOKEN_FIELD == "X-ASSP-NG-Thread-Token"
    assert (VALID_DAYS, GRACE_S) == (14, 14 * 86400)


@pytest.mark.parametrize(
    "day, valid",
    [(20808, True), (20807, False), (20809, True), (20823, True), (20824, False)])
def test_validity(day: int, valid: bool) -> None:
    assert TokenKeys((KEY,)).proves(TOKEN, "jano@example.sk", day) is valid


def test_a_token_proves_one_mailbox() -> None:
    assert not TokenKeys((KEY,)).proves(TOKEN, "eva@example.sk", 20809)


@pytest.mark.parametrize("token", [
    f"v2.k1.20809.{MAC}",
    f"v1.k2.20809.{MAC}",
    f"v1.k1.20810.{MAC}",
    f"v1.k1.020809.{MAC}",
    f"v1.k1.20809.N{MAC[1:]}",
    f"v1.k1.20809.{MAC.lower()}",
    f"v1.k1.20809.{MAC}A",
    f"v1.k1.\u0662\u0660\u0668\u0660\u0669.{MAC}",
    f"v1.k1.20809.\uff2d{MAC[1:]}",
    f"v1.\udcff.20809.{MAC}",
    f"{TOKEN}\n",
    f" {TOKEN}",
    f"v1.k1.{'9' * 5000}.{MAC}",
    "v1",
    "",
])
def test_a_changed_token_proves_nothing(token: str) -> None:
    assert not TokenKeys((KEY,)).proves(token, "jano@example.sk", 20809)


def test_every_key_verifies_and_the_newest_signs() -> None:
    new = TokenKey("k2", 1, bytes(32))
    keys = TokenKeys((new, KEY))
    signed = keys.sign("jano@example.sk", 20809)
    assert signed.startswith("v1.k2.20809.")
    assert keys.proves(signed, "jano@example.sk", 20809)
    assert keys.proves(TOKEN, "jano@example.sk", 20809)


def test_a_mailbox_with_bytes_that_are_not_utf_8() -> None:
    keys = TokenKeys((KEY,))
    token = keys.sign("j\udcff@example.sk", 20809)
    assert keys.proves(token, "j\udcff@example.sk", 20809)
    assert not keys.proves(token, "j\udcfe@example.sk", 20809)


def test_without_a_key() -> None:
    keys = TokenKeys(problem="no key file")
    assert not keys
    assert TokenKeys((KEY,))
    assert keys.sign("jano@example.sk", 20809) == ""
    assert not keys.proves(TOKEN, "jano@example.sk", 20809)


def test_no_secret_in_repr() -> None:
    for shown in (repr(KEY), repr(TokenKeys((KEY,))), repr(Tokens(TokenKeys((KEY,))))):
        assert "k1" in shown
        assert "0001" not in shown and "secret" not in shown


def test_grace() -> None:
    tokens = Tokens(TokenKeys((KEY,)), since=1000.0)
    assert tokens.in_grace(1000.0 + GRACE_S - 1)
    assert not tokens.in_grace(1000.0 + GRACE_S)


def test_tokens_in_quoted_text() -> None:
    assert tokens_in("> X-ASSP-NG-Thread-Token: " + TOKEN + "\r\n") == [TOKEN]
    assert tokens_in(f"({TOKEN}). {TOKEN}\udcff") == [TOKEN]
    for text in (TOKEN + "A", TOKEN + "1", "x" + TOKEN, "." + TOKEN, "1" + TOKEN):
        assert tokens_in(text) == []


def test_tokens_in_keeps_the_first_fifty() -> None:
    found = [f"v1.k1.{n}.{MAC}" for n in range(5000)]
    assert tokens_in(" ".join(found)) == found[:50]


def test_hostile_text_is_bounded() -> None:
    size = 200 * 1024
    for piece in ("v1.", "v1.k1.1.", "v1.aaaaaaaaaaaaaaaa.999999." + "A" * 27 + " ", TOKEN + " "):
        text = piece * (size // len(piece))
        started = time.perf_counter()
        tokens_in(text)
        assert time.perf_counter() - started < scaled(0.05)
