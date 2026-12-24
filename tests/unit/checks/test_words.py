# SPDX-License-Identifier: GPL-3.0-or-later
"""The reader of RFC 2047 encoded words: Python's result, in linear time."""
from __future__ import annotations

import time
from email.errors import HeaderParseError
from email.header import decode_header

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asspng.checks.words import encoded_words
from tests.support.timing import scaled

_PIECES = ["=?", "?=", "?", "=", " ", "\t", "  ", "utf-8", "UTF-8", "iso-8859-2", "q", "B", "b",
           "Q", "_", "=41", "=C5=BE", "xb4=", "QQ", "A", "text", "ž", "\udcff",
           "=?utf-8?q?one?=", "=?utf-8?b?xb4=?=", "=?UTF-8?Q?two?=", "=?iso-8859-2?q?=BE?=",
           "=??q?x?=", "=?a?b??="]


def _read(reader: object, value: str) -> object:
    assert callable(reader)
    try:
        return [(word.encode("raw-unicode-escape") if isinstance(word, str) else word, charset)
                for word, charset in reader(value)]
    except (HeaderParseError, UnicodeEncodeError) as exc:
        return type(exc)


@given(st.lists(st.sampled_from(_PIECES), max_size=25).map("".join))
def test_words_are_read_as_python_reads_them(value: str) -> None:
    assert _read(encoded_words, value) == _read(decode_header, value)


@pytest.mark.parametrize(("value", "expected"), [
    ("plain text", [("plain text", None)]),
    ("", [("", None)]),
    ("=?utf-8?q?one?= =?UTF-8?b?dHdv?=", [(b"onetwo", "utf-8")]),
    (" a =?utf-8?q?b_c?= d", [(b"a ", None), (b"b c", "utf-8"), (b" d", None)]),
    ("=?utf-8?q?one?= =?utf-8?q?no end", [(b"one", "utf-8"), (b" =?utf-8?q?no end", None)]),
])
def test_words_and_text(value: str, expected: object) -> None:
    assert encoded_words(value) == expected


@pytest.mark.parametrize("control", ["\v", "\f", "\x1c", "\x85", "\u2028"])
def test_a_control_character_does_not_end_a_word(control: str) -> None:
    """Python takes each of them for the end of a line and leaves the word encoded."""
    assert [charset for _, charset in encoded_words(f"=?utf-8?q?a{control}b?=")] == ["utf-8"]


@pytest.mark.parametrize("unit", ["=?utf-8?q?a?= ", "=?utf-8?q?a?= b ", "=?a?q??=", "=?", "=?a?q?",
                                  "=?a?q? ", "=?utf-8?q?? =", "=?a?b?QQ?= =?b?q?+?= ", "?=", "=?a"])
def test_the_time_grows_with_the_length_only(unit: str) -> None:
    value = unit * (500_000 // len(unit))
    started = time.perf_counter()
    encoded_words(value)
    assert time.perf_counter() - started < scaled(0.5)
