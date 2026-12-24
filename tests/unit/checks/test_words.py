# SPDX-License-Identifier: GPL-3.0-or-later
"""The reader of RFC 2047 encoded words: Python's result for words that are written correctly,
every word that can be read for the others, and linear time."""
from __future__ import annotations

import time
from email.errors import HeaderParseError
from email.header import decode_header, make_header

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from asspng.checks.words import decode_words
from tests.support.timing import scaled

_PIECES = ["=?", "?=", "?", "=", " ", "\t", "  ", "utf-8", "UTF-8", "iso-8859-2", "q", "B", "b",
           "Q", "_", "=41", "=C5=BE", "QQ", "A", "text", "=?utf-8?q?one?=", "=?utf-8?b?xb4=?=",
           "=?UTF-8?Q?two?=", "=?iso-8859-2?q?=BE?=", "=?utf-8?q?=C5?=", "=?utf-8?q?=BE?="]


@given(st.lists(st.sampled_from(_PIECES), max_size=25).map("".join))
def test_words_are_read_as_python_reads_them(value: str) -> None:
    try:
        expected = str(make_header(decode_header(value)))
    except (HeaderParseError, LookupError, ValueError):  # what the other tests are about
        assume(False)
    # Python puts a blank between a word and text that touches it
    assert "".join(decode_words(value).split()) == "".join(expected.split())


@pytest.mark.parametrize(("value", "expected"), [
    ("plain text", "plain text"),
    ("", ""),
    ("=?utf-8?q?one?= =?UTF-8?b?dHdv?=", "onetwo"),
    ("=?utf-8?q?one?= =?iso-8859-2?b?dHdv?=", "onetwo"),
    ("=?utf-8?q?=C5?=\t =?utf-8?q?=BE?=", "ž"),  # a character split between two words
    ("a =?utf-8?q?b_c?= d", "a b c d"),
    ("a=?utf-8?q?b?=c", "abc"),
    ("=?utf-8*en?q?one?=", "one"),
    ("=?utf-8?q?one?= =?utf-8?q?no end", "one =?utf-8?q?no end"),
    ("=?utf-8?x?one?=", "=?utf-8?x?one?="),
])
def test_words_and_text(value: str, expected: str) -> None:
    assert decode_words(value) == expected


@pytest.mark.parametrize(("broken", "read"), [
    ("=?utf-8?b?A?=", ""),
    ("=?utf-8?b?b25lA?=", "one"),
    ("=?utf-8?b?b25l=b25l?=", "oneone"),
    ("=?utf-8?q?=FFone?=", "\ufffdone"),
    ("=?x-none?q?one?=", "one"),
    ("=?x-none?b?xb4=?=", "ž"),
    ("=??q?one?=", "one"),
    ("=?idna?q?one?=", "one"),
    ("=?us-ascii?q?=C5=BE?=", "ž"),
])
def test_a_broken_word_does_not_hide_the_others(broken: str, read: str) -> None:
    good = "=?iso-8859-2?q?p=EDsmo?="
    assert decode_words(broken) == read
    assert decode_words(f"{broken} {good}") == f"{read}písmo"
    assert decode_words(f"{good} {broken}") == f"písmo{read}"


@pytest.mark.parametrize("errors", ["ascii", "utf-8"])
def test_raw_letters_beside_and_in_a_word_are_kept(errors: str) -> None:
    """A field is read as ASCII or as UTF-8, with the other bytes as surrogates."""
    value = "Žltý =?utf-8?q?kôň?= á".encode().decode(errors, "surrogateescape")
    assert decode_words(value).encode("utf-8", "surrogateescape").decode() == "Žltý kôň á"


@pytest.mark.parametrize("control", ["\v", "\f", "\x1c", "\x85", "\u2028"])
def test_a_control_character_does_not_end_a_word(control: str) -> None:
    """Python takes each of them for the end of a line and leaves the word encoded."""
    assert decode_words(f"=?utf-8?q?a{control}b=41?=") == f"a{control}bA"


@pytest.mark.parametrize("unit", ["=?utf-8?q?a?= ", "=?utf-8?q?a?= b ", "=?a?q??=", "=?", "=?a?q?",
                                  "=?a?q? ", "=?utf-8?q?? =", "=?a?b?QQ?= =?b?q?+?= ", "?=", "=?a",
                                  "=?a*", "=?a?q??==?b?q??=", "=?utf-7?q?+?= =?hz?q?~{?= "])
def test_the_time_grows_with_the_length_only(unit: str) -> None:
    value = unit * (250_000 // len(unit))
    started = time.perf_counter()
    decode_words(value)
    assert time.perf_counter() - started < scaled(0.5)
