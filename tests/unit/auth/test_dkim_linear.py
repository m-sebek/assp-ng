# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R30: the dkimpy functions that are super-linear on message data are replaced by
linear equivalents with exactly dkimpy's results (property tests against the originals)."""
from __future__ import annotations

import time

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
from hypothesis import given, settings
from hypothesis import strategies as st

import asspng.auth.dkim as ours
from tests.support.timing import scaled

# Bytes over a small alphabet with long runs: whole runs of one byte joined together.
PIECES = [b" ", b"\t", b"\r", b"\n", b"a", b"\r\n"]
RUNS = st.lists(st.tuples(st.sampled_from(PIECES), st.integers(1, 300)), max_size=30).map(
    lambda parts: b"".join(piece * count for piece, count in parts))
MIXED = st.binary().map(lambda raw: bytes(b" \t\r\na"[x % 5] for x in raw))


def test_dkimpy_uses_the_replacements() -> None:
    assert dkim.canonicalization.strip_trailing_whitespace is ours.strip_trailing_whitespace
    assert dkim.rfc822_parse is ours.rfc822_parse
    assert ours._DKIMPY_STRIP_TRAILING_WHITESPACE is not ours.strip_trailing_whitespace
    assert ours._DKIMPY_RFC822_PARSE is not ours.rfc822_parse


@settings(max_examples=500, deadline=None)
@given(st.one_of(RUNS, MIXED))
def test_strip_trailing_whitespace_equals_dkimpys(content: bytes) -> None:
    assert (ours.strip_trailing_whitespace(content)
            == ours._DKIMPY_STRIP_TRAILING_WHITESPACE(content))


def test_strip_trailing_whitespace_edges() -> None:
    original = ours._DKIMPY_STRIP_TRAILING_WHITESPACE
    for content in (b"", b"\r\n", b" \r\n", b"a \r \r\n", b"\r\r\n", b"a \n", b"a \r\n \r\n",
                    b"a\t \r\n b  ", b" " * 100 + b"x\r\n" + b"\t" * 50):
        assert ours.strip_trailing_whitespace(content) == original(content), content


def test_a_long_blank_run_is_canonicalised_in_linear_time() -> None:
    """The original takes 3.2 s for 40 000 blanks before a non-blank (quadratic, holding
    the GIL); a 1 MiB run must take well under 50 ms."""
    body = b"x" + b" " * (1024 * 1024) + b"y\r\n"
    started = time.perf_counter()
    canonical = dkim.canonicalization.Relaxed.canonicalize_body(body)
    assert time.perf_counter() - started < scaled(0.05)
    assert canonical == b"x y\r\n"


HEADER = st.lists(st.one_of(
    st.sampled_from([b"From: a@b.example", b"From x", b"Subject: s", b"X:", b" cont",
                     b"\tcont", b"", b"bad line", b"a" * 50 + b":", b"\r", b" "]),
    RUNS, MIXED), max_size=40).map(lambda lines: b"\r\n".join(lines))


@settings(max_examples=500, deadline=None)
@given(st.one_of(HEADER, RUNS, MIXED,
                 st.tuples(HEADER, st.sampled_from([b"\n", b"\r\n"]), MIXED).map(
                     lambda parts: b"".join(parts))))
def test_rfc822_parse_equals_dkimpys(message: bytes) -> None:
    def outcome(parse: object) -> object:
        try:
            return parse(message)  # type: ignore[operator]
        except Exception as exc:
            return type(exc), exc.args
    assert outcome(ours.rfc822_parse) == outcome(ours._DKIMPY_RFC822_PARSE)


def test_rfc822_parse_is_linear_in_continuation_lines() -> None:
    """The original appended each continuation line with a bytes concatenation, quadratic
    in a field's lines (about 0.27 s for the 87 000 lines that fit in the 256 KiB header);
    here they must take well under 0.1 s."""
    lines = 256 * 1024 // 3
    message = b"X: a\r\n" + b" \r\n" * lines + b"\r\nbody"
    started = time.perf_counter()
    headers, body = dkim.rfc822_parse(message)  # what dkim.DKIM(message) calls
    assert time.perf_counter() - started < scaled(0.1)
    assert len(headers) == 1 and len(headers[0][1]) == 4 + 3 * lines and body == b"body"
