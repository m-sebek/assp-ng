# SPDX-License-Identifier: GPL-3.0-or-later
import time

import pytest

from asspng.smtp.headers import (
    field_values,
    fields_named,
    format_field,
    has_field_like,
    split_header,
    strip_auth_results,
    strip_fields,
)
from tests.support.timing import scaled

# --- split_header -------------------------------------------------------------------------


def test_split_header_and_body():
    data = b"Subject: a\r\nFrom: b\r\n\r\nbody\r\n"
    header, offset = split_header(data)
    assert header == b"Subject: a\r\nFrom: b\r\n"
    assert data[offset:] == b"body\r\n"


def test_split_header_without_body():
    data = b"Subject: a\r\n"
    assert split_header(data) == (data, len(data))


def test_split_header_empty_body():
    assert split_header(b"Subject: a\r\n\r\n") == (b"Subject: a\r\n", 14)


def test_split_header_starts_with_empty_line():
    assert split_header(b"\r\nbody\r\n") == (b"", 2)


def test_split_header_empty_data():
    assert split_header(b"") == (b"", 0)


def test_split_header_uses_first_empty_line():
    assert split_header(b"A: 1\r\n\r\nB: 2\r\n\r\nc") == (b"A: 1\r\n", 8)


# --- strip_fields -------------------------------------------------------------------------


def test_strip_folded():
    assert strip_fields(
        b"X-ASSP-NG-Score: 1\r\n  folded\r\nSubject: s\r\n", "x-assp-ng-"
    ) == b"Subject: s\r\n"


def test_strip_is_case_insensitive_both_ways():
    header = b"x-assp-ng-id: a\r\nX-Assp-Ng-Test: b\r\nTo: c\r\n"
    assert strip_fields(header, "X-ASSP-NG-") == b"To: c\r\n"


def test_strip_all_occurrences_anywhere():
    header = (
        b"Received: from a\r\n\tby b\r\n"
        b"X-ASSP-NG-Score: 1\r\n"
        b"Subject: s\r\n"
        b"X-ASSP-NG-Warning: w\r\n\tmore\r\n more\r\n"
        b"To: t\r\n"
    )
    assert strip_fields(header, "x-assp-ng-") == (
        b"Received: from a\r\n\tby b\r\nSubject: s\r\nTo: t\r\n"
    )


def test_strip_keeps_continuation_of_other_fields():
    header = b"Subject: a\r\n x-assp-ng-score: 1\r\nTo: t\r\n"
    assert strip_fields(header, "x-assp-ng-") == header


def test_strip_matches_name_not_value():
    header = b"Subject: X-ASSP-NG-Score: 1\r\n"
    assert strip_fields(header, "x-assp-ng-") == header


def test_strip_prefix_must_be_at_start_of_name():
    header = b"X-Old-X-ASSP-NG-Score: 1\r\n"
    assert strip_fields(header, "x-assp-ng-") == header


def test_strip_name_with_space_before_colon():
    assert strip_fields(b"X-ASSP-NG-Score : 1\r\nTo: t\r\n", "x-assp-ng-") == b"To: t\r\n"


def test_strip_keeps_line_without_colon():
    header = b"X-ASSP-NG-Score 1\r\nTo: t\r\n"
    assert strip_fields(header, "x-assp-ng-") == header


def test_strip_last_field_without_crlf():
    assert strip_fields(b"To: t\r\nX-ASSP-NG-ID: 1", "x-assp-ng-") == b"To: t\r\n"


def test_strip_nothing_to_strip():
    header = b"From: a\r\nTo: b\r\n"
    assert strip_fields(header, "x-assp-ng-") == header


def test_strip_empty_header():
    assert strip_fields(b"", "x-assp-ng-") == b""


@pytest.mark.parametrize("kept", [
    b"X-ASSP-NG-Token: v1\r\n", b"x-assp-ng-TOKEN \t:v1\r\n",
    b"X-ASSP-NG-Token:\r\n\tv1.\r\n  x-assp-ng-id: \xff\r\n"])
def test_strip_keeps_the_field_to_keep(kept):
    header = b"X-ASSP-NG-ID: 1\r\n\t2\r\n" + kept + b"X-ASSP-NG-Score: 1\r\nTo: t\r\n" + kept
    assert strip_fields(header, "x-assp-ng-", "X-ASSP-NG-Token") == (
        kept + b"To: t\r\n" + kept)
    assert strip_fields(header, "x-assp-ng-") == b"To: t\r\n"


def test_strip_keeps_only_the_whole_name():
    header = b"X-ASSP-NG-Token-2: 1\r\nX-ASSP-NG-Toke: 1\r\nX-ASSP-NG-Token 2: 1\r\nTo: t\r\n"
    assert strip_fields(header, "x-assp-ng-", "X-ASSP-NG-Token") == b"To: t\r\n"


# --- format_field -------------------------------------------------------------------------


def test_format_field():
    assert format_field("X-ASSP-NG-ID", "mx1-7f3a9c2e-1") == b"X-ASSP-NG-ID: mx1-7f3a9c2e-1\r\n"


def test_format_field_value_at_limit():
    assert format_field("X-A", "v" * 998) == b"X-A: " + b"v" * 998 + b"\r\n"


def test_format_field_value_too_long():
    with pytest.raises(ValueError):
        format_field("X-A", "v" * 999)


def test_format_field_limit_counts_bytes():
    with pytest.raises(ValueError):
        format_field("X-A", "é" * 500)


@pytest.mark.parametrize("value", ["a\r\nX-Evil: 1", "a\nb", "a\rb", "\r", "\n"])
def test_format_field_refuses_line_breaks_in_value(value):
    with pytest.raises(ValueError):
        format_field("X-A", value)


@pytest.mark.parametrize("name", ["", "X A", "X:A", "X-A\r\nX-Evil", "X-é", "X\tA"])
def test_format_field_refuses_invalid_names(name):
    with pytest.raises(ValueError):
        format_field(name, "v")


# --- strip_auth_results -------------------------------------------------------------------


@pytest.mark.parametrize("field", [
    b"Authentication-Results: mx.example.sk; spf=pass\r\n",
    b"authentication-results: MX.Example.SK; spf=pass\r\n",
    b"Authentication-Results: mx.example.sk 1; spf=pass\r\n",
    b"Authentication-Results: mx.example.sk.; none\r\n",
    b"Authentication-Results:\r\n\tmx.example.sk;\r\n\tspf=pass\r\n",
    b"Authentication-Results: (a; b) mx.example.sk; spf=pass\r\n",
    b"Authentication-Results: mx.example.sk none\r\n",
    b"Authentication-Results: mx.example.sk; dkim=pass (\xff\xfe)\r\n",
])
def test_strip_auth_results_removes_our_id(field):
    assert strip_auth_results(b"A: 1\r\n" + field + b"B: 2\r\n", "mx.example.sk") \
        == b"A: 1\r\nB: 2\r\n"


@pytest.mark.parametrize("field", [
    b"Authentication-Results: other.example; spf=pass\r\n",
    b"Authentication-Results: x.mx.example.sk; spf=pass\r\n",
    b"Authentication-Results-Original: mx.example.sk; spf=pass\r\n",
    b"X-Authentication-Results: mx.example.sk; spf=pass\r\n",
    b"Subject: Authentication-Results: mx.example.sk;\r\n",
])
def test_strip_auth_results_keeps_the_rest(field):
    header = b"A: 1\r\n" + field + b"B: 2\r\n"
    assert strip_auth_results(header, "mx.example.sk") == header


@pytest.mark.parametrize("field", [
    b"Authentication-Results : mx.example.sk; spf=pass\r\n",
    b"Authentication-Results\t: mx.example.sk; spf=pass\r\n",
    b'Authentication-Results: "mx.example.sk"; spf=pass\r\n',
    b'Authentication-Results: "MX.example.sk." 1; spf=pass\r\n',
    b"Authentication-Results: (unterminated mx.example.sk; spf=pass\r\n",
    b'Authentication-Results: "mx.example.sk; spf=pass\r\n',
])
def test_strip_auth_results_removes_forged_variants(field):
    assert strip_auth_results(b"A: 1\r\n" + field + b"B: 2\r\n", "mx.example.sk") \
        == b"A: 1\r\nB: 2\r\n"


def test_strip_auth_results_keeps_a_foreign_field_mentioning_our_host_after_the_semicolon():
    header = (b"Authentication-Results: other.example; spf=pass "
              b"(mx.example.sk said so) smtp.mailfrom=mx.example.sk\r\n")
    assert strip_auth_results(header, "mx.example.sk") == header


@pytest.mark.parametrize("field", [
    b"Authentication-Results: (a \\) b) mx.example.sk; spf=pass\r\n",
    b'Authentication-Results: "mx\\.example\\.sk"; spf=pass\r\n',
    b"Authentication-Results: (a (b \\) c) \\( d) mx.example.sk; spf=pass\r\n",
    b'Authentication-Results: "mx.example.sk\\"; spf=pass\r\n',
])
def test_strip_auth_results_honours_escapes(field):
    assert strip_auth_results(b"A: 1\r\n" + field + b"B: 2\r\n", "mx.example.sk") \
        == b"A: 1\r\nB: 2\r\n"


def test_strip_auth_results_keeps_a_foreign_field_with_a_stray_paren_after_the_semicolon():
    header = b"Authentication-Results: other.example; x=( mx.example.sk\r\n"
    assert strip_auth_results(header, "mx.example.sk") == header


# --- field_values -------------------------------------------------------------------------


def test_field_values_reads_every_field_of_the_name():
    header = (b"List-Post: <mailto:a@l.sk>\r\nX-List-Post: no\r\nLIST-POST\t : b\r\n"
              b"List-Posts: no\r\nSubject: x\r\n List-Post: no\r\nlist-post:\r\n")
    assert field_values(header, "List-Post") == ["<mailto:a@l.sk>", "b", ""]
    assert field_values(header, "list-POST") == ["<mailto:a@l.sk>", "b", ""]
    assert field_values(b"", "List-Post") == []


def test_field_values_are_unfolded():
    header = b"A: one\r\n\t two\r\n three  \r\nB: x\r\n"
    assert field_values(header, "A") == ["one two three"]


def test_field_values_lose_only_blanks_and_line_ends():
    """A no-break space or a control character beside the value belongs to it."""
    for odd in ("\u00a0", "\u2003", "\x0b", "\x0c", "\x1f", "\x85"):
        assert field_values(f"A: \t{odd}x{odd} \r\n".encode(), "A") == [f"{odd}x{odd}"]


@pytest.mark.parametrize("header, found", [
    (b"Resent-From: x\r\n", True), (b"To: x\r\nRESENT-DATE \t: x\r\n", True),
    (b"Resent-: x\r\n", True), (b"To: x\r\nresent-x-anything:\r\n", True),
    (b"", False), (b"To: x\r\n Resent-To: x\r\n", False), (b"X-Resent-To: x\r\n", False),
    (b"Resent: x\r\n", False), (b"Resent-To\r\nTo: x\r\n", False),
    (b"Resent-To x: y\r\n", False), (b"Subject: Resent-To: x\r\n", False)])
def test_has_field_like(header: bytes, found: bool) -> None:
    assert has_field_like(header, "Resent-") is found


def test_has_field_like_is_linear() -> None:
    for header in (b"Resent-" * 40_000, b"Resent-" + b" " * 250_000, b"Resent-\r\n" * 28_000,
                   b"Resent-x \t" * 25_000):
        started = time.perf_counter()
        assert not has_field_like(header, "Resent-")
        assert time.perf_counter() - started < scaled(0.05)


def test_fields_named():
    header = (b"To: a\r\nSubject : b\r\n to: folded\r\nX-To: c\r\nTOP: d\r\nto\t: e\r\n"
              b"To x: f\r\n")
    assert list(fields_named(header, ("To", "Subject"))) == ["to", "subject", "to"]
    assert list(fields_named(b"", ("To",))) == []


def test_field_values_take_the_name_literally():
    assert field_values(b"Axb: 1\r\nA.b: 2\r\n", "A.b") == ["2"]


def test_field_values_keep_undecodable_bytes():
    assert field_values(b"A: \xc3\xa9\xff\r\n", "A") == ["\u00e9\udcff"]
