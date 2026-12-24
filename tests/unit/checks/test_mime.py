# SPDX-License-Identifier: GPL-3.0-or-later
"""The structure of MIME messages, as the content checks read it."""
from __future__ import annotations

import base64
import quopri
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from asspng.checks import mime
from asspng.checks.mime import (
    Part,
    Structure,
    decode_base64,
    header_and_body,
    header_fields,
    read_structure,
)
from tests.support.timing import scaled

TEXT = b"Content-Type: text/plain\r\n"


def multipart(*parts: bytes, boundary: str = "B", kind: str = "mixed") -> bytes:
    """A multipart with its header; each part has its own header."""
    mark = b"--" + boundary.encode()
    return (f'Content-Type: multipart/{kind}; boundary="{boundary}"\r\n\r\n'.encode()
            + b"".join(mark + b"\r\n" + part + b"\r\n" for part in parts) + mark + b"--\r\n")


def leaves(data: bytes) -> list[tuple[str, bytes]]:
    return [(part.content_type, part.content()) for part in read_structure(data).parts
            if not part.container]


def clean(data: bytes) -> Structure:
    """The structure of a message that can be read in one way only."""
    found = read_structure(data)
    assert not found.unclear and not found.exceeded
    return found


# --- structure -----------------------------------------------------------------------------

def test_a_message_without_parts() -> None:
    part, = clean(b"Subject: hi\r\nContent-Type: Text/HTML; charset=ISO-8859-2\r\n\r\n"
                  b"one\r\n\r\ntwo\r\n").parts
    assert part == Part("text/html", "iso-8859-2", "", False, b"one\r\n\r\ntwo\r\n")
    assert leaves(b"Subject: hi\r\n\r\nhello") == [("text/plain", b"hello")]
    assert leaves(b"Subject: hi\r\n") == leaves(b"") == [("text/plain", b"")]
    assert leaves(b"\r\nno header") == [("text/plain", b"no header")]


@pytest.mark.parametrize("end", [b"\r\n", b"\n", b"\r"])
def test_a_multipart_is_split_at_its_delimiters(end: bytes) -> None:
    raw = (b"Content-Type: multipart/mixed; boundary=B\r\n\r\npreamble\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\none\r\n\r\n"
           b"--B \t\r\nContent-Type: image/png\r\n\r\n--C\r\ntwo\r\n"
           b"--B--  \r\nepilogue\r\n").replace(b"\r\n", end)
    found = clean(raw).parts
    assert [(part.content_type, part.container) for part in found] == [
        ("multipart/mixed", True), ("text/plain", False), ("image/png", False)]
    assert [part.content() for part in found[1:]] == [b"one" + end, b"--C" + end + b"two"]


def test_the_innermost_boundary_wins() -> None:
    inner = multipart(TEXT + b"\r\none", TEXT + b"\r\ntwo", boundary="BB")
    assert [body for _, body in leaves(multipart(inner, TEXT + b"\r\nthree"))] == [
        b"one", b"two", b"three"]
    clean(multipart(inner, TEXT + b"\r\nthree"))
    same = multipart(multipart(TEXT + b"\r\none"), TEXT + b"\r\ntwo")
    assert [body for _, body in leaves(same)] == [b"one", b"two"]


def test_an_outer_delimiter_ends_inner_parts() -> None:
    raw = multipart(b"Content-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\n\r\none",
                    TEXT + b"\r\ntwo")
    assert [body for _, body in leaves(raw)] == [b"one", b"two"]


def test_a_multipart_that_ends_without_its_last_delimiter() -> None:
    raw = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\none\r\n--B\r\n\r\ntwo\r\n"
    assert [body for _, body in leaves(raw)] == [b"one", b"two"]


def test_a_delimiter_ends_a_header_without_an_empty_line() -> None:
    raw = multipart(b"Content-Type: image/png", TEXT + b"\r\ntwo")
    assert leaves(raw) == [("image/png", b""), ("text/plain", b"two")]


def test_a_part_that_starts_with_text() -> None:
    """Simple scripts leave the empty line out."""
    body = b"Hello Bob\r\nsee you at 5: bring cake\r\n\r\nBye"
    part = clean(multipart(body)).parts[1]
    assert (part.content_type, part.content()) == ("text/plain", body)
    part = clean(multipart(b"Content-Type: text/html\r\n" + body)).parts[1]
    assert (part.content_type, part.content()) == ("text/html", body)


def test_a_line_that_is_no_field_ends_the_header() -> None:
    """As Python, Postfix and Dovecot read it. Others read on to the empty line."""
    rest = b"no field\r\nContent-Type: image/png\r\n\r\nx"
    found = read_structure(multipart(b"Content-Type: text/html\r\n" + rest))
    assert found.unclear and found.parts[1].body == rest
    inner = b"Content-Type: multipart/mixed; boundary=C\r\n--C\r\n" + TEXT + b"\r\ntwo"
    assert leaves(multipart(inner)) == [("text/plain", b"two")]


def test_a_digest_holds_messages() -> None:
    letter = b"\r\nSubject: %d\r\nContent-Type: text/html\r\n\r\nbody %d"
    raw = multipart(letter % (1, 1), TEXT + b"\r\nplain", letter % (2, 2), kind="digest")
    found = clean(raw).parts
    assert [part.content_type for part in found] == [
        "multipart/digest", "message/rfc822", "text/html", "text/plain", "message/rfc822",
        "text/html"]
    assert found[1].enclosed == b"Subject: 1\r\nContent-Type: text/html\r\n"
    nested = multipart(multipart(b"\r\nplain"), kind="digest")
    assert [kind for kind, _ in leaves(nested)] == ["text/plain"]


@pytest.mark.parametrize("kind", ["rfc822", "global", "partial", "news", "whatever"])
def test_a_message_in_a_message(kind: str) -> None:
    inner = multipart(b"Content-Type: text/html\r\n\r\ndeep", boundary="C")
    raw = multipart(f"Content-Type: message/{kind}\r\n\r\nSubject: in\r\n".encode() + inner,
                    TEXT + b"\r\nafter")
    found = clean(raw).parts
    assert found[1].container and found[1].enclosed is not None
    assert found[1].enclosed.startswith(b"Subject: in\r\nContent-Type: multipart/mixed")
    assert leaves(raw) == [("text/html", b"deep"), ("text/plain", b"after")]


def test_an_empty_message_in_a_message() -> None:
    """The delimiter follows the empty line behind the header at once."""
    raw = multipart(b"Content-Type: message/rfc822\r\n", b"Content-Type: text/html\r\n\r\nx")
    assert b"rfc822\r\n\r\n--B" in raw
    assert clean(raw).parts[1].enclosed == b""
    assert leaves(raw) == [("text/plain", b""), ("text/html", b"x")]


REPORTS = ["delivery-status", "global-delivery-status", "disposition-notification",
           "global-disposition-notification", "feedback-report", "tracking-status"]


@pytest.mark.parametrize("kind", REPORTS)
def test_reports_are_text(kind: str) -> None:
    fields = b"Reporting-MTA: dns; x\r\n\r\nFinal-Recipient: rfc822; a@b.example\r\n"
    raw = multipart(f"Content-Type: message/{kind}\r\n\r\n".encode() + fields)
    part = clean(raw).parts[1]
    assert (part.container, part.is_report, part.content()) == (False, True, fields)


@pytest.mark.parametrize("encode,name", [(base64.encodebytes, "base64"),
                                         (quopri.encodestring, "Quoted-Printable (c)")])
def test_an_encoded_message_is_read(encode: object, name: str) -> None:
    assert callable(encode)
    inner = b"Subject: in\r\n" + multipart(TEXT + b"\r\ndeep = 1", boundary="=C")
    raw = multipart(f"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: {name}\r\n\r\n"
                    .encode() + encode(inner), TEXT + b"\r\nafter")
    found = clean(raw).parts
    assert found[1].enclosed is not None and found[1].enclosed.startswith(b"Subject: in\r\n")
    assert leaves(raw) == [("text/plain", b"deep = 1"), ("text/plain", b"after")]


def test_a_message_that_only_claims_to_be_encoded_is_read_as_it_is() -> None:
    raw = multipart(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                    b"Subject: in\r\n\r\nplain")
    found = read_structure(raw)
    assert found.unclear and found.parts[1].enclosed == b"Subject: in\r\n"
    assert leaves(raw) == [("text/plain", b"plain")]


# --- fields --------------------------------------------------------------------------------

def test_header_fields() -> None:
    header = (b"From nobody Thu Jan  1\r\nX-A : one\r\n two\r\n:none\r\nno field\r\nb:\r\n"
              b"X-C\t:\tthree\r\n")
    assert list(header_fields(header)) == [(b"X-A", b" one\r\n two"), (b"b", b""),
                                           (b"X-C", b"\tthree")]


def test_fields_may_have_blanks_before_the_colon() -> None:
    raw = multipart(b"Content-Type : text/html; charset=utf-8\r\n"
                    b"Content-Transfer-Encoding\t : base64\r\n\r\naGk=")
    part = clean(raw).parts[1]
    assert (part.content_type, part.charset, part.content()) == ("text/html", "utf-8", b"hi")


@pytest.mark.parametrize("content_type", [
    "text/html (c)", "(c) text/html", "text / html", "TEXT/(a)HTML", "\r\n text/html\r\n (c)"])
@pytest.mark.parametrize("encoding", [
    "base64", " BASE64 ", "base64 (c)", "(c)\r\n base64", "base64;", "base64; x=y"])
def test_comments_around_type_and_encoding(content_type: str, encoding: str) -> None:
    raw = multipart(f"Content-Type: {content_type}\r\nContent-Transfer-Encoding: {encoding}"
                    "\r\n\r\naGk=".encode())
    part = read_structure(raw).parts[1]
    assert (part.content_type, part.encoding, part.content()) == ("text/html", "base64", b"hi")


@pytest.mark.parametrize("value,attachment", [
    ("attachment", True), (" ATTACHMENT; filename=x", True), ("inline", False), ("", False)])
def test_attachments(value: str, attachment: bool) -> None:
    raw = multipart(TEXT + f"Content-Disposition: {value}\r\n\r\nx".encode())
    assert clean(raw).parts[1].attachment is attachment


def test_a_boundary_may_hold_any_byte() -> None:
    raw = multipart(TEXT + b"\r\nhi").replace(b"B", b"\xe9\xff")
    assert leaves(raw) == [("text/plain", b"hi")]


def test_a_boundary_is_found_without_the_semicolon() -> None:
    raw = b"Content-Type: multipart/mixed boundary=\"B\"\r\n\r\n--B\r\n\r\nx\r\n--B--\r\n"
    assert leaves(raw) == [("text/plain", b"x")]
    assert leaves(raw.replace(b'"B"', b'""')) == []


def test_a_type_without_a_subtype() -> None:
    raw = multipart(b"Content-Type: text/; charset=utf-8\r\n\r\nx", kind="")
    assert leaves(raw) == [("text/", b"x")]


def test_a_delimiter_at_the_very_end_opens_an_empty_part() -> None:
    raw = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nx\r\n--B"
    assert leaves(raw) == leaves(raw + b"\r\n") == [("text/plain", b"x"), ("text/plain", b"")]


def test_uuencode() -> None:
    raw = (b"Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n"
           b"begin 644 a\r\n\"2&D \r\n \r\nend\r\n")
    assert clean(raw).parts[0].content()[:2] == b"Hi"
    broken = raw.replace(b"begin", b"start")
    assert broken.endswith(clean(broken).parts[0].content())


# --- base64 --------------------------------------------------------------------------------

@pytest.mark.parametrize("written,decoded", [
    (b"U3ViamVjdA==", b"Subject"),
    (b"U3Vi\r\namVj\r\ndA==\r\n", b"Subject"),
    (b"U3ViamVjdA", b"Subject"),  # no padding
    (b"U3ViamVjdA=", b"Subject"),
    (b"U3ViamVjdA==U3ViamVjdA", b"SubjectSubject"),  # padding in the middle
    (b"U3ViamVjdA==\r\nU3ViamVjdA==\r\n", b"SubjectSubject"),
    (b"U3ViamVjX", b"Subjec"),  # one character left over
    (b"U3!Vi am-Vj*dA==", b"Subject"),  # foreign characters
    (b"U3=ViamVjdA==", b"Subject"),  # it does not end a group
    (b"U3ViamVj=dA=\r\n=U3Vi", b"SubjectSub"),
    (b"", b""), (b"=", b""), (b"!", b""), (b"A", b""),
])
def test_base64_is_decoded_as_far_as_it_goes(written: bytes, decoded: bytes) -> None:
    assert decode_base64(written) == decoded


@pytest.mark.parametrize("written,others", [
    (b"Q2hlYXAgcGlsbHM=", []), (b"Q2hl\r\nYXAgcGls bHM\r\n", []), (b"", []),
    (b"Q2h=lYXAgcGlsbHM=", [b"Cheap pills"]),  # programs that pay no attention to padding
    (b"Q2hlYXAg=cGlsbHM=", []),
    (b"Q2hl-YXAgcGlsbHM=", [b"Q2hl-YXAgcGlsbHM="]),  # not all of it is base64
])
def test_other_readings_of_base64(written: bytes, others: list[bytes]) -> None:
    part = Part("text/plain", "", "base64", body=written)
    assert list(part.other_readings()) == others
    assert list(Part("text/plain", "", "", body=written).other_readings()) == []


# --- doubt ---------------------------------------------------------------------------------

def test_no_doubt_about_ordinary_mail() -> None:
    clean(multipart(multipart(TEXT + b"\r\none", b"Content-Type: text/html\r\n\r\ntwo",
                              boundary="----=_Part_12", kind="alternative"),
                    b"Content-Type: application/pdf; name*0=\"a b\"; name*1=c.pdf\r\n"
                    b"Content-Transfer-Encoding: base64\r\n"
                    b"Content-Disposition: attachment\r\n\r\naGk=\r\n",
                    boundary="----=_Part_1"))
    clean(multipart(TEXT + b"\r\n-- \r\nBob\r\n--\r\nBob\r\n----\r\n-----Original-----"))
    clean(b"Content-Type: multipart/mixed; boundary*0=\"a b\"; boundary*1=c\r\n\r\n"
          b"--a bc\r\n\r\nx\r\n--a bc--\r\n")
    clean(b"Content-Type: multipart/mixed;\r\n\tboundary=B; charset=utf-8\r\n\r\n--B\r\n\r\nx")


@pytest.mark.parametrize("raw", [
    b"Content-Type: multipart/mixed\r\n\r\n--B\r\n\r\nx\r\n--B--\r\n",
    b"Content-Type: multipart/mixed; boundary=C\r\n\r\n--B\r\n\r\nx\r\n--B--\r\n",
    b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B x\r\n\r\nx\r\n--B--\r\n",
    b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n--B\r\n\r\nx\r\n--B--\r\n",
    b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nx\r\n--B--\r\n--B\r\n\r\ny",
    b"Content-Type: multipart/mixed; boundary=\"B\r\n\r\n--\"B\r\n\r\nx\r\n--B\r\n",
    b"Content-Type: multipart/mixed; boundary=B\"\r\n\r\n--B\"\r\n\r\nx\r\n--B\r\n",
    b"Content-Type: multipart/mixed; boundary=B (c)\r\n\r\n--B (c)\r\n\r\nx\r\n--B\r\n",
    b"Content-Type: multipart/mixed; boundary=B; boundary=C\r\n\r\n--B\r\n\r\nx\r\n",
    b"Content-Type: multipart/mixed boundary=B\r\n\r\n--B\r\n\r\nx\r\n",
    multipart(b"no field\r\nContent-Type: image/png\r\n\r\nx"),
    multipart(TEXT + b"no field\r\nContent-Transfer-Encoding: base64\r\n\r\naGk="),
    b"Subject: x\r\nno field\r\nContent-Type: text/html\r\n\r\nx",
    multipart(b" Content-Transfer-Encoding: base64\r\n\r\naGk="),
    multipart(TEXT + b"Content-Type: image/png\r\n\r\nx"),
    multipart(b"Content-Transfer-Encoding: 7bit\r\nContent-Transfer-Encoding: base64\r\n\r\nx"),
    multipart(b"Content-Type: text /plain\r\n\r\nx"),
    multipart(b"Content-Type: image/png(/)/x\r\n\r\nx"),
    multipart(b"Content-Transfer-Encoding: base64, 7bit\r\n\r\naGk="),
    multipart(b"Content-Transfer-Encoding: x-base64\r\n\r\naGk="),
    multipart(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\na-b"),
], ids=["no-boundary", "wrong-boundary", "delimiter-tail", "repeated-delimiter", "after-end",
        "open-quote", "last-quote", "comment", "two-boundaries", "no-semicolon", "odd-line-first",
        "odd-line", "odd-line-main", "blank-first", "two-types", "two-encodings", "blank-in-type",
        "odd-type", "encoding-list", "unknown-encoding", "message-not-in-base64"])
def test_doubt(raw: bytes) -> None:
    assert read_structure(raw).unclear == (raw,)


def test_only_the_message_with_the_doubt_is_unclear() -> None:
    inner = b"Subject: in\r\nContent-Type: multipart/mixed\r\n\r\nx"
    holder = (b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n"
              + base64.encodebytes(inner))
    raw = multipart(holder, TEXT + b"\r\nafter")
    assert read_structure(raw).unclear == (inner,)
    raw = raw.replace(b'"B"', b'"B"; boundary=C')
    assert read_structure(raw).unclear == (inner, raw)


def test_a_limit_leaves_everything_around_it_unread() -> None:
    inner = nested(100)
    raw = multipart(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                    + base64.encodebytes(inner), TEXT + b"\r\nafter")
    assert read_structure(raw).unclear == (inner, raw)


# --- limits --------------------------------------------------------------------------------

def nested(levels: int) -> bytes:
    head = b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
                    for i in range(levels))
    return head + TEXT + b"\r\ndeep"


def encoded(levels: int) -> bytes:
    raw = TEXT + b"\r\ndeep"
    for _ in range(levels):
        raw = (b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               + base64.encodebytes(raw))
    return raw


@pytest.mark.parametrize("make,limit,what", [
    (nested, 100, "more than 100 levels"),
    (lambda n: b"Content-Type: message/rfc822\r\n\r\n" * n + b"\r\ndeep", 100,
     "more than 100 levels"),
    (lambda n: multipart(*[b"\r\nx"] * (n - 1)), 1000, "more than 1000 parts"),
    (encoded, 5, "more than 5 encoded messages within each other"),
    (lambda n: b"Content-Type: text/plain" + b"; a=b" * n + b"\r\n\r\nx", 1000,
     "more than 1000 parameters in one field"),
    (lambda n: b"Content-Type: multipart/mixed; boundary=B\n\n--B\n\n" + b"--\n" * (n - 1),
     100_000, "more than 100000 lines that begin with --"),
], ids=["multiparts", "messages", "parts", "encoded", "parameters", "dashes"])
def test_limits(make: object, limit: int, what: str) -> None:
    assert callable(make)
    at_limit = read_structure(make(limit))
    assert at_limit.exceeded == "" and not at_limit.unclear
    above = read_structure(make(limit + 1))
    assert above.exceeded == what and above.unclear
    assert len(above.parts) <= mime.MAX_PARTS


def test_delimiters_without_a_part_between_them_count_as_parts() -> None:
    raw = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n" + b"--B\r\n" * 999
    assert read_structure(raw).exceeded == ""
    assert read_structure(raw + b"--B\r\n").exceeded == "more than 1000 parts"


def test_what_comes_before_the_limit_is_read() -> None:
    raw = multipart(TEXT + b"\r\nfirst", nested(200))
    assert leaves(raw)[0] == ("text/plain", b"first")
    assert leaves(multipart(encoded(6), TEXT + b"\r\nafter"))[-1] == ("text/plain", b"after")


MB = 1 << 20


def fill(head: bytes, unit: bytes) -> bytes:
    return head + unit * ((MB - len(head)) // len(unit))


def encoded_levels(unit: bytes) -> bytes:
    """Encoded messages within each other, each with a multipart that is open to the end."""
    return fill(b"".join(b"Content-Type: multipart/mixed; boundary=b%d\n\n--b%d\n"
                         b"Content-Type: message/rfc822\n"
                         b"Content-Transfer-Encoding: quoted-printable\n\n" % (level, level)
                         for level in range(5)) + TEXT + b"\n", unit)


HOSTILE = {
    "line ends": fill(nested(100), b"\r\n"),
    "bare line ends": fill(nested(100), b"\n"),
    "dashes": fill(nested(100), b"--\n"),
    "short lines": fill(nested(100), b"--x\n"),
    "delimiter-like": fill(nested(100), b"--b99x\n"),
    "empty parts": fill(b"Content-Type: multipart/mixed; boundary=B\n\n", b"--B\n\n"),
    "repeated delimiters": fill(b"Content-Type: multipart/mixed; boundary=B\n\n", b"--B\n"),
    "closed and opened": fill(b"Content-Type: multipart/mixed; boundary=B\n\n", b"--B--\n"),
    "semicolons": fill(multipart(TEXT[:-2]), b";"),
    "semicolons in a part": fill(b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
                                 b"Content-Type: text/plain", b";"),
    "quotes": fill(b'Content-Type: text/plain; x="', b'\\";'),
    "sections": fill(b"Content-Type: text/plain", b";a*0=b"),
    "boundaries": fill(b"Content-Type: multipart/mixed", b";boundary=b"),
    "content fields": fill(b"", b"content-type:\n"),
    "types": fill(b"Content-Type: ", b"a/"),
    "folds": fill(b"Content-Type: text/plain", b"\n "),
    "comments": fill(b"Content-Type: ", b"("),
    "fields": fill(b"", b"a:\n"),
    "names": fill(b"", b"a"),
    "names and blanks": fill(b"", b"a \n"),
    "odd lines": fill(b"", b"a b\n"),
    "headers without an end": fill(b"Content-Type: multipart/mixed; boundary=B\n\n",
                                   b"--B\na:\n"),
    "an empty line at the end": fill(b"Content-Type: multipart/mixed; boundary=B\n\n" + b"".join(
        b"--B\na:\n" for _ in range(900)), b"a:\n") + b"\n\n",
    "a content field at the end": fill(b"Content-Type: multipart/mixed; boundary=B\n\n" + b"".join(
        b"--B\na b\n" for _ in range(900)), b"a:\n") + b"content-type: a/b\n\n",
    "messages": fill(b"", b"Content-Type: message/rfc822\n\n"),
    "encoded messages": encoded(5)[:200] + b"QUFB" * (MB // 4),
    "encoded messages and dashes": encoded_levels(b"--x\n"),
    "encoded messages and long dashes": encoded_levels(b"--0123456789\n"),
    "encoded messages and lines": encoded_levels(b"a\n"),
    "boundaries of many lengths": fill(b"".join(
        b"Content-Type: multipart/mixed; boundary=%b\n\n--%b\n" % (b"b" * i, b"b" * i)
        for i in range(1, 101)), b"--0123456789\n"),
    "padding": fill(b"Content-Transfer-Encoding: base64\n\n", b"AA="),
    "uuencode": fill(b"Content-Transfer-Encoding: uuencode\n\nbegin 644 a\n", b"!   \n"),
}


@pytest.mark.parametrize("shape", HOSTILE)
def test_reading_is_linear(shape: str) -> None:
    raw = HOSTILE[shape]
    started = time.perf_counter()
    for part in read_structure(raw).parts:
        part.content()
        list(part.other_readings())
    assert time.perf_counter() - started < scaled(0.4)


# --- anything ------------------------------------------------------------------------------

PIECES = [
    b"--B", b"--B--", b"--C", b"--", b"\r\n", b"\r\n", b"\r\n\r\n", b"\n", b"\r", b" ", b"\t",
    b":", b";", b"=", b'"', b"(", b")", b"\\", b"/", b"\0", b"\xff", b"x", b"aGk=", b"=41",
    b"boundary=B", b"boundary=C", b"boundary*0*=utf-8''B", b"charset=utf-8", b"charset*=x''",
    b"Content-Type: ", b"Content-Type: multipart/mixed; boundary=B\r\n",
    b"Content-Type: multipart/digest; boundary=C\r\n", b"Content-Type: message/rfc822\r\n",
    b"Content-Type: message/delivery-status\r\n", b"Content-Type: text/html\r\n",
    b"Content-Transfer-Encoding: base64\r\n", b"Content-Transfer-Encoding: uuencode\r\n",
    b"Content-Transfer-Encoding: quoted-printable\r\n", b"begin 644 x\r\n", b"end\r\n",
    base64.b64encode(b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nx")]


@given(st.lists(st.sampled_from(PIECES) | st.binary(max_size=4), max_size=60).map(b"".join))
def test_nothing_makes_the_reader_fail(data: bytes) -> None:
    found = read_structure(data)
    assert found.parts and not found.exceeded
    for part in found.parts:
        part.content()
        list(part.other_readings())
    header, body = header_and_body(data)
    assert data.startswith(header) and data.endswith(body)
    list(header_fields(header))
