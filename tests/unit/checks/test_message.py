# SPDX-License-Identifier: GPL-3.0-or-later
"""Parsed message view: header fields, subject, From:, body text, charsets."""
from __future__ import annotations

import asyncio
import email.charset
import email.header
import email.parser
import encodings
import encodings.aliases
import ipaddress
import pkgutil
import quopri
import random
import threading
import time
import base64
import io
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from hypothesis import assume, example, given
from hypothesis import strategies as st

from asspng.checks import message as message_mod
from asspng.checks.base import Unevaluated
from asspng.checks.lookups import Lookups
from asspng.checks.message import ParsedMessage, normalize_subject, parse_message, parsed
from asspng.checks.mime import ParameterMessage
from asspng.checks.pool import CheckPool
from asspng.proxy.buffer import BufferBudget, MessageBuffer
from tests.support.broken_mail import TEXT, broken_message
from tests.support.python_mail import ordinary_message, python_reading, without_empty_lines
from tests.support.timing import scaled
from tests.unit.checks.test_mime import HOSTILE, PIECES, fill


def parse(raw: bytes, max_body: int = 10_000, raw_limit: int = 1 << 20) -> ParsedMessage:
    return parse_message(io.BytesIO(raw), max_body, raw_limit)


def test_unfolded_fields_and_subject_decoding() -> None:
    raw = (b"Received: from a (b)\r\n\tby c; Mon, 1 Jan 2024\r\n"
           b"Subject: =?UTF-8?B?SGVsbG8gdsOtdGFq?=\r\n =?utf-8?q?_world?=\r\n"
           b"X-Long: one\r\n two\r\n\tthree\r\n\r\nbody\r\n")
    p = parse(raw)
    assert p.fields[0] == ("Received", "from a (b) by c; Mon, 1 Jan 2024")
    assert ("X-Long", "one two three") in p.fields
    assert p.subject == "Hello vítaj world"
    assert p.received == ("from a (b) by c; Mon, 1 Jan 2024",)
    assert "one two three" in p.header_text
    assert "body" not in p.header_text


def test_broken_encoded_word_is_kept_readable() -> None:
    p = parse(b"Subject: =?utf-8?q?broken\r\n\r\nx")
    assert "broken" in p.subject
    p = parse(b"Subject: =?no-such-charset?q?abc?=\r\n\r\nx")
    assert "abc" in p.subject
    p = parse(b"Subject: =?utf-8?b?/w==?= tail\r\n\r\nx")
    assert "tail" in p.subject


def test_non_utf8_header_bytes_do_not_raise() -> None:
    p = parse(b"Subject: caf\xe9 \xff\r\nFrom: =?x?q?a?= <A@Ex.COM>\r\nX-A: \x80\r\n\r\nb")
    assert p.subject.startswith("caf")
    assert "\udce9" not in p.subject
    assert dict(p.fields)["X-A"] == "\udc80"
    assert p.from_addresses == ("A@ex.com",)


def test_from_addresses_multiple_fields_and_groups() -> None:
    raw = (b'From: "Bob" <Bob@EXAMPLE.org>, carol@Foo.NET\r\n'
           b"From: undisclosed: dave@Bar.com, eve@baz.io;\r\n"
           b"From: \r\n\r\nx")
    p = parse(raw)
    assert p.from_fields == 3
    assert p.from_addresses == ("Bob@example.org", "carol@foo.net", "dave@bar.com",
                                "eve@baz.io")
    assert parse(b"Subject: x\r\n\r\n").from_fields == 0


def test_body_text_decodes_qp_and_base64_and_respects_the_limit() -> None:
    b64 = base64.encodebytes("Ahoj svet žluťoučký".encode("iso-8859-2", "replace")).decode()
    raw = ("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n"
           "--XX\r\nContent-Type: text/plain; charset=utf-8\r\n"
           "Content-Transfer-Encoding: quoted-printable\r\n\r\n"
           "caf=C3=A9 =\r\nsoft\r\n"
           "--XX\r\nContent-Type: text/html; charset=iso-8859-2\r\n"
           f"Content-Transfer-Encoding: base64\r\n\r\n{b64}"
           "--XX\r\nContent-Type: text/plain\r\nContent-Disposition: attachment\r\n\r\n"
           "SECRET\r\n--XX--\r\n").encode()
    p = parse(raw)
    assert "café soft" in p.body_text
    assert "Ahoj svet" in p.body_text
    assert p.body_text.endswith("\nSECRET")
    assert len(parse(raw, max_body=6).body_text) == 6
    assert parse(raw, max_body=0).body_text == ""
    assert len(parse(raw, raw_limit=200).body_text) < len(p.body_text)


def test_nested_multipart_and_charsets() -> None:
    raw = (b"Content-Type: multipart/mixed; boundary=A\r\n\r\n"
           b"--A\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\n\r\none\r\n"
           b"--B\r\nContent-Type: text/html; charset=Windows-1250\r\n\r\ntwo\r\n--B--\r\n"
           b"--A\r\nContent-Type: text/plain; charset=bogus-9\r\n\r\nthree\r\n--A--\r\n")
    p = parse(raw)
    assert p.charsets == ("utf-8", "windows-1250", "bogus-9")
    assert p.body_text.split("\n")[0] == "one"
    assert "three" in p.body_text


def test_deep_nesting_does_not_raise() -> None:
    raw = b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
                   for i in range(400)) + b"Content-Type: text/plain\r\n\r\nx"
    assert isinstance(parse(raw), ParsedMessage)


def test_normalize_subject() -> None:
    assert normalize_subject("RE: Fwd: Order 12345  shipped") == "order # shipped"
    assert normalize_subject("Re[2]: AW: SV:odp: hi 1 22") == "hi # #"
    assert normalize_subject("  Wg : x ") == "x"
    assert normalize_subject("Reply to me") == "reply to me"
    assert normalize_subject("") == ""


@pytest.mark.parametrize("subject", [
    "Re: " * 60_000 + "Offer",  # 240 KB of prefixes
    "Re:" + " " * 240_000 + "x",  # one prefix and a long run of spaces
    " " * 240_000 + "Re: x",  # leading blanks
    "re" + " " * 240_000 + "x",  # no colon: not a prefix
    "Re[" + "1" * 240_000,  # an unterminated counter
    "Re: " * 60_000 + " " * 240_000 + "Offer",  # prefixes, then a long run of spaces
], ids=["prefixes", "spaces", "leading-blanks", "no-colon", "counter", "prefixes-spaces"])
def test_normalize_subject_is_fast_on_long_subjects(subject: str) -> None:
    """Review I5: SameSubject normalises on the event loop; prefix stripping was quadratic.
    The prefixes are stripped over the whole subject (review N2), still in linear time."""
    started = time.perf_counter()
    normalize_subject(subject)
    assert time.perf_counter() - started < scaled(0.05)


@pytest.mark.parametrize("subject", [
    "Re: " * 250 + "Buy cheap watches",
    "Re:" + " " * 1000 + "Buy cheap watches",
    "Re: " * 60_000 + "Buy cheap watches",
    " " * 2000 + "Fwd: Re: Buy cheap watches",
], ids=["250-prefixes", "1000-blanks", "240k-prefixes", "leading-blanks"])
def test_long_prefixes_give_the_plain_subjects_key(subject: str) -> None:
    """Review N2: the prefixes are stripped before the key is capped, so they cannot push
    the subject out of the key and make it empty (SameSubject skips an empty key)."""
    assert normalize_subject(subject) == normalize_subject("Buy cheap watches") != ""


def test_normalize_subject_keys_the_first_1000_characters_after_the_prefixes() -> None:
    assert normalize_subject("a" * 999 + "b" + "c" * 10) == "a" * 999 + "b"
    assert normalize_subject("Re: Fwd: " + "x" * 2000) == "x" * 1000
    assert normalize_subject("Re: " * 300 + "Offer 7") == "offer #"


def make_ctx(tmp_path: Path, pool: CheckPool, *, memory_limit: int = 100,
             ) -> tuple[Any, MessageBuffer, list[Any]]:
    buf = MessageBuffer(BufferBudget(10_000), tmp_path, memory_limit, 10_000)
    buf.write(b"Subject: hi\r\nFrom: a@b.c\r\n\r\nbody\r\n")
    readers: list[Any] = []
    real_open = buf.open_reader

    def spy_open() -> Any:
        reader = real_open()
        readers.append(reader)
        return reader

    buf.open_reader = spy_open  # type: ignore[method-assign]
    txn = SimpleNamespace(number=3, message=buf, parsed=None, header=b"")
    cfg = SimpleNamespace(get=lambda key: 4096)
    session = SimpleNamespace(relay=False, net_key="192.0.2.1/32",
                              client_ip=ipaddress.ip_address("192.0.2.1"))
    ctx = SimpleNamespace(txn=txn, services=SimpleNamespace(pool=pool), lookups=Lookups(),
                          config=cfg, session=session)
    return ctx, buf, readers


async def block_pool(pool: CheckPool) -> tuple[threading.Event, asyncio.Future[None]]:
    """Occupy the pool's only thread until the returned gate is set."""
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    gate = threading.Event()

    def block() -> None:
        loop.call_soon_threadsafe(started.set)
        gate.wait(5)

    # another network's job: the parse waits for other networks, not for its own (R33)
    busy = asyncio.ensure_future(pool.run(block, timeout_s=5, net="198.51.100.1/32"))
    await started.wait()
    return gate, busy


@pytest.mark.parametrize("memory_limit", [100, 4], ids=["memory", "spooled"])
async def test_parsed_is_computed_once_in_a_pool_thread(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, memory_limit: int) -> None:
    calls: list[tuple[str, int]] = []
    real = message_mod.parse_message

    def spy(reader: Any, max_body: int, raw_limit: int = 1 << 20) -> ParsedMessage:
        calls.append((type(reader).__name__, threading.get_ident()))
        return real(reader, max_body, raw_limit)

    monkeypatch.setattr(message_mod, "parse_message", spy)
    pool = CheckPool(2, 2)
    ctx, buf, readers = make_ctx(tmp_path, pool, memory_limit=memory_limit)
    assert buf.spooled == (memory_limit == 4)
    try:
        first, second = await asyncio.gather(parsed(cast(Any, ctx)), parsed(cast(Any, ctx)))
        assert first is second is ctx.txn.parsed
        assert first.subject == "hi" and first.body_text.strip() == "body"
        assert await parsed(cast(Any, ctx)) is first
        assert len(calls) == 1 and len(readers) == 1
        assert calls[0][1] != threading.get_ident()
        assert calls[0][0] == ("BufferedReader" if memory_limit == 4 else "BytesIO")
        assert readers[0].closed
    finally:
        ctx.lookups.cancel_all()
        pool.close()
        buf.close()


async def test_parsed_pool_overflow_raises_and_closes_reader(tmp_path: Path) -> None:
    """Ruling R34: the content checks that need the parse are then not evaluated."""
    pool = CheckPool(1, 0)
    ctx, buf, readers = make_ctx(tmp_path, pool, memory_limit=4)
    gate, busy = await block_pool(pool)
    try:
        with pytest.raises(Unevaluated, match="pool is full") as info:
            await parsed(cast(Any, ctx))
        assert info.value.field == "content"
        assert ctx.txn.parsed is None
        assert len(readers) == 1 and readers[0].closed
    finally:
        gate.set()
        await busy
        ctx.lookups.cancel_all()
        pool.close()
        buf.close()


async def test_parsed_timeout_of_a_queued_job_closes_reader(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(message_mod, "PARSE_TIMEOUT_S", 0.05)
    pool = CheckPool(1, 1)
    ctx, buf, readers = make_ctx(tmp_path, pool, memory_limit=4)
    gate, busy = await block_pool(pool)
    try:
        with pytest.raises(Unevaluated, match="did not end in time"):
            await parsed(cast(Any, ctx))
        assert ctx.txn.parsed is None
        assert len(readers) == 1 and readers[0].closed
    finally:
        gate.set()
        await busy
        ctx.lookups.cancel_all()
        pool.close()
        buf.close()


async def test_parsed_cancellation_closes_reader(tmp_path: Path) -> None:
    pool = CheckPool(1, 1)
    ctx, buf, readers = make_ctx(tmp_path, pool, memory_limit=4)
    gate, busy = await block_pool(pool)
    try:
        waiter = asyncio.ensure_future(parsed(cast(Any, ctx)))
        for _ in range(5):
            await asyncio.sleep(0)
        assert len(readers) == 1 and not readers[0].closed
        ctx.lookups.cancel_all()
        with pytest.raises(KeyError):
            await waiter
        for _ in range(5):
            await asyncio.sleep(0)
        assert readers[0].closed
    finally:
        gate.set()
        await busy
        pool.close()
        buf.close()


async def test_closing_the_reader_under_a_running_job_is_swallowed() -> None:
    reader = io.BytesIO(b"Subject: x\r\n\r\n")
    reader.close()
    result = message_mod._parse_and_close(reader, 100)
    assert result.subject == "" and result.fields == ()


def test_hostile_charset_and_addresses_never_raise() -> None:
    raw = (b"From: <<<>>>, \x00@@, a@b@c\r\nSubject: =?utf-8?q?\x00?=\r\n"
           b"Content-Type: text/plain; charset=\"utf\x00-8\"\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\n!!!notbase64\r\n")
    assert isinstance(parse(raw), ParsedMessage)
    raw = (b"Content-Type: multipart/mixed; boundary=A\r\n\r\n--A\r\n"
           b"Content-Type: text/plain; charset=\"\x00\"\r\n\r\nhello\r\n--A--\r\n")
    assert "hello" in parse(raw).body_text


# --- review I1: obsolete field names (RFC 5322 4.5.3, ``name WSP* :``) ------------------

_PILLS = base64.b64encode(b"Buy cheap viagra now at our online pharmacy").decode()
_MIME = (b"From: a@b.example\r\nSubject: Hello\r\nMIME-Version: 1.0\r\n"
         b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"
         b"\r\n" + _PILLS.encode() + b"\r\n")


def test_an_obsolete_field_name_first_does_not_hide_the_header() -> None:
    """Python's parser ends the header at ``X-Foo : bar``; Postfix and MUAs read the field."""
    full = parse(b"X-Foo : bar\r\n" + _MIME)
    assert [name for name, _ in full.fields][:3] == ["X-Foo", "From", "Subject"]
    assert full.fields[0] == ("X-Foo", "bar")
    assert full.subject == "Hello" and full.charsets == ("utf-8",)
    assert "viagra" in full.body_text


@pytest.mark.parametrize("head", [
    b"From: a@b.example\r\nSubject : Cheap pills\r\nTo: c@d.example\r\n",
    b"From\t: a@b.example\r\nSubject: Cheap pills\r\nTo: c@d.example\r\n",
    b"From \t : a@b.example\r\nSubject  :Cheap pills\r\nTo: c@d.example\r\n",
])
def test_obsolete_field_names_keep_the_subject_and_the_fields(head: bytes) -> None:
    full = parse(head + b"\r\nhello\r\n")
    assert [name for name, _ in full.fields] == ["From", "Subject", "To"]
    assert full.subject == "Cheap pills" and full.body_text.startswith("hello")


def test_only_the_names_of_the_fields_lose_their_blanks() -> None:
    """The header text (the header rules' input) keeps the field as written; continuation
    lines, an mbox ``From `` line and the body are never touched."""
    raw = (b"From nobody Thu Jan  1 00:00:00 2026\r\nX-A : one\r\n two : three\r\n"
           b"Subject: s\r\n\r\nbody : text\r\n")
    full = parse(raw)
    assert "X-A : one" in full.header_text
    assert ("X-A", "one two : three") in full.fields
    assert full.body_text.startswith("body : text")


# --- returned headers and read receipts (spec 8.3) ----------------------------------------

_TOKEN = "v1.k1.20000.abcdef0123456789"
_HEADERS = (b"From: a@b.example\r\nX-ASSP-NG-Thread-Token:\r\n " + _TOKEN.encode()
            + b"\r\nMessage-ID: <1@x>\r\n")
_RETURNED_TYPES = ["message/rfc822", "message/global", "text/rfc822-headers",
                   "message/rfc822-headers", "message/global-headers"]


def report(ctype: str, content: bytes, encoding: str = "") -> bytes:
    head = b"Content-Type: " + ctype.encode() + b"\r\n"
    if encoding:
        head += b"Content-Transfer-Encoding: " + encoding.encode() + b"\r\n"
    return (b"Content-Type: multipart/report; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nfailed\r\n"
            b"--B\r\n" + head + b"\r\n" + content + b"\r\n--B--\r\n")


@pytest.mark.parametrize("ctype", _RETURNED_TYPES)
def test_returned_headers(ctype: str) -> None:
    message = parse(report(ctype, _HEADERS + b"\r\nsecret body\r\n"))
    assert len(message.returned) == 1
    lines = message.returned[0].split("\n")
    assert f"X-ASSP-NG-Thread-Token: {_TOKEN}" in lines
    assert "Message-ID: <1@x>" in lines
    assert "secret body" not in message.returned[0]
    assert parse(report(ctype, b"")).returned == ()


def test_returned_headers_in_base64_and_plain_mail() -> None:
    message = parse(report("text/rfc822-headers", base64.encodebytes(_HEADERS), "base64"))
    assert len(message.returned) == 1
    assert "Message-ID: <1@x>" in message.returned[0].split("\n")
    plain = parse(b"Subject: hi\r\n\r\nhello\r\n")
    assert plain.returned == () and plain.original_ids == ()


def test_returned_headers_do_not_depend_on_the_body_limit() -> None:
    raw = report("message/rfc822", _HEADERS)
    assert len(parse(raw, max_body=0).returned) == 1


def test_returned_headers_of_strangers_never_raise() -> None:
    bad = b"Subject: \xff\xfe\r\nMessage-ID: <1@x>\r\n"
    assert "<1@x>" in parse(report("message/rfc822", bad)).returned[0]
    utf7 = report('text/rfc822-headers; charset="utf-7"', b"Subject: +2AA-\r\n")
    assert len(parse(utf7).returned) == 1


def test_a_read_receipt_names_the_original() -> None:
    fields = b"Reporting-UA: x\r\nOriginal-Message-ID:\r\n <o@x>\r\n"
    assert parse(report("message/disposition-notification",
                        fields)).original_ids == ("<o@x>",)
    assert parse(report("message/delivery-status", fields)).original_ids == ()
    many = b"".join(b"Original-Message-ID: <%d@x>\r\n" % i for i in range(9))
    assert parse(report("message/disposition-notification",
                        many)).original_ids == tuple(f"<{i}@x>" for i in range(5))
    huge = b"Original-Message-ID: <" + b"a" * 100_000 + b">\r\n"
    assert len(parse(report("message/disposition-notification",
                            huge)).original_ids[0]) == 998


def test_nested_messages_are_bounded() -> None:
    nested = b"Content-Type: message/rfc822\r\n\r\n" * 500 + b"Subject: deep\r\n\r\nx\r\n"
    message = parse(nested)
    assert len(message.returned) == 5

    big = b"".join(b"X-%d: %s\r\n" % (i, b"a" * 900) for i in range(340))  # 300 KiB
    for content in (big, b"X-Big: " + b"a" * 300_000 + b"\r\n"):
        for ctype in ("message/rfc822", "text/rfc822-headers"):
            block = parse(report(ctype, content)).returned[0]
            assert 64 * 1024 - 1000 <= len(block) <= 64 * 1024


_LONG_HEADERS = b"Subject: " + b"word " * 30 + b"end\r\n" + _HEADERS
_ENCODERS = {"base64": base64.encodebytes,
             "quoted-printable": lambda data: quopri.encodestring(data)}
_PARSED_TYPES = [ctype for ctype in _RETURNED_TYPES if ctype.startswith("message/")]


@pytest.mark.parametrize("ctype", _PARSED_TYPES)
@pytest.mark.parametrize("encoding,written", [
    ("base64", "base64"), ("base64", " (c) BASE64 "),
    ("quoted-printable", "quoted-printable"), ("quoted-printable", "Quoted-Printable (c)"),
    ("quoted-printable", "quoted-printable\r\n (c)"), ("base64", "\r\n\tbase64\r\n (c)")])
def test_encoded_returned_messages_are_decoded(ctype: str, encoding: str,
                                               written: str) -> None:
    content = _ENCODERS[encoding](_LONG_HEADERS + b"\r\nsecret body\r\n")
    message = parse(report(ctype, content, written))
    assert len(message.returned) == 1
    lines = message.returned[0].split("\n")
    assert f"X-ASSP-NG-Thread-Token: {_TOKEN}" in lines
    assert "Message-ID: <1@x>" in lines
    assert "Subject: " + "word " * 30 + "end" in lines
    assert "secret body" not in message.returned[0]


def test_a_returned_multipart_message_in_quoted_printable() -> None:
    inner = (b'Content-Type: multipart/mixed; boundary="inner"\r\n' + _LONG_HEADERS
             + b"\r\n--inner\r\n\r\nx\r\n--inner--\r\n")
    message = parse(report("message/global", quopri.encodestring(inner), "quoted-printable"))
    assert "Message-ID: <1@x>" in message.returned[0].split("\n")


@pytest.mark.parametrize("content", [b"!!! not base64 !!!", b""])
def test_an_undecodable_returned_message_gives_nothing(content: bytes) -> None:
    assert parse(report("message/global", content, "base64")).returned == ()


def test_a_returned_message_in_base64_without_its_end() -> None:
    raw = report("message/global", base64.b64encode(b"Subject: x").rstrip(b"="), "base64")
    assert parse(raw).returned == ("Subject: x",)


@pytest.mark.parametrize("encoding", list(_ENCODERS))
def test_a_returned_message_is_read_wherever_the_read_limit_cuts_it(encoding: str) -> None:
    """Also inside the boundary line after it, which is then a line of the part."""
    content = _ENCODERS[encoding](_HEADERS + b"X-Long: " + b"a" * 300 + b"\r\n")
    raw = report("message/global", content, encoding).replace(b"=B\r\n", b"=long-boundary\r\n")
    raw = raw.replace(b"--B", b"--long-boundary") + b"Epilogue\r\n"
    end = raw.index(b"\r\n--long-boundary--")
    for limit in range(end - 40, len(raw) + 1):
        block, = parse(raw, raw_limit=limit).returned
        assert "Message-ID: <1@x>" in block.split("\n"), limit


def test_a_broken_part_of_a_cut_message_gives_nothing() -> None:
    broken = report("message/global", b"!!! not base64 !!!" * 9, "base64")
    assert parse(broken, raw_limit=len(broken) - 30).returned == ()


@pytest.mark.parametrize("encoding", list(_ENCODERS))
def test_a_big_encoded_returned_message_is_cut(encoding: str) -> None:
    big = _HEADERS + b"".join(b"X-%d: %s\r\n" % (i, b"\xc3\xa1" * 450) for i in range(600))
    block = parse(report("message/global", _ENCODERS[encoding](big), encoding)).returned[0]
    assert 64 * 1024 - 1000 <= len(block.encode("utf-8", "surrogateescape")) <= 64 * 1024
    assert "Message-ID: <1@x>" in block.split("\n")


def test_the_block_limit_counts_bytes() -> None:
    short = b"a:b\r\n" * 30_000
    for ctype in ("message/rfc822", "text/rfc822-headers"):
        block = parse(report(ctype, short)).returned[0]
        assert len(block.encode("utf-8", "surrogateescape")) <= 64 * 1024


@pytest.mark.parametrize("ctype", ["message/disposition-notification",
                                   "message/global-disposition-notification"])
def test_encoded_and_global_read_receipts(ctype: str) -> None:
    fields = b"Reporting-UA: " + b"x " * 60 + b"\r\nOriginal-Message-ID: <o@x>\r\n"
    assert parse(report(ctype, fields)).original_ids == ("<o@x>",)
    for encoding, encode in _ENCODERS.items():
        assert parse(report(ctype, encode(fields), encoding)).original_ids == ("<o@x>",)


def test_a_punycode_header_block_is_read_in_linear_time() -> None:
    raw = report('text/rfc822-headers; charset=punycode', b"a" * 1_000_000)
    started = time.perf_counter()
    message = parse(raw, max_body=0)  # no body text: only the header block is read
    assert time.perf_counter() - started < scaled(1.0)
    assert message.returned == ()


# --- ruling F11: mail is never decoded with the quadratic punycode codec -------------------

_WORST = b"a" * 1_000_000  # no delimiter: punycode takes every letter as an extension
_WORD = b"=?punycode?b?" + base64.b64encode(b"a" * 150_000) + b"?="


@pytest.mark.parametrize("raw", [
    b"Content-Type: text/plain; charset=punycode\r\n\r\n" + _WORST,
    b"Content-Type: text/plain; charset=PunyCode\r\n\r\n" + _WORST,
    b"Content-Type: text/plain; charset*=punycode''" + b"a" * 200_000 + b"\r\n\r\nx",
    b"Content-Type: multipart/mixed; boundary*=punycode''" + b"a" * 200_000 + b"\r\n\r\nx",
    b"Subject: " + _WORD + b"\r\n\r\nx",
    b"From: " + _WORD + b"\r\n\r\nx",
    report("text/plain; charset*=punycode''" + "a" * 200_000, b"x"),
    report("message/rfc822", b"Content-Type: multipart/mixed; boundary*=punycode''"
           + b"a" * 200_000 + b"\r\n\r\nx"),
])
def test_punycode_is_never_decoded(raw: bytes) -> None:
    started = time.perf_counter()
    parse(raw, max_body=100_000)
    assert time.perf_counter() - started < scaled(0.3)


def test_punycode_is_an_unknown_charset() -> None:
    message = parse(b"Subject: =?PunyCode*en?q?abc-?=\r\n"
                    b"Content-Type: text/plain; charset=PunyCode\r\n\r\nplain-text-")
    assert message.subject == "abc-"  # in UTF-8, as the body
    assert message.body_text == "plain-text-" and message.charsets == ("punycode",)


@pytest.mark.parametrize("charset", ["windows-1250", "iso-2022-jp"])
def test_other_charsets_are_decoded_as_before(charset: str) -> None:
    text = "Žltý kôň" if charset == "windows-1250" else "日本語"
    word = b"=?" + charset.encode() + b"?b?" + base64.b64encode(text.encode(charset)) + b"?="
    message = parse(b"Subject: " + word + b"\r\nContent-Type: text/plain; charset="
                    + charset.encode() + b"\r\n\r\n" + text.encode(charset))
    assert message.subject == text and message.body_text == text


@pytest.mark.parametrize("charset", [b"a\x00b", "žž".encode(), b"x" * 100_000])
def test_a_charset_that_is_no_name_never_raises(charset: bytes) -> None:
    message = parse(b"Subject: =?" + charset + b"?q?hi?=\r\nContent-Type: text/plain; charset="
                    + charset + b"\r\n\r\nhello")
    assert "hello" in message.body_text
    parse(b"Content-Type: text/plain; charset*=" + charset + b"''hi\r\n\r\nhello")


# --- no header parameter hides the body ----------------------------------------------------

# Every codec name of Python, and names that are none
_CODEC_NAMES = sorted({*encodings.aliases.aliases, *encodings.aliases.aliases.values(),
                       *(module.name for module in pkgutil.iter_modules(encodings.__path__))})
_NO_NAMES = ["", "x-unk", "a%00b", "utf%00-8", "%FF", "%0A", "\xe9", "..", "x" * 5000]
_MARKER = "Cheap pills"
_HUGE = "9" * 5000  # more digits than int() takes


def hidden(parameters: str, part_parameters: str = "charset=us-ascii") -> bytes:
    """A multipart whose text part holds the marker in base64: only a parsed one shows it."""
    return (f"Content-Type: multipart/mixed; {parameters}\r\n\r\n"
            f"--B\r\nContent-Type: text/plain; {part_parameters}\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n"
            f"{base64.b64encode(_MARKER.encode()).decode()}\r\n--B--\r\n").encode("latin-1")


def reads_as_ascii(codec: str) -> bool:
    """False for a codec that reads the ASCII "B" as something else (EBCDIC, UTF-16)."""
    try:
        return b"B".decode(codec, "replace") == "B"
    except (LookupError, ValueError):
        return True  # no charset: the value is read as it is


@pytest.mark.parametrize("codec", ["undefined", "idna", "IDNA", "punycode", *_NO_NAMES])
def test_no_charset_of_the_boundary_hides_the_body(codec: str) -> None:
    assert parse(hidden(f"boundary*={codec}''B")).body_text == _MARKER
    assert parse(hidden(f"boundary*0*={codec}'en'; boundary*1=B")).body_text == _MARKER


def test_no_codec_of_python_hides_the_body() -> None:
    lost = [codec for codec in _CODEC_NAMES if reads_as_ascii(codec)
            and parse(hidden(f"boundary*={codec}''B")).body_text != _MARKER]
    assert lost == []


@pytest.mark.parametrize("codec", ["undefined", "idna", *_NO_NAMES])
def test_no_charset_of_a_charset_hides_the_text(codec: str) -> None:
    message = parse(hidden("boundary=B", f"charset*={codec}''utf-8"))
    assert message.body_text == _MARKER and message.charsets == ("utf-8",)


@pytest.mark.parametrize("parameters", [
    f"boundary=B; x*{_HUGE}=1", f"x*{_HUGE}*=1; boundary=B", f"x*{_HUGE} ; boundary=B",
    f"boundary*0=B; boundary*{_HUGE}=C", f"boundary*{_HUGE}*=utf-8''C; boundary*=utf-8''B",
    f'x="\\";*{_HUGE}=1"; boundary="B"; x*{_HUGE}=1', f'boundary=B; x*{_HUGE}="',
    f"boundary=B;\x1cx*{_HUGE}=1", f"boundary=B; x*{_HUGE}=1;",
], ids=["after", "before", "bare", "last-section", "first-section", "quotes", "open-quote",
        "separator", "semicolon"])
def test_a_huge_section_number_does_not_hide_the_body(parameters: str) -> None:
    assert parse(hidden(parameters)).body_text == _MARKER


def test_a_huge_section_number_does_not_change_a_quoted_boundary() -> None:
    boundary = f"a;x*{_HUGE}=1"
    raw = hidden(f'boundary="{boundary}"; x*{_HUGE}=1').replace(b"--B", b"--" + boundary.encode())
    assert parse(raw).body_text == _MARKER


def test_a_huge_section_number_does_not_change_an_open_quote() -> None:
    raw = hidden(f'x*{_HUGE}=1; boundary="B').replace(b"--B", b'--"B')
    assert parse(raw).body_text.startswith(_MARKER + "\n")


def test_no_byte_next_to_a_huge_section_number_hides_the_body() -> None:
    """Python strips more from a name than blanks: also the bytes 0x1C to 0x1F."""
    lost = [byte for byte in range(256) if chr(byte) not in "\r\n"
            and any(parse(hidden(f"boundary=B;{field}=1")).body_text != _MARKER
                    for field in (f"{chr(byte)}x*{_HUGE}", f"x*{_HUGE}{chr(byte)}",
                                  f"x{chr(byte)}*{_HUGE}*", f"x*{_HUGE}*{chr(byte)}"))]
    assert lost == []


def test_a_huge_section_number_does_not_hide_the_charset() -> None:
    message = parse(b"Content-Type: text/plain; charset=windows-1250; x*" + _HUGE.encode()
                    + b"=1\r\n\r\n" + "žltý".encode("windows-1250"))
    assert message.body_text == "žltý" and message.charsets == ("windows-1250",)


_junk = st.lists(st.one_of(
    st.sampled_from([*_CODEC_NAMES, *_NO_NAMES]),
    st.sampled_from([";", ";", "=", "=", "'", "''", "*", "*0*", "*1", "*01*", f"*{_HUGE}", '"',
                     "\\", "%", "%41", "%00", "(", ")", "<", ">", ",", " ", "\r\n ", "\0", "\xff",
                     "x", "boundary", "charset", "boundary*=", "charset*0*=", "B",
                     *(chr(byte) for byte in range(1, 32) if chr(byte) not in "\r\n")]),
), max_size=12).map("".join)


@given(_junk, _junk)
@example("boundary*=undefined''B", "charset*=idna''x")
@example(f"boundary*{_HUGE}=B", f"charset*{_HUGE}*=B")
def test_parameters_never_hide_the_body(junk: str, part_junk: str) -> None:
    """The first plain boundary= and charset= win, whatever a stranger writes after them."""
    raw = hidden(f"boundary=B; {junk}", f"charset=us-ascii; {part_junk}")
    assert parse(raw).body_text == _MARKER


@pytest.mark.parametrize("parameters", [
    'x="' + ";" * 200_000, "a=b;" * 50_000, "a*0=b;" * 33_000, "a*0*=b;" * 28_000,
    f"x*{_HUGE}=1;" * 40, f"x*{_HUGE}=1;" + "a=b;" * 49_000,
], ids=["quoted", "plain", "sections", "encoded", "huge", "huge-plain"])
def test_the_parameters_of_a_field_are_split_in_linear_time(parameters: str) -> None:
    """Python's own splitter counts the quotes again at every ";": 16 s for the first one."""
    raw = hidden(f"boundary=B; {parameters}")
    started = time.perf_counter()
    message = parse(raw)
    assert time.perf_counter() - started < scaled(0.5)
    assert message.body_text.split("\n")[0] == _MARKER


def test_python_reads_every_parameter_with_our_splitter(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """``_get_params_preserve`` is a private method of Python's ``Message``: this fails when
    another Python calls it by another name, and the slow splitter would be back."""
    params = [("text/plain", ""), ("boundary", '"our boundary"'), ("charset", '"our charset"'),
              ("filename", '"our filename"')]
    monkeypatch.setattr(ParameterMessage, "_get_params_preserve", lambda *args: params)
    part = ParameterMessage()
    part["Content-Type"] = part["Content-Disposition"] = "text/plain; boundary=theirs"
    assert hasattr(Message, "_get_params_preserve")
    assert part.get_param("boundary") == part.get_boundary() == "our boundary"
    assert part.get_content_charset() == "our charset"
    assert part.get_filename() == "our filename"
    assert part.get_params()[1] == ("boundary", "our boundary")


_ACCESSORS = ("get_params", "get_boundary", "get_content_charset", "get_filename")


@given(_junk)
@example("; ;a;;boundary=B;")
@example('boundary*0="a;b"; boundary*1*=%42; name="\\";c"; charset*=utf-8\'\'x')
def test_parameters_are_read_as_python_reads_them(field: str) -> None:
    ours, theirs = ParameterMessage(), Message()
    for part in (ours, theirs):
        part["Content-Type"] = part["Content-Disposition"] = field
    try:
        params = theirs.get_params()
        expected = [getattr(theirs, name)() for name in _ACCESSORS]
    except ValueError:  # what the other tests are about
        assume(False)
    for _, value in params:  # ours never decodes with punycode, or with a name outside ASCII
        if isinstance(value, tuple) and value[0]:
            assume(value[0].isascii() and "punycode" not in value[0].lower())
    assert [getattr(ours, name)() for name in _ACCESSORS] == expected


@pytest.mark.parametrize("level", [
    "Content-Type: message/rfc822\r\n\r\n",
    "Content-Type: multipart/mixed; boundary=b{0}\r\n\r\n--b{0}\r\n",
], ids=["message", "multipart"])
def test_absurd_nesting_leaves_the_text(level: str) -> None:
    text = "Lacné pilulky".encode()
    raw = (b"Subject: hi\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\n"
           + text + b" \xff\r\n--B\r\n"
           + "".join(map(level.format, range(2000))).encode() + b"\r\nx")
    message = parse(raw)
    assert message.subject == "hi"
    assert message.body_text.startswith(
        "Lacné pilulky \ufffd\n--B\r\n\r\nLacné pilulky \ufffd\r\n--B\r\n")
    assert 9_990 < len(message.body_text) <= 10_000
    assert parse(raw, max_body=0).body_text == ""


# --- Python keeps every unknown charset name for good (encodings._cache) ------------------

def spellings(name: str) -> set[str]:
    written = {name, name.replace("_", "-"), name.replace("_", " "), name.replace("_", "."),
               name.replace("_", "--"), f" {name} "}
    return written | {spelling.upper() for spelling in written} | {name.title()}


def test_unknown_charset_names_are_not_kept() -> None:
    names = [f"x-none-{number}" for number in range(12)]
    words = " ".join(f"=?{name}?q?a?=" for name in names)
    parts = "".join(f"--B\r\nContent-Type: text/plain; charset={name}\r\n\r\na\r\n"
                    f"--B\r\nContent-Type: text/plain; charset*={name}''b\r\n\r\na\r\n"
                    f"--B\r\nContent-Type: multipart/mixed; boundary*={name}''C\r\n\r\n--C--\r\n"
                    for name in names)
    message = parse((f"Subject: {words}\r\nFrom: {words}\r\nX-A: {words}\r\n"
                     f"Content-Type: multipart/mixed; boundary*={names[0]}''B\r\n\r\n"
                     f"{parts}--B--\r\n").encode())
    parse(f"Subject: =?utf-8?q?a?= {words}\r\n\r\n".encode())
    parse(report(f"text/rfc822-headers; charset={names[1]}", b"Subject: a\r\n"))
    assert message.subject == "a" * len(names) and message.charsets[::2] == tuple(names)
    kept = [name for name in encodings._cache if "none" in name]  # type: ignore[attr-defined]
    assert kept == []


def test_every_spelling_of_every_charset_is_decoded_as_python_does() -> None:
    sample = "Hello, Žltý kôň, Привет, 日本語"
    wrong = []
    for name in _CODEC_NAMES:
        try:
            data = sample.encode(name, "ignore")
        except (LookupError, ValueError):  # no text codec, or none for mail (idna)
            continue
        for charset in spellings(name):
            try:
                expected = data.decode(charset, "replace")
            except LookupError:  # Python knows the name without the dots only
                expected = data.decode("utf-8", "replace")
            if name == "punycode":
                expected = data.decode("utf-8", "replace")
            raw = f'Content-Type: text/plain; charset="{charset}"\r\n\r\n'.encode() + data
            if parse(raw).body_text != expected:
                wrong.append(charset)
    assert wrong == []


def python_reads(charset: str, data: bytes) -> str:
    """Python's reading of a word; what its charset cannot read is replaced, and without a known
    charset the word is in UTF-8, as in the body of a message."""
    charset = charset.strip().replace(" ", "-")
    codec = email.charset.Charset(charset).input_codec
    if not charset or codec in (None, "punycode", "idna", "unknown-8bit"):  # None: ASCII
        codec = "utf-8"
    try:
        return str(email.header.make_header([(data, charset if codec != "utf-8" else codec)]))
    except UnicodeDecodeError:
        return data.decode(codec, "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


@pytest.mark.filterwarnings("ignore:invalid escape sequence:DeprecationWarning")
def test_encoded_words_are_decoded_as_python_does() -> None:
    """The email package has names of its own, too: latin-10, unknown-8bit, and none at all."""
    names = {*_CODEC_NAMES, *email.charset.ALIASES, *email.charset.CHARSETS, "unknown-8bit",
             "", "x-unk"}
    wrong = []
    for charset in sorted({charset for name in names for charset in spellings(name)}):
        for data in (b"Hello", b"\xe1\xc8", "日本".encode("iso-2022-jp")):
            value = f"a =?{charset}?b?{base64.b64encode(data).decode()}?= b"
            expected = f"a {python_reads(charset, data)} b"
            if parse(f"Subject: {value}\r\n\r\n".encode()).subject != expected:
                wrong.append((charset, data))
    assert wrong == []


@pytest.mark.parametrize("value", [
    "=?x-unk?q?one?= =?utf-8?q?two?=", "=?utf-8?q?one?= =?x-unk?q?two?=",
    "=?utf-8?q?one?= =?base64?q?two?=", "=?utf-8?q?one?= =?ž?q?two?=",
    "=?utf-8?b?A?= =?utf-8?b?b25ldHdv?=", "=?utf-8?b?b25lA?= =?utf-8?b?dHdv?="])
def test_a_broken_word_does_not_hide_the_others(value: str) -> None:
    raw = value.replace("ž", "z\N{COMBINING CARON}").encode()
    assert parse(b"Subject: " + raw + b"\r\n\r\n").subject == "onetwo"


def test_raw_letters_beside_an_encoded_word() -> None:
    raw = "Subject: Žltý =?utf-8?q?k=C3=B4=C5=88?= a kôň\r\n\r\n".encode()
    assert parse(raw).subject == "Žltý kôň a kôň"
    assert parse(raw.replace("kôň".encode(), b"\xff")).subject == "Žltý kôň a \ufffd"


def test_an_address_in_a_word_beside_a_broken_one() -> None:
    raw = b"From: =?utf-8?b?A?= =?utf-8?q?ceo=40bank.example?=\r\n\r\n"
    assert parse(raw).from_addresses == ("ceo@bank.example",)


@pytest.mark.parametrize("word", ["=?utf-7?q?Hi+2AA-?=", "=?utf-7?q?Hi+3/8-?=",
                                  "=?unicode-escape?q?Hi=5Cud800?="])
def test_a_surrogate_in_the_subject_does_not_end_the_parse(word: str) -> None:
    """Some codecs decode to surrogates that stand for no byte."""
    message = parse(f"Subject: {word} =?utf-8?b?xb7DqQ==?=\r\n\r\n{_MARKER}".encode())
    assert message.subject == "Hi\ufffdžé" and message.body_text == _MARKER


@pytest.mark.filterwarnings("ignore:invalid escape sequence:DeprecationWarning")
@given(st.sampled_from(_CODEC_NAMES), st.binary(max_size=12) | st.sampled_from(
    [b"+2AA-", b"+3/8-", b"\\udfff", b"\\N{x}"]))
@example("utf_7", b"+2AA-")
@example("utf_7", b"+3/8-")
def test_no_encoded_word_ends_the_parse(charset: str, data: bytes) -> None:
    word = f"=?{charset}?b?{base64.b64encode(data).decode()}?="
    message = parse(f"Subject: {word}\r\nFrom: {word}\r\n\r\n{_MARKER}".encode())
    assert message.body_text == _MARKER
    message.subject.encode()  # text without surrogates


# --- the text of a message (message reading design, 4) ------------------------------------

_B64 = base64.b64encode(_MARKER.encode())
_IN_BASE64 = b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n"
_IN_QP = b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n"
_LEAF = b"Content-Type: text/plain\r\n"


def with_part(part: bytes, ctype: bytes = b"multipart/mixed; boundary=B",
              delimiter: bytes = b"--B", end: bytes = b"--B--") -> bytes:
    """A message with one part (its header, an empty line, its body)."""
    return (b"Subject: hi\r\nContent-Type: " + ctype + b"\r\n\r\n" + delimiter + b"\r\n" + part
            + b"\r\n" + end + b"\r\n")


@pytest.mark.parametrize("fields", [
    b"Content-Type: application/xhtml+xml\r\n",
    b"Content-Type: text /plain\r\n",
    b"Content-Type: (c) text/plain\r\n",
    b"Content-Type : text/plain\r\n",
    b"Content-Type: text/plain\r\nContent-Disposition: attachment; filename=a.txt\r\n",
    b"Content-Type: message/delivery-status\r\n",
])
def test_text_under_any_name(fields: bytes) -> None:
    message = parse(with_part(fields + b"\r\nX: " + _MARKER.encode()))
    assert message.body_text.split("\n")[0] == f"X: {_MARKER}"


@pytest.mark.parametrize("encoding", [b"base64 (c)", b"base64;", b" Base64\t", b"(c) base64"])
def test_an_encoding_with_more_than_its_name(encoding: bytes) -> None:
    raw = with_part(_LEAF + b"Content-Transfer-Encoding: " + encoding + b"\r\n\r\n" + _B64)
    assert parse(raw).body_text == _MARKER


@pytest.mark.parametrize("body", [
    _B64.rstrip(b"=") + b"AA", _B64.rstrip(b"="), b"SGVsbG8=" + _B64, b"SGVsbG8=\r\n" + _B64,
    b"\r\n".join(_B64[i:i + 1] for i in range(len(_B64))), b" " + _B64])
def test_base64_that_is_not_clean(body: bytes) -> None:
    message = parse(with_part(_IN_BASE64 + b"\r\n" + body))
    assert _MARKER in message.body_text and message.exceeded == ""


def test_base64_with_two_readings_gives_both() -> None:
    for body in (b"SGVsbG8=" + _B64, b"SGVs=bG8g" + _B64, _B64[:7] + b"=" + _B64[7:]):
        assert _MARKER in parse(with_part(_IN_BASE64 + b"\r\n" + body)).body_text


# Ways to write a message so that programs disagree where its parts are, or what they are
_DOUBTFUL: dict[str, Any] = {
    "open quote": lambda part: with_part(part, b'multipart/mixed; boundary="B'),
    "last quote": lambda part: with_part(part, b'multipart/mixed; boundary=B"'),
    "comment": lambda part: with_part(part, b"multipart/mixed; boundary=B (c)"),
    "no boundary": lambda part: with_part(part, b"multipart/mixed"),
    "other boundary": lambda part: with_part(part, b"multipart/mixed; boundary=C"),
    "no semicolon": lambda part: with_part(part, b"multipart/mixed boundary=B"),
    "two boundaries": lambda part: with_part(part, b"multipart/mixed; boundary=C; boundary=B"),
    "text behind the delimiter": lambda part: with_part(part, delimiter=b"--B x"),
    "behind the last delimiter": lambda part: with_part(part, delimiter=b"--B--\r\n--B"),
    "a line without a colon": lambda part: with_part(b"no field\r\n" + part),
    "a blank at the start": lambda part: with_part(b" " + part),
    "two types": lambda part: with_part(b"Content-Type: image/png\r\n" + part),
    "a line in the main header": lambda part: b"Subject: hi\r\nno field\r\n" + part,
    "an unknown main type": lambda part: with_part(part, b"multi part/mixed; boundary=B"),
    "a multipart in base64": lambda part: with_part(
        b"Content-Type: multipart/mixed; boundary=C\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + base64.encodebytes(b"--C\r\n" + _LEAF + b"\r\n" + _MARKER.encode() + b"\r\n--C--")),
}


@pytest.mark.parametrize("part", [
    _LEAF + b"\r\n" + _MARKER.encode(),
    _IN_BASE64 + b"\r\n" + _B64,
    _IN_QP + b"\r\nCh=65ap p=\r\nills",
], ids=["plain", "base64", "quoted-printable"])
@pytest.mark.parametrize("shape", _DOUBTFUL)
def test_a_message_with_several_readings_gives_all_of_them(shape: str, part: bytes) -> None:
    message = parse(_DOUBTFUL[shape](part))
    assert _MARKER in message.body_text and message.exceeded == ""


@pytest.mark.parametrize("written", [
    "windows-1251 (Cyrillic)", '"windows-1251"x', "'windows-1251'", "windows-1251 format=flowed"])
def test_a_charset_with_more_than_its_name(written: str) -> None:
    message = parse(f"Content-Type: text/plain; charset={written}\r\n\r\n".encode()
                    + "Привет".encode("windows-1251"))
    assert message.body_text == "Привет"
    assert len(message.charsets) == 1 and "windows-1251" in message.charsets[0]


@pytest.mark.parametrize("levels", [1, 2, 4])
@pytest.mark.parametrize("shape", _DOUBTFUL)
def test_several_readings_within_encoded_messages(shape: str, levels: int) -> None:
    raw = _DOUBTFUL[shape](_IN_BASE64 + b"\r\n" + _B64)
    for _ in range(levels):
        raw = (b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               + base64.encodebytes(raw))
    assert _MARKER in parse(raw).body_text


def test_encoded_messages_in_a_message_with_several_readings() -> None:
    inner = with_part(_IN_QP + b"\r\nCh=65ap p=\r\nills")
    for _ in range(3):
        inner = with_part(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64"
                          b"\r\n\r\n" + base64.encodebytes(inner))
    assert _MARKER in parse(inner.replace(b"boundary=B", b"boundary=C", 1)).body_text


@pytest.mark.parametrize("line", [b"no field", b"no field\r\nX-A: b", b"a"])
def test_a_line_without_a_colon_in_front_of_base64(line: bytes) -> None:
    raw = with_part(_IN_BASE64 + line + b"\r\n\r\n" + _B64)
    assert _MARKER in parse(raw).body_text
    assert _MARKER in parse(with_part(_IN_BASE64 + _B64)).body_text  # the empty line is missing


@pytest.mark.parametrize("line", [b"no field", b"--x"])
def test_a_line_without_a_colon_in_front_of_a_message(line: bytes) -> None:
    raw = with_part(b"Content-Type: message/rfc822\r\n" + line + b"\r\n\r\nSubject: in\r\n"
                    + _IN_BASE64 + b"\r\n" + _B64)
    assert _MARKER in parse(raw).body_text


@pytest.mark.parametrize("charset", ["us-ascii", "ascii", "us-ascii (c)", "x-unknown", ""])
def test_other_bytes_in_ascii_are_read_as_utf_8(charset: str) -> None:
    raw = f"Content-Type: text/plain; charset={charset}\r\n\r\nПривет".encode()
    assert parse(raw).body_text == "Привет"


def test_the_charsets_of_a_message_with_several_readings() -> None:
    text = "Lacné pilulky".encode("windows-1250")
    raw = with_part(b'Content-Type: text/plain; charset="Windows-1250"\r\n\r\n' + text,
                    b"multipart/mixed")
    message = parse(raw)
    assert message.charsets == ("windows-1250",) and "Lacné pilulky" in message.body_text


@pytest.mark.parametrize("charset", ["windows-1251", "utf-8", "iso-2022-jp"])
def test_a_message_with_several_readings_and_charsets(charset: str) -> None:
    """It is read in UTF-8 and in the first charset that is named besides."""
    text = "日本語" if charset == "iso-2022-jp" else "Привет"
    raw = with_part(b"Content-Type: text/plain; charset=us-ascii\r\n\r\nfirst\r\n--B\r\n"
                    b"Content-Type: text/plain; charset=" + charset.encode() + b"\r\n\r\n"
                    + text.encode(charset) + b"\r\n--B\r\n"
                    b"Content-Type: text/plain; charset=koi8-r\r\n\r\nlast", b"multipart/mixed")
    assert text in parse(raw).body_text


def test_the_text_begins_where_the_main_header_ends() -> None:
    raw = (b"Subject: hi\r\n" + "Lacné pilulky".encode("windows-1250") + b"\r\n"
           b"Content-Type: text/plain; charset=windows-1250\r\n\r\nHello\r\n")
    assert "Lacné pilulky" in parse(raw).body_text and "Hello" in parse(raw).body_text


def test_plain_paragraphs_are_no_base64() -> None:
    """In a message with several readings, too: what they decode to is noise."""
    text = b"This is a paragraph.\r\n\r\nX-Field: a/b; c=d\r\n\r\nword\r\n\r\n" * 50
    raw = with_part(_LEAF + b"\r\n" + text + _IN_BASE64 + b"\r\n" + _B64, b"multipart/mixed")
    assert parse(raw).body_text.startswith(f"{_MARKER}\n--B\r\n")


def test_a_second_reading_of_base64_uses_the_charset_of_the_part() -> None:
    text = "Привет, Боб"
    raw = (b"Content-Type: text/plain; charset=windows-1251\r\nContent-Transfer-Encoding: base64"
           b"\r\n\r\n")
    body = base64.b64encode(text.encode("windows-1251"))
    for written in (body[:7] + b"=" + body[7:], text.encode("windows-1251")):
        assert text in parse(raw + written).body_text


def test_text_is_not_repeated() -> None:
    raw = (b"Subject: hi\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: 8-bit\r\n\r\n"
           b"Hello Bob\r\n")
    assert parse(raw).body_text == "Hello Bob\r\n"


def test_reports_and_attachments_take_no_room_from_the_text() -> None:
    raw = (b"Content-Type: multipart/report; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: message/delivery-status\r\n\r\nStatus: 5.1.1\r\n"
           + b"X-Long: aaaaaaaaaa\r\n" * 200
           + b"--B\r\nContent-Type: text/csv\r\nContent-Disposition: attachment\r\n\r\n"
           + b"1;2;3\r\n" * 200
           + b"--B\r\nContent-Type: text/plain\r\n\r\nnot delivered\r\n"
           b"--B\r\nContent-Type: message/rfc822\r\n\r\n" + _HEADERS + b"\r\nhello\r\n--B--\r\n")
    message = parse(raw, max_body=1000)
    assert message.body_text.startswith("not delivered\nhello\nStatus: 5.1.1\r\nX-Long")
    assert len(message.body_text) == 1000 and len(message.returned) == 1
    assert parse(raw, max_body=15).body_text == "not delivered\nh"
    everything = parse(raw).body_text
    assert "X-Long" in everything and "1;2;3" in everything


def test_a_footer_behind_base64_is_read() -> None:
    """Mailing lists append one."""
    footer = b"_______\r\nTo unsubscribe: http://lists.example.org/\r\n"
    message = parse(b"Subject: hi\r\n" + _IN_BASE64 + b"\r\n" + _B64 + b"\r\n" + footer)
    assert message.body_text.startswith(_MARKER)
    assert "To unsubscribe: http://lists.example.org/" in message.body_text


@pytest.mark.parametrize("encode,fields", [(base64.encodebytes, _IN_BASE64),
                                           (quopri.encodestring, _IN_QP)])
def test_a_message_cut_anywhere_is_read(encode: Any, fields: bytes) -> None:
    raw = with_part(fields + b"\r\n" + encode((_MARKER + " and more ").encode() * 9))
    start = raw.index(b"\r\n\r\n", raw.index(b"--B")) + 4 + 20
    for limit in range(start, len(raw) + 1):
        message = parse(raw, raw_limit=limit)
        assert message.body_text.startswith(_MARKER) and message.exceeded == "", limit


def test_a_message_in_base64_is_read() -> None:
    inner = with_part(_IN_BASE64 + b"\r\n" + _B64)
    message = parse(with_part(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64"
                              b"\r\n\r\n" + base64.encodebytes(inner)))
    assert message.body_text == _MARKER
    assert message.returned[0].startswith("Subject: hi\nContent-Type: multipart/mixed")


def test_what_passes_a_limit_is_named_and_read_as_it_is_written() -> None:
    raw = (b"Subject: hi\r\n" + b"".join(
        b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
        for i in range(101)) + _IN_BASE64 + b"\r\n" + _B64)
    message = parse(raw)
    assert message.exceeded == "more than 100 levels" and message.subject == "hi"
    text = message.body_text
    assert _MARKER in text and text.index(_MARKER) < text.index("--b100")


def test_a_defect_of_the_reader_leaves_the_body(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(data: bytes) -> None:
        raise RuntimeError

    monkeypatch.setattr(message_mod, "read_structure", fail)
    message = parse(b"Subject: hi\r\n" + _IN_BASE64 + b"\r\n" + _B64)
    assert message.subject == "hi" and message.body_text.startswith(_MARKER)
    assert parse(b"Subject: hi").body_text == ""


@given(st.lists(st.sampled_from([*PIECES, b"Subject: =?utf-8?b?", b"=?=", b"\r\nFrom: a@b"])
                | st.binary(max_size=4), max_size=60).map(b"".join))
def test_nothing_makes_the_parse_fail(data: bytes) -> None:
    message = parse(data)
    assert message.exceeded == "" and len(message.body_text) <= 10_000


# --- the subject ---------------------------------------------------------------------------

@pytest.mark.parametrize("word", ["=?utf-8*en?q?Cheap_pills?=", "=?UTF-8*en-GB?B?{}?=",
                                  "=?utf-8*?q?Cheap_pills?="])
def test_a_language_tag_in_an_encoded_word(word: str) -> None:
    word = word.format(_B64.decode())
    assert parse(f"Subject: {word}\r\n\r\n".encode()).subject == _MARKER


def test_idna_is_an_unknown_charset() -> None:
    """A charset for domain names; its decoder is slow."""
    assert parse(b"Subject: =?idna?q?xn--tda?=\r\n\r\n").subject == "xn--tda"
    assert parse(b"Content-Type: text/plain; charset=idna\r\n\r\nxn--tda").body_text == "xn--tda"


def test_a_very_long_subject_is_decoded_at_its_start() -> None:
    word = b"=?utf-8?q?Cheap_pills?= "
    subject = parse(b"Subject: " + word + b"and " + word * 13_000 + b"\r\n\r\nx").subject
    assert subject.startswith(f"{_MARKER} and {_MARKER}{_MARKER}")
    assert subject.endswith("=?utf-8?q?Cheap_pills?=")
    assert subject.count(_MARKER) > 10_000


# --- the returned header of a bounce ------------------------------------------------------

@pytest.mark.parametrize("encoding", ["", "base64"])
@pytest.mark.parametrize("ctype", _RETURNED_TYPES)
def test_foreign_bytes_behind_the_type_of_a_returned_message(ctype: str, encoding: str) -> None:
    content = base64.encodebytes(_HEADERS) if encoding else _HEADERS
    raw = report(ctype, content, encoding).replace(ctype.encode(), ctype.encode() + b"\xc3\xa9\xff")
    assert "Message-ID: <1@x>" in parse(raw).returned[0].split("\n")


def test_a_returned_header_block_is_read_wherever_the_read_limit_cuts_it() -> None:
    content = base64.encodebytes(_HEADERS + b"X-Long: " + b"a" * 300 + b"\r\n")
    raw = report("text/rfc822-headers", content, "base64")
    end = raw.index(b"\r\n--B--")
    for limit in range(end - 40, len(raw) + 1):
        block, = parse(raw, raw_limit=limit).returned
        assert "Message-ID: <1@x>" in block.split("\n"), limit


# --- time ----------------------------------------------------------------------------------

# Messages without a boundary that name every encoding: they are read without their structure
_LOOSE = (b"Subject: base64 quoted-printable\nContent-Type: multipart/mixed; "
          b"charset=windows-1250\n\n")
_SLOW = {**HOSTILE, **{f"without structure: {unit!r}": fill(_LOOSE, unit) for unit in (
    b"AA==AA==\n\n", b"AAAAAAAA\n\n", b"abcdefgh\n\n", b"=41", b"\n", b"\n--", b"charset=x\n")},
    **{charset: fill(f"Content-Type: text/plain; charset={charset}\n\n".encode(), unit)
       for charset, unit in (("utf-7", b"+"), ("hz", b"~{"), ("iso-2022-kr", b"\x1b$)C\x0e"),
                             ("unicode-escape", b"\\N{x}"))},
    "receipts": fill(b"Content-Type: message/disposition-notification\n\n",
                     b"Original-Message-ID: <1@x>\n"),
    "returned messages": fill(b"Content-Type: multipart/mixed; boundary=B\n\n",
                              b"--B\nContent-Type: message/rfc822\n\n" + b"a: b\n" * 200 + b"\n"),
}


@pytest.mark.filterwarnings("ignore:invalid escape sequence:DeprecationWarning")
@pytest.mark.parametrize("shape", _SLOW)
def test_a_hostile_message_is_read_in_bounded_time(shape: str) -> None:
    raw = _SLOW[shape]
    started = time.perf_counter()
    parse(raw, max_body=65536)
    assert time.perf_counter() - started < scaled(0.5)


@pytest.mark.parametrize("subject", [
    b"=?utf-8?q?a?= " * 18_000, b"=?utf-8?q?a?= b " * 16_000, b"=?" * 125_000,
    b"=?a*" * 62_000, b"=?utf-8?q?" * 25_000, b"=?idna?b?" + base64.b64encode(b"xn--a." * 9000)
    + b"?=", b"=?utf-8?b?QQ?= =?utf-7?q?+?= " * 8_000, b"=?a?q? " * 36_000,
    b"=?utf-8?q?? =" * 19_000,
], ids=["words", "words and text", "starts", "tags", "open", "idna", "charsets", "without an end",
        "almost an end"])
def test_a_hostile_subject_is_read_in_bounded_time(subject: bytes) -> None:
    raw = b"Subject: " + subject + b"\r\nFrom: " + subject + b"\r\n\r\nx"
    started = time.perf_counter()
    parse(raw)
    assert time.perf_counter() - started < scaled(0.3)


# --- any structure -------------------------------------------------------------------------

@pytest.mark.parametrize("seed", range(20))
def test_no_structure_hides_the_text(seed: int) -> None:
    rng = random.Random(seed)
    for _ in range(200):
        raw = broken_message(rng)
        message = parse(raw, max_body=65536)
        assert TEXT.decode() in message.body_text and message.exceeded == "", raw


# --- ordinary mail -------------------------------------------------------------------------

@pytest.mark.parametrize("seed", range(10))
def test_ordinary_mail_reads_as_python_reads_it(seed: int) -> None:
    rng = random.Random(seed)
    for _ in range(100):
        raw = ordinary_message(rng, text_attachments=False)
        text, charsets, fields, enclosed = python_reading(raw)
        ours = parse(raw, max_body=1 << 20)
        assert without_empty_lines(ours.body_text) == text, raw
        assert ours.charsets == charsets and len(ours.returned) == min(5, enclosed), raw
        assert tuple((name, " ".join(value.split())) for name, value in ours.fields) == fields
        assert ours.exceeded == ""


@pytest.mark.parametrize("seed", range(5))
def test_text_attachments_and_reports_only_add_to_the_end(seed: int) -> None:
    rng = random.Random(seed)
    for _ in range(100):
        raw = ordinary_message(rng)
        text, charsets, _, _ = python_reading(raw)
        ours = parse(raw, max_body=1 << 20)
        assert without_empty_lines(ours.body_text).startswith(text), raw
        assert ours.charsets == charsets and ours.exceeded == ""
