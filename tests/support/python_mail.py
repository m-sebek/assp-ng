# SPDX-License-Identifier: GPL-3.0-or-later
"""Ordinary mail, and what Python's own MIME parser reads in it: the measure for the reader of
the content checks (message reading design, 6)."""
from __future__ import annotations

import base64
import email.parser
import email.policy
import quopri
import random
from collections.abc import Callable
from email.header import Header
from email.message import EmailMessage, Message
from email.utils import encode_rfc2231

_WORDS = {
    "us-ascii": "hello the meeting is at five see you -- order 1234 http://a.example/?x=1",
    "utf-8": "Dobrý deň, žltý kôň € „úvodzovky“ Привет 日本語 emoji 🙂 order =20 --",
    "iso-8859-2": "Dobrý deň žltý kôň schôdza objednávka číslo 7",
    "windows-1250": "Dobrý deň „faktúra“ žltý kôň €",
    "iso-2022-jp": "こんにちは 会議 日本語 ok",
    "koi8-r": "Привет встреча завтра",
    "iso-8859-1": "Größe café naïve",
}
_LINES = ["", "", "-- ", "--", "---", "-----Original Message-----", "--Bob", "> quoted: text",
          "From the start", "Content-Type: text/plain", "A: b", ".", "=", "\tindented", "x" * 200]
_BOUNDARIES: list[Callable[[random.Random], str]] = [
    lambda rng: f"----=_NextPart_{rng.randrange(16 ** 4):04X}_01DB.{rng.randrange(16 ** 8):08X}",
    lambda rng: f"000000000000{rng.randrange(16 ** 12):012x}",
    lambda rng: f"Apple-Mail=_{rng.randrange(16 ** 8):08X}-{rng.randrange(16 ** 4):04X}",
    lambda rng: f"b1_{rng.randrange(10)}", lambda rng: f"=_{rng.randrange(100)}",
    lambda rng: f"a b'c:{rng.randrange(100)}?", lambda rng: f"_{rng.randrange(1000)}_",
]
_TYPES = ["application/pdf", "image/png", "application/octet-stream", "video/mp4",
          "application/vnd.ms-excel", "application/pkcs7-signature"]


def python_reading(raw: bytes) -> tuple[str, tuple[str, ...], tuple[tuple[str, str], ...], int]:
    """Python's reading of a message: the text of the parts that are shown (without empty
    lines), every charset, the fields, and the number of messages in it."""
    message = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw)
    texts, charsets, enclosed = [], [], 0
    for part in message.walk():
        charset = part.get_content_charset()
        if charset:
            charsets.append(charset)
        if part.get_content_type() == "message/rfc822":
            enclosed += 1
        if part.is_multipart() or part.get_content_maintype() != "text" or str(
                part.get("Content-Disposition", "")).lower().startswith("attachment"):
            continue
        payload = part.get_payload(decode=True)
        assert isinstance(payload, bytes)
        texts.append(payload.decode(charset or "utf-8", "replace"))
    fields = tuple((name, " ".join(str(value).split())) for name, value in message.raw_items())
    return without_empty_lines("\n".join(texts)), tuple(charsets), fields, enclosed


def without_empty_lines(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if line.strip())


def ordinary_message(rng: random.Random, *, text_attachments: bool = True) -> bytes:
    """A message as mail programs and servers write them. ``text_attachments``: also text that
    is attached, and reports, which the checks read after the message."""
    if rng.random() < 0.1:
        raw = _written_by_python(rng)
    else:
        raw = _header(rng) + _entity(rng, 0, text_attachments)
    if rng.random() < 0.1:
        raw = raw.rstrip(b"\r\n")
    return raw


def _text(rng: random.Random, charset: str) -> str:
    words = _WORDS[charset].split()
    return "\r\n".join(
        rng.choice(_LINES) if rng.random() < 0.3 else " ".join(rng.choices(words, k=9))
        for _ in range(rng.randrange(8)))


def _header(rng: random.Random) -> bytes:
    charset = rng.choice(list(_WORDS))
    subject: str = " ".join(rng.choices(_WORDS[charset].split(), k=rng.randrange(1, 15)))
    fields = [
        "Received: from a.example (a.example [192.0.2.1])\r\n\tby mx.example with ESMTP id 1;\r\n"
        " Mon, 1 Dec 2025 10:00:00 +0100 (CET)",
        "DKIM-Signature: v=1; a=rsa-sha256; d=a.example; s=x;\r\n\tbh=" + "A" * 43 + "=; b=abc",
        "From: " + rng.choice(["Bob <bob@a.example>", "bob@a.example", '"B, ob" <bob@a.example>']),
        "To: carol@b.example,\r\n dave@b.example", "Message-ID: <1@a.example>",
        "MIME-Version: 1.0" + rng.choice(["", " (Mac OS X Mail 16.0)"]), "X-Empty:",
        "Subject: " + (subject if charset == "us-ascii" else
                       Header(subject, charset).encode(linesep="\r\n")),
        "Date: Mon, 1 Dec 2025 10:00:00 +0100", "X-Colon-less-value: a: b; c=d"]
    rng.shuffle(fields)
    return "\r\n".join(fields[:rng.randrange(4, len(fields) + 1)]).encode() + b"\r\n"


def _entity(rng: random.Random, depth: int, extras: bool) -> bytes:
    """Content fields, an empty line and the body."""
    kind = rng.random()
    if depth < 5 and kind < 0.45 / (1 + depth / 3):
        return _multipart(rng, depth, extras)
    if depth and kind > 0.9:
        return b"Content-Type: message/rfc822\r\n\r\n" + _header(rng) + _entity(
            rng, depth + 1, extras)
    if depth and kind > 0.75:
        return _file(rng)
    return _leaf(rng, attached=extras and depth > 0 and rng.random() < 0.15)


def _leaf(rng: random.Random, attached: bool = False) -> bytes:
    charset = rng.choice(list(_WORDS))
    data = _text(rng, charset).encode(charset, "replace")
    plain = charset in ("us-ascii", "iso-2022-jp")
    name = rng.choice([charset, charset.upper(), f'"{charset}"'])
    flowed = rng.choice(["", "; format=flowed", ";\r\n\tformat=flowed; delsp=yes"])
    subtype = rng.choice(["plain", "html", "calendar"])
    fields = f"Content-Type: text/{subtype}; charset={name}{flowed}\r\n"
    if plain and rng.random() < 0.2:
        fields = ""  # neither a type nor an encoding
    else:
        encoding = rng.choice(["7bit" if plain else "8bit", "quoted-printable", "base64", ""])
        if encoding:
            fields += "Content-Transfer-Encoding: " + rng.choice(
                [encoding, encoding.upper(), encoding.title()]) + "\r\n"
        if encoding == "base64":
            data = base64.encodebytes(data).replace(b"\n", b"\r\n")
        elif encoding == "quoted-printable":
            data = quopri.encodestring(data.replace(b"\r\n", b"\n")).replace(b"\n", b"\r\n")
    if attached:
        fields += 'Content-Disposition: attachment; filename="a.txt"\r\n'
    elif rng.random() < 0.2:
        fields += "Content-Disposition: inline\r\n"
    return fields.encode() + b"\r\n" + data


def _file(rng: random.Random) -> bytes:
    name = rng.choice(['filename="a b;c.pdf"', "filename=a.pdf",
                       f"filename*={encode_rfc2231('žltý kôň.pdf', 'utf-8')}",
                       "filename*0=\"a very long\";\r\n filename*1=\" name.pdf\""])
    fields = (f"Content-Type: {rng.choice(_TYPES)}; {name.replace('file', '')}\r\n"
              "Content-Transfer-Encoding: base64\r\n"
              f"Content-Disposition: {rng.choice(['attachment', 'inline'])}; {name}\r\n"
              "Content-ID: <1@a>\r\n\r\n")
    return fields.encode() + base64.encodebytes(rng.randbytes(rng.randrange(300))).replace(
        b"\n", b"\r\n")


def _multipart(rng: random.Random, depth: int, extras: bool) -> bytes:
    boundary = rng.choice(_BOUNDARIES)(rng) + str(depth)
    kinds = ["mixed", "alternative", "related", "digest", "signed"] + ["report"] * extras
    kind = rng.choice(kinds)
    parts = [_entity(rng, depth + 1, extras) for _ in range(rng.randrange(1, 4))]
    if kind == "digest":
        parts = [b"\r\n" + _header(rng) + _leaf(rng) for _ in parts]
    elif kind == "report":
        parts[1:] = [b"Content-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx\r\n\r\n"
                     b"Final-Recipient: rfc822; x@b.example\r\nStatus: 5.1.1\r\n",
                     b"Content-Type: message/rfc822\r\n\r\n" + _header(rng) + _leaf(rng)]
    quoted = f'"{boundary}"' if rng.random() < 0.7 or set(boundary) & set(" ?=:") else boundary
    fold = rng.choice([" ", "\r\n\t", "\r\n "])
    fields = f"Content-Type: multipart/{kind};{fold}boundary={quoted}" + rng.choice(
        ["", "; charset=utf-8", ";\r\n\ttype=\"text/html\""]) + "\r\n"
    if rng.random() < 0.2:
        fields += "Content-Transfer-Encoding: 8bit\r\n"
    mark = b"--" + boundary.encode()
    preamble = rng.choice([b"", b"\r\n", b"This is a multi-part message in MIME format.\r\n\r\n"])
    end = b"" if rng.random() < 0.05 else mark + b"--" + rng.choice([b"\r\n", b"\r\n\r\n", b""])
    if end and rng.random() < 0.1:
        end = mark + b"--\r\n_______\r\nlist mailing list\r\nlist@a.example\r\n"
    return (fields.encode() + b"\r\n" + preamble
            + b"".join(mark + b"\r\n" + part + b"\r\n" for part in parts) + end)


def _written_by_python(rng: random.Random) -> bytes:
    message = EmailMessage(policy=email.policy.SMTP)
    message["Subject"] = _WORDS[rng.choice(list(_WORDS))]
    message["From"] = "Bob <bob@a.example>"
    message.set_content(_text(rng, "utf-8"))
    if rng.random() < 0.7:
        message.add_alternative(f"<p>{_text(rng, 'utf-8')}</p>", subtype="html")
    if rng.random() < 0.5:
        message.add_attachment(rng.randbytes(500), maintype="image", subtype="png",
                               filename="žltý.png")
    if rng.random() < 0.3:
        inner = EmailMessage(policy=email.policy.SMTP)
        inner["Subject"] = "inner"
        inner.set_content(_text(rng, "iso-8859-2"))
        message.add_attachment(inner)
    assert isinstance(message, Message)
    return message.as_bytes()
