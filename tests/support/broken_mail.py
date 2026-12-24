# SPDX-License-Identifier: GPL-3.0-or-later
"""Mail with one text part whose structure is written in the many ways that some mail programs
still read: the text must reach the content checks whichever way was chosen."""
from __future__ import annotations

import base64
import random

TEXT = b"Cheap pills at noon"
_Entity = tuple[list[bytes], bytes]  # content fields and body


def broken_message(rng: random.Random) -> bytes:
    fields, body = _leaf(rng)
    if rng.random() < 0.6:
        fields = _damaged(rng, fields)
    for level in range(rng.randrange(4)):
        fields, body = _enclosed(rng, fields, body) if rng.random() < 0.25 else _multipart(
            rng, fields, body, level)
        if rng.random() < 0.3:
            fields = _damaged(rng, fields)
    return b"Subject: hi\r\n" + _message(fields, body) + b"\r\n"


def _message(fields: list[bytes], body: bytes) -> bytes:
    """Another field is in front, so the first one here does not begin with a blank."""
    return b"\r\n".join([fields[0].lstrip(), *fields[1:]]) + b"\r\n\r\n" + body


def _leaf(rng: random.Random) -> _Entity:
    encoding, body = rng.choice([
        (b"", TEXT), (b"base64", base64.b64encode(TEXT)),
        (b"quoted-printable", TEXT.replace(b"p", b"=70"))])
    fields = [b"Content-Type: " + rng.choice([b"text/plain", b"text/html", b"TEXT/HTML"])
              + rng.choice([b"", b"; charset=utf-8", b'; charset="iso-8859-1"'])]
    if encoding:
        fields.append(b"Content-Transfer-Encoding: " + encoding)
    if rng.random() < 0.3:
        fields.append(b"Content-Disposition: " + rng.choice([b"inline", b"attachment"]))
    rng.shuffle(fields)
    return fields, body


def _damaged(rng: random.Random, fields: list[bytes]) -> list[bytes]:
    where = rng.randrange(len(fields) + 1)
    return rng.choice([
        [*fields[:where], rng.choice([b"no field here", b"=?=", b"--"]), *fields[where:]],
        [field.replace(b":", b" :", 1) for field in fields],
        [b"Content-Type: image/png", *fields],
        [field + rng.choice([b" (c)", b";", b" ", b"\t(a (b))"]) for field in fields],
        [field.replace(b": ", b":\r\n ", 1) for field in fields],
        [*fields, b"Content-Transfer-Encoding: 7bit"],
        [field.lower() for field in fields],
        [b" " + fields[0], *fields[1:]]])


def _enclosed(rng: random.Random, fields: list[bytes], body: bytes) -> _Entity:
    message = b"Subject: in\r\n" + _message(fields, body)
    if rng.random() < 0.5:
        return [b"Content-Type: message/rfc822"], message
    return ([b"Content-Type: message/rfc822", b"Content-Transfer-Encoding: base64"],
            base64.encodebytes(message).replace(b"\n", b"\r\n"))


def _multipart(rng: random.Random, fields: list[bytes], body: bytes, level: int) -> _Entity:
    boundary = rng.choice([b"=_%d", b"----=_Part_%d", b"a b'c:%d?"]) % rng.randrange(100)
    boundary += b"%d" % level
    mark = b"--" + boundary
    content_type = b"Content-Type: " + rng.choice(
        [b"multipart/mixed"] * 4 + [b"multipart/digest", b"multipart /x", b"(c) multipart/mixed"])
    parameter = rng.choice([
        b'; boundary="%b"', b'; boundary="%b"', b'; boundary="%b"', b'; boundary="%b',
        b'; boundary=%b"', b"; boundary=%b (c)", b' boundary="%b"', b'; boundary="x"', b"",
        b'; boundary="x"; boundary="%b"'])
    preamble = rng.choice([b"", b"", b"preamble\r\n", mark + b"--\r\n", mark + b"\r\n"])
    image = (mark + b"\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n"
             b"AAAA\r\n")
    return [content_type + (parameter % boundary if b"%b" in parameter else parameter)], b"".join([
        preamble, rng.choice([b"", image]), mark, rng.choice([b"", b"", b" x"]), b"\r\n",
        b"\r\n".join(fields), b"\r\n\r\n", body, b"\r\n", rng.choice([mark + b"--\r\n", b""])])
