# SPDX-License-Identifier: GPL-3.0-or-later
"""RFC 2047 encoded words of a header field, read in a time that grows with its length only.

Python's ``email.header.decode_header`` searches the rest of the field again for every word that
has no end, in one call that holds the interpreter and with it the event loop. And it gives up on
the whole field when it cannot read one word: a broken one would hide all the others.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import groupby

from asspng.checks.mime import decode_base64, decode_text

# The charset may have a language tag (RFC 2231 5)
_START = re.compile(r"=\?([^?*]*+)(?:\*[^?]*+)?\?([qQbB])\?")
_END = "?="
_LATIN = re.compile(r"latin[-_ ](?=\d)")  # latin-2 in mail, latin2 for Python's codecs
_QUOTED = re.compile(rb"=([0-9A-Fa-f]{2})")


def decode_words(value: str) -> str:
    """The text of ``value``, one unfolded field read as ASCII or UTF-8 with the other bytes as
    surrogates (they stay in the result), as a mail program shows it. Every word is decoded as
    far as it goes, as the text of a message is; one without an end is text.

    Words of one charset in a row are decoded as one, because some programs split a character
    between them, and the blanks between two words do not count."""
    read: list[str] = []
    for charset, run in groupby(_pieces(value), key=lambda piece: piece[0]):
        if charset is None:
            read += (written for _, _, written in run)
        else:
            data = b"".join(_data(encoding, written) for _, encoding, written in run)
            read.append(decode_text(data, _LATIN.sub("latin", charset)))
    return "".join(read)


def _pieces(value: str) -> Iterator[tuple[str | None, str, str]]:
    """The words (charset, encoding, encoded text) and the text between them (None, "", text)."""
    text_from = 0
    while start := _START.search(value, text_from):
        end = value.find(_END, start.end())
        if end < 0:  # nor does any later word have an end
            break
        text = value[text_from:start.start()]
        if text and not (text_from and text.isspace()):
            yield None, "", text
        yield start[1].lower(), start[2].lower(), value[start.end():end]
        text_from = end + len(_END)
    if text_from < len(value):
        yield None, "", value[text_from:]


def _data(encoding: str, written: str) -> bytes:
    raw = written.encode("utf-8", "surrogateescape")
    if encoding == "b":
        return decode_base64(raw)
    return _QUOTED.sub(lambda match: bytes.fromhex(match[1].decode()), raw.replace(b"_", b" "))
