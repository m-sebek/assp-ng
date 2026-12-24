# SPDX-License-Identifier: GPL-3.0-or-later
"""RFC 2047 encoded words of a header field, read in a time that grows with its length only.

Python's ``email.header.decode_header`` gives the same result for ordinary mail. But for every
word that has no end it searches the rest of the field, in one call that holds the interpreter and
with it the event loop, and it moves the whole rest of a list for every word it takes from it.
"""
from __future__ import annotations

import binascii
import email.base64mime
import email.quoprimime
import re
from email.errors import HeaderParseError
from itertools import groupby

_START = re.compile(r"=\?([^?]*+)\?([qQbB])\?")
_END = "?="


def encoded_words(value: str) -> list[tuple[str | bytes, str | None]]:
    """``value``, one unfolded field, as its words and the text between them: each with its
    charset in lower case, or None for text. Words of one charset in a row are one, because some
    programs split a character between them; the blanks between two words do not count. A value
    without words is given back as it is. Raises ``HeaderParseError`` for a word whose base64
    cannot be decoded.

    Unlike Python's reader it takes no control character for the end of a line: a word that has
    one in it is still a word."""
    words: list[tuple[bytes, str | None]] = []
    text_from = 0
    while start := _START.search(value, text_from):
        end = value.find(_END, start.end())
        if end < 0:  # nor does any later word have an end
            break
        text = value[text_from:start.start()]
        if not words:
            text = text.lstrip()
        if text and not (words and text.isspace()):
            words.append((_raw(text), None))
        words.append((_decoded(value[start.end():end], start[2]), start[1].lower()))
        text_from = end + len(_END)
    if not words:
        return [(value, None)]
    if text_from < len(value):
        words.append((_raw(value[text_from:]), None))
    return [(b"".join(word for word, _ in run), charset)
            for charset, run in groupby(words, key=lambda word: word[1])]


def _decoded(word: str, encoding: str) -> bytes:
    if encoding in "qQ":
        return _raw(email.quoprimime.header_decode(word))
    try:
        return email.base64mime.decode(word + "=" * (-len(word) % 4))
    except binascii.Error:
        raise HeaderParseError("Base64 decoding error") from None


def _raw(text: str) -> bytes:
    return text.encode("raw-unicode-escape")
