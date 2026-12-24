# SPDX-License-Identifier: GPL-3.0-or-later
"""The structure of a MIME message as the content checks need it (message reading design, 3).

``read_structure`` reads ordinary mail as Python's parser does, but goes over the message only
once: its time depends on the size of the message, not on what a stranger wrote into it. It says
which limit the message passed, and whether other programs may read it in another way.
"""
from __future__ import annotations

import binascii
import codecs
import email.utils
import encodings
import encodings.aliases
import pkgutil
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from email.message import Message
from itertools import islice
from typing import Any

from asspng.checks.automatic import bare_value

# Far above ordinary mail, and low enough that 1 MB is read in a fraction of a second
MAX_LEVELS = 100  # as Postfix (mime_nesting_limit)
MAX_PARTS = 1000
MAX_ENCODED_LEVELS = 5  # encoded messages within each other: each is decoded and read again
MAX_PARAMETERS = 1000  # of one field
MAX_DASHED_LINES = 100_000  # lines that begin with "--", each compared with the boundaries

# Every pattern that starts with [\r\n] finds the start of a line: the text it is used on has a
# line end in front. Possessive runs keep them linear.
_LINE_END = rb"(?:\r\n|\n|\r(?!\n))"
_EMPTY_LINE = re.compile(rb"(" + _LINE_END + rb")" + _LINE_END)
_DASHES = re.compile(rb"[\r\n]--[^\r\n]*+")
# Blanks before the colon: RFC 5322 4.5.3, as Postfix and mail programs read them
_VALUE = rb"[ \t]*+:([^\r\n]*+(?:" + _LINE_END + rb"[ \t][^\r\n]*+)*+)"
_FIELD = re.compile(rb"[\r\n]([!-9;-~]++)" + _VALUE)
_CONTENT_FIELD = re.compile(
    rb"[\r\n](content-(?:type|transfer-encoding|disposition))" + _VALUE, re.IGNORECASE)
# A line of a header that is neither a field nor the continuation of one
_NO_FIELD = re.compile(rb"[\r\n](?=[^\r\n \t])(?!From |[!-9;-~]*+[ \t]*+:)")
_UNFOLD = re.compile(r"\r?\n[ \t]+")

_TOKEN = r"!#$%&'*+.0-9a-z^_`{|}~-"  # of RFC 2045, in lower case
_TYPE = re.compile(rf"(?<![{_TOKEN}])([{_TOKEN}]++)[ \t]*+/[ \t]*+([{_TOKEN}]*+)")
_BOUNDARY = re.compile(r'[\s;(]boundary\s*+=\s*+(?:"([^"]*+)|([^\s;"(]*+))', re.IGNORECASE)

_ENCODINGS = {"base64": "base64", "quoted-printable": "quoted-printable",
              **dict.fromkeys(("x-uuencode", "uuencode", "uue", "x-uue"), "uuencode")}
_NOT_ENCODED = frozenset({"", "7bit", "8bit", "binary"})
BASE64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BASE64_RUN = re.compile(rb"([^=]++)(=*+)")  # of data without foreign characters
_NOT_BASE64 = bytes(set(range(256)) - set(BASE64 + b"="))

# message/* parts that hold fields for programs, and no message
_REPORTS = frozenset({
    "message/delivery-status", "message/global-delivery-status",
    "message/disposition-notification", "message/global-disposition-notification",
    "message/feedback-report", "message/tracking-status"})


def unfold(value: str) -> str:
    return _UNFOLD.sub(" ", value).strip()


# --- charsets and parameters ---------------------------------------------------------------

# The names Python looks its codecs up with. Some of them have no text codec.
_CODEC_NAMES = frozenset({*encodings.aliases.aliases, *encodings.aliases.aliases.values(),
                          *(module.name for module in pkgutil.iter_modules(encodings.__path__))})
_NAME_GAPS = re.compile(r"[^A-Za-z0-9.]+")
_NOT_FOR_MAIL = frozenset({"punycode", "idna"})


def has_codec(charset: str) -> bool:
    """Whether mail is decoded with ``charset``: whether it names a text codec of Python, in
    any spelling. Not those for domain names (ruling F11: punycode is quadratic, the sender
    chooses the charset and no mail uses them).

    Python is never asked for a name it does not know: it would keep the name for good
    (``encodings._cache``), and a message can hold thousands."""
    if not charset.isascii() or "\0" in charset:
        return False
    name = _NAME_GAPS.sub("_", charset).strip("_").lower()  # as Python normalises it
    if name not in _CODEC_NAMES and name.replace(".", "_") not in encodings.aliases.aliases:
        return False
    try:
        codec = codecs.lookup(charset)
    except LookupError:  # a codec for Windows only, or another module of the package
        return False
    return codec._is_text_encoding and codec.name not in _NOT_FOR_MAIL


_FIRST_WORD = re.compile(r"""[\s"']*+([^\s;"'()]++)""")


def codec_of(charset: str) -> str:
    """The charset that text is decoded with: ``charset``, or the first word in it (a comment
    may follow, or a parameter without its semicolon). UTF-8 if that is unknown, or ASCII: text
    with other bytes in it is in UTF-8 most of the time."""
    if not has_codec(charset):
        word = _FIRST_WORD.match(charset)
        charset = word[1] if word else ""
    if has_codec(charset) and codecs.lookup(charset).name != "ascii":
        return charset
    return "utf-8"


def decode_text(data: bytes, charset: str) -> str:
    try:
        return data.decode(codec_of(charset), "replace")
    except Exception:  # a codec that cannot replace what it does not know
        return data.decode("utf-8", "replace")


# One parameter of a field after the ";" before it, up to the next ";" outside quotes: what
# Python takes for one, which counts the quotes in front of every ";" again
_PARAMETER = re.compile(r';((?:[^;"\\]++|\\"?|"(?:[^"\\]++|\\"?)*+"?)*+)')
_SHORT_NAME = 640  # int() takes a number of so many digits, whatever limit Python was given


class ParameterMessage(Message):
    """Python's reader for the parameters of a field, made safe for what a stranger writes: no
    parameter makes it raise. Python itself decodes with the charset of an RFC 2231 parameter
    (the boundary and the charset of a part), so only a charset that can decode the value is
    given out with it."""

    def _get_params_preserve(self, failobj: Any, header: str) -> Any:
        """Python's own method, private but the one place where its ``Message`` reads the
        parameters of a field (a test pins that): in linear time, at most ``MAX_PARAMETERS`` of
        them, without those whose section number (RFC 2231) has more digits than ``int()``
        takes, and with the bytes outside ASCII as they are."""
        field = next((value for name, value in self.raw_items()
                      if name.lower() == header.lower()), None)
        if field is None:
            return failobj
        params: list[tuple[str, str]] = []
        for match in islice(_PARAMETER.finditer(f";{field}"), MAX_PARAMETERS + 1):
            name, equals, value = match[1].partition("=")
            name = name.strip().lower() if equals else name.strip()
            if params and len(name) > _SHORT_NAME and not _is_readable(name):
                continue
            params.append((name, value.strip()))
        return email.utils.decode_params(params)

    def get_param(self, param: str, failobj: Any = None, header: str = "content-type",
                  unquote: bool = True) -> Any:
        value = super().get_param(param, failobj, header, unquote)
        if not isinstance(value, tuple) or value[0] is None:
            return value
        if has_codec(value[0]):
            try:
                email.utils.collapse_rfc2231_value(value)  # as Python will do it
                return value
            except Exception:  # a codec that cannot replace what it does not know
                pass
        return value[2]  # what Python makes of an unknown charset


def _is_readable(name: str) -> bool:
    """Whether Python can read a parameter with this name (its section number)."""
    try:
        email.utils.decode_params([("", ""), (name, "")])
    except ValueError:
        return False
    return True


# --- parts ---------------------------------------------------------------------------------

@dataclass
class Part:
    content_type: str
    charset: str  # as it is named, in lower case, or ""
    encoding: str  # "", "base64", "quoted-printable" or "uuencode"
    attachment: bool = False
    body: bytes = b""  # as it is written; of a container only if it is encoded
    enclosed: bytes | None = None  # the header of the message that it holds

    @property
    def is_text(self) -> bool:
        return (self.content_type.startswith("text/")
                or self.content_type == "application/xhtml+xml")

    @property
    def is_report(self) -> bool:
        """Fields for programs, which mail programs show as text."""
        return self.content_type in _REPORTS

    @property
    def holds_message(self) -> bool:
        return self.content_type.startswith("message/") and not self.is_report

    @property
    def container(self) -> bool:
        """Holds parts or a message, which follow it."""
        return self.content_type.startswith("multipart/") or self.holds_message

    def content(self) -> bytes:
        if self.encoding == "base64":
            return decode_base64(self.body)
        if self.encoding == "quoted-printable":
            return binascii.a2b_qp(self.body)
        if self.encoding == "uuencode":
            python = Message()  # has the only decoder for uuencoded mail
            python["Content-Transfer-Encoding"] = "uuencode"
            python.set_payload(self.body.decode("ascii", "surrogateescape"))
            content = python.get_payload(decode=True)
            return content if isinstance(content, bytes) else self.body
        return self.body

    def other_readings(self) -> Iterator[bytes]:
        """What some programs show instead of ``content()`` when base64 is not written cleanly:
        those that pay no attention to padding, and those that then do not decode at all."""
        if self.encoding != "base64":
            return
        letters = self.body.translate(None, _NOT_BASE64 + b"=")
        unpadded = _decode_group(letters, len(letters))
        if unpadded != self.content():
            yield unpadded
        if _has_foreign(self.body):
            yield self.body


@dataclass(frozen=True)
class Structure:
    parts: tuple[Part, ...]  # as they are written: a container before what it holds
    # What other programs may read in another way: the message, or an encoded one in it (decoded)
    unclear: tuple[bytes, ...]
    exceeded: str  # the limit that the message passed, or ""


def header_fields(header: bytes) -> Iterator[tuple[bytes, bytes]]:
    """Name and value of every field, the value with its folds. Lines that are no field are
    left out."""
    return ((match[1], match[2]) for match in _FIELD.finditer(b"\n" + header))


def header_and_body(message: bytes) -> tuple[bytes, bytes]:
    """The header block of ``message``, up to its first empty line or line that is no field, and
    what follows."""
    data = b"\n" + message
    empty = _EMPTY_LINE.search(data)
    end, body = (empty.end(1), empty.end()) if empty else (len(data), len(data))
    odd = _NO_FIELD.search(data, 0, end)
    if odd is not None:
        end = body = odd.start() + 1
    return data[1:end], data[body:]


def decode_base64(data: bytes) -> bytes:
    """``data`` decoded as far as it goes, as mail programs do it: without the characters that
    are not base64 and without a single one left over. Padding ends a group, not the text; where
    it cannot end one it does not count."""
    decoded: list[bytes] = []
    group: list[bytes] = []
    length = 0  # of the group
    for match in _BASE64_RUN.finditer(data.translate(None, _NOT_BASE64)):
        group.append(match[1])
        length += len(match[1])
        if length % 4 + len(match[2]) >= 4 and length % 4 >= 2:
            decoded.append(_decode_group(b"".join(group), length))
            group, length = [], 0
    decoded.append(_decode_group(b"".join(group), length))
    return b"".join(decoded)


def _has_foreign(data: bytes) -> bool:
    """Whether ``data`` holds more than base64 and blanks."""
    return bool(data.translate(None, BASE64 + b"= \t\r\n"))


def _decode_group(group: bytes, length: int) -> bytes:
    if length % 4 == 1:
        return binascii.a2b_base64(group[:-1])
    return binascii.a2b_base64(group + b"=" * (-length % 4))


def read_structure(data: bytes) -> Structure:
    reader = _Reader()
    try:
        reader.read(data)
    except _Stop:
        pass
    return Structure(tuple(reader.parts), tuple(reader.unclear), reader.exceeded)


# --- reading -------------------------------------------------------------------------------

class _Stop(Exception):
    """A limit is passed: the rest of the message is not read."""


@dataclass
class _Frame:
    """Something that was opened and has not ended: a multipart, or a message in place."""

    boundary: bytes | None = None  # None: a message
    digest: bool = False
    begun: bool = False  # a part has begun


@dataclass(frozen=True)
class _Delimiter:
    start: int
    end: int
    frame: int  # the index of the multipart it belongs to
    last: bool  # it ends the multipart


class _Reader:
    """Reads a message and the encoded ones in it; counts for all of them together."""

    def __init__(self) -> None:
        self.parts: list[Part] = []
        self.unclear: list[bytes] = []
        self.doubtful = False  # whether the message that is being read is unclear
        self.exceeded = ""
        self._count = 0  # parts, and delimiters without a part behind them
        self._dashed_lines = 0

    def read(self, message: bytes, level: int = 0, encoded: int = 0,
             holder: Part | None = None) -> None:
        """Read ``message``, which is within ``level`` others, ``encoded`` of them encoded;
        ``holder`` is the part that holds it."""
        outer, self.doubtful = self.doubtful, False
        try:
            self._read(_Text(self, message), level, encoded, holder)
        except _Stop:
            outer = True  # the rest of the message around it is not read either
            raise
        finally:
            if self.doubtful:
                self.unclear.append(message)
            self.doubtful = outer

    def _read(self, text: _Text, level: int, encoded: int, holder: Part | None) -> None:
        start: int | None = 1
        while start is not None:
            self._count_part()
            delimiter = text.delimiter(start, start + 1) if holder is None else None
            if delimiter is not None:  # directly after another one: no part between them
                self.doubtful = True
                start = text.next_part(delimiter)
                continue
            header_end, body, delimiter = self._header(text, start)
            in_multipart = text.in_multipart
            part, frame = self._part(text, start, header_end, body)
            self.parts.append(part)
            if holder is not None:
                holder.enclosed = text.data[start:header_end]
                holder = None
            if part.container and level + len(text.frames) >= MAX_LEVELS:
                self.exceed(f"more than {MAX_LEVELS} levels")
                raise _Stop
            if (body == header_end < len(text.data) and not text.has_delimiter_at(body)
                    and delimiter is None and (part.holds_message or part.encoding == "base64")):
                self.doubtful = True  # does the body begin with this line that is no field?
            if frame is not None:
                if delimiter is not None:
                    self.doubtful = True  # it ends before anything can begin in it
                else:
                    text.open(frame)
                    if frame.boundary is None:
                        holder, start = part, body
                        continue
            if delimiter is None:
                delimiter = text.delimiter(body, len(text.data))
            if frame is None:
                end = delimiter.start if delimiter is not None else len(text.data)
                part.body = text.data[body:end]
                if in_multipart:
                    part.body = _without_line_end(part.body)
                self._content(part, level + len(text.frames), encoded)
            start = text.next_part(delimiter)
        text.close()

    def _header(self, text: _Text, start: int) -> tuple[int, int, _Delimiter | None]:
        """The end of the header that starts at ``start``, where the body starts, and the
        delimiter that ends the part within its header, if any."""
        end, body = text.header_end(start)
        odd = _NO_FIELD.search(text.data, start - 1, end)
        if text.data[start:start + 1] in (b" ", b"\t"):
            self.doubtful = True  # a field, or the rest of one that is not there
        first = end if odd is None else odd.start() + 1
        delimiter = text.delimiter(start, first)  # one that looks like a field
        if delimiter is not None:
            return delimiter.start, delimiter.start, delimiter
        if odd is None:
            return end, body, None
        # The header ends here, as Python, Postfix and Dovecot read it; others read on
        if not text.has_delimiter_at(first) and text.has_content_field(first, end):
            self.doubtful = True
        return first, first, None

    def _part(self, text: _Text, start: int, end: int, body: int) -> tuple[Part, _Frame | None]:
        """The part whose header is ``text.data[start:end]``, and what it opens: a multipart
        with a boundary, or a message that can be read in place."""
        fields: dict[bytes, list[str]] = {}
        for match in _CONTENT_FIELD.finditer(text.data, start - 1, end):
            fields.setdefault(match[1].lower(), []).append(
                unfold(match[2].decode("ascii", "surrogateescape")))
        types = fields.get(b"content-type", [])
        encodings_ = fields.get(b"content-transfer-encoding", [])
        dispositions = fields.get(b"content-disposition", [""])
        if len(set(types)) > 1 or len(set(encodings_)) > 1:
            self.doubtful = True
        part = Part("message/rfc822" if text.in_digest else "text/plain", "",
                    self._encoding(encodings_[0]) if encodings_ else "",
                    attachment=dispositions[0].lower().startswith("attachment"))
        parameters = ParameterMessage()
        if types:
            part.content_type = self._type(types[0])
            parameters["Content-Type"] = types[0]
            part.charset = _named(parameters.get_content_charset)
            if types[0].count(";") > MAX_PARAMETERS:
                self.exceed(f"more than {MAX_PARAMETERS} parameters in one field")
        if part.content_type.startswith("multipart/"):
            return part, self._multipart(part, parameters, types[0])
        if part.holds_message and not self._must_decode(part, text, body):
            return part, _Frame()
        return part, None

    def _type(self, value: str) -> str:
        """The type in a Content-Type: without comments and blanks around its words."""
        plain = value.partition(";")[0].strip().lower()
        strict = plain if plain.count("/") == 1 else "text/plain"
        match = _TYPE.search(bare_value(value) or plain)
        found = f"{match[1]}/{match[2]}" if match else "text/plain"
        if found.partition("/")[0] != strict.partition("/")[0]:
            self.doubtful = True
        return found

    def _encoding(self, value: str) -> str:
        name = bare_value(value)
        if name not in _ENCODINGS and (name not in _NOT_ENCODED or (value and not name)):
            self.doubtful = True
        return _ENCODINGS.get(name, "")

    def _multipart(self, part: Part, parameters: ParameterMessage, value: str
                   ) -> _Frame | None:
        written = [(match[1] or match[2] or "").rstrip() for match in _BOUNDARY.finditer(value)]
        boundary = _named(parameters.get_boundary)
        if not boundary or any(other != boundary for other in written):
            self.doubtful = True  # a quote, a comment or a blank too much, or two boundaries
            boundary = boundary or next(filter(None, written), "")
        if not boundary:
            return None
        return _Frame(boundary.encode("utf-8", "surrogateescape"),
                      digest=part.content_type == "multipart/digest")

    def _must_decode(self, part: Part, text: _Text, body: int) -> bool:
        """Whether the message in ``part`` is encoded: against RFC 2046, but it happens."""
        if part.encoding == "base64" and _FIELD.match(text.data, body - 1):
            self.doubtful = True  # base64 has no colon: the message is there as it is
            return False
        return part.encoding in ("base64", "quoted-printable")

    def _content(self, part: Part, level: int, encoded: int) -> None:
        """Read the message in the body of ``part``, if it holds an encoded one."""
        if not part.holds_message:
            return
        if part.encoding == "base64" and _has_foreign(part.body):
            self.doubtful = True
        if encoded < MAX_ENCODED_LEVELS:
            self.read(part.content(), level + 1, encoded + 1, part)
        else:
            self.exceed(f"more than {MAX_ENCODED_LEVELS} encoded messages within each other")

    def _count_part(self) -> None:
        self._count += 1
        if self._count > MAX_PARTS:
            self.exceed(f"more than {MAX_PARTS} parts")
            raise _Stop

    def count_dashed_line(self) -> None:
        self._dashed_lines += 1
        if self._dashed_lines > MAX_DASHED_LINES:
            self.exceed(f"more than {MAX_DASHED_LINES} lines that begin with --")
            raise _Stop

    def exceed(self, what: str) -> None:
        self.exceeded = self.exceeded or what
        self.doubtful = True


class _Text:
    """The bytes of a message, the frames that are open in it, and searches that only move
    forward: for the next empty line, content field and delimiter."""

    def __init__(self, reader: _Reader, message: bytes) -> None:
        self.data = b"\n" + message
        self.frames: list[_Frame] = []
        self._reader = reader
        self._open: dict[bytes, list[int]] = {}  # boundary -> frames, the innermost last
        self._lengths: list[int] = []  # of the open boundaries, ascending
        self._ended: set[bytes] = set()
        self._dashes = _DASHES.finditer(self.data)
        self._line = next(self._dashes, None)
        self._empty = _EMPTY_LINE.search(self.data)
        self._field = _CONTENT_FIELD.search(self.data)

    @property
    def in_multipart(self) -> bool:
        return bool(self._open)

    @property
    def in_digest(self) -> bool:
        return bool(self.frames) and self.frames[-1].digest

    def header_end(self, start: int) -> tuple[int, int]:
        """The end of the header that starts at ``start``, and where its body starts."""
        if self._empty is not None and self._empty.start() < start - 1:
            self._empty = _EMPTY_LINE.search(self.data, start - 1)
        if self._empty is None:
            return len(self.data), len(self.data)
        return self._empty.end(1), self._empty.end()

    def has_content_field(self, start: int, stop: int) -> bool:
        if self._field is not None and self._field.start() < start - 1:
            self._field = _CONTENT_FIELD.search(self.data, start - 1)
        return self._field is not None and self._field.start() < stop

    def has_delimiter_at(self, start: int) -> bool:
        """Whether the line at ``start`` is a delimiter; those before it have been looked at."""
        return (self._line is not None and self._line.start() + 1 == start
                and self._belongs(self._line) is not None)

    def delimiter(self, start: int, stop: int) -> _Delimiter | None:
        """The first delimiter line of an open multipart from ``start`` on, before ``stop``."""
        if not self._open and not self._ended:
            return None
        while self._line is not None and self._line.start() + 1 < stop:
            line = self._line
            self._line = next(self._dashes, None)
            if line.start() + 1 < start:
                continue
            self._reader.count_dashed_line()
            delimiter = self._belongs(line)
            if delimiter is not None:
                return delimiter
            if not self._reader.doubtful and self._may_belong(line):
                self._reader.doubtful = True
        return None

    def _belongs(self, line: re.Match[bytes]) -> _Delimiter | None:
        mark = line[0][3:].rstrip(b" \t")
        part = self._open.get(mark, (-1,))[-1]
        last = self._open.get(mark[:-2], (-1,))[-1] if mark.endswith(b"--") else -1
        if part < 0 and last < 0:
            return None
        return _Delimiter(line.start() + 1, line.end(), max(part, last), last > part)

    def _may_belong(self, line: re.Match[bytes]) -> bool:
        """Whether some programs take the line for a delimiter: something follows an open
        boundary in it (RFC 2046 5.1.1), or its multipart has ended. Only as many lengths are
        tried as the line has bytes."""
        mark = line[0][3:].rstrip(b" \t")
        return mark in self._ended or any(
            mark[:length] in self._open
            for length in self._lengths[:bisect_right(self._lengths, len(mark))])

    def next_part(self, delimiter: _Delimiter | None) -> int | None:
        """Where the next part starts, None at the end: what follows the last delimiter of a
        multipart is no part."""
        while delimiter is not None and delimiter.last:
            self._close(delimiter.frame)
            delimiter = self.delimiter(delimiter.end, len(self.data))
        if delimiter is None:
            return None
        self._close(delimiter.frame + 1)
        self.frames[-1].begun = True
        return delimiter.end + (2 if self.data.startswith(b"\r\n", delimiter.end) else 1)

    def open(self, frame: _Frame) -> None:
        if frame.boundary is not None:
            self._open.setdefault(frame.boundary, []).append(len(self.frames))
            self._measure()
        self.frames.append(frame)

    def close(self) -> None:
        self._close(0)

    def _close(self, first: int) -> None:
        """End the frames from the ``first`` on."""
        while len(self.frames) > first:
            frame = self.frames.pop()
            if frame.boundary is None:
                continue
            if not frame.begun:
                self._reader.doubtful = True
            self._ended.add(frame.boundary)
            self._open[frame.boundary].pop()
            if not self._open[frame.boundary]:
                del self._open[frame.boundary]
                self._measure()

    def _measure(self) -> None:
        self._lengths = sorted({len(boundary) for boundary in self._open})


def _named(read: Callable[[], str | None]) -> str:
    """What Python reads from the parameters of a field, "" if nothing."""
    try:
        return read() or ""
    except (LookupError, ValueError):
        return ""


def _without_line_end(body: bytes) -> bytes:
    """The line end before a delimiter belongs to the delimiter."""
    if body.endswith(b"\r\n"):
        return body[:-2]
    return body[:-1] if body.endswith((b"\n", b"\r")) else body
