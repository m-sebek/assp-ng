# SPDX-License-Identifier: GPL-3.0-or-later
"""Header block utilities for decoded message content (every line ends with CRLF)."""

import re
from collections.abc import Iterator, Sequence

MAX_VALUE_BYTES = 998

# RFC 5322 field name: printable US-ASCII except colon.
_FIELD_NAME = re.compile(r"[!-9;-~]+")
_FOLD = re.compile(r"\r?\n[ \t]+")


def split_header(data: bytes) -> tuple[bytes, int]:
    """Return the header block and the offset where the body starts.

    The header block includes the CRLF that ends its last field; the offset points past
    the empty line. Without an empty line, all of ``data`` is the header.
    """
    if data.startswith(b"\r\n"):
        return b"", 2
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return data, len(data)
    return data[:end + 2], end + 4


def raw_field_values(header: bytes, name: str) -> list[str]:
    """The values of every field called ``name`` (any case), in order, with their folds.

    Blanks before the colon are allowed (RFC 5322 4.5.3, as Postfix and mail programs read
    them). Decoded as UTF-8 with the undecodable bytes kept as surrogates. Linear: the search
    runs over the header with a LF in front, and jumps from LF to LF.
    """
    pattern = re.compile(rb"\n" + re.escape(name.encode("ascii"))
                         + rb"[ \t]*:([^\n]*(?:\n[ \t][^\n]*)*)", re.IGNORECASE)
    return [match.group(1).decode("utf-8", "surrogateescape")
            for match in pattern.finditer(b"\n" + header)]


def field_values(header: bytes, name: str) -> list[str]:
    """``raw_field_values`` unfolded, without the blanks around them. Any other character
    there, such as a no-break space, belongs to the value."""
    return [_FOLD.sub(" ", value).strip(" \t\r\n") for value in raw_field_values(header, name)]


def fields_named(header: bytes, names: Sequence[str]) -> Iterator[str]:
    """The lower-case name of every field called one of ``names``, in order, read as
    ``raw_field_values`` reads them."""
    wanted = b"|".join(re.escape(name.encode("ascii")) for name in names)
    pattern = re.compile(rb"\n(" + wanted + rb")[ \t]*:", re.IGNORECASE)
    return (match.group(1).decode("ascii").lower()
            for match in pattern.finditer(b"\n" + header))


def has_field_like(header: bytes, prefix: str) -> bool:
    """Whether the name of a field starts with ``prefix`` (any case), read as
    ``raw_field_values`` reads it."""
    pattern = re.compile(rb"\n" + re.escape(prefix.encode("ascii")) + rb"[!-9;-~]*[ \t]*:",
                         re.IGNORECASE)
    return pattern.search(b"\n" + header) is not None


def strip_fields(header: bytes, prefix: str, keep: str = "") -> bytes:
    """Remove every field whose name starts with ``prefix``, except those called ``keep``
    (both case-insensitive).

    A field's continuation lines (starting with a space or a tab) are removed or kept with it.
    """
    wanted, spared = prefix.encode("ascii").lower(), keep.encode("ascii").lower()
    kept: list[bytes] = []
    dropping = False
    for line in header.splitlines(keepends=True):
        if not line.startswith((b" ", b"\t")):
            name, colon, _ = line.partition(b":")
            name = name.rstrip(b" \t").lower()
            dropping = bool(colon) and name.startswith(wanted) and name != spared
        if not dropping:
            kept.append(line)
    return b"".join(kept)


def _names_us(value: str, wanted: str) -> bool:
    """Whether an Authentication-Results value names ``wanted`` as its authserv-id.

    Comments (nested, with backslash escapes) before the id are skipped, a quoted-string id is
    unquoted and a version number is ignored. A comment or quoted-string that opens before the
    first ";" and never closes cannot be parsed cleanly: the value counts as ours when the name
    appears in it at all, so a forged field does not escape on a technicality.
    """
    token: str | None = None
    depth = 0
    i = 0
    while i < len(value):
        char = value[i]
        if depth:
            if char == "\\":
                i += 1
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == ";":
            break
        elif char == "(":
            if token is not None:
                break
            depth = 1
        elif char.isspace():
            if token is not None:
                break
        elif char == '"' and token is None:
            quoted: list[str] = []
            i += 1
            while i < len(value) and value[i] != '"':
                if value[i] == "\\":
                    i += 1
                if i < len(value):
                    quoted.append(value[i])
                i += 1
            if i >= len(value):  # unterminated quoted-string
                return wanted in value.split(";", 1)[0].lower()
            token = "".join(quoted)
            break
        else:
            token = (token or "") + char
        i += 1
    if depth and token is None:  # an unterminated comment swallows the rest of the value
        return wanted in value.lower()
    return (token or "").rstrip(".").lower() == wanted


def strip_auth_results(header: bytes, authserv_id: str) -> bytes:
    """Remove every Authentication-Results field whose authserv-id is ``authserv_id``.

    The comparison is case-insensitive and ignores a trailing dot and a version number. The
    field is decoded as latin-1, so undecodable bytes cannot keep a forged field in.
    """
    wanted = authserv_id.rstrip(".").lower()
    fields: list[list[bytes]] = []
    for line in header.splitlines(keepends=True):
        if line.startswith((b" ", b"\t")) and fields:
            fields[-1].append(line)
        else:
            fields.append([line])
    kept: list[bytes] = []
    for lines in fields:
        name, colon, rest = lines[0].partition(b":")
        if colon and name.rstrip(b" \t").lower() == b"authentication-results":
            value = b"".join([rest, *lines[1:]]).decode("latin-1")
            if _names_us(" ".join(value.split()), wanted):
                continue
        kept.extend(lines)
    return b"".join(kept)


def format_field(name: str, value: str) -> bytes:
    """Return ``name: value`` as one header line ending with CRLF.

    Raises ``ValueError`` for an invalid name, a value containing CR or LF, or a value
    longer than ``MAX_VALUE_BYTES`` bytes, so that no header can be injected.
    """
    if not _FIELD_NAME.fullmatch(name):
        raise ValueError("invalid header field name")
    if "\r" in value or "\n" in value:
        raise ValueError("header field value must not contain CR or LF")
    encoded = value.encode("utf-8")
    if len(encoded) > MAX_VALUE_BYTES:
        raise ValueError(f"header field value exceeds {MAX_VALUE_BYTES} bytes")
    return name.encode("ascii") + b": " + encoded + b"\r\n"
