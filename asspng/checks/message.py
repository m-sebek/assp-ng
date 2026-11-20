# SPDX-License-Identifier: GPL-3.0-or-later
"""One parsed view of the buffered message, shared by the header and body checks.

``parse_message`` is synchronous and runs in the check pool; it works on a private reader
(``MessageBuffer.open_reader``), never on the buffer itself. Message content never goes to a
log or an exception message.
"""
from __future__ import annotations

import email.header
import email.parser
import email.policy
import email.utils
import re
from dataclasses import dataclass
from email.message import Message
from typing import TYPE_CHECKING, BinaryIO

from asspng.checks.pool import PoolBusy

if TYPE_CHECKING:
    from asspng.checks.base import CheckContext

PARSE_TIMEOUT_S = 1.0
_UNFOLD = re.compile(r"\r?\n[ \t]+")
_PREFIX = re.compile(r"^\s*(?:re|fwd|fw|aw|wg|sv|odp)\s*(?:\[\d*\])?\s*:\s*", re.IGNORECASE)
_DIGITS = re.compile(r"\d+")
_SPACE = re.compile(r"\s+")
_HEADER_END = re.compile(rb"\r?\n\r?\n")


@dataclass(frozen=True)
class ParsedMessage:
    fields: tuple[tuple[str, str], ...]
    subject: str
    from_addresses: tuple[str, ...]
    from_fields: int
    received: tuple[str, ...]
    body_text: str
    charsets: tuple[str, ...]
    header_text: str


def _unfold(value: str) -> str:
    return _UNFOLD.sub(" ", value).strip()


def _readable(text: str) -> str:
    """Replace surrogate-escaped (non-UTF-8) bytes by U+FFFD."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _decode_subject(value: str) -> str:
    try:
        text = str(email.header.make_header(email.header.decode_header(value)))
    except Exception:  # unknown charset, bad padding, undecodable bytes
        text = value
    return _readable(text)


def _from_addresses(values: list[str]) -> tuple[str, ...]:
    found: list[str] = []
    for _name, addr in email.utils.getaddresses(values):
        addr = addr.strip()
        if not addr:
            continue
        local, at, domain = addr.rpartition("@")
        found.append(f"{local}@{domain.lower()}" if at else addr)
    return tuple(found)


def _decode_part(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, "replace")
    except LookupError:
        return payload.decode("utf-8", "replace")


def _walk(msg: Message, max_body_bytes: int) -> tuple[str, tuple[str, ...]]:
    texts: list[str] = []
    total = 0
    charsets: list[str] = []
    try:
        for part in msg.walk():
            charset = part.get_content_charset()
            if charset:
                charsets.append(charset.lower())
            if (part.is_multipart() or part.get_content_maintype() != "text"
                    or total >= max_body_bytes):
                continue
            disposition = part.get("Content-Disposition")
            if isinstance(disposition, str) and disposition.strip().lower().startswith(
                    "attachment"):
                continue
            text = _decode_part(part)[:max_body_bytes - total]
            texts.append(text)
            total += len(text) + 1
    except RecursionError:  # absurdly nested MIME: keep what was collected
        pass
    return "\n".join(texts)[:max_body_bytes], tuple(charsets)


def parse_message(reader: BinaryIO, max_body_bytes: int,
                  raw_limit: int = 1 << 20) -> ParsedMessage:
    """Parse the first ``raw_limit`` bytes read from ``reader`` (header and body start)."""
    raw = reader.read(raw_limit)
    end = _HEADER_END.search(raw)
    header_bytes = raw[:end.start()] if end else raw
    header_text = _unfold(header_bytes.decode("ascii", "surrogateescape"))
    try:
        msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw)
    except RecursionError:
        msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(
            header_bytes, headersonly=True)
    fields = tuple((name, _unfold(str(value))) for name, value in msg.raw_items())
    values: dict[str, list[str]] = {}
    for name, value in fields:
        values.setdefault(name.lower(), []).append(value)
    subject = _decode_subject(values["subject"][0]) if "subject" in values else ""
    body_text, charsets = _walk(msg, max(0, max_body_bytes))
    return ParsedMessage(
        fields=fields,
        subject=subject,
        from_addresses=_from_addresses(values.get("from", [])),
        from_fields=len(values.get("from", [])),
        received=tuple(values.get("received", [])),
        body_text=body_text,
        charsets=charsets,
        header_text=header_text,
    )


def normalize_subject(subject: str) -> str:
    """Subject key for the SameSubject check: reply/forward prefixes removed, lower case,
    digit runs as ``#``, whitespace collapsed."""
    text = subject
    while True:
        stripped = _PREFIX.sub("", text, count=1)
        if stripped == text:
            break
        text = stripped
    text = _DIGITS.sub("#", text.lower())
    return _SPACE.sub(" ", text).strip()


async def parsed(ctx: CheckContext) -> ParsedMessage:
    """The transaction's parse result, computed once in the check pool and kept on the
    transaction. A pool overflow or timeout raises; callers treat that as a check error."""
    txn = ctx.txn
    assert txn is not None and txn.message is not None
    assert ctx.lookups is not None and ctx.services is not None
    if txn.parsed is not None:
        return txn.parsed
    buffer = txn.message
    lookups = ctx.lookups
    pool = ctx.services.pool
    limit = int(str(ctx.config.get("regex.max_body_bytes")))

    async def compute() -> ParsedMessage:
        reader = buffer.open_reader()  # on the event loop: the pool thread never touches
        try:                           # the buffer
            return await pool.run(_parse_and_close, reader, limit, timeout_s=PARSE_TIMEOUT_S)
        except PoolBusy:
            reader.close()
            raise

    key = f"t{txn.number}:parsed"
    lookups.start(key, compute)
    result = await lookups.get(key)
    assert isinstance(result, ParsedMessage)
    txn.parsed = result
    return result


def _parse_and_close(reader: BinaryIO, max_body_bytes: int) -> ParsedMessage:
    try:
        return parse_message(reader, max_body_bytes)
    finally:
        reader.close()
