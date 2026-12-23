# SPDX-License-Identifier: GPL-3.0-or-later
"""One parsed view of the buffered message, shared by the header and body checks.

``parse_message`` is synchronous and runs in the check pool; it works on a private reader
(``MessageBuffer.open_reader``), never on the buffer itself. Message content never goes to a
log or an exception message.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import email.charset
import email.header
import email.parser
import email.policy
import asyncio
import email.utils
import encodings
import encodings.aliases
import pkgutil
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from email.message import Message
from typing import TYPE_CHECKING, Any, BinaryIO


from asspng.checks.automatic import bare_value
from asspng.checks.base import Unevaluated, wait_budget
from asspng.checks.pool import PoolBusy
from asspng.checks.relay import admission_net
from asspng.smtp.address import (
    AddressError,
    has_valid_a_labels,
    is_ldh_domain,
    normalize_domain,
)
from asspng.smtp.headers import raw_field_values, split_header

if TYPE_CHECKING:
    from asspng.checks.base import CheckContext, TransactionInfo

PARSE_TIMEOUT_S = 1.0
_UNFOLD = re.compile(r"\r?\n[ \t]+")
# Every reply and forward prefix at the start, in one pass. The optional counter carries its
# own trailing blanks, so no two blank runs meet and a failed match backtracks linearly.
_PREFIXES = re.compile(r"(?:\s*(?:re|fwd|fw|aw|wg|sv|odp)\s*(?:\[\d*\]\s*)?:\s*)+",
                       re.IGNORECASE)
_SUBJECT_KEY_CHARS = 1000  # the subject is only hashed: its start is key enough
_DIGITS = re.compile(r"\d+")
_SPACE = re.compile(r"\s+")
_NO_BYTE = re.compile("[\ud800-\udc7f\udd00-\udfff]")  # surrogateescape uses the others
_HEADER_END = re.compile(rb"\r?\n\r?\n")
# What a bounce or a read receipt brings back (spec 8.3): collected within these limits
RETURNED_BLOCKS = 5
RETURNED_BLOCK_BYTES = 64 * 1024
ORIGINAL_IDS = 5
_ORIGINAL_ID_CHARS = 998  # RFC 5322 line length: no Message-ID is longer
# So much of an encoded message/* part is decoded: quoted-printable takes up to three bytes
# and some line breaks for one, base64 less
_ENCODED_BYTES = 4 * RETURNED_BLOCK_BYTES
# message/* parts that hold the header of a returned message
_MESSAGE_RETURNS = frozenset({"message/rfc822", "message/global", "message/rfc822-headers",
                              "message/global-headers"})
_NOTIFICATIONS = frozenset({"message/disposition-notification",
                            "message/global-disposition-notification"})
_ENCODINGS = frozenset({"base64", "quoted-printable"})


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
    # the header blocks of returned messages, as unfolded "name: value" lines
    returned: tuple[str, ...] = ()
    original_ids: tuple[str, ...] = ()  # Original-Message-ID of disposition notifications


def _unfold(value: str) -> str:
    return _UNFOLD.sub(" ", value).strip()


def _readable(text: str) -> str:
    """Replace surrogate-escaped (non-UTF-8) bytes by U+FFFD, and the surrogates that stand
    for no byte, as utf-7 decodes them."""
    text = _NO_BYTE.sub("\ufffd", text)
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


# The names Python looks its codecs up with. Some of them have no text codec.
_CODEC_NAMES = frozenset({*encodings.aliases.aliases, *encodings.aliases.aliases.values(),
                          *(module.name for module in pkgutil.iter_modules(encodings.__path__))})
_NAME_GAPS = re.compile(r"[^A-Za-z0-9.]+")
_UNDECODED = "unknown-8bit"  # the email package's own name for bytes of an unknown charset


def _has_codec(charset: str) -> bool:
    """Whether mail is decoded with ``charset``: whether it names a text codec of Python, in
    any spelling. Not punycode (ruling F11: it is quadratic, the sender chooses it and no mail
    uses it).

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
    return codec._is_text_encoding and codec.name != "punycode"


def _known_words(value: str) -> Iterator[tuple[Any, str | None]]:
    """The RFC 2047 words of ``value``, up to the first one with an unknown charset: there it
    raises."""
    for word, charset in email.header.decode_header(value):
        codec = email.charset.Charset(charset).input_codec if charset else None
        if codec and codec != _UNDECODED and not _has_codec(codec):
            raise LookupError("unknown charset")
        yield word, charset


def _decode_words(value: str) -> str:
    """``value`` with its RFC 2047 encoded words decoded; raises for what does not decode."""
    return str(email.header.make_header(_known_words(value)))


# One parameter of a field after the ";" before it, up to the next ";" outside quotes: what
# Python takes for one, which counts the quotes in front of every ";" again
_PARAMETER = re.compile(r';((?:[^;"\\]++|\\"?|"(?:[^"\\]++|\\"?)*+"?)*+)')
_SHORT_NAME = 640  # int() takes a number of so many digits, whatever limit Python was given


class _Mail(Message):
    """The message class the parser uses. No parameter that a sender writes makes it raise:
    the parse would end there, and hide the body from the checks. Python itself decodes with
    the charset of an RFC 2231 parameter (the boundary and the charset of a part), so only a
    charset that can decode the value is given out with it."""

    def _get_params_preserve(self, failobj: Any, header: str) -> Any:
        """Python's own method, private but the one place where its ``Message`` reads the
        parameters of a field (a test pins that): in linear time, and without the parameters
        whose section number (RFC 2231) has more digits than ``int()`` takes."""
        field = self.get(header)
        if field is None:
            return failobj
        params: list[tuple[str, str]] = []
        for part in _PARAMETER.findall(f";{field}"):
            name, equals, value = part.partition("=")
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
        if _has_codec(value[0]):
            try:
                email.utils.collapse_rfc2231_value(value)  # as Python will do it
                return value
            except Exception:  # a codec that cannot replace what it does not know (idna)
                pass
        return value[2]  # what Python makes of an unknown charset


def _is_readable(name: str) -> bool:
    """Whether Python can read a parameter with this name (its section number)."""
    try:
        email.utils.decode_params([("", ""), (name, "")])
    except ValueError:
        return False
    return True


def _decode_subject(value: str) -> str:
    try:
        text = _decode_words(value)
    except Exception:  # unknown charset, bad padding, undecodable bytes
        text = value
    return _readable(text)


def _listed_addresses(values: Sequence[str]) -> tuple[str, ...]:
    found: list[str] = []
    for _name, addr in email.utils.getaddresses(list(values)):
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
    try:
        charset = part.get_content_charset() or "utf-8"
    except (LookupError, ValueError):
        charset = "utf-8"
    try:
        return payload.decode(charset if _has_codec(charset) else "utf-8", "replace")
    except (LookupError, ValueError):
        return payload.decode("utf-8", "replace")


def _encoding(part: Message) -> str:
    """The Content-Transfer-Encoding of ``part`` if Python's parser must not read through it,
    else ""."""
    value = bare_value(_unfold(str(part.get("Content-Transfer-Encoding", ""))))
    return value if value in _ENCODINGS else ""


class _Sealed(_Mail):
    """A message whose encoded ``message/*`` parts the parser keeps as they are written:
    it reads a ``message/*`` part as a message without decoding it first. Such a part calls
    itself ``application/octet-stream``; ``Message.get_content_type`` still tells its type."""

    def get_content_type(self) -> str:
        content_type = super().get_content_type()
        if content_type.startswith("message/") and _encoding(self):
            return "application/octet-stream"
        return content_type


def _header_message(data: bytes) -> Message:
    """The header of a decoded returned message: at most ``RETURNED_BLOCK_BYTES`` of ``data``,
    read as UTF-8 whatever charset the sender names (some codecs are quadratic)."""
    text = data[:RETURNED_BLOCK_BYTES].decode("utf-8", "surrogateescape")
    parser = email.parser.Parser(_class=_Mail, policy=email.policy.compat32)
    return parser.parsestr(text, headersonly=True)


def _decoded_message(part: Message, encoding: str, cut: bool) -> Message | None:
    """The header of an encoded ``message/*`` part (of a ``_Sealed`` tree); None when it does
    not decode. ``cut``: the message was not read to its end, so the part may lack its own."""
    written = part.__dict__.get("_payload")  # get_payload() would decode with its charset
    if not isinstance(written, str):
        return None
    data = written[:_ENCODED_BYTES].encode("ascii", "surrogateescape")
    if encoding == "quoted-printable":
        return _header_message(binascii.a2b_qp(data))
    data = b"".join(data.split())
    if cut or len(written) > _ENCODED_BYTES:
        data = data[:len(data) // 4 * 4]  # whole groups of what was cut
    try:
        return _header_message(base64.b64decode(data, validate=True))
    except binascii.Error:
        return None


def _message_of(part: Message, cut: bool) -> Message | None:
    """The message inside a ``message/*`` part, decoded if the part is encoded."""
    encoding = _encoding(part)
    if encoding:
        return _decoded_message(part, encoding, cut)
    if part.is_multipart():  # as Python parsed it
        payload = part.get_payload()
        if isinstance(payload, list) and payload and isinstance(payload[0], Message):
            return payload[0]
    return None


def _header_lines(message: Message) -> str:
    """One unfolded ``name: value`` line per field, at most ``RETURNED_BLOCK_BYTES``."""
    lines: list[str] = []
    room = RETURNED_BLOCK_BYTES  # in characters, each at least one byte
    for name, value in message.raw_items():
        # unfolded as asspng.smtp.headers.field_values does it
        value = _UNFOLD.sub(" ", str(value)[:room]).strip(" \t\r\n")
        line = f"{name[:room]}: {value}"[:room]
        lines.append(line)
        room -= len(line) + 1
        if room <= 0:
            break
    block = "\n".join(lines).encode("utf-8", "surrogateescape")[:RETURNED_BLOCK_BYTES]
    return block.decode("utf-8", "surrogateescape")


class _Returns:
    """What the parts of a message bring back (spec 8.3): the header blocks of returned
    messages and the ``Original-Message-ID`` values of disposition notifications. Text from a
    stranger: it may have surrogates."""

    def __init__(self, cut: bool) -> None:
        self._cut = cut  # the end of the message was not read
        self.blocks: list[str] = []
        self.original_ids: list[str] = []

    def add(self, part: Message) -> None:
        content_type = Message.get_content_type(part)  # the declared one, also when sealed
        if content_type in _NOTIFICATIONS and len(self.original_ids) < ORIGINAL_IDS:
            self._add_original_ids(_message_of(part, self._cut))
        elif len(self.blocks) < RETURNED_BLOCKS:
            if content_type in _MESSAGE_RETURNS:
                inner = _message_of(part, self._cut)
            elif content_type == "text/rfc822-headers":
                data = part.get_payload(decode=True)
                inner = _header_message(data) if isinstance(data, bytes) else None
            else:
                return
            if inner is not None and (block := _header_lines(inner)):
                self.blocks.append(block)

    def _add_original_ids(self, message: Message | None) -> None:
        for name, value in message.raw_items() if message is not None else ():
            if len(self.original_ids) >= ORIGINAL_IDS:
                break
            if name.lower() == "original-message-id":
                value = _unfold(str(value)[:_ORIGINAL_ID_CHARS])
                if value:
                    self.original_ids.append(value)


def _returns(msg: Message, sealed: Callable[[], Message], cut: bool) -> _Returns:
    """Collect from every part of ``msg``. The walk is depth-first: a returned message comes
    before what is nested in it, so the limits keep the outer ones. ``sealed`` parses the
    message again as a ``_Sealed`` tree, which an encoded ``message/*`` part needs."""
    found = _Returns(cut)
    try:
        if any(part.get_content_maintype() == "message" and _encoding(part)
               for part in msg.walk()):
            msg = sealed()
        for part in msg.walk():
            try:
                found.add(part)
            except Exception:  # an unreadable part brings nothing back
                pass
    except Exception:  # absurdly nested or hostile MIME: keep what was collected
        pass
    return found


def _walk(msg: Message, max_body_bytes: int) -> tuple[str, tuple[str, ...]]:
    texts: list[str] = []
    total = 0
    charsets: list[str] = []
    try:
        for part in msg.walk():
            try:
                charset = part.get_content_charset()
            except (LookupError, ValueError):
                charset = None
            if charset:
                charsets.append(charset.lower())
            if (part.is_multipart() or part.get_content_maintype() != "text"
                    or total >= max_body_bytes):
                continue
            disposition = part.get("Content-Disposition")
            if isinstance(disposition, str) and disposition.strip().lower().startswith(
                    "attachment"):
                continue
            try:
                text = _decode_part(part)[:max_body_bytes - total]
            except Exception:  # undecodable part: skip it
                continue
            texts.append(text)
            total += len(text) + 1
    except Exception:  # absurdly nested or hostile MIME: keep what was collected
        pass
    return "\n".join(texts)[:max_body_bytes], tuple(charsets)


# RFC 5322 4.5.3 obsolete field names: blanks between a field's name and its colon. Postfix
# (is_header) and MUAs read such a line as a field; Python's parser ends the header there, and
# the rest of the header (the subject, the MIME structure) becomes body text (review I1). The
# copy it parses has the blanks removed; possessive runs keep it linear.
_OBS_FIELD_NAME = re.compile(rb"(?m)^([!-9;-~]++)[ \t]++:")


def parser_copy(header: bytes) -> bytes:
    """The header block as Python's parser is given it: ``name WSP* :`` at the start of a
    line becomes ``name:``. Only that copy: the forwarded message, the header rules' text
    and the author reader keep the fields as written."""
    return _OBS_FIELD_NAME.sub(rb"\1:", header)


def _without_open_boundary(data: bytes) -> bytes:
    """``data``, which was cut anywhere, without a last line that may be the start of a
    boundary line: it would count as a line of the part before it."""
    last = data.rfind(b"\n") + 1
    return data[:last] if data.startswith(b"-", last) else data


def parse_message(reader: BinaryIO, max_body_bytes: int,
                  raw_limit: int = 1 << 20) -> ParsedMessage:
    """Parse the first ``raw_limit`` bytes read from ``reader`` (header and body start). The
    text of a body whose MIME structure does not parse is the body as it is written."""
    raw = reader.read(raw_limit)
    cut = len(raw) >= raw_limit
    end = _HEADER_END.search(raw)
    header_bytes = raw[:end.start()] if end else raw
    header_text = _unfold(header_bytes.decode("ascii", "surrogateescape"))
    copy = parser_copy(header_bytes)
    parser = email.parser.BytesParser(_class=_Mail, policy=email.policy.compat32)
    data = copy + raw[len(header_bytes):] if copy != header_bytes else raw
    max_body_bytes = max(0, max_body_bytes)
    written: str | None = None  # the body as it is written, if it does not parse
    try:
        msg = parser.parsebytes(data)
    except Exception:  # e.g. RecursionError on absurd nesting: the checks still see the text
        body = raw[end.end():] if end else b""
        written = body[:max_body_bytes].decode("utf-8", "replace")
        try:
            msg = parser.parsebytes(copy, headersonly=True)
        except Exception:
            return ParsedMessage((), "", (), 0, (), written, (), header_text)
    fields = tuple((name, _unfold(str(value))) for name, value in msg.raw_items())
    values: dict[str, list[str]] = {}
    for name, value in fields:
        values.setdefault(name.lower(), []).append(value)
    subject = _decode_subject(values["subject"][0]) if "subject" in values else ""
    body_text, charsets = _walk(msg, max_body_bytes)
    found = _returns(msg, lambda: email.parser.BytesParser(
        _class=_Sealed, policy=email.policy.compat32).parsebytes(
            _without_open_boundary(data) if cut else data), cut)
    # the From: fields as the author reader finds them (obs-from and UTF-8 included: Python's
    # parser drops "From :" lines), not as the email package does
    authors_values = _from_values(header_bytes)
    return ParsedMessage(
        fields=fields,
        subject=subject,
        from_addresses=from_addresses(authors_values),
        from_fields=len(authors_values),
        received=tuple(values.get("received", [])),
        body_text=body_text if written is None else written,
        charsets=charsets,
        header_text=header_text,
        returned=tuple(found.blocks),
        original_ids=tuple(found.original_ids),
    )


def normalize_subject(subject: str) -> str:
    """Subject key for the SameSubject check: reply/forward prefixes removed, then the first
    1000 characters, lower case, digit runs as ``#``, whitespace collapsed. The prefixes are
    stripped over the whole subject (review N2: capping first let a long run of prefixes or
    blanks push the subject out of the key); it runs on the event loop, so every step is
    linear (review I5)."""
    text = subject.lstrip()  # leading blanks first: they make the prefix match slower
    prefixes = _PREFIXES.match(text)
    if prefixes is not None:
        text = text[prefixes.end():].lstrip()
    text = _DIGITS.sub("#", text[:_SUBJECT_KEY_CHARS].lower())
    return _SPACE.sub(" ", text).strip()


HEADER_BLOCK_BYTES = 256 * 1024  # the session's header limit (asspng.proxy.session_data)


def header_block(txn: TransactionInfo) -> bytes:
    """The transaction's header block: the one the session read at the end of DATA, or else
    (a check run without a session) read from the buffered message. Message content: never
    logged."""
    if txn.header or txn.message is None:
        return txn.header
    try:
        head = txn.message.read_head(HEADER_BLOCK_BYTES)
    except (OSError, ValueError):
        return b""
    txn.header = split_header(head)[0]
    return txn.header


# ``From:`` values longer than this (all fields together) are not given to getaddresses: on
# 256 KiB of adversarial text it took up to 0.4 s here (scratchpad r33/getaddr_cost.py), on
# 4 KiB about 6 ms. Longer ones are scanned for their address candidates instead.
FALLBACK_FROM_BYTES = 4096
FALLBACK_FROM_FIELDS = 64  # more From: fields are scanned, too
# An address candidate: "@" and a domain, with the word before it as the local part (empty
# when the local part is quoted or absent, or the "@" follows another address: the domain is
# what names the author). Linear: a local part is only tried from the start of its run (the
# lookbehind) and taken whole (possessive), so a long run without "@" is read once, not once
# per position (that was quadratic: 40 KiB took 7 s).
_STOP = r"\s<>()\[\]\",;:@\\"
# The domain may be raw UTF-8 (RFC 6532): its non-ASCII characters belong to it (review I1).
_CANDIDATE = re.compile(
    rf"(?:(?<![^{_STOP}])([^{_STOP}]*+)|)@((?:[A-Za-z0-9]|[^\x00-\x7f])"
    r"(?:[A-Za-z0-9.-]|[^\x00-\x7f])*)")
_LOCAL_MAX = 64  # RFC 5321 4.5.3.1.1: a candidate keeps at most this much of its local part


def from_addresses(values: Sequence[str]) -> tuple[str, ...]:
    """The addresses of raw ``From:`` field values, domains in lower case: the one author
    extraction of the checks (ruling R34). Up to ``FALLBACK_FROM_FIELDS`` fields of at most
    ``FALLBACK_FROM_BYTES`` together are read as address lists (``getaddresses``); longer
    values, and lists that do not parse (Python's strict ``getaddresses`` then gives
    nothing), are scanned for ``local@domain`` candidates, and every candidate counts, also
    one in a comment or a display name: no padding can hide an author. Only when the raw
    text names no author at all, the RFC 2047 decoded text of values within the bound is
    scanned too (review N8: an address in an encoded word; a decoded display name never adds
    an author next to a raw one). Linear in the values' length. Message content: never
    logged."""
    within = (len(values) <= FALLBACK_FROM_FIELDS
              and sum(map(len, values)) <= FALLBACK_FROM_BYTES)
    if within:
        try:
            listed = _listed_addresses([_unfold(value) for value in values])
        except Exception:  # malformed address list
            listed = ()
        if any("@" in address for address in listed):  # an "address" without one is none
            # a bare word next to real addresses (an unquoted comma in a display name,
            # ``Doe, John <john@example.org>``) names no domain: no author (review R37 N1)
            return tuple(address for address in listed if "@" in address)
    found = _candidates("\n".join(values))
    if found or not within:
        return found
    return _candidates("\n".join(_decoded(value) for value in values))


def _candidates(text: str) -> tuple[str, ...]:
    return tuple(f"{(m.group(1) or '')[-_LOCAL_MAX:]}@{m.group(2).lower()}"
                 for m in _CANDIDATE.finditer(text))


def _decoded(value: str) -> str:
    """``value`` with its RFC 2047 encoded words decoded (as it is when it has none or they
    do not decode)."""
    try:
        return _decode_words(_unfold(value))
    except Exception:  # unknown charset, bad padding
        return value


def _from_values(header: bytes) -> list[str]:
    """The raw values of a header block's ``From:`` fields, decoded as UTF-8 (RFC 6532).
    Blanks before the colon are RFC 5322's obsolete syntax (4.5.3 obs-from), which Postfix and
    MUAs accept as From: (review C2): a receiver must read it too."""
    return raw_field_values(header, "From")


def author_addresses(header: bytes) -> tuple[str, ...]:
    """The author addresses (every ``From:`` field) of a header block, read on the event
    loop with ``from_addresses``: bounded by the session's header limit and linear (ruling
    R34: DMARC, local_spoof and the DKIM ranking never wait for the pooled parse)."""
    return from_addresses(_from_values(header))


def authors(txn: TransactionInfo) -> tuple[str, ...]:
    """The transaction's author addresses (``author_addresses`` of its header block), read
    once and kept on the transaction."""
    if txn.authors is None:
        txn.authors = author_addresses(header_block(txn))
    return txn.authors


# More distinct author domains than this are not looked up one by one (each costs up to two
# DNS queries): RFC 7489 6.6.1 lets a receiver reject a message with several authors, and
# such a message fails with the reject policy (ruling R34; legitimate mail has one author).
# The count is taken over the raw domains, before any IDNA work (ruling R36).
MAX_AUTHOR_DOMAINS = 10
# Only the first this many distinct raw author domains are validated and read by skeleton:
# a message naming more is malformed for DMARC and a hit for local_spoof (ruling R37b).
MAX_READ_AUTHORS = 64
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


@dataclass(frozen=True)
class AuthorDomains:
    """A message's author domains, read on the event loop with bounded IDNA work (ruling
    R36, review C1(a): raw UTF-8 authors cost up to 0.6 s per header through the codec).
    ``raw`` are the distinct raw domains (ASCII-lowercased, a final dot dropped), ``count``
    their number, the ``MAX_AUTHOR_DOMAINS`` rule's count. ``domains`` are the distinct
    valid normalised ones among the first ``MAX_READ_AUTHORS`` raw domains, in order; at
    most ten non-ASCII names are normalised (none when ``count`` is over
    ``MAX_AUTHOR_DOMAINS``).

    Ruling R37b: the set is USABLE only when it names at least one address, every address
    has a domain that is no address literal and normalises (IDNA 2008, UTS 46
    non-transitional with the STD3 rules) to LDH labels, and at most ``MAX_AUTHOR_DOMAINS``
    distinct domains; else ``malformed`` says why (DMARC then fails with ``reject``;
    ``local_spoof`` reads ``raw`` by skeleton)."""

    domains: tuple[str, ...]
    count: int
    raw: tuple[str, ...] = ()
    malformed: str = ""

    @property
    def too_many(self) -> bool:
        return self.count > MAX_AUTHOR_DOMAINS


_NO_DOMAIN = "an address without a domain"
_LITERAL = "an address literal"
_INVALID = "a domain that does not normalise"
_TOO_LONG = "a domain too long for DMARC"
# ``_dmarc.`` and a longer author domain exceed 253 characters: no record can exist there
# (dnspython refuses the query; ruling R38a: such an author is malformed, never temperror)
_DMARC_DOMAIN_MAX = 253 - len("_dmarc.")
_RAW_DOMAIN_MAX = 2 * 253


def usable_domain(name: str) -> str:
    """``name`` normalised when it is a usable sender domain (LDH labels, every ``xn--``
    label a valid A-label: review R37 C2), else "".

    Also "" for a raw name far longer than any domain, before any IDNA work: the sender chooses
    it, and 60 000 labels held up the event loop for a quarter of a second. The bound leaves
    room for names whose letters are written with separate accents."""
    if len(name) > _RAW_DOMAIN_MAX:
        return ""
    try:
        domain = normalize_domain(name)
    except AddressError:
        return ""
    return domain if is_ldh_domain(domain) and has_valid_a_labels(domain) else ""


def read_author_domains(addresses: Sequence[str]) -> AuthorDomains:
    """The ``AuthorDomains`` of ``addresses``. The raw domains are deduplicated before any
    normalisation (linear on the event loop)."""
    if not addresses:
        return AuthorDomains((), 0, malformed="no author")
    raws: dict[str, str | None] = {}  # its normalised form, "" (unusable) or None (non-ASCII)
    written: set[str] = set()  # the domains as written: a repeated one costs a set lookup
    problem = ""
    non_ascii = 0
    for address in addresses:
        at = address.rfind("@")
        if at < 0:
            problem = problem or _NO_DOMAIN
            continue
        raw = address[at + 1:]
        if raw in written:
            continue
        written.add(raw)
        plain = raw.isascii()
        raw = raw.lower() if plain else raw.translate(_ASCII_LOWER)
        if raw.endswith("."):
            raw = raw[:-1]
        if not raw:
            problem = problem or _NO_DOMAIN
            continue
        if raw in raws:
            continue
        if len(raws) >= MAX_READ_AUTHORS:  # malformed anyway: counted, not read
            raws[raw] = ""
        elif raw[0] == "[":
            raws[raw] = ""
            problem = problem or _LITERAL
        elif not plain:
            raws[raw] = None
            non_ascii += 1
        elif not is_ldh_domain(raw):  # ASCII, lowercased: LDH is normalised already
            raws[raw] = ""
            problem = problem or _INVALID
        elif len(raw) > _DMARC_DOMAIN_MAX:
            raws[raw] = ""
            problem = problem or _TOO_LONG
        elif "xn--" in raw:  # its A-labels are validated with the IDNA work (at most ten)
            raws[raw] = None
            non_ascii += 1
        else:
            raws[raw] = raw
    count = len(raws)
    if count > MAX_AUTHOR_DOMAINS:
        problem = f"more than {MAX_AUTHOR_DOMAINS} author domains"
    elif not count:
        problem = problem or "no author"
    if non_ascii and count <= MAX_AUTHOR_DOMAINS:  # else malformed anyway: no IDNA work
        for raw, domain in raws.items():
            if domain is None:
                domain = usable_domain(raw)
                if not domain:
                    problem = problem or _INVALID
                elif len(domain) > _DMARC_DOMAIN_MAX:
                    domain = ""
                    problem = problem or _TOO_LONG
                raws[raw] = domain
    if non_ascii:  # two raw spellings can normalise to one name
        domains = tuple(dict.fromkeys(domain for domain in raws.values() if domain))
    else:  # an ASCII raw domain is its own normalised name
        domains = tuple(domain for domain in raws.values() if domain)
    return AuthorDomains(domains, count, tuple(raws), problem)


def author_domains(addresses: Sequence[str]) -> tuple[str, ...]:
    """The distinct normalised domains of ``addresses`` (``read_author_domains``)."""
    return read_author_domains(addresses).domains


def transaction_author_domains(txn: TransactionInfo) -> AuthorDomains:
    """``read_author_domains`` of the transaction's authors, computed once."""
    if txn.author_domains is None:
        txn.author_domains = read_author_domains(authors(txn))
    return txn.author_domains


def authors_domains(txn: TransactionInfo) -> tuple[str, ...]:
    """The normalised domains of the transaction's authors (``transaction_author_domains``)."""
    return transaction_author_domains(txn).domains


async def parsed(ctx: CheckContext, budget_s: float = PARSE_TIMEOUT_S) -> ParsedMessage:
    """The transaction's parse result, computed once in the check pool and kept on the
    transaction. ``budget_s`` is the calling check's own timeout: the caller that starts the
    parse gives the pool job at most ``PARSE_TIMEOUT_S`` and a margin less than its budget,
    so the parse ends before the engine would end the check (review I7). The job counts for
    the client network (ruling R33).

    Ruling R34: a parse that could not run or end in time (a full pool, no thread in time,
    whoever's load held it back, the budget) or could not read the message raises
    ``Unevaluated`` (maillog ``content=unevaluated``): every content check that needs it is
    then not evaluated, and the message is tempfailed when one of them is in block or score
    mode."""
    txn = ctx.txn
    assert txn is not None and txn.message is not None
    assert ctx.lookups is not None and ctx.services is not None
    if txn.parsed is not None:
        return txn.parsed
    buffer = txn.message
    lookups = ctx.lookups
    pool = ctx.services.pool
    limit = int(str(ctx.config.get("regex.max_body_bytes")))
    timeout_s = wait_budget(min(PARSE_TIMEOUT_S, budget_s))
    net = admission_net(ctx)

    async def compute() -> ParsedMessage:
        try:
            reader = buffer.open_reader()  # on the event loop: the pool thread never
        except (OSError, ValueError):      # touches the buffer
            raise Unevaluated("the message could not be read", "content") from None
        try:
            return await pool.run(_parse_and_close, reader, limit, timeout_s=timeout_s,
                                  net=net)
        except asyncio.CancelledError:  # the job may never run (closing the reader under a
            reader.close()              # running job just fails that job)
            raise
        except PoolBusy:
            reader.close()
            raise Unevaluated("the check pool is full", "content") from None
        except TimeoutError:
            reader.close()
            raise Unevaluated("the message parse did not end in time", "content") from None
        except Exception:
            reader.close()
            raise Unevaluated("the message could not be read", "content") from None

    key = f"t{txn.number}:parsed"
    lookups.start(key, compute)
    result = await lookups.get(key)
    assert isinstance(result, ParsedMessage)
    txn.parsed = result
    return result


def _parse_and_close(reader: BinaryIO, max_body_bytes: int) -> ParsedMessage:
    try:
        return parse_message(reader, max_body_bytes)
    except (ValueError, OSError):
        if reader.closed:  # the caller gave up and closed the reader; nobody awaits this
            return ParsedMessage((), "", (), 0, (), "", (), "")
        raise
    finally:
        reader.close()
