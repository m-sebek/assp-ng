# SPDX-License-Identifier: GPL-3.0-or-later
"""One parsed view of the buffered message, shared by the header and body checks.

``parse_message`` is synchronous and runs in the check pool; it works on a private reader
(``MessageBuffer.open_reader``), never on the buffer itself. Message content never goes to a
log or an exception message.
"""
from __future__ import annotations

import asyncio
import binascii
import codecs
import email.charset
import email.header
import email.utils
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from itertools import islice, product
from typing import TYPE_CHECKING, Any, BinaryIO

from asspng.checks.base import Unevaluated, wait_budget
from asspng.checks.mime import (
    BASE64,
    MAX_ENCODED_LEVELS,
    MAX_PARTS,
    Part,
    Structure,
    decode_base64,
    has_codec,
    header_and_body,
    header_fields,
    read_structure,
    unfold,
)
from asspng.checks.pool import PoolBusy
from asspng.checks.relay import admission_net
from asspng.checks.words import encoded_words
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
# Every reply and forward prefix at the start, in one pass. The optional counter carries its
# own trailing blanks, so no two blank runs meet and a failed match backtracks linearly.
_PREFIXES = re.compile(r"(?:\s*(?:re|fwd|fw|aw|wg|sv|odp)\s*(?:\[\d*\]\s*)?:\s*)+",
                       re.IGNORECASE)
_SUBJECT_KEY_CHARS = 1000  # the subject is only hashed: its start is key enough
_DIGITS = re.compile(r"\d+")
_SPACE = re.compile(r"\s+")
_NO_BYTE = re.compile("[\ud800-\udc7f\udd00-\udfff]")  # surrogateescape uses the others
_HEADER_END = re.compile(rb"\r?\n\r?\n")
_FOLD = re.compile(rb"\r?\n[ \t]+")
# What a bounce or a read receipt brings back (spec 8.3): collected within these limits
RETURNED_BLOCKS = 5
RETURNED_BLOCK_BYTES = 64 * 1024
ORIGINAL_IDS = 5
_ORIGINAL_ID_CHARS = 998  # RFC 5322 line length: no Message-ID is longer
# message/* parts that hold the header of a returned message
_MESSAGE_RETURNS = frozenset({"message/rfc822", "message/global", "message/rfc822-headers",
                              "message/global-headers"})
_NOTIFICATIONS = frozenset({"message/disposition-notification",
                            "message/global-disposition-notification"})
# So much of a subject is decoded: Python's reader of encoded words is quadratic
_DECODED_SUBJECT_CHARS = 64 * 1024
# The charset of an encoded word with a language tag (RFC 2231 5)
_LANGUAGE = re.compile(r"=\?([^?*]*+)\*[^?]*+\?(?=[bBqQ]\?)")
# A body read without its structure: empty lines end a paragraph, and dashes at a line's start
_PARAGRAPH_END = re.compile(rb"\r?\n(?:--|(?:[ \t]*+\r?\n)++)")
_MIN_BASE64 = 8  # shorter paragraphs are words
_BASE64_LINES = BASE64 + b"=\r\n"
_CONTROLS = bytes(set(range(32)) - set(b"\t\n\f\r\x1b"))  # iso-2022 text has escapes
_FIRST_WORD = re.compile(r"""[\s"']*+([^\s;"'()]++)""")
_CHARSET = re.compile(rb"charset\*?[ \t]*+=[ \t]*+\"?([!#-&(-:<-~]{1,64})", re.IGNORECASE)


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
    exceeded: str = ""  # the limit that the structure of the message passes (check mime_limits)


def _readable(text: str) -> str:
    """Replace surrogate-escaped (non-UTF-8) bytes by U+FFFD, and the surrogates that stand
    for no byte, as utf-7 decodes them."""
    text = _NO_BYTE.sub("\ufffd", text)
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


_UNDECODED = "unknown-8bit"  # the email package's own name for bytes of an unknown charset


def _known_words(value: str) -> Iterator[tuple[Any, str | None]]:
    """The RFC 2047 words of ``value``, up to the first one with an unknown charset: there it
    raises."""
    for word, charset in encoded_words(value):
        codec = email.charset.Charset(charset).input_codec if charset else None
        if codec and codec != _UNDECODED and not has_codec(codec):
            raise LookupError("unknown charset")
        yield word, charset


def _decode_words(value: str) -> str:
    """``value`` with its RFC 2047 encoded words decoded; raises for what does not decode."""
    return str(email.header.make_header(_known_words(_LANGUAGE.sub(r"=?\1?", value))))


def _decode_subject(value: str) -> str:
    end = len(value)
    if end > _DECODED_SUBJECT_CHARS:
        end = value.rfind(" ", 0, _DECODED_SUBJECT_CHARS) + 1 or _DECODED_SUBJECT_CHARS
    try:
        text = _decode_words(value[:end]) + value[end:]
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


def _codec(charset: str) -> str:
    """The charset that text is decoded with: ``charset``, or the first word in it (a comment
    may follow, or a parameter without its semicolon). UTF-8 if that is unknown, or ASCII: text
    with other bytes in it is in UTF-8 most of the time."""
    if not has_codec(charset):
        word = _FIRST_WORD.match(charset)
        charset = word[1] if word else ""
    if has_codec(charset) and codecs.lookup(charset).name != "ascii":
        return charset
    return "utf-8"


def _decode(data: bytes, charset: str) -> str:
    try:
        return data.decode(_codec(charset), "replace")
    except Exception:  # a codec that cannot replace what it does not know
        return data.decode("utf-8", "replace")


class _Text:
    """The text that the rules are searched in: at most ``room`` characters."""

    def __init__(self, room: int) -> None:
        self._room = room
        self._texts: list[str] = []
        self._length = 0

    def add(self, data: bytes, charset: str) -> None:
        if not self.is_full:
            text = _decode(data, charset)[:self._room - self._length]
            self._texts.append(text)
            self._length += len(text) + 1

    @property
    def is_full(self) -> bool:
        return self._length >= self._room

    def __str__(self) -> str:
        return "\n".join(self._texts)[:self._room]


def _body_text(structure: Structure, charsets: Sequence[str], room: int) -> str:
    """The text that a reader of the message sees (message reading design, 4): first
    what is shown as the message, then what is attached to it as text, and at last what else
    can be read where the message is unclear."""
    text = _Text(room)
    leaves = [part for part in structure.parts if not part.container]
    for part in leaves:
        if part.is_text and not part.attachment:
            text.add(part.content(), part.charset)
    for part in leaves:
        if part.is_report or part.is_text and part.attachment:
            text.add(part.content(), part.charset)
        if part.is_report or part.is_text:
            for other in part.other_readings():
                text.add(other, part.charset)
    named = next((name for name in map(_codec, charsets)
                  if codecs.lookup(name).name != "utf-8"), "")
    for message in structure.unclear:
        if text.is_full:
            break
        body = header_and_body(message)[1]
        readings = [*_without_structure(message.lower(), body), body]
        for found, charset in product(readings, filter(None, ("utf-8", named))):
            if found is not body or _decode(body, charset).strip() not in str(text):
                text.add(found, charset)
    return str(text)


def _without_structure(names: bytes, body: bytes, levels: int = MAX_ENCODED_LEVELS
                       ) -> Iterator[bytes]:
    """What the encodings named in ``names`` make of ``body``, wherever its parts are: every
    paragraph that is text in base64 (it may hold encoded text again), then all of it as
    quoted-printable."""
    if b"base64" in names and levels:
        for paragraph in _paragraphs(body):
            found = decode_base64(paragraph)
            if _is_text(paragraph, found):
                yield found
                yield from _without_structure(found.lower(), found, levels - 1)
    if b"quoted-printable" in names:
        yield binascii.a2b_qp(body)


def _paragraphs(body: bytes) -> Iterator[bytes]:
    """Those that are long enough. One by one: a single call for all of them would hold the
    interpreter, and with it the event loop, for a tenth of a second."""
    start = 0
    for end in _PARAGRAPH_END.finditer(body):
        if end.start() - start >= _MIN_BASE64:
            yield body[start:end.start()].strip()
        start = end.end()
    yield body[start:].strip()


def _is_text(written: bytes, found: bytes) -> bool:
    """Whether ``written`` was text in base64 and ``found`` is that text. Other bytes give one
    control character in nine; a few of them prove little, so there ``written`` must be clean."""
    if (len(found) - len(found.translate(None, _CONTROLS))) * 50 > len(found):
        return False
    return len(found) >= 64 or len(written.translate(None, _BASE64_LINES)) * 20 <= len(written)


def _charsets(structure: Structure) -> tuple[str, ...]:
    found = [part.charset for part in structure.parts if part.charset]
    named = (match[1].decode("ascii").lower() for message in structure.unclear
             for match in _CHARSET.finditer(message))
    found += dict.fromkeys(name for name in islice(named, MAX_PARTS) if name not in found)
    return tuple(found)


def _returns(parts: Sequence[Part]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """What a message brings back (spec 8.3): the header blocks of returned messages and the
    ``Original-Message-ID`` values of disposition notifications. A returned message comes
    before what is nested in it, so the limits keep the outer ones. Text from a stranger: it
    may have surrogates."""
    blocks: list[str] = []
    original_ids: list[str] = []
    for part in parts:
        if part.content_type in _NOTIFICATIONS:
            if len(original_ids) < ORIGINAL_IDS:
                original_ids += _original_ids(part.content())
        elif len(blocks) < RETURNED_BLOCKS:
            header = part.enclosed if part.content_type in _MESSAGE_RETURNS else None
            if part.content_type == "text/rfc822-headers":
                header = header_and_body(part.content())[0]
            if header and (block := _header_lines(header)):
                blocks.append(block)
    return tuple(blocks), tuple(original_ids[:ORIGINAL_IDS])


def _header_lines(header: bytes) -> str:
    """One unfolded ``name: value`` line per field, at most ``RETURNED_BLOCK_BYTES``, read as
    UTF-8 whatever charset the sender names (some codecs are quadratic)."""
    lines: list[bytes] = []
    room = RETURNED_BLOCK_BYTES
    for name, value in header_fields(header):
        lines.append(b"%b: %b" % (name[:room], _FOLD.sub(b" ", value[:room]).strip(b" \t\r\n")))
        room -= len(lines[-1]) + 1
        if room <= 0:
            break
    return b"\n".join(lines)[:RETURNED_BLOCK_BYTES].decode("utf-8", "surrogateescape")


def _original_ids(report: bytes) -> list[str]:
    values = (unfold(value.decode("utf-8", "surrogateescape").lstrip(" \t")[:_ORIGINAL_ID_CHARS])
              for name, value in header_fields(report) if name.lower() == b"original-message-id")
    return list(islice(filter(None, values), ORIGINAL_IDS))


def parse_message(reader: BinaryIO, max_body_bytes: int,
                  raw_limit: int = 1 << 20) -> ParsedMessage:
    """Parse the first ``raw_limit`` bytes read from ``reader`` (header and body start), in a
    time that depends on their number only."""
    raw = reader.read(raw_limit)
    end = _HEADER_END.search(raw)
    header = raw[:end.start()] if end else raw
    try:
        structure = read_structure(raw)
    except Exception:  # a defect of the reader must not hide the text
        structure = Structure((), (raw,), "")
    fields = tuple((name.decode("ascii"), unfold(value.decode("ascii", "surrogateescape")))
                   for name, value in header_fields(header))
    values: dict[str, list[str]] = {}
    for name, value in fields:
        values.setdefault(name.lower(), []).append(value)
    charsets = _charsets(structure)
    returned, original_ids = _returns(structure.parts)
    # the From: fields as the author reader finds them (obs-from and UTF-8 included)
    authors_values = _from_values(header)
    return ParsedMessage(
        fields=fields,
        subject=_decode_subject(values["subject"][0]) if "subject" in values else "",
        from_addresses=from_addresses(authors_values),
        from_fields=len(authors_values),
        received=tuple(values.get("received", [])),
        body_text=_body_text(structure, charsets, max(0, max_body_bytes)),
        charsets=charsets,
        header_text=unfold(header.decode("ascii", "surrogateescape")),
        returned=returned,
        original_ids=original_ids,
        exceeded=structure.exceeded,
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
            listed = _listed_addresses([unfold(value) for value in values])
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
        return _decode_words(unfold(value))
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
