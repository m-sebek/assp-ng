# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM verification (RFC 6376) with dkimpy. Everything here blocks: the proxy runs it in its
DKIM worker processes (``asspng.auth.dkim_pool``, ruling R31), never on the event loop or in
one of its threads, because dkimpy holds the GIL for its whole linear work in C.

Result mapping per signature (dkimpy swallows key lookup failures into ``False``, so the DNS
function is wrapped to learn what happened):

- ``pass``: the signature verifies.
- ``fail``: the key was found and valid but the signature does not match (body hash
  mismatch, or the signed headers altered).
- ``temperror``: the DNS function raised (timeout, SERVFAIL, resolver failure), or the job's
  deadline passed before the signature was verified.
- ``permerror``: no key record (NXDOMAIN or no TXT record), a key name that is not a valid
  domain name, a malformed key record (``KeyFormatError``), a key shorter than the minimum
  (``KeyFormatError``), a malformed signature (``ValidationError``, ``MessageFormatError``,
  ``ParameterError``), an unknown key type, a body variant over the limit (below), or any
  other ``DKIMException``.

The key lookup is our own (``resolve_txt``): dkimpy's swallows SERVFAIL into "no key", which
would turn our resolver's trouble into a definitive ``permerror``. dkimpy logs to a logger of
its own that writes nothing: its messages carry sender-chosen text (the ``s=`` and ``d=``
tags), and one per message would flood the log.

A job has one deadline for all its signatures (re-review N1): the sender writes the ``d=`` and
``s=`` of every signature, so its own name servers answer the key lookups and can make them
hang. Each lookup gets at most the time left; the signatures not reached in time are
``temperror``; the job always returns one result per signature it considered, so slow
name servers cannot turn a message's DKIM into "not evaluated". The caller ranks the
signatures (ruling R28b): those of our local domains first (their keys live in our own DNS),
then those aligned with the ``From:`` domain (in the author domain's DNS), then the rest. A
forger controls neither of the first two groups' name servers, so its slow signatures can
only push out signatures of the third group, which neither DMARC nor ``local_spoof`` reads.
A signature field over the size bounds (ruling R29, ``MAX_SIGNATURE_BYTES`` and the others
below) is ``permerror`` and never reaches dkimpy, whose tag regexes are quadratic in a run of
folding whitespace.

Memory and CPU are linear in the message (ruling R31). ``split_message`` splits only the
header into lines; the body stays a slice of the message. The body hash is ours
(``body_hash``): the body is canonicalised in pieces of about 16 KiB with dkimpy's own
functions, so the memory it needs does not grow with the body (dkimpy's ``re.sub`` over a
whole 50 MiB body allocated gigabytes), with exactly dkimpy's result. It is computed once
per distinct body variant (body canonicalisation, hash algorithm, ``l=``) of a message and
reused for every signature of that variant. At most ``max_body_variants`` variants are
hashed per message; a signature that needs another one is ``permerror`` ("too many body
variants"). The ranking above decides which signatures get the variants.
"""
from __future__ import annotations

import base64
import logging
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, cast

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
import dkim.util  # type: ignore[import-untyped]
import dns.exception
import dns.name
import dns.resolver

from asspng.auth.results import DkimSignature

_MIN_KEY_BITS = 1024
_QUERY_TIME_S = 5.0
DEFAULT_BODY_VARIANTS = 2

# Ruling R29: size bounds of a DKIM-Signature field. A field over any of them is permerror
# and never reaches dkimpy: dkimpy splits h= with re.split(br"\s*:\s*") and checks b= with
# re.match(br"[\s0-9A-Za-z+/]+[\s=]*$"), both quadratic in a run of (folding) whitespace and
# holding the GIL (a 200 KiB run in h= took 40 s here, freezing every session). dkimpy parses
# a signature's tags only in verify(idx), for that index (verify_headerprep), so leaving an
# over-bound field unverified keeps it from dkimpy's regexes. Measured with dkimpy 1.1.8 on
# Python 3.13 (scratchpad r29/bounds.py), worst-case shapes at the bounds: a whitespace run of
# 64 between single characters over a whole 8 KiB value costs 1.1 ms (h=) and 2.7 ms (b=); a
# run of 128 would cost 5.3 ms. Genuine fields stay well inside: dkimpy's RSA-4096 field is
# 903 bytes, an oversigned h= of 40 names about 450, folding runs 3-10 bytes. The h= count
# bounds dkimpy's select_headers, which walks the header once per name: 64 names over the
# about 50 000 fields that fit in a 256 KiB header take about 0.19 s of interruptible Python.
MAX_SIGNATURE_BYTES = 8192  # the raw field value, folding included
MAX_WHITESPACE_RUN = 64  # bytes of space, tab, CR, LF, FF or VT in a row
MAX_SIGNED_NAMES = 64  # names in h=
_WHITESPACE_RUN = re.compile(rb"[ \t\r\n\f\v]+")


def _over_bound(field: bytes) -> bool:
    """Whether a DKIM-Signature field value (as dkimpy's header split keeps it: the raw
    bytes after the colon, folding included, ending in CRLF) is over a size bound (ruling
    R29). Linear: the length first, then one scan for whitespace runs, then dkimpy's linear
    tag split."""
    value = field[:-2] if field.endswith(b"\r\n") else field  # not the field's own CRLF
    if len(value) > MAX_SIGNATURE_BYTES:
        return True
    if any(len(run.group()) > MAX_WHITESPACE_RUN for run in _WHITESPACE_RUN.finditer(value)):
        return True
    try:
        names = cast(bytes, dkim.util.parse_tag_value(value).get(b"h", b""))
    except Exception:
        return False  # malformed: dkimpy says permerror itself, cheaply (bounded size)
    return names.count(b":") + 1 > MAX_SIGNED_NAMES


# Ruling R30: the dkimpy functions that are super-linear on message data are replaced at
# import by linear equivalents with exactly dkimpy's results (property tests compare them with
# the originals, kept below). The audit of every dkimpy regex and loop on message data, with
# measurements, is in the fix-wave report ("R30").
# - dkim.canonicalization.strip_trailing_whitespace (relaxed body canonicalisation) is
#   re.sub(b"[\t ]+\r\n", b"\r\n", body): quadratic in a run of blanks not followed by CRLF,
#   holding the GIL (40 000 blanks took 3.2 s; a 1 MiB run would take about half an hour).
#   Relaxed.canonicalize_body looks the name up in dkim.canonicalization; no other dkimpy
#   module imports it by name.
# - dkim.rfc822_parse (dkim.DKIM(message) -> set_message) appends every continuation line to
#   its field with a bytes concatenation: quadratic in one field's continuation lines (0.27 s
#   for the 87 000 that fit in the session's 256 KiB header). DomainSigner.set_message looks
#   the name up in the dkim module. Ruling R31: it also split the whole message, body
#   included, into one object per line (up to about 12 times the message in memory); the
#   replacement splits only the header.
_DKIMPY_STRIP_TRAILING_WHITESPACE = dkim.canonicalization.strip_trailing_whitespace
_DKIMPY_RFC822_PARSE = dkim.rfc822_parse
_FIELD_NAME = re.compile(rb"([\x21-\x7e]+?):")  # dkimpy's own, anchored by match()
_LEADING_BREAK = re.compile(rb"\r?\n")  # dkimpy's line break, at the start: no header
_EMPTY_LINE = re.compile(rb"\n\r?\n")  # a line break right after a line break


def strip_trailing_whitespace(content: bytes) -> bytes:
    """dkimpy's relaxed body step, linear: the blanks (space, tab) right before every CRLF
    are removed; the text after the last CRLF stays as it is."""
    lines = content.split(b"\r\n")
    last = lines.pop()
    return b"\r\n".join([line.rstrip(b" \t") for line in lines] + [last])


def split_message(message: bytes | bytearray) -> tuple[list[list[bytes]], int]:
    """dkimpy's header split (``rfc822_parse``) and the offset where the body starts in
    ``message``. dkimpy splits the whole message at every ``\\r?\\n`` and ends the header at
    the first empty line; here only the header part is split, so the cost is linear in the
    header. It raises what dkimpy raises, in the same cases: ``IndexError`` for a leading
    continuation line and ``MessageFormatError`` for a line that is not a field."""
    leading = _LEADING_BREAK.match(message)
    if leading is not None:
        return [], leading.end()
    empty = _EMPTY_LINE.search(message)
    if empty is None:  # no empty line: everything is header (the session refuses that)
        head, start = bytes(message), len(message)
    else:  # the head ends with the break before the empty line: its last line is empty
        head, start = bytes(message[:empty.start() + 1]), empty.end()
    fields: list[tuple[bytes, list[bytes]]] = []
    for line in re.split(b"\r?\n", head):
        if len(line) == 0:  # the end of the header
            break
        if line[0] in (0x09, 0x20):
            fields[-1][1].append(line + b"\r\n")  # IndexError first, as in dkimpy
        else:
            m = _FIELD_NAME.match(line)
            if m is not None:
                fields.append((m.group(1), [line[m.end(0):] + b"\r\n"]))
            elif not line.startswith(b"From "):
                raise dkim.MessageFormatError(  # %r of bytes is what dkimpy's %s gives
                    "Unexpected characters in RFC822 header: %r" % (line,))
    return [[name, b"".join(parts)] for name, parts in fields], start


def _line_breaks(data: bytes) -> bytes:
    """``data`` with every ``\\r?\\n`` turned into CRLF, as dkimpy's split and join do: each
    LF gets exactly one CR before it. Two linear passes in C."""
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def rfc822_parse(message: bytes) -> tuple[list[list[bytes]], bytes]:
    """dkimpy's ``rfc822_parse``, linear in time and memory: the header split of
    ``split_message`` and the body with dkimpy's line breaks."""
    fields, start = split_message(message)
    return fields, _line_breaks(message[start:])


dkim.canonicalization.strip_trailing_whitespace = strip_trailing_whitespace
dkim.rfc822_parse = rfc822_parse


# --- the body hash (ruling R31) --------------------------------------------------------------

PIECE_BYTES = 16 * 1024  # re.sub in compress_whitespace needs up to 70 times a piece
_BLANKS = b" \t"
_RUN_ENDS = frozenset(b" \t\r\n")  # a cut before one of these after a blank splits a run
_NOT_BLANK = re.compile(rb"[^ \t]")
_PAIRS_REVERSED = re.compile(rb"(?:\n\r)*")  # CRLF pairs at the end of a reversed text
_CRLF_BLOCK = b"\r\n" * 32768


def _pieces(body: bytes | bytearray | memoryview, relaxed: bool, size: int
            ) -> Iterator[bytes]:
    """``body`` (raw, before dkimpy's line breaks) in pieces of about ``size`` bytes that
    canonicalise on their own exactly as within the whole body: a cut never separates a CR
    from its LF and, for relaxed canonicalisation, never falls inside a run of blanks or
    between a run and the CR or LF after it. A run the cut would split is replaced by one
    blank, which both relaxed steps treat like the run (removed before a line break,
    compressed to one blank elsewhere), so every piece stays bounded."""
    n = len(body)
    pos = 0
    while pos < n:
        cut = pos + size
        if cut >= n:
            yield bytes(body[pos:n])
            return
        if body[cut - 1] == 0x0D and body[cut] == 0x0A:
            cut += 1  # the CRLF stays in one piece
        elif relaxed and body[cut - 1] in _BLANKS and body[cut] in _RUN_ENDS:
            head = bytes(body[pos:cut]).rstrip(_BLANKS)  # what precedes the run
            found = _NOT_BLANK.search(body, cut)
            end = n if found is None else found.start()
            tail = bytearray()
            if end < n and body[end] == 0x0D:  # a CR after the run stays with it,
                tail.append(0x0D)
                end += 1
            if end < n and body[end] == 0x0A:  # and so does an LF
                tail.append(0x0A)
                end += 1
            yield head + b" " + bytes(tail)
            pos = end
            continue
        yield bytes(body[pos:cut])
        pos = cut


def body_hash(body: bytes | bytearray | memoryview, body_algorithm: Any,
              hasher: Callable[[], Any], length: int | None,
              piece_bytes: int = PIECE_BYTES) -> bytes:
    """The digest dkimpy compares with a signature's ``bh=``: ``hasher`` over the first
    ``length`` bytes (all without ``length``) of ``body_algorithm``'s canonical form of
    ``body``. ``body`` is the raw message after the header (``split_message``) and
    ``body_algorithm`` dkimpy's ``Simple`` or ``Relaxed``. Computed in pieces with dkimpy's
    own functions, so the memory beyond ``body`` is bounded by the piece size.

    dkimpy canonicalises ``R`` (the body with its line breaks; relaxed: without the blanks
    before each CRLF and every other run of blanks compressed) and then keeps one CRLF of
    the CRLF pairs at its end, adding one when there is none. The result is always ``E`` +
    CRLF, where ``E`` is ``R`` without its trailing CRLF pairs, except that relaxed turns a
    bare CRLF into nothing. So the pairs at the end of each piece are held back until
    something else follows them."""
    h = hasher()
    left = length  # bytes of the canonical body still to hash; None: all

    def emit(data: bytes) -> bool:
        """Hash ``data`` within ``length``; False once ``length`` bytes are hashed."""
        nonlocal left
        if left is not None:
            data = data[:left]
            left -= len(data)
        h.update(data)
        return left is None or left > 0

    relaxed = body_algorithm is dkim.canonicalization.Relaxed
    pending = 0  # CRLF pairs held back
    seen = False  # E is not empty
    more = left is None or left > 0
    for raw in _pieces(body, relaxed, piece_bytes) if more else ():
        piece = _line_breaks(raw)
        if relaxed:
            piece = dkim.canonicalization.compress_whitespace(strip_trailing_whitespace(piece))
        tail = piece[len(piece.rstrip(b"\r\n")):]
        pairs = _PAIRS_REVERSED.match(tail[::-1]).end() // 2  # type: ignore[union-attr]
        core = piece[:len(piece) - 2 * pairs]
        if not core:
            pending += pairs
            continue
        while pending and more:
            block = min(pending, len(_CRLF_BLOCK) // 2)
            pending -= block
            more = emit(_CRLF_BLOCK[:2 * block])
        if more:
            more = emit(core)
        if not more:
            return cast(bytes, h.digest())
        pending, seen = pairs, True
    if more and (seen or not relaxed):
        emit(b"\r\n")
    return cast(bytes, h.digest())


class BodyVariantLimit(dkim.DKIMException):  # type: ignore[misc]
    """A signature needs a body variant beyond ``max_body_variants``."""


class _Verifier(dkim.DKIM):  # type: ignore[misc]
    """dkimpy's verifier over ``split_message`` and ``body_hash``: the body is never split
    into lines or canonicalised as a whole, and each body variant is hashed once."""

    def __init__(self, message: bytes | bytearray, *, max_body_variants: int,
                 **kwargs: Any) -> None:
        self.max_body_variants = max_body_variants
        self.body_hashes: dict[tuple[object, ...], bytes] = {}
        self._message: bytes | bytearray = b""
        self._body_start = 0
        super().__init__(message, **kwargs)

    def set_message(self, message: bytes | bytearray | None) -> None:
        super().set_message(None)  # dkimpy's reset of the per-message state
        if message:
            self.headers, self._body_start = split_message(message)
            self._message = message
        self.body = None  # dkimpy must never canonicalise the body itself

    def _body_hash(self, body_algorithm: Any, hasher: Callable[[], Any],
                   length: int | None) -> bytes:
        variant = (body_algorithm, hasher, length)
        found = self.body_hashes.get(variant)
        if found is not None:
            return found
        if len(self.body_hashes) >= self.max_body_variants:
            raise BodyVariantLimit("too many body variants")
        body = memoryview(self._message)[self._body_start:]
        found = self.body_hashes[variant] = body_hash(body, body_algorithm, hasher, length)
        return found

    def verify_sig_process(self, sig: dict[bytes, bytes], include_headers: list[bytes],
                           sig_header: tuple[bytes, bytes], dnsfunc: Any) -> Any:
        """dkimpy's own, with the body hash from ``_body_hash``: dkimpy's steps before its
        body hash are repeated here in its order (they raise what dkimpy raises), the hash
        is compared as dkimpy compares it, and dkimpy then checks the rest of the signature
        without ``bh=`` (so it skips its own body step)."""
        if b"bh" not in sig:  # dkimpy's validation requires it; nothing to precompute
            return super().verify_sig_process(sig, include_headers, sig_header, dnsfunc)
        if self.tlsrpt == "strict" and not self.seqtlsrpt:
            raise dkim.ValidationError("Message is tlsrpt and Service Type is not tlsrpt")
        if not self.tlsrpt and self.seqtlsrpt:
            raise dkim.ValidationError("Message is not tlsrpt and Service Type is tlsrpt")
        try:
            policy = dkim.CanonicalizationPolicy.from_c_value(sig.get(b"c", b"simple/simple"))
        except dkim.InvalidCanonicalizationPolicyError as e:
            raise dkim.MessageFormatError("invalid c= value: %s" % e.args[0])
        hasher = dkim.HASH_ALGORITHMS[sig[b"a"]]
        length = int(sig[b"l"]) if b"l" in sig and not self.tlsrpt else None
        bodyhash = self._body_hash(policy.body_algorithm, hasher, length)
        try:
            bh = base64.b64decode(re.sub(rb"\s+", b"", sig[b"bh"]))
        except TypeError as e:
            raise dkim.MessageFormatError(str(e))
        if bodyhash != bh:
            raise dkim.ValidationError(
                "body hash mismatch (got %r, expected %r)" %  # dkimpy's %s of bytes
                (base64.b64encode(bodyhash), sig[b"bh"]))
        rest = {tag: value for tag, value in sig.items() if tag != b"bh"}
        return super().verify_sig_process(rest, include_headers, sig_header, dnsfunc)


def _quiet_logger() -> logging.Logger:
    """A logger for dkimpy that writes nothing anywhere, whatever the root logger does."""
    logger = logging.getLogger("asspng.auth.dkim.dkimpy")
    logger.propagate = False
    logger.setLevel(logging.CRITICAL + 1)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


_QUIET = _quiet_logger()


def resolve_txt(name: bytes, timeout: float = 5) -> bytes | None:
    """dkimpy's DNS function: the key record at ``name``, the strings of its first TXT record
    joined. It runs in the worker. ``None`` (no key: ``permerror``) when the name does not
    exist, has no TXT record or is not a valid domain name (the signature's ``s=`` and ``d=``
    are the sender's). Every other failure raises, so the signature is a ``temperror``:
    SERVFAIL from every server, a timeout, no resolver configuration, a socket error."""
    try:
        qname = dns.name.from_text(name.decode("ascii"))
    except (UnicodeDecodeError, dns.exception.DNSException):
        return None
    try:
        answer = dns.resolver.resolve(qname, "TXT", lifetime=timeout, search=False,
                                      raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return None
    for rdata in answer.rrset or ():
        return b"".join(rdata.strings)
    return None


# The key lookup dkimpy uses; tests replace it (the autouse fixture in tests/conftest.py).
txt_lookup: Callable[..., bytes | None] = resolve_txt


def default_dns(name: bytes, timeout: float = 5) -> bytes | None:
    return txt_lookup(name, timeout=timeout)  # looked up at call time: tests patch it


def _tags(header: bytes) -> tuple[str, str]:
    """The lower-cased ``d=`` and the ``s=`` of a signature header; "" for what is missing."""
    try:
        tags = dkim.util.parse_tag_value(header)
    except Exception:
        return "", ""
    domain = tags.get(b"d", b"").decode("ascii", "replace").strip().lower()
    selector = tags.get(b"s", b"").decode("ascii", "replace").strip()
    return domain, selector


def _verify_one(d: Any, idx: int, dnsfunc: Callable[..., bytes | None],
                deadline: float) -> str:
    state = {"lookup": "none"}  # none, error, missing, bad, ok

    def probe(name: bytes, timeout: float = 5) -> bytes | None:
        state["lookup"] = "error"
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the DKIM job's deadline passed")
        txt = dnsfunc(name, timeout=min(timeout, left))
        if not txt:
            state["lookup"] = "missing"
            return None
        try:
            dkim.evaluate_pk(name, txt)
        except Exception:
            state["lookup"] = "bad"
            return txt
        state["lookup"] = "ok"
        return txt

    try:
        if d.verify(idx=idx, dnsfunc=probe):
            return "pass"
    except dkim.ValidationError as exc:
        # dkimpy reports a body hash mismatch (altered body) as a ValidationError.
        return "fail" if str(exc).startswith("body hash mismatch") else "permerror"
    except dkim.DKIMException:
        return "permerror"
    except Exception:
        return "temperror" if state["lookup"] == "error" else "permerror"
    return {"error": "temperror", "missing": "permerror", "bad": "permerror"}.get(
        state["lookup"], "fail")


@dataclass
class Signatures:
    """A parsed message: its verifier, its DKIM-Signature field values in header order and
    their ``(d=, s=)`` tags."""

    verifier: Any
    fields: list[bytes]
    tags: list[tuple[str, str]]


def parse_signatures(message: bytes | bytearray, *, timeout_s: float,
                     max_body_variants: int = DEFAULT_BODY_VARIANTS) -> Signatures | None:
    """The message's signatures; None when the message cannot be parsed (no signatures)."""
    try:
        d = _Verifier(message, max_body_variants=max_body_variants, logger=_QUIET,
                      minkey=_MIN_KEY_BITS, timeout=min(timeout_s, _QUERY_TIME_S))
        fields = [value for name, value in d.headers if name.lower() == b"dkim-signature"]
    except Exception:
        return None
    return Signatures(d, fields, [_tags(field) for field in fields])


def signature_order(tags: list[tuple[str, str]], priority: Callable[[str], int] | None,
                    max_signatures: int) -> list[int]:
    """The indexes of the signatures to verify: by the ``priority`` of their ``d=`` (lowest
    first), each rank in header order (a stable sort), at most ``max_signatures``."""
    order = list(range(len(tags)))
    if priority is not None:
        order.sort(key=lambda idx: priority(tags[idx][0]))
    return order[:max(0, max_signatures)]


def verify_signatures(found: Signatures, order: list[int],
                      lookup: Callable[..., bytes | None], deadline: float,
                      report: Callable[[int, str], None]) -> None:
    """Verify the signatures at ``order`` and ``report(position, result)`` each as soon as it
    is known; those not reached by ``deadline`` (``time.monotonic``) are not reported."""
    for pos, idx in enumerate(order):
        if _over_bound(found.fields[idx]):  # never passed to dkimpy (ruling R29)
            report(pos, "permerror")
            continue
        if time.monotonic() >= deadline:
            return  # the rest stay temperror: not verified in time
        try:
            result = _verify_one(found.verifier, idx, lookup, deadline)
        except Exception:
            result = "permerror"
        report(pos, result)


def verify_dkim(message: bytes | bytearray, *, max_signatures: int, timeout_s: float,
                dnsfunc: Callable[..., bytes | None] | None = None,
                priority: Callable[[str], int] | None = None,
                deadline: float | None = None,
                progress: list[DkimSignature] | None = None,
                max_body_variants: int = DEFAULT_BODY_VARIANTS) -> list[DkimSignature]:
    """Verify up to ``max_signatures`` DKIM-Signature fields of ``message`` in the order of
    the ``priority`` of their ``d=`` (lowest first), each rank in header order; without
    ``priority`` in header order. ``max_signatures`` applies after the ordering. All share
    one ``deadline`` (``time.monotonic``; default ``timeout_s`` from now): a key lookup gets
    at most the time left, and a signature not verified when it passes is ``temperror``.
    ``progress``, when given, holds the results as they are found (``temperror`` until
    verified). Never raises; an unparseable message gives an empty list. The worker
    processes run the same steps (``asspng.auth.dkim_worker``)."""
    lookup = dnsfunc if dnsfunc is not None else default_dns
    end = time.monotonic() + timeout_s if deadline is None else deadline
    found = parse_signatures(message, timeout_s=timeout_s, max_body_variants=max_body_variants)
    if found is None:
        return []
    order = signature_order(found.tags, priority, max_signatures)
    out = progress if progress is not None else []
    # one extend of a ready list: a caller reading ``progress`` meanwhile sees all or none
    out.extend([DkimSignature(*found.tags[idx], "temperror") for idx in order])

    def report(pos: int, result: str) -> None:
        out[pos] = DkimSignature(*found.tags[order[pos]], result)
    verify_signatures(found, order, lookup, end, report)
    return list(out)
