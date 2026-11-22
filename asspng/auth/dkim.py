# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM verification (RFC 6376) with dkimpy. ``verify_dkim`` blocks; run it in the check pool.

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
  ``ParameterError``), an unknown key type, or any other ``DKIMException``.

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
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable
from functools import partial
from typing import Any, BinaryIO, cast

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
import dkim.util  # type: ignore[import-untyped]
import dns.exception
import dns.name
import dns.resolver

from asspng.auth.results import DkimSignature
from asspng.checks.base import WAIT_MARGIN_S, wait_budget
from asspng.checks.pool import CheckPool, PoolBusy

_MIN_KEY_BITS = 1024
_QUERY_TIME_S = 5.0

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
#   the name up in the dkim module.
_DKIMPY_STRIP_TRAILING_WHITESPACE = dkim.canonicalization.strip_trailing_whitespace
_DKIMPY_RFC822_PARSE = dkim.rfc822_parse
_FIELD_NAME = re.compile(rb"([\x21-\x7e]+?):")  # dkimpy's own, anchored by match()


def strip_trailing_whitespace(content: bytes) -> bytes:
    """dkimpy's relaxed body step, linear: the blanks (space, tab) right before every CRLF
    are removed; the text after the last CRLF stays as it is."""
    lines = content.split(b"\r\n")
    last = lines.pop()
    return b"\r\n".join([line.rstrip(b" \t") for line in lines] + [last])


def rfc822_parse(message: bytes) -> tuple[list[list[bytes]], bytes]:
    """dkimpy's header split, linear: the continuation lines of a field are joined once."""
    fields: list[tuple[bytes, list[bytes]]] = []
    lines = re.split(b"\r?\n", message)
    i = 0
    while i < len(lines):
        line = lines[i]
        if len(line) == 0:  # the end of the header; the body follows the blank line
            i += 1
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
        i += 1
    return [[name, b"".join(parts)] for name, parts in fields], b"\r\n".join(lines[i:])


dkim.canonicalization.strip_trailing_whitespace = strip_trailing_whitespace
dkim.rfc822_parse = rfc822_parse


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
    joined. It runs in the pool thread. ``None`` (no key: ``permerror``) when the name does not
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


def _default_dns(name: bytes, timeout: float = 5) -> bytes | None:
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


def verify_dkim(message: bytes, *, max_signatures: int, timeout_s: float,
                dnsfunc: Callable[..., bytes | None] | None = None,
                priority: Callable[[str], int] | None = None,
                deadline: float | None = None,
                progress: list[DkimSignature] | None = None) -> list[DkimSignature]:
    """Verify up to ``max_signatures`` DKIM-Signature fields of ``message`` in the order of
    the ``priority`` of their ``d=`` (lowest first), each rank in header order; without
    ``priority`` in header order. ``max_signatures`` applies after the ordering. All share
    one ``deadline`` (``time.monotonic``; default ``timeout_s`` from now): a key lookup gets
    at most the time left, and a signature not verified when it passes is ``temperror``.
    ``progress``, when given, holds the results as they are found (``temperror`` until
    verified), for a caller that stops waiting. Never raises; an unparseable message gives
    an empty list."""
    lookup = dnsfunc if dnsfunc is not None else _default_dns
    end = time.monotonic() + timeout_s if deadline is None else deadline
    try:
        d = dkim.DKIM(message, logger=_QUIET, minkey=_MIN_KEY_BITS,
                      timeout=min(timeout_s, _QUERY_TIME_S))
        sigs = [value for name, value in d.headers if name.lower() == b"dkim-signature"]
    except Exception:
        return []
    tags = [_tags(header) for header in sigs]
    order = list(range(len(sigs)))
    if priority is not None:  # a stable sort: each rank keeps the header order
        order.sort(key=lambda idx: priority(tags[idx][0]))
    order = order[:max(0, max_signatures)]
    out = progress if progress is not None else []
    # one extend of a ready list: a caller reading ``progress`` meanwhile sees all or none
    out.extend([DkimSignature(*tags[idx], "temperror") for idx in order])
    for pos, idx in enumerate(order):
        if _over_bound(sigs[idx]):  # never passed to dkimpy (ruling R29)
            out[pos] = DkimSignature(*tags[idx], "permerror")
            continue
        if time.monotonic() >= end:
            break  # the rest stay temperror: not verified in time
        try:
            result = _verify_one(d, idx, lookup, end)
        except Exception:
            result = "permerror"
        out[pos] = DkimSignature(*tags[idx], result)
    return list(out)


def _verify_reader(reader: BinaryIO, max_signatures: int, timeout_s: float,
                   priority: Callable[[str], int] | None, deadline: float,
                   progress: list[DkimSignature]) -> list[DkimSignature] | None:
    """``verify_dkim`` over the whole message of ``reader``, which it closes; ``None`` (not
    evaluated, never "no signatures") when the message cannot be read."""
    try:
        message = reader.read()
    except (ValueError, OSError):  # the caller gave up and closed the reader, or an I/O error
        return None
    finally:
        reader.close()
    return verify_dkim(message, max_signatures=max_signatures, timeout_s=timeout_s,
                       priority=priority, deadline=deadline, progress=progress)


async def verify_dkim_pooled(pool: CheckPool, reader: BinaryIO, max_signatures: int,
                             timeout_s: float, *,
                             priority: Callable[[str], int] | None = None,
                             deadline: float | None = None) -> list[DkimSignature] | None:
    """``verify_dkim`` in the pool over ``reader`` (opened on the event loop; the job reads it
    whole and closes it). The job's ``deadline`` (``time.monotonic``) is by default
    ``timeout_s`` less two margins from now; the wait for the job ends a margin after it, so
    one margin before ``timeout_s`` (re-review M1). When the wait ends first (the job
    overran its deadline inside one signature), the results found so far count and the
    rest are ``temperror``. ``None`` (not evaluated) only
    when the pool is full, the job never got far enough to see the signatures, or the
    message cannot be read."""
    end = (time.monotonic() + wait_budget(timeout_s, 2 * WAIT_MARGIN_S) if deadline is None
           else deadline)
    progress: list[DkimSignature] = []
    try:
        job = partial(_verify_reader, reader, max_signatures, timeout_s, priority, end,
                      progress)
        return await pool.run(job, timeout_s=max(0.0, end + WAIT_MARGIN_S - time.monotonic()))
    except PoolBusy:
        reader.close()
        return None
    except asyncio.TimeoutError:
        reader.close()
        return list(progress) if progress else None
    except BaseException:
        reader.close()
        raise
