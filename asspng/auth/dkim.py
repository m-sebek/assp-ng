# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM verification (RFC 6376) with dkimpy. ``verify_dkim`` blocks; run it in the check pool.

Result mapping per signature (dkimpy swallows key lookup failures into ``False``, so the DNS
function is wrapped to learn what happened):

- ``pass``: the signature verifies.
- ``fail``: the key was found and valid but the signature does not match (body hash
  mismatch, or the signed headers altered).
- ``temperror``: the DNS function raised (timeout, resolver failure).
- ``permerror``: no key record, a malformed key record (``KeyFormatError``), a key shorter than
  the minimum (``KeyFormatError``), a malformed signature (``ValidationError``,
  ``MessageFormatError``, ``ParameterError``), an unknown key type, or any other
  ``DKIMException``.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from functools import partial
from typing import Any, BinaryIO, cast

import dkim  # type: ignore[import-untyped]
import dkim.dnsplug  # type: ignore[import-untyped]
import dkim.util  # type: ignore[import-untyped]

from asspng.auth.results import DkimSignature
from asspng.checks.pool import CheckPool, PoolBusy

_MIN_KEY_BITS = 1024
_QUERY_TIME_S = 5.0


def _default_dns(name: bytes, timeout: float = 5) -> bytes | None:
    # Looked up at call time so that tests can patch dkim.dnsplug.get_txt.
    return cast("bytes | None", dkim.dnsplug.get_txt(name, timeout=timeout))


def _tags(header: bytes) -> tuple[str, str]:
    """The lower-cased ``d=`` and the ``s=`` of a signature header; "" for what is missing."""
    try:
        tags = dkim.util.parse_tag_value(header)
    except Exception:
        return "", ""
    domain = tags.get(b"d", b"").decode("ascii", "replace").strip().lower()
    selector = tags.get(b"s", b"").decode("ascii", "replace").strip()
    return domain, selector


def _verify_one(d: Any, idx: int, dnsfunc: Callable[..., bytes | None]) -> str:
    state = {"lookup": "none"}  # none, error, missing, bad, ok

    def probe(name: bytes, timeout: float = 5) -> bytes | None:
        state["lookup"] = "error"
        txt = dnsfunc(name, timeout=timeout)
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
                dnsfunc: Callable[..., bytes | None] | None = None) -> list[DkimSignature]:
    """Verify up to ``max_signatures`` DKIM-Signature fields of ``message``. Never raises; an
    unparseable message gives an empty list."""
    lookup = dnsfunc if dnsfunc is not None else _default_dns
    try:
        d = dkim.DKIM(message, minkey=_MIN_KEY_BITS, timeout=min(timeout_s, _QUERY_TIME_S))
        sigs = [value for name, value in d.headers if name.lower() == b"dkim-signature"]
    except Exception:
        return []
    out: list[DkimSignature] = []
    for idx, header in enumerate(sigs[:max(0, max_signatures)]):
        domain, selector = _tags(header)
        try:
            result = _verify_one(d, idx, lookup)
        except Exception:
            result = "permerror"
        out.append(DkimSignature(domain, selector, result))
    return out


def _verify_reader(reader: BinaryIO, max_signatures: int, timeout_s: float
                   ) -> list[DkimSignature]:
    try:
        message = reader.read()
    except (ValueError, OSError):  # the caller gave up and closed the reader
        return []
    finally:
        reader.close()
    return verify_dkim(message, max_signatures=max_signatures, timeout_s=timeout_s)


async def verify_dkim_pooled(pool: CheckPool, reader: BinaryIO, max_signatures: int,
                             timeout_s: float) -> list[DkimSignature] | None:
    """``verify_dkim`` in the pool over ``reader`` (opened on the event loop; the job reads it
    whole and closes it). ``None`` when the pool is full or the job times out."""
    try:
        job = partial(_verify_reader, reader, max_signatures, timeout_s)
        return await pool.run(job, timeout_s=timeout_s)
    except (PoolBusy, asyncio.TimeoutError):
        reader.close()
        return None
    except BaseException:
        reader.close()
        raise
