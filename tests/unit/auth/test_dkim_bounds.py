# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R29: a DKIM-Signature field over the size bounds is permerror and never reaches
dkimpy, whose tag regexes are quadratic in a run of folding whitespace and hold the GIL
(re-review of N1, the CPU route). Genuine signatures stay within the bounds."""
from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from functools import lru_cache
from typing import Any

import dkim  # type: ignore[import-untyped]
import pytest

from asspng.auth.dkim import MAX_SIGNATURE_BYTES, MAX_SIGNED_NAMES, MAX_WHITESPACE_RUN
from asspng.auth.dkim import verify_dkim
from asspng.auth.results import DkimSignature
from tests.support.dkim_keys import rsa_key, sign
from tests.support.timing import scaled

MSG = (b"From: security@bank.example\r\nTo: victim@ours.example\r\nSubject: verify\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nClick here\r\n")
HEAD = b" v=1; a=rsa-sha256; c=relaxed/relaxed; d=bank.example; s=sel; bh=AAAA;"


@lru_cache(maxsize=None)
def key(bits: int = 1024) -> tuple[bytes, bytes]:
    return rsa_key(bits)


def folded_run(size: int) -> bytes:
    """A legal run of ``size`` bytes of folding whitespace: CRLF and 900-blank lines."""
    out = b""
    while len(out) < size:
        out += b"\r\n" + b" " * min(900, size - len(out) - 2)
    return out


def field(value: bytes) -> bytes:
    return b"DKIM-Signature:" + value + b"\r\n"


@pytest.fixture
def verified(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[int]]:
    """The indexes dkimpy's ``verify`` is called with."""
    calls: list[int] = []
    real = dkim.DKIM.verify

    def spy(self: Any, idx: int = 0, dnsfunc: Any = None) -> Any:
        calls.append(idx)
        return real(self, idx=idx, dnsfunc=dnsfunc)
    monkeypatch.setattr(dkim.DKIM, "verify", spy)
    yield calls


def no_key(name: bytes, timeout: float = 5) -> None:
    return None


def run(message: bytes, dnsfunc: Callable[..., bytes | None] = no_key
        ) -> list[DkimSignature]:
    return verify_dkim(message, max_signatures=5, timeout_s=5.0, dnsfunc=dnsfunc)


OVER = {
    "h-run": HEAD + b" h=from" + folded_run(200_000) + b"x; b=AAAA",
    "b-run": HEAD + b" h=from; b=A" + folded_run(200_000) + b"!",
    "run-one-over": HEAD + b" h=from" + b" " * (MAX_WHITESPACE_RUN + 1) + b"x; b=AAAA",
    "long-value": HEAD + b" h=from; z=" + b"x" * MAX_SIGNATURE_BYTES + b"; b=AAAA",
    "many-names": HEAD + b" h=" + b":".join([b"from"] * (MAX_SIGNED_NAMES + 1)) + b"; b=AAAA",
}


@pytest.mark.parametrize("shape", list(OVER))
def test_an_over_bound_signature_is_permerror_without_dkimpy(
        verified: list[int], shape: str) -> None:
    priv, _ = key()
    message = sign(MSG, "bank.example", "good", priv)  # a sound signature, index 1 below
    started = time.monotonic()
    found = run(field(OVER[shape]) + message)
    assert time.monotonic() - started < scaled(0.2)
    assert found[0] == DkimSignature("bank.example", "sel", "permerror")
    assert found[1].domain == "bank.example" and found[1].selector == "good"
    assert verified == [1]  # dkimpy never parsed the over-bound signature


def test_the_bounds_are_inclusive(verified: list[int]) -> None:
    at_bounds = [
        HEAD + b" h=from" + b" " * MAX_WHITESPACE_RUN + b"x; b=AAAA",
        HEAD + b" h=" + b":".join([b"from"] * MAX_SIGNED_NAMES) + b"; b=AAAA",
    ]
    filler = MAX_SIGNATURE_BYTES - len(HEAD + b" h=from; z=; b=AAAA")
    at_bounds.append(HEAD + b" h=from; z=" + b"x" * filler + b"; b=AAAA")
    assert len(at_bounds[-1]) == MAX_SIGNATURE_BYTES
    for value in at_bounds:
        verified.clear()
        run(field(value) + MSG)
        assert verified == [0]  # passed to dkimpy


def test_genuine_signatures_stay_within_the_bounds() -> None:
    """An RSA-4096 signature, an oversigned list of 40 names and normal folding verify."""
    priv, txt = key(4096)
    names = [b"from", b"to", b"cc", b"subject", b"date", b"message-id", b"reply-to",
             b"in-reply-to", b"references", b"mime-version", b"content-type",
             b"content-transfer-encoding", b"list-id", b"list-unsubscribe", b"sender",
             b"resent-from", b"resent-to", b"resent-date", b"x-mailer", b"feedback-id"]
    signed = dkim.sign(MSG, b"sel", b"bank.example", priv,
                       include_headers=names * 2) + MSG  # 40 names, oversigned
    value = signed.split(b"\r\n\r\n")[0].split(b"From:")[0]
    assert len(value) <= MAX_SIGNATURE_BYTES
    found = run(signed, lambda name, timeout=5: txt)
    assert found == [DkimSignature("bank.example", "sel", "pass")]


@pytest.mark.parametrize("shape", ["h", "b"])
def test_a_bound_sized_worst_case_signature_is_cheap(shape: str) -> None:
    """At the bounds, dkimpy's quadratic tag regexes cost a few ms (measured: at most about
    3 ms); the limit here leaves room for a slow test machine."""
    names = b":".join([b"x"] * MAX_SIGNED_NAMES)
    gap = b"\r\n" + b" " * (MAX_WHITESPACE_RUN - 2)
    room = MAX_SIGNATURE_BYTES - len(HEAD) - len(names) - 40
    pattern = (b"a" + gap) * (room // (len(gap) + 1))
    if shape == "h":
        value = HEAD + b" h=" + names + b":" + pattern + b"x; b=AAAA"
    else:
        value = HEAD + b" h=" + names + b"; b=A" + pattern.replace(b"a", b"A") + b"!"
    assert len(value) <= MAX_SIGNATURE_BYTES
    started = time.perf_counter()
    found = run(field(value) + MSG)
    assert time.perf_counter() - started < scaled(0.05)
    assert found[0].result == "permerror"


def test_a_full_header_of_forged_signatures_stays_well_under_the_deadline() -> None:
    """A 256 KiB header with five bound-sized forged signatures and filler fields."""
    names = b":".join([b"x"] * MAX_SIGNED_NAMES)
    gap = b"\r\n" + b" " * (MAX_WHITESPACE_RUN - 2)
    room = MAX_SIGNATURE_BYTES - len(HEAD) - len(names) - 40
    value = HEAD + b" h=" + names + b"; b=A" + (b"A" + gap) * (room // (len(gap) + 1)) + b"!"
    sigs = field(value) * 5
    fields: list[bytes] = []
    size = len(sigs) + len(MSG)
    while size < 255 * 1024:  # the session's header limit is 256 KiB
        fields.append(b"X-F%d: v\r\n" % len(fields))
        size += len(fields[-1])
    message = sigs + b"".join(fields) + MSG
    assert 250 * 1024 < len(message) < 256 * 1024
    started = time.perf_counter()
    found = run(message)
    assert time.perf_counter() - started < scaled(1.0)
    assert [s.result for s in found] == ["permerror"] * 5
