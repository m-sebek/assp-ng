# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R31, part 2: one body hash per body variant (body canonicalisation, hash algorithm,
l=) of a message, at most ``max_body_variants`` of them, in bounded memory, with exactly
unmodified dkimpy's results."""
from __future__ import annotations

import contextlib
import hashlib
import time
import tracemalloc
from collections.abc import Callable, Iterator
from functools import lru_cache

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import asspng.auth.dkim as ours
from asspng.auth.dkim import verify_dkim
from tests.support.dkim_keys import ed25519_key, rsa_key

MSG = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: hi\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nHello  world \t\r\n\r\nBye\r\n\r\n")
RELAXED = (b"relaxed", b"relaxed")
SIMPLE = (b"simple", b"simple")

# Raw bodies over a small alphabet with long runs (as in the R30 tests).
PIECES = [b" ", b"\t", b"\r", b"\n", b"a", b"\r\n", b" \r\n", b"\n\n"]
RUNS = st.lists(st.tuples(st.sampled_from(PIECES), st.integers(1, 200)), max_size=30).map(
    lambda parts: b"".join(piece * count for piece, count in parts))
MIXED = st.binary().map(lambda raw: bytes(b" \t\r\na"[x % 5] for x in raw))


@lru_cache(maxsize=None)
def key() -> tuple[bytes, bytes]:
    return rsa_key(1024)


@contextlib.contextmanager
def unmodified_dkimpy() -> Iterator[None]:
    """dkimpy exactly as Debian ships it: the replacements of rulings R30 and R33 taken out
    for the duration."""
    relaxed = dkim.canonicalization.Relaxed
    saved = (dkim.rfc822_parse, dkim.canonicalization.strip_trailing_whitespace,
             dkim.select_headers, relaxed.__dict__["canonicalize_headers"])
    dkim.rfc822_parse = ours._DKIMPY_RFC822_PARSE
    dkim.canonicalization.strip_trailing_whitespace = ours._DKIMPY_STRIP_TRAILING_WHITESPACE
    dkim.select_headers = ours._DKIMPY_SELECT_HEADERS
    relaxed.canonicalize_headers = staticmethod(ours._DKIMPY_RELAXED_HEADERS)
    try:
        yield
    finally:
        (dkim.rfc822_parse, dkim.canonicalization.strip_trailing_whitespace,
         dkim.select_headers, relaxed.canonicalize_headers) = saved


def dkimpy_body_hash(message: bytes, algorithm: object, hasher: Callable[..., object],
                     length: int | None) -> bytes:
    """What unmodified dkimpy hashes for ``bh=`` (verify_sig_process)."""
    with unmodified_dkimpy():
        _, body = dkim.rfc822_parse(message)
        canonical = algorithm.canonicalize_body(body)  # type: ignore[attr-defined]
    if length is not None:
        canonical = canonical[:length]
    return hasher(canonical).digest()  # type: ignore[no-any-return, operator]


def our_body_hash(message: bytes, algorithm: object, hasher: Callable[..., object],
                  length: int | None, piece: int = ours.PIECE_BYTES) -> bytes:
    _, start = ours.split_message(message)
    return ours.body_hash(memoryview(message)[start:], algorithm, hasher, length,
                          piece_bytes=piece)


ALGORITHMS = [dkim.canonicalization.Simple, dkim.canonicalization.Relaxed]


@settings(max_examples=600, deadline=None)
@given(body=st.one_of(RUNS, MIXED), relaxed=st.booleans(), sha1=st.booleans(),
       length=st.one_of(st.none(), st.integers(0, 600)), piece=st.integers(1, 48),
       lf=st.booleans())
def test_body_hash_equals_dkimpys(body: bytes, relaxed: bool, sha1: bool,
                                  length: int | None, piece: int, lf: bool) -> None:
    """Small pieces put cuts everywhere: inside runs of blanks, between CR and LF, before
    and after the trailing empty lines."""
    message = (b"X: y\n\n" if lf else b"X: y\r\n\r\n") + body
    algorithm = ALGORITHMS[relaxed]
    hasher = hashlib.sha1 if sha1 else hashlib.sha256
    assert (our_body_hash(message, algorithm, hasher, length, piece)
            == dkimpy_body_hash(message, algorithm, hasher, length))


@pytest.mark.parametrize("body", [
    b"", b"\r\n", b"\n", b"\r\n\r\n\r\n", b"a", b"a\r\n", b"a\r\n\r\n", b"a\n\n\n", b"\r",
    b"\r\r\n", b"a\r\r\n\r\n", b" ", b" \r\n", b"\t \r\n \r\n", b"a \r \r\n", b"a  \n b",
    b"x" + b" " * 5000 + b"y\r\n", b"x" + b" " * 5000 + b"\r\n" + b"\r\n" * 3000,
    b" \r" * 3000 + b"\n", b"\r\n" * 5000 + b"z", b"a\t\t\tb   \r\n" * 100,
])
@pytest.mark.parametrize("piece", [1, 2, 3, 7, ours.PIECE_BYTES])
@pytest.mark.parametrize("length", [None, 0, 1, 2, 3, 100, 10**9])
def test_body_hash_edges(body: bytes, piece: int, length: int | None) -> None:
    message = b"X: y\r\n\r\n" + body
    for algorithm in ALGORITHMS:
        assert (our_body_hash(message, algorithm, hashlib.sha256, length, piece)
                == dkimpy_body_hash(message, algorithm, hashlib.sha256, length)), algorithm


def test_body_hash_memory_is_bounded_by_the_piece_size() -> None:
    """dkimpy's relaxed canonicalisation ran re.sub over the whole body, one object per run
    of blanks: a 50 MiB body peaked at 1.7 GiB (text) and 4.5 GiB (alternating blanks). Ours
    works in pieces of 16 KiB (about 1.2 MiB at most for this shape)."""
    body = b" xy" * (4 * 1024 * 1024 // 3)
    message = b"X: y\r\n\r\n" + body
    tracemalloc.start()
    try:
        our_body_hash(message, dkim.canonicalization.Relaxed, hashlib.sha256, None)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 * 1024 * 1024  # dkimpy's own: well over 50 MiB for this body


def test_split_message_memory_is_linear_in_the_header() -> None:
    """dkimpy's header split made one object per line of the whole message (up to about
    12 times the message for short lines); ours splits the header only."""
    message = b"X: y\r\n\r\n" + b"ab\n" * (2 * 1024 * 1024)
    tracemalloc.start()
    try:
        fields, start = ours.split_message(message)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert fields == [[b"X", b" y\r\n"]] and start == 8
    assert peak < 64 * 1024


# --- whole signatures: ours against unmodified dkimpy ---------------------------------------


def signed(message: bytes, selector: str = "sel", *, canonicalize: tuple[bytes, bytes] = RELAXED,
           algorithm: bytes = b"rsa-sha256", length: bool = False,
           private: bytes | None = None, domain: str = "example.com") -> bytes:
    header: bytes = dkim.sign(message, selector.encode(), domain.encode(),
                              private or key()[0], canonicalize=canonicalize,
                              signature_algorithm=algorithm, length=length)
    return header + message


def table(records: dict[bytes, bytes | None]) -> Callable[..., bytes | None]:
    def lookup(name: bytes, timeout: float = 5) -> bytes | None:
        return records.get(name, None)
    return lookup


def dkimpy_results(message: bytes, lookup: Callable[..., bytes | None]) -> list[str]:
    """Each signature verified by unmodified dkimpy, mapped to our results."""
    with unmodified_dkimpy():
        d = dkim.DKIM(message, logger=ours._QUIET, minkey=1024, timeout=2.0)
        count = sum(1 for name, _ in d.headers if name.lower() == b"dkim-signature")
        return [ours._verify_one(d, idx, lookup, time.monotonic() + 5) for idx in range(count)]


def our_results(message: bytes, lookup: Callable[..., bytes | None],
                variants: int = 20) -> list[str]:
    return [s.result for s in verify_dkim(message, max_signatures=20, timeout_s=5.0,
                                          dnsfunc=lookup, max_body_variants=variants)]


@lru_cache(maxsize=None)
def ed_key() -> tuple[bytes, bytes]:
    return ed25519_key()


def normal_messages() -> list[tuple[str, bytes]]:
    ed_private, _ = ed_key()
    lf = MSG.replace(b"\r\n", b"\n")
    cases = [
        ("relaxed", signed(MSG)),
        ("simple", signed(MSG, canonicalize=SIMPLE)),
        ("relaxed-simple-sha1", signed(MSG, canonicalize=(b"relaxed", b"simple"),
                                       algorithm=b"rsa-sha1")),
        ("simple-relaxed", signed(MSG, canonicalize=(b"simple", b"relaxed"))),
        ("length", signed(MSG, length=True)),
        ("length-then-appended", signed(MSG, length=True) + b"appended by a list\r\n"),
        ("body-altered", signed(MSG).replace(b"Bye", b"Bey")),
        ("blank-altered-relaxed", signed(MSG).replace(b"Hello  world", b"Hello world")),
        ("blank-altered-simple", signed(MSG, canonicalize=SIMPLE).replace(
            b"Hello  world", b"Hello world")),
        ("header-altered", signed(MSG).replace(b"Subject: hi", b"Subject: ho")),
        ("empty-body", signed(MSG.split(b"\r\n\r\n")[0] + b"\r\n\r\n")),
        ("no-final-break", signed(MSG.rstrip(b"\r\n"))),
        ("trailing-empty-lines-added", signed(MSG) + b"\r\n\r\n\r\n"),
        ("bare-lf", signed(lf)),
        ("ed25519", signed(MSG, "ed", algorithm=b"ed25519-sha256", private=ed_private)),
        ("missing-key", signed(MSG, "nokey")),
        ("tlsrpt-key", signed(MSG, "tlsrpt")),
        ("several", signed(signed(signed(MSG, canonicalize=SIMPLE), length=True),
                           "ed", algorithm=b"ed25519-sha256", private=ed_private)),
    ]
    bad_bh = signed(MSG)
    start = bad_bh.index(b"bh=") + 3
    cases.append(("bh-not-base64", bad_bh[:start] + b"@@@@" + bad_bh[start + 4:]))
    return cases


def test_results_equal_unmodified_dkimpy() -> None:
    _, txt = key()
    lookup = table({
        b"sel._domainkey.example.com.": txt,
        b"tlsrpt._domainkey.example.com.": txt + b"; s=tlsrpt",
        b"ed._domainkey.example.com.": ed_key()[1],
    })
    for name, message in normal_messages():
        assert our_results(message, lookup) == dkimpy_results(message, lookup), name


# --- one hash per variant, at most max_body_variants ----------------------------------------


@pytest.fixture
def body_hashes(monkeypatch: pytest.MonkeyPatch) -> list[tuple[object, ...]]:
    """Every body hash computed: (canonicalisation, hash, length)."""
    calls: list[tuple[object, ...]] = []
    real = ours.body_hash

    def counting(body: object, algorithm: object, hasher: object, length: object,
                 *args: object, **kwargs: object) -> bytes:
        calls.append((algorithm, hasher, length))
        return real(body, algorithm, hasher, length, *args, **kwargs)  # type: ignore[arg-type]
    monkeypatch.setattr(ours, "body_hash", counting)
    return calls


def lookup_all(name: bytes, timeout: float = 5) -> bytes | None:
    return key()[1]


def test_two_signatures_of_one_variant_hash_the_body_once(
        body_hashes: list[tuple[object, ...]]) -> None:
    message = signed(signed(signed(MSG, "a"), "b"), "c", domain="example.org")
    assert our_results(message, lookup_all, variants=1) == ["pass", "pass", "pass"]
    assert len(body_hashes) == 1
    # rsa-sha256 and ed25519-sha256 hash the same body: one variant
    assert body_hashes[0][1] is hashlib.sha256


def test_a_signature_that_needs_another_variant_is_permerror(
        body_hashes: list[tuple[object, ...]]) -> None:
    message = MSG
    for selector, canon, algorithm in (("c", SIMPLE, b"rsa-sha256"),
                                       ("b", RELAXED, b"rsa-sha1"),
                                       ("a", RELAXED, b"rsa-sha256")):
        message = signed(message, selector, canonicalize=canon, algorithm=algorithm)
    # header order a (relaxed/sha256), b (relaxed/sha1), c (simple/sha256)
    assert our_results(message, lookup_all, variants=2) == ["pass", "pass", "permerror"]
    assert len(body_hashes) == 2
    assert our_results(message, lookup_all, variants=3) == ["pass", "pass", "pass"]


def with_length(message: bytes, selector: str, length: int) -> bytes:
    """``message`` with a genuine relaxed signature whose ``l=`` covers the first ``length``
    bytes of the canonical body (signed over that prefix): each length is a body variant."""
    split = message.index(b"\r\n\r\n") + 4
    head, body = message[:split], message[split:]
    canonical = dkim.canonicalization.Relaxed.canonicalize_body(body)
    with unmodified_dkimpy():
        relaxed = dkim.canonicalization.Relaxed
        real = relaxed.__dict__["canonicalize_body"]
        relaxed.canonicalize_body = staticmethod(lambda data: data)  # already canonical
        try:
            header: bytes = dkim.sign(head + canonical[:length], selector.encode(),
                                      b"example.com", key()[0], canonicalize=RELAXED,
                                      length=True)
        finally:
            relaxed.canonicalize_body = real
    return header + message


def test_l_values_are_variants(body_hashes: list[tuple[object, ...]]) -> None:
    message = MSG
    for n in (8, 7, 6, 5):  # signed last is topmost: header order 5, 6, 7, 8
        message = with_length(message, f"f{n}", n)
    assert our_results(message, lookup_all, variants=2) == [
        "pass", "pass", "permerror", "permerror"]
    assert [length for _, _, length in body_hashes] == [5, 6]


def test_the_rank_order_decides_the_variant_slots(
        body_hashes: list[tuple[object, ...]]) -> None:
    """Ruling R28b decides which signatures get the variant slots: a local signature placed
    last in the header is ranked first and gets its variant."""
    message = signed(MSG, "local", canonicalize=SIMPLE, domain="ours.example")
    message = signed(message, "x", canonicalize=RELAXED, algorithm=b"rsa-sha1",
                     domain="other.example")
    message = signed(message, "y", canonicalize=RELAXED, domain="other.example")

    def rank(domain: str) -> int:
        return 0 if domain == "ours.example" else 1
    found = verify_dkim(message, max_signatures=5, timeout_s=5.0, dnsfunc=lookup_all,
                        priority=rank, max_body_variants=2)
    assert [(s.domain, s.selector, s.result) for s in found] == [
        ("ours.example", "local", "pass"), ("other.example", "y", "pass"),
        ("other.example", "x", "permerror")]


def test_a_signature_without_a_key_takes_no_variant(
        body_hashes: list[tuple[object, ...]]) -> None:
    message = signed(signed(MSG, "b", canonicalize=SIMPLE), "nokey", algorithm=b"rsa-sha1")

    def lookup(name: bytes, timeout: float = 5) -> bytes | None:
        return None if name.startswith(b"nokey.") else key()[1]
    assert our_results(message, lookup, variants=1) == ["permerror", "pass"]
    assert len(body_hashes) == 1
