# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33, part 2: each signature's b= is verified with its key before its body hash;
only a signature whose b= verifies gets its body hashed, so a forged signature (no private
key) never costs a body hash, whatever the hardware. The header canonicalisation is shared
by the signatures of a message, and keys too large to verify cheaply are refused. Results
stay those of unmodified dkimpy."""
from __future__ import annotations

import base64
import hashlib
import random
import time
from functools import lru_cache

import dkim  # type: ignore[import-untyped]
import dkim.canonicalization  # type: ignore[import-untyped]
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from hypothesis import given, settings
from hypothesis import strategies as st

import asspng.auth.dkim as ours
from asspng.auth.dkim import verify_dkim
from asspng.config.settings import REGISTRY
from tests.support.contention import sharing_one_cpu
from tests.support.dkim_keys import rsa_key
from tests.support.dkim_workers import process_pool, verify_message
from tests.unit.auth.test_dkim_variants import (
    MSG,
    SIMPLE,
    dkimpy_results,
    key,
    normal_messages,
    our_results,
    signed,
    table,
    unmodified_dkimpy,
)
from tests.support.timing import scaled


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


def forged(selector: bytes, *, length: int | None = None, bh: bytes = b"AAAA",
           domain: bytes = b"example.com", names: bytes = b"from",
           algorithm: bytes = b"rsa-sha256") -> bytes:
    """A forged signature: its key exists, its b= was not made with the private key."""
    l_tag = b"" if length is None else b"; l=%d" % length
    return (b"DKIM-Signature: v=1; a=" + algorithm + b"; c=relaxed/relaxed; d=" + domain
            + b"; s=" + selector + l_tag + b"; h=" + names + b"; bh=" + bh + b"; b=AAAA\r\n")


_BODY_HASH = ours.body_hash  # not the counting one of the fixture


def right_bh(message: bytes, length: int | None = None) -> bytes:
    """The correct bh= of ``message``'s body for relaxed/sha256."""
    _, start = ours.split_message(message)
    return base64.b64encode(_BODY_HASH(message[start:], dkim.canonicalization.Relaxed,
                                       hashlib.sha256, length))


# --- b= first ------------------------------------------------------------------------------


def test_a_forged_signature_never_hashes_the_body(
        body_hashes: list[tuple[object, ...]]) -> None:
    """The reviewer's C2 shapes: forged signatures with a correct bh= (so dkimpy went on to
    the header) or a wrong one, each another body variant: all fail, none hashes."""
    sigs = b"".join(forged(b"f%d" % n, length=n, bh=right_bh(MSG, n)) for n in (5, 6, 7))
    sigs += forged(b"w", bh=b"AAAA") + forged(b"r", bh=right_bh(MSG))
    assert our_results(sigs + MSG, lookup_all, variants=2) == ["fail"] * 5
    assert body_hashes == []


def test_a_verified_b_tag_comes_before_the_body_hash(
        body_hashes: list[tuple[object, ...]], monkeypatch: pytest.MonkeyPatch) -> None:
    order: list[str] = []
    real_header = dkim.DKIM.verify_sig_process

    def header_step(self: object, sig: dict[bytes, bytes], *args: object) -> object:
        order.append("b" if b"bh" not in sig else "dkimpy-body")
        return real_header(self, sig, *args)
    monkeypatch.setattr(dkim.DKIM, "verify_sig_process", header_step)
    real_hash = ours.body_hash

    def hashing(*args: object, **kwargs: object) -> bytes:
        order.append("bh")
        return real_hash(*args, **kwargs)  # type: ignore[arg-type]
    monkeypatch.setattr(ours, "body_hash", hashing)
    message = signed(MSG)
    assert our_results(message, lookup_all) == ["pass"]
    assert our_results(message.replace(b"Bye", b"Bey"), lookup_all) == ["fail"]
    assert order == ["b", "bh", "b", "bh"]


def tampered_messages() -> list[tuple[str, bytes]]:
    """Signed messages altered after signing, and forged signatures, each with a correct
    and a wrong body hash, next to genuine ones."""
    genuine = signed(MSG)
    cases = [
        ("header-altered", genuine.replace(b"Subject: hi", b"Subject: ho")),
        ("header-and-body-altered",
         genuine.replace(b"Subject: hi", b"Subject: ho").replace(b"Bye", b"Bey")),
        ("body-altered", genuine.replace(b"Bye", b"Bey")),
        ("forged-right-bh", forged(b"sel", bh=right_bh(MSG)) + MSG),
        ("forged-wrong-bh", forged(b"sel") + MSG),
        ("forged-right-bh-with-l", forged(b"sel", length=7, bh=right_bh(MSG, 7)) + MSG),
        ("forged-wrong-l", forged(b"sel", length=10 ** 6) + MSG),
        ("signature-header-altered", genuine.replace(b"c=relaxed/relaxed", b"c=relaxed/simple")),
        ("forged-then-genuine", forged(b"sel") + genuine),
        ("genuine-then-forged", signed(forged(b"sel") + MSG)),
        ("two-genuine-one-altered",
         signed(signed(MSG, "a"), "b", canonicalize=SIMPLE).replace(b"Bye", b"Bey")),
        ("no-from-signed", forged(b"sel", names=b"subject") + MSG),
    ]
    return cases


def test_results_equal_unmodified_dkimpy_on_normal_and_tampered_messages() -> None:
    _, txt = key()
    lookup = table({
        b"sel._domainkey.example.com.": txt, b"a._domainkey.example.com.": txt,
        b"b._domainkey.example.com.": txt,
        b"tlsrpt._domainkey.example.com.": txt + b"; s=tlsrpt",
        b"ed._domainkey.example.com.": _ed_txt(),
    })
    for name, message in normal_messages() + tampered_messages():
        assert our_results(message, lookup) == dkimpy_results(message, lookup), name


def _ed_txt() -> bytes:
    from tests.unit.auth.test_dkim_variants import ed_key
    return ed_key()[1]


@lru_cache(maxsize=1)
def small_key() -> tuple[bytes, bytes]:
    return rsa_key(512)


@pytest.mark.parametrize("altered", [False, True])
def test_a_key_too_small_hashes_after_its_verified_b_tag(altered: bool) -> None:
    """A b= that verifies with a key below the minimum is dkimpy's permerror, unless the
    body hash mismatches first (fail): the body is hashed after the b= as for a pass."""
    priv, txt = small_key()
    message = dkim.sign(MSG, b"small", b"example.com", priv) + MSG
    if altered:
        message = message.replace(b"Bye", b"Bey")
    lookup = table({b"small._domainkey.example.com.": txt})
    assert our_results(message, lookup) == dkimpy_results(message, lookup)
    assert our_results(message, lookup) == (["fail"] if altered else ["permerror"])


def test_a_b_tag_that_cannot_verify_raises_without_a_body_hash(
        body_hashes: list[tuple[object, ...]]) -> None:
    """A result that differs from dkimpy, by design: a forged Ed25519 b= that is not 64
    bytes long makes the key operation raise. dkimpy hashes the body first and says fail
    when bh= mismatches; here the body is not hashed for a b= that cannot verify, and the
    signature is permerror. Both are definitive results: neither is a pass nor a temperror,
    for DMARC and local_spoof alike. With a matching bh= dkimpy says permerror too."""
    from tests.unit.auth.test_dkim_variants import ed_key
    lookup = table({b"ed._domainkey.example.com.": ed_key()[1]})

    def ed(bh: bytes) -> bytes:
        return forged(b"ed", bh=bh).replace(b"a=rsa-sha256", b"a=ed25519-sha256") + MSG
    assert our_results(ed(b"AAAA"), lookup) == ["permerror"]
    assert dkimpy_results(ed(b"AAAA"), lookup) == ["fail"]
    assert our_results(ed(right_bh(MSG)), lookup) == dkimpy_results(ed(right_bh(MSG)), lookup)
    assert body_hashes == []


@pytest.mark.parametrize("algorithm", [b"rsa-sha256", b"ed25519-sha256"])
@pytest.mark.parametrize("b_tag", [b"A===", b"AAAAA===", b"QUJD" * 64 + b"A==="])
def test_a_b_tag_with_bad_base64_padding_raises_without_a_body_hash(
        body_hashes: list[tuple[object, ...]], algorithm: bytes, b_tag: bytes) -> None:
    """Review M1: the deviation is not Ed25519's alone. A forged b= (RSA or Ed25519) with
    invalid base64 padding passes dkimpy's tag validation and raises in the header step
    (``b64decode``): permerror here without a body hash, where dkimpy says fail on a
    mismatching bh=. Both are definitive; with a matching bh= the results are equal."""
    from tests.unit.auth.test_dkim_variants import ed_key
    txt = ed_key()[1] if algorithm.startswith(b"ed") else key()[1]
    lookup = table({b"pad._domainkey.example.com.": txt})

    def padded(bh: bytes) -> bytes:
        field = forged(b"pad", bh=bh, algorithm=algorithm).replace(b"b=AAAA", b"b=" + b_tag)
        return field + MSG
    assert our_results(padded(b"AAAA"), lookup) == ["permerror"]
    assert dkimpy_results(padded(b"AAAA"), lookup) == ["fail"]
    assert our_results(padded(right_bh(MSG)), lookup) == \
        dkimpy_results(padded(right_bh(MSG)), lookup)
    assert body_hashes == []


def test_a_deadline_that_passes_at_the_key_probe_reports_nothing(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Review N2: the deadline passed between the worker's check and the key probe; the
    probe's TimeoutError became a reported temperror, which the proxy reads as DNS trouble
    (neutral) for a local or aligned signature. Now the cut leaves it unreported."""
    clock = iter([0.0, 10.0, 10.0, 10.0, 10.0])
    monkeypatch.setattr(ours.time, "monotonic", lambda: next(clock))
    message = signed(MSG, "a")
    found = ours.parse_signatures(message, timeout_s=5)
    assert found is not None
    reported: list[tuple[int, str]] = []
    ours.verify_signatures(found, [0], lookup_all, 5.0,
                           lambda pos, result: reported.append((pos, result)))
    assert reported == []


# --- the header work is shared -------------------------------------------------------------


@settings(max_examples=400, deadline=None)
@given(st.lists(st.sampled_from([b"from", b"to", b"subject", b"From", b"x", b"TO"]),
                max_size=12),
       st.lists(st.sampled_from([b"from", b"to", b"subject", b"x", b"y"]), max_size=12))
def test_select_headers_equals_dkimpys(names: list[bytes], wanted: list[bytes]) -> None:
    headers = [(name, b"v%d\r\n" % n) for n, name in enumerate(names)]
    assert ours.select_headers(ours._Headers(headers), list(wanted)) == \
        ours._DKIMPY_SELECT_HEADERS(headers, list(wanted))
    assert ours.select_headers(headers, list(wanted)) == \
        ours._DKIMPY_SELECT_HEADERS(headers, list(wanted))


def test_the_header_is_canonicalised_once_for_all_signatures(
        monkeypatch: pytest.MonkeyPatch) -> None:
    message = MSG
    for selector in ("a", "b", "c", "d"):
        message = signed(message, selector)
    calls: list[int] = []
    real = ours._DKIMPY_RELAXED_HEADERS

    def counting(headers: list[tuple[bytes, bytes]]) -> object:
        calls.append(len(headers))
        return real(headers)
    monkeypatch.setattr(ours, "_DKIMPY_RELAXED_HEADERS", counting)
    assert our_results(message, lookup_all) == ["pass"] * 4
    whole = [n for n in calls if n > 1]  # the header; the signature field itself is one
    assert len(whole) == 1


# --- keys too large to verify cheaply ------------------------------------------------------


def key_record(n: int, e: int) -> bytes:
    public = rsa.RSAPublicNumbers(e, n).public_key()
    der = public.public_bytes(serialization.Encoding.DER,
                              serialization.PublicFormat.SubjectPublicKeyInfo)
    return b"v=DKIM1; k=rsa; p=" + base64.b64encode(der)


def odd(bits: int, rng: random.Random) -> int:
    return rng.getrandbits(bits) | (1 << (bits - 1)) | 1


@pytest.mark.parametrize("modulus_bits, exponent_bits", [(16384, 17), (4096, 4000),
                                                         (16384, 16000)])
def test_a_key_too_large_to_verify_cheaply_is_permerror(modulus_bits: int,
                                                        exponent_bits: int) -> None:
    """The sender publishes the keys of its own domains: a 16384-bit modulus with a
    16000-bit exponent (5.5 KiB of TXT) took dkimpy 6 s per signature here, longer keys
    minutes, all of it in a worker. A key over 8192 bits, or with an exponent over 64 bits,
    is refused before the RSA operation (permerror); genuine keys are 1024-4096 bits with
    the exponent 65537."""
    rng = random.Random(modulus_bits + exponent_bits)
    n = odd(modulus_bits, rng)
    e = odd(exponent_bits, rng) if exponent_bits > 17 else 65537
    txt = key_record(n, e)
    message = signed(MSG, "big")
    started = time.monotonic()
    found = verify_dkim(message, max_signatures=1, timeout_s=60.0,
                        dnsfunc=lambda name, timeout=5: txt)
    assert time.monotonic() - started < scaled(0.1)
    assert [s.result for s in found] == ["permerror"]


def test_the_key_bounds_keep_genuine_keys() -> None:
    rng = random.Random(8192)
    txt = key_record(odd(8192, rng), 65537)  # the largest key verified: 8192 bits
    found = verify_dkim(signed(MSG, "big"), max_signatures=1, timeout_s=60.0,
                        dnsfunc=lambda name, timeout=5: txt)
    assert [s.result for s in found] == ["fail"]  # verified (with a key it was not made by)


# --- the CPU route of review C2 ------------------------------------------------------------


def cpu_route(body_bytes: int, header_fields: int = 55000) -> bytes:
    """The reviewer's ``cpu_route.py`` message: four forged signatures of our local domain
    with our own selector (rank 0), each with the correct bh= of one of two relaxed body
    variants (sha256 and sha1, so dkimpy went on to hash the header) and an h= of 64 absent
    names, over a 216 KiB header of minimal fields, the forged aligned bank signature last,
    and a body of empty lines (whose relaxed canonical form is empty: its bh= is that of any
    run of empty lines)."""
    names = b":".join(b"n%02d" % i for i in range(64))
    filler = b"a:\r\n" * header_fields
    empty_lines = b"\r\n" * 8
    bh = {alg: base64.b64encode(_BODY_HASH(empty_lines, dkim.canonicalization.Relaxed, hasher,
                                           None))
          for alg, hasher in ((b"rsa-sha256", hashlib.sha256), (b"rsa-sha1", hashlib.sha1))}
    local = b"".join(forged(b"ours", names=names, bh=bh[alg], algorithm=alg)
                     for alg in (b"rsa-sha256", b"rsa-sha1", b"rsa-sha256", b"rsa-sha256"))
    bank = forged(b"sel", domain=b"bank.example.net", names=names, bh=bh[b"rsa-sha256"])
    head = (local + bank + b"From: service@bank.example.net\r\nTo: bob@example.com\r\n"
            b"Subject: x\r\n" + filler)
    return head + b"\r\n" + b"\r\n" * (body_bytes // 2)


def test_the_cpu_route_costs_no_body_hash(body_hashes: list[tuple[object, ...]]) -> None:
    """Review C2: with a correct bh= for two relaxed variants these forged signatures made
    dkimpy hash 2 x 50 MiB and the 216 KiB header five times (5.9 s here, cut to temperror
    under contention). Now no body is hashed and the header is canonicalised once."""
    message = cpu_route(50 * 1024 * 1024)

    def rank(domain: str) -> int:
        return 0 if domain == "example.com" else 1 if domain.endswith("bank.example.net") else 2
    started = time.monotonic()
    found = verify_dkim(message, max_signatures=5, timeout_s=8.0, priority=rank,
                        dnsfunc=lookup_all)
    took = time.monotonic() - started
    assert [s.result for s in found] == ["fail"] * 5
    assert body_hashes == []
    assert took < scaled(1.5), took


def test_the_unmodified_dkimpy_helpers_are_kept() -> None:
    """The comparisons above run against dkimpy's own functions."""
    relaxed = dkim.canonicalization.Relaxed
    with unmodified_dkimpy():
        assert dkim.select_headers is ours._DKIMPY_SELECT_HEADERS
        assert relaxed.canonicalize_headers is ours._DKIMPY_RELAXED_HEADERS
    assert dkim.select_headers is ours.select_headers
    assert relaxed.canonicalize_headers is ours.relaxed_headers


def bank_rank(domain: str) -> int:
    return 0 if domain == "example.com" else 1 if domain.endswith("bank.example.net") else 2


async def test_the_cpu_route_holds_in_a_worker_sharing_its_cpu() -> None:
    """Review C2 reproduced: the ``cpu_route.py`` message in a real worker at the default
    DKIM budget, the worker sharing its CPU with a CPU-bound process (about half a core).
    The aligned forged signature and three of the four local ones were cut to temperror
    after 7.94 s. Now every signature is fail, far inside the budget."""
    message = cpu_route(50 * 1024 * 1024)
    budget = int(str(REGISTRY.get("checks.dkim.timeout_ms").default)) / 1000
    records = {"ours._domainkey.example.com": key()[1],
               "sel._domainkey.bank.example.net": key()[1]}
    pool = process_pool()
    try:
        with sharing_one_cpu(pool.pids()):
            started = time.monotonic()
            found = await verify_message(pool, message, records, timeout_s=budget,
                                         priority=bank_rank)
            took = time.monotonic() - started
    finally:
        pool.close()
    assert [(s.domain, s.result) for s in found or []] == [
        ("example.com", "fail")] * 4 + [("bank.example.net", "fail")]
    assert took < budget / 4, took
