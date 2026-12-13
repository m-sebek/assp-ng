# SPDX-License-Identifier: GPL-3.0-or-later
"""verify_dkim: result mapping with dkimpy and a stub DNS function."""
from __future__ import annotations

import logging
from collections.abc import Callable
from functools import lru_cache

import dkim  # type: ignore[import-untyped]
import pytest

from asspng.auth.dkim import verify_dkim
from asspng.auth.results import DkimSignature
from tests.support.dkim_keys import ed25519_key, rsa_key, sign, sign_by_hand

MSG = (b"From: a@example.com\r\nTo: b@example.net\r\nSubject: hi\r\n"
       b"Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n\r\nHello world\r\n")

Dns = Callable[..., bytes | None]


@lru_cache(maxsize=None)
def rsa2048() -> tuple[bytes, bytes]:
    return rsa_key(2048)


def dns_for(txt: bytes | None, names: list[bytes] | None = None) -> Dns:
    def fn(name: bytes, timeout: float = 5) -> bytes | None:
        if names is not None:
            names.append(name)
        return txt
    return fn


def verify(msg: bytes, dnsfunc: Dns, max_sigs: int = 5) -> list[DkimSignature]:
    return verify_dkim(msg, max_signatures=max_sigs, timeout_s=2.0, dnsfunc=dnsfunc)


def test_rsa_2048_pass() -> None:
    priv, txt = rsa2048()
    names: list[bytes] = []
    got = verify(sign(MSG, "Example.com", "sel", priv), dns_for(txt, names))
    assert got == [DkimSignature("example.com", "sel", "pass")]
    assert names == [b"sel._domainkey.Example.com."]


def test_ed25519_pass() -> None:
    priv, txt = ed25519_key()
    signed = sign(MSG, "example.com", "ed", priv, b"ed25519-sha256")
    assert verify(signed, dns_for(txt)) == [DkimSignature("example.com", "ed", "pass")]


def test_body_altered_fails() -> None:
    priv, txt = rsa2048()
    signed = sign(MSG, "example.com", "sel", priv).replace(b"Hello", b"Jello")
    assert verify(signed, dns_for(txt))[0].result == "fail"


def test_header_altered_fails() -> None:
    priv, txt = rsa2048()
    signed = sign(MSG, "example.com", "sel", priv).replace(b"Subject: hi", b"Subject: ho")
    assert verify(signed, dns_for(txt))[0].result == "fail"


def test_missing_key_is_permerror() -> None:
    priv, _ = rsa2048()
    assert verify(sign(MSG, "example.com", "sel", priv), dns_for(None))[0].result == "permerror"


def test_malformed_key_is_permerror() -> None:
    priv, _ = rsa2048()
    got = verify(sign(MSG, "example.com", "sel", priv), dns_for(b"v=DKIM1; k=rsa; p=@@@"))
    assert got[0].result == "permerror"


@pytest.mark.parametrize("exc", [TimeoutError("x"), OSError("x"), dkim.DnsTimeoutError("x")])
def test_dns_error_is_temperror(exc: Exception) -> None:
    priv, _ = rsa2048()

    def boom(name: bytes, timeout: float = 5) -> bytes:
        raise exc
    assert verify(sign(MSG, "example.com", "sel", priv), boom)[0].result == "temperror"


def test_short_rsa_key_fails() -> None:
    priv, txt = rsa_key(512)
    got = verify(sign(MSG, "example.com", "sel", priv), dns_for(txt))
    assert got[0].result == "permerror"


def test_only_max_signatures_are_checked() -> None:
    priv, txt = rsa2048()
    signed = MSG
    for i in range(4):
        signed = sign(signed, "example.com", f"s{i}", priv)
    names: list[bytes] = []
    got = verify(signed, dns_for(txt, names), max_sigs=2)
    assert len(got) == 2 and len(names) == 2
    assert [s.selector for s in got] == ["s3", "s2"]


def test_no_signature_is_empty() -> None:
    assert verify(MSG, dns_for(None)) == []


def test_malformed_signature_is_permerror() -> None:
    got = verify(b"DKIM-Signature: v=1; garbage\r\n" + MSG, dns_for(None))
    assert [s.result for s in got] == ["permerror"]


def test_garbage_message_never_raises() -> None:
    assert verify(b"\x00\xff not a message", dns_for(None)) == []


# --- review I4: dkimpy's messages carry sender text; none reaches the log ------------------

def test_dkimpy_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    priv, _ = rsa2048()
    signed = sign(MSG, "example.com", "sel-SENDER-TEXT", priv)

    def timeout(name: bytes, timeout: float = 5) -> bytes:
        raise dkim.DnsTimeoutError("no answer")
    assert verify(signed, dns_for(None))[0].result == "permerror"  # missing key
    assert verify(signed, timeout)[0].result == "temperror"
    assert verify(signed, dns_for(b"v=DKIM1; k=rsa; p=@@@"))[0].result == "permerror"
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []
    assert "SENDER-TEXT" not in caplog.text


@pytest.mark.parametrize("names, result", [
    (b"from:subject", "pass"), (b"Subject : From", "pass"), (b"subject", "permerror"),
    (b"subject:xfrom", "permerror"), (b"subject:from x", "permerror")])
def test_a_signature_must_cover_the_from_field(names: bytes, result: str) -> None:
    """Ruling P23, RFC 6376 6.1.1: dkimpy checks only when it signs that h= names From."""
    priv, txt = rsa2048()
    signed = sign_by_hand(MSG, "example.com", "sel", priv, names=names)
    assert verify(signed, dns_for(txt)) == [DkimSignature("example.com", "sel", result)]


def test_without_a_signed_from_field_anybody_could_be_the_author() -> None:
    """The attacker writes another author on a message whose signature leaves From out."""
    priv, txt = rsa2048()
    for names, result in ((b"subject", "permerror"), (b"subject:from", "fail")):
        signed = sign_by_hand(MSG, "example.com", "sel", priv, names=names)
        forged = signed.replace(b"From: a@example.com", b"From: ceo@example.com")
        assert forged != signed
        assert verify(forged, dns_for(txt))[0].result == result
