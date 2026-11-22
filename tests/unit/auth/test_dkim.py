# SPDX-License-Identifier: GPL-3.0-or-later
"""verify_dkim: result mapping with dkimpy and a stub DNS function."""
from __future__ import annotations

import io
import logging
import time
from collections.abc import Callable
from functools import lru_cache
from types import SimpleNamespace

import dkim  # type: ignore[import-untyped]
import dns.exception
import dns.name
import dns.resolver
import dns.rrset
import pytest

import asspng.auth.dkim
from asspng.auth.dkim import _verify_reader, verify_dkim
from asspng.auth.results import DkimSignature
from tests.support.dkim_keys import ed25519_key, rsa_key, sign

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


# --- review I2 and M3: our own key lookup; a read error is "not evaluated" ----------------

def resolver(monkeypatch: pytest.MonkeyPatch, outcome: object,
             calls: list[tuple[str, dict[str, object]]] | None = None) -> None:
    """Make ``verify_dkim``'s default lookup ``resolve_txt`` over a fake ``dns.resolver``
    that raises ``outcome`` or answers with it (no real DNS)."""
    def resolve(qname: dns.name.Name, rdtype: str, **kwargs: object) -> object:
        if calls is not None:
            calls.append((qname.to_text(), {"rdtype": rdtype, **kwargs}))
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome
    monkeypatch.setattr(asspng.auth.dkim, "txt_lookup", asspng.auth.dkim.resolve_txt)
    monkeypatch.setattr(dns.resolver, "resolve", resolve)


def txt_answer(name: str, txt: bytes) -> SimpleNamespace:
    """A resolver answer with one TXT record whose value is split into several strings."""
    chunks = [txt[i:i + 200].decode("ascii") for i in range(0, len(txt), 200)]
    text = " ".join(f'"{chunk}"' for chunk in chunks)
    return SimpleNamespace(rrset=dns.rrset.from_text(name, 300, "IN", "TXT", text))


def default_verify(msg: bytes) -> list[DkimSignature]:
    return verify_dkim(msg, max_signatures=5, timeout_s=2.0)


def test_own_lookup_joins_the_strings_and_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    priv, txt = rsa2048()
    calls: list[tuple[str, dict[str, object]]] = []
    resolver(monkeypatch, txt_answer("sel._domainkey.example.com.", txt), calls)
    got = default_verify(sign(MSG, "example.com", "sel", priv))
    assert got == [DkimSignature("example.com", "sel", "pass")]
    [(name, kwargs)] = calls
    lifetime = kwargs.pop("lifetime")
    assert (name, kwargs) == ("sel._domainkey.example.com.", {
        "rdtype": "TXT", "search": False, "raise_on_no_answer": False})
    assert isinstance(lifetime, float) and 1.0 < lifetime <= 2.0  # the job's time left


@pytest.mark.parametrize("error", [
    dns.resolver.NoNameservers(),  # SERVFAIL from every server
    dns.exception.Timeout(),
    dns.resolver.NoResolverConfiguration(),
    OSError("network unreachable"),
])
def test_resolver_failure_is_temperror(monkeypatch: pytest.MonkeyPatch,
                                       error: BaseException) -> None:
    priv, _ = rsa2048()
    resolver(monkeypatch, error)
    assert default_verify(sign(MSG, "example.com", "sel", priv))[0].result == "temperror"


@pytest.mark.parametrize("outcome", [dns.resolver.NXDOMAIN(), SimpleNamespace(rrset=None)])
def test_no_key_record_is_permerror(monkeypatch: pytest.MonkeyPatch, outcome: object) -> None:
    priv, _ = rsa2048()
    resolver(monkeypatch, outcome)
    assert default_verify(sign(MSG, "example.com", "sel", priv))[0].result == "permerror"


def test_invalid_key_name_is_permerror_without_a_query(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sender writes s= and d=: a name that is not a domain name is the sender's error."""
    calls: list[tuple[str, dict[str, object]]] = []
    resolver(monkeypatch, dns.resolver.NoNameservers(), calls)
    for name in (b"a..b._domainkey.example.com.", b"x" * 64 + b"._domainkey.example.com.",
                 b"\xff._domainkey.example.com."):
        assert asspng.auth.dkim.resolve_txt(name) is None
    assert calls == []


def test_unreadable_reader_is_none_and_closed() -> None:
    class Broken(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            raise OSError("disk error")
    reader = Broken()
    assert _verify_reader(reader, 5, 1.0, None, time.monotonic() + 1, []) is None
    assert reader.closed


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
