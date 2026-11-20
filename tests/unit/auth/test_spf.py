# SPDX-License-Identifier: GPL-3.0-or-later
"""SPF verification with pyspf; DNS is faked through pyspf's DNSLookup hook."""
from __future__ import annotations

import asyncio
import threading
from collections.abc import Mapping
from typing import Any

import pytest
import spf  # type: ignore[import-untyped]

from asspng.auth import spf as asspf
from asspng.auth.results import SpfResult
from asspng.checks.pool import CheckPool, PoolBusy

Zone = Mapping[tuple[str, str], list[Any]]


def fake_dns(monkeypatch: pytest.MonkeyPatch, zone: Zone) -> None:
    def lookup(name: str, qtype: str, strict: bool = True,
               timeout: float = 20) -> list[tuple[tuple[str, str], Any]]:
        return [((name, qtype), v) for v in zone.get((name.lower(), qtype), [])]
    monkeypatch.setattr(spf, "DNSLookup", lookup)


def txt(record: str) -> list[list[str]]:
    return [[record]]


def check(sender: str, ip: str = "192.0.2.1", helo: str = "mx.example.net") -> SpfResult:
    return asspf.check_spf(ip, sender, helo, timeout_s=5)


@pytest.mark.parametrize("record,expected", [
    ("v=spf1 ip4:192.0.2.1 -all", "pass"),
    ("v=spf1 ip4:198.51.100.1 -all", "fail"),
    ("v=spf1 ip4:198.51.100.1 ~all", "softfail"),
    ("v=spf1 ip4:198.51.100.1 ?all", "neutral"),
])
def test_pass_fail_softfail_neutral_none(monkeypatch: pytest.MonkeyPatch, record: str,
                                         expected: str) -> None:
    fake_dns(monkeypatch, {("example.com", "TXT"): txt(record)})
    assert check("a@example.com") == SpfResult(expected, "example.com", "mailfrom")


def test_none(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_dns(monkeypatch, {})
    assert check("a@example.com") == SpfResult("none", "example.com", "mailfrom")


def test_null_sender_uses_helo_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_dns(monkeypatch, {("mx.example.net", "TXT"): txt("v=spf1 ip4:192.0.2.1 -all")})
    assert check("") == SpfResult("pass", "mx.example.net", "helo")


def test_null_sender_without_helo_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("pyspf must not be called")
    monkeypatch.setattr(spf, "check2", boom)
    assert asspf.check_spf("192.0.2.1", "", "", timeout_s=5) == SpfResult("none", "", "helo")


def test_include_and_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_dns(monkeypatch, {
        ("example.com", "TXT"): txt("v=spf1 include:_spf.example.org -all"),
        ("_spf.example.org", "TXT"): txt("v=spf1 ip4:192.0.2.0/24 -all"),
        ("redir.example", "TXT"): txt("v=spf1 redirect=_spf.example.org"),
    })
    assert check("a@example.com").result == "pass"
    assert check("a@redir.example").result == "pass"
    assert check("a@example.com", ip="203.0.113.5").result == "fail"


def test_too_many_lookups_is_permerror(monkeypatch: pytest.MonkeyPatch) -> None:
    includes = " ".join(f"include:i{n}.example.org" for n in range(12))
    zone: dict[tuple[str, str], list[Any]] = {
        ("example.com", "TXT"): txt(f"v=spf1 {includes} -all")}
    for n in range(12):
        zone[(f"i{n}.example.org", "TXT")] = txt("v=spf1 ip4:198.51.100.1 ~all")
    fake_dns(monkeypatch, zone)
    assert check("a@example.com").result == "permerror"


def test_dns_failure_is_temperror(monkeypatch: pytest.MonkeyPatch) -> None:
    def lookup(*a: object, **k: object) -> list[object]:
        raise spf.TempError("DNS timeout")
    monkeypatch.setattr(spf, "DNSLookup", lookup)
    assert check("a@example.com").result == "temperror"


def test_unexpected_exception_is_temperror(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("x")
    monkeypatch.setattr(spf, "check2", boom)
    assert check("a@example.com").result == "temperror"


def test_unexpected_result_is_permerror(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spf, "check2", lambda **k: ("Weird", ""))
    assert check("a@example.com").result == "permerror"


def test_uppercase_result_is_normalised(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spf, "check2", lambda **k: ("PermError", ""))
    assert check("a@example.com").result == "permerror"


async def test_pool_busy_is_temperror() -> None:
    pool = CheckPool(1, 0)
    release = threading.Event()
    first = asyncio.ensure_future(pool.run(lambda: release.wait(5), timeout_s=10))
    await asyncio.sleep(0.05)
    try:
        with pytest.raises(PoolBusy):
            await pool.run(asspf.check_spf, "192.0.2.1", "a@example.com", "h", timeout_s=1)
        result = await asspf.check_spf_pooled(pool, "192.0.2.1", "a@example.com", "h", 1)
        assert result == SpfResult("temperror", "example.com", "mailfrom")
    finally:
        release.set()
        await first
        pool.close()
