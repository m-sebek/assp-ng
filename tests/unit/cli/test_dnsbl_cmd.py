# SPDX-License-Identifier: GPL-3.0-or-later
"""assp-ng dnsbl test."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asspng.cli.config_cmd import Deps
from asspng.cli.main import main
from asspng.net.lookup import Answer, Dns
from tests.support.fake_dns import FakeDns

SPAMHAUS = "zen.spamhaus.org"
SPAMCOP = "bl.spamcop.net"
DNSWL = "list.dnswl.org"


def configure(etc_dir: Path, dnsbl: list[str], rwl: list[str]) -> None:
    system = etc_dir / "assp-ng.toml"
    system.write_text(system.read_text()
                      + f"\n[dnsbl]\nzones = {json.dumps(dnsbl)}\n"
                        f"[rwl]\nzones = {json.dumps(rwl)}\n")


def good(dns: FakeDns, zone: str) -> None:
    dns.set(f"2.0.0.127.{zone}", "A", ["127.0.0.2"])


def run(etc_dir: Path, dns: Dns, capsys: pytest.CaptureFixture[str]) -> tuple[int, list[str]]:
    deps = Deps(dns_factory=lambda timeout: dns)
    code = main(["--config-dir", str(etc_dir), "dnsbl", "test"], deps=deps)
    return code, capsys.readouterr().out.splitlines()


def test_all_zones_ok(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [f"{SPAMHAUS}=>1=>v6", SPAMCOP], [DNSWL])
    dns = FakeDns()
    for zone in (SPAMHAUS, SPAMCOP, DNSWL):
        good(dns, zone)
    code, lines = run(etc_dir, dns, capsys)
    assert code == 0
    assert lines == [f"{SPAMHAUS}: ok", f"{SPAMCOP}: ok", f"{DNSWL}: ok"]
    assert all(rdtype == "A" for _, rdtype in dns.calls)
    assert len(dns.calls) == 6


def test_spamhaus_public_resolver(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [SPAMHAUS, SPAMCOP], [])
    dns = FakeDns()
    dns.set(f"2.0.0.127.{SPAMHAUS}", "A", ["127.255.255.254"])
    dns.set(f"1.0.0.127.{SPAMHAUS}", "A", ["127.255.255.254"])
    good(dns, SPAMCOP)
    code, lines = run(etc_dir, dns, capsys)
    assert code == 1
    assert "error 127.255.255.254" in lines[0] and "public or open resolver" in lines[0]
    assert lines[1] == f"{SPAMCOP}: ok"


def test_error_codes_have_meanings(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [SPAMHAUS, SPAMCOP], [DNSWL])
    dns = FakeDns()
    dns.set(f"2.0.0.127.{SPAMHAUS}", "A", ["127.255.255.255"])
    dns.set(f"2.0.0.127.{SPAMCOP}", "A", ["127.255.255.250"])
    dns.set(f"2.0.0.127.{DNSWL}", "A", ["127.0.0.255"])
    code, lines = run(etc_dir, dns, capsys)
    assert code == 1
    assert "excessive number of queries" in lines[0]
    assert "error code of the zone" in lines[1]
    assert "query limit exceeded" in lines[2]


def test_error_on_the_negative_entry(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [SPAMHAUS], [])
    dns = FakeDns()
    good(dns, SPAMHAUS)
    dns.set(f"1.0.0.127.{SPAMHAUS}", "A", ["127.255.255.252"])
    code, lines = run(etc_dir, dns, capsys)
    assert code == 1 and "typo in the query" in lines[0]


def test_status_error_is_no_answer(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [SPAMCOP], [])
    dns = FakeDns({(f"2.0.0.127.{SPAMCOP}", "A"): Answer("error")})
    code, lines = run(etc_dir, dns, capsys)
    assert code == 1 and lines == [f"{SPAMCOP}: no answer"]


def test_not_listing_the_test_entry(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [SPAMCOP], [])
    code, lines = run(etc_dir, FakeDns(), capsys)
    assert code == 1 and lines == [f"{SPAMCOP}: not listing the test entry"]


def test_listing_the_negative_entry(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [SPAMCOP], [])
    dns = FakeDns()
    good(dns, SPAMCOP)
    dns.set(f"1.0.0.127.{SPAMCOP}", "A", ["127.0.0.2"])
    code, lines = run(etc_dir, dns, capsys)
    assert code == 1 and lines == [f"{SPAMCOP}: lists 127.0.0.1"]


def test_no_zones_configured(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, [], [])
    dns = FakeDns()
    code, lines = run(etc_dir, dns, capsys)
    assert code == 0 and dns.calls == [] and lines == ["no DNSBL or RWL zones configured"]


def test_invalid_configuration(etc_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    configure(etc_dir, ["bad zone"], [])
    deps = Deps(dns_factory=lambda timeout: FakeDns())
    assert main(["--config-dir", str(etc_dir), "dnsbl", "test"], deps=deps) == 1
    assert "config check" in capsys.readouterr().err


def test_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["dnsbl", "--help"]) == 0
    assert "test" in capsys.readouterr().out
