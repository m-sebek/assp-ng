# SPDX-License-Identifier: GPL-3.0-or-later
"""assp-ng droplist update."""
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from asspng.checks.droplist import DROP_V4_URL, DROP_V6_URL, DropList
from asspng.cli.config_cmd import Deps
from asspng.cli.main import main
from asspng.net.ipnet import parse_ip


def v4_text(count: int) -> str:
    lines = [json.dumps({"cidr": f"10.{i // 256}.{i % 256}.0/24", "sblid": "SBL1"})
             for i in range(count)]
    return "\n".join([*lines, json.dumps({"type": "metadata", "records": count})]) + "\n"


V6_TEXT = ('{"cidr":"2001:db8::/32","sblid":"SBL2"}\n'
           '{"type":"metadata","records":1}\n')


def deps_with(texts: dict[str, str]) -> Deps:
    def fetch(url: str) -> str:
        if url not in texts:
            raise OSError("boom")
        return texts[url]
    return Deps(droplist_fetch=fetch, geteuid=lambda: 1000)


def test_update_writes_atomically(tmp_path: Path) -> None:
    out = tmp_path / "droplist.json"
    deps = deps_with({DROP_V4_URL: v4_text(150), DROP_V6_URL: V6_TEXT})
    assert main(["droplist", "update", "--output", str(out)], deps=deps) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert [p.name for p in tmp_path.iterdir()] == ["droplist.json"]
    data = json.loads(out.read_text())
    assert len(data["networks"]) == 151 and data["updated"].endswith("+00:00")
    drop = DropList.load(out)
    assert drop.contains(parse_ip("10.0.5.9")) and drop.contains(parse_ip("2001:db8::1"))


def test_too_few_entries_keeps_the_old_file(tmp_path: Path,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "droplist.json"
    out.write_text("old")
    deps = deps_with({DROP_V4_URL: v4_text(50), DROP_V6_URL: V6_TEXT})
    assert main(["droplist", "update", "--output", str(out)], deps=deps) == 1
    assert out.read_text() == "old"
    assert len(list(tmp_path.iterdir())) == 1
    assert "51 networks" in capsys.readouterr().err


def test_network_error_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "droplist.json"
    out.write_text("old")
    assert main(["droplist", "update", "--output", str(out)],
                deps=deps_with({DROP_V4_URL: v4_text(150)})) == 1
    err = capsys.readouterr().err
    assert err.startswith("error: download of") and err.count("\n") == 1
    assert out.read_text() == "old"


def test_malformed_line_fails_the_update(tmp_path: Path) -> None:
    out = tmp_path / "droplist.json"
    deps = deps_with({DROP_V4_URL: v4_text(150) + "garbage\n", DROP_V6_URL: V6_TEXT})
    assert main(["droplist", "update", "--output", str(out)], deps=deps) == 1
    assert not out.exists()


def test_default_output_is_the_cache_path(etc_dir: Path, tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    toml = etc_dir / "assp-ng.toml"
    toml.write_text(toml.read_text() + f'\n[paths]\ncache = "{cache}"\n')
    deps = deps_with({DROP_V4_URL: v4_text(150), DROP_V6_URL: V6_TEXT})
    assert main(["--config-dir", str(etc_dir), "droplist", "update"], deps=deps) == 0
    assert (cache / "droplist.json").exists()


def test_missing_cache_directory_is_created(etc_dir: Path, tmp_path: Path) -> None:
    cache = tmp_path / "var" / "cache"
    toml = etc_dir / "assp-ng.toml"
    toml.write_text(toml.read_text() + f'\n[paths]\ncache = "{cache}"\n')
    deps = deps_with({DROP_V4_URL: v4_text(150), DROP_V6_URL: V6_TEXT})
    assert main(["--config-dir", str(etc_dir), "droplist", "update"], deps=deps) == 0
    assert (cache / "droplist.json").exists()
    assert stat.S_IMODE(cache.stat().st_mode) == 0o750
