# SPDX-License-Identifier: GPL-3.0-or-later
"""The regex files shipped as defaults (converted from ASSP v1) and their installation."""
import stat
from pathlib import Path

import pytest

from asspng.checks.regexfile import REGEX_FILES, RegexFile, RegexLibrary
from asspng.cli.config_cmd import Deps
from asspng.cli.main import main

SHIPPED = Path(__file__).resolve().parents[3] / "asspng" / "data" / "regex"


def test_every_regex_name_has_a_shipped_file() -> None:
    assert sorted(p.name for p in SHIPPED.glob("*.txt")) == sorted(
        f"{name}.txt" for name in REGEX_FILES)


@pytest.mark.parametrize("name", REGEX_FILES)
def test_every_shipped_file_compiles_without_errors(name: str) -> None:
    text = (SHIPPED / f"{name}.txt").read_text(encoding="utf-8")
    parsed, errors = RegexFile.parse(name, text)
    assert errors == []
    if name != "header":  # v1 shipped bombheaderre.txt empty
        assert parsed.rules, f"{name}.txt has no rules"
    first = text.splitlines()[0]
    assert first.startswith("#") and ("2026-11-18" in first or "2026-11-20" in first)


def test_shipped_files_load_as_a_library() -> None:
    library, errors = RegexLibrary.load(SHIPPED)
    assert errors == []
    black = library.get("black")
    assert black.matches_any("Buy cheap Viagra now", timeout_s=1)
    assert library.get("valid-helo").matches_any("mail.example.com", timeout_s=1)
    assert not library.get("valid-helo").matches_any("localhost", timeout_s=1)
    assert library.get("invalid-helo").matches_any("localhost", timeout_s=1)
    assert library.get("same-subject-skip").matches_any("Mail delivery failed", timeout_s=1)
    assert any(rule.weight != 1.0 for rule in library.get("suspicious").rules)


def test_new_invalid_ptr_rules() -> None:
    library, _ = RegexLibrary.load(SHIPPED)
    rules = library.get("invalid-ptr")
    for name in ("dsl-1-2-3-4.dyn.example.net", "4.3.2.1.in-addr.example.net",
                 "host-0a000001.example.org", "pool-10_0_0_1.isp.example", "ppp12.example.net",
                 "unknown.example.com", "lte.example.net"):
        assert rules.matches_any(name, timeout_s=1), name
    for name in ("mail.example.com", "mx1.example.org", "smtp.example.net",
                 "ghost.example.com", "deadbeef.example.com"):
        assert not rules.matches_any(name, timeout_s=1), name


def test_no_third_party_licence_notice_in_shipped_files() -> None:
    for path in SHIPPED.glob("*.txt"):
        text = path.read_text(encoding="utf-8").lower()
        for word in ("copyright", "all rights reserved", "linuxmagic", "non-commercial"):
            if path.name == "invalid-ptr.txt" and word in ("linuxmagic", "non-commercial"):
                continue  # the header says why the v1 list was replaced
            assert word not in text, (path.name, word)


def test_config_init_copies_missing_regex_files_and_keeps_edited_ones(tmp_path: Path) -> None:
    etc = tmp_path / "etc"
    etc.mkdir()
    deps = Deps(geteuid=lambda: 0)
    assert main(["--config-dir", str(etc), "config", "init"], deps=deps) == 0
    directory = etc / "regex"
    assert stat.S_IMODE(directory.stat().st_mode) == 0o755
    for name in REGEX_FILES:
        copy = directory / f"{name}.txt"
        assert copy.read_bytes() == (SHIPPED / f"{name}.txt").read_bytes()
        assert stat.S_IMODE(copy.stat().st_mode) == 0o644
    (directory / "black.txt").write_text("my-own-rule\n", encoding="utf-8")
    (directory / "bomb.txt").unlink()
    # default.toml exists now: init refuses to replace it, but still restores the regex files
    assert main(["--config-dir", str(etc), "config", "init"], deps=deps) == 1
    assert (directory / "black.txt").read_text(encoding="utf-8") == "my-own-rule\n"
    assert (directory / "bomb.txt").read_bytes() == (SHIPPED / "bomb.txt").read_bytes()
