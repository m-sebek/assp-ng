# SPDX-License-Identifier: GPL-3.0-or-later
import time
from pathlib import Path

from asspng.checks.regexfile import REGEX_FILES, RegexFile, RegexLibrary


def parse(text: str) -> RegexFile:
    rf, errors = RegexFile.parse("black", text)
    assert errors == []
    return rf


def test_weights_and_comments() -> None:
    rf = parse("# comment\n\n  viagra  \ncasino=>2.5\nfoo=>bar=>-1\nx=>y\n")
    assert [(r.weight, r.line) for r in rf.rules] == [
        (1.0, 3), (2.5, 4), (-1.0, 5), (1.0, 6)]
    assert rf.rules[2].pattern.pattern == "foo=>bar"
    assert rf.rules[3].pattern.pattern == "x=>y"
    hits = rf.search("Buy VIAGRA at the casino", timeout_s=1, max_hits=10)
    assert hits.weight == 3.5 and not hits.timed_out


def test_case_insensitive() -> None:
    assert parse("hello").matches_any("HeLLo world", timeout_s=1)


def test_bad_line_reported_with_file_and_line_and_skipped() -> None:
    rf, errors = RegexFile.parse("invalid-helo", "ok\n(unclosed\nalso")
    assert len(rf.rules) == 2
    assert len(errors) == 1 and errors[0].startswith("invalid-helo.txt:2: ")


def test_max_hits_stops_counting() -> None:
    rf = parse("a\nb\nc\nd")
    hits = rf.search("abcd", timeout_s=1, max_hits=2)
    assert len(hits.rules) == 2 and not hits.timed_out
    assert [r.line for r in hits.rules] == [1, 2]


def test_catastrophic_pattern_times_out() -> None:
    # python3-regex short-circuits "(a+)+$", so use an alternation that really backtracks
    rf = parse("^(a|aa)+$\nnever")
    start = time.monotonic()
    hits = rf.search("a" * 40 + "!", timeout_s=0.05, max_hits=5)
    assert time.monotonic() - start < 1
    assert hits.timed_out and hits.rules == ()
    assert rf.matches_any("a" * 40 + "!", timeout_s=0.05) is False


def test_missing_file_is_empty(tmp_path: Path) -> None:
    lib, errors = RegexLibrary.load(tmp_path / "nope")
    assert errors == []
    assert lib.get("black").rules == ()
    assert RegexFile.load(tmp_path / "x.txt").rules == ()
    assert RegexLibrary.empty().get("bomb").search("x", timeout_s=1, max_hits=1).rules == ()


def test_library_loads_known_files_only(tmp_path: Path) -> None:
    (tmp_path / "black.txt").write_text("spam\n(bad\n")
    (tmp_path / "other.txt").write_text("(bad\n")
    lib, errors = RegexLibrary.load(tmp_path)
    assert errors == [errors[0]] and errors[0].startswith("black.txt:2: ")
    assert len(lib.get("black").rules) == 1
    assert "black" in REGEX_FILES and len(REGEX_FILES) == 12
