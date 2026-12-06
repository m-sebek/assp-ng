# SPDX-License-Identifier: GPL-3.0-or-later
import time
from pathlib import Path

import pytest

from asspng.checks.regexfile import REGEX_FILES, RegexFile, RegexLibrary, Rule, SearchProgress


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


class SlowPattern:
    """A pattern needing 0.32 s per search that raises TimeoutError past its timeout."""

    def search(self, text: str, timeout: float, concurrent: bool = False) -> None:
        time.sleep(min(0.32, timeout))
        if timeout < 0.32:
            raise TimeoutError


def test_deadline_is_shared_by_the_whole_file() -> None:
    # each rule alone fits into 0.4 s; only a shared deadline cuts the second one short
    rf = RegexFile("black", tuple(Rule(SlowPattern(), 1.0, n) for n in (1, 2, 3)))
    start = time.monotonic()
    hits = rf.search("x", timeout_s=0.4, max_hits=5)
    elapsed = time.monotonic() - start
    assert hits.timed_out
    # the shared deadline ends at 0.4 s; a full budget per rule would end the second rule
    # at about 0.64 s (sleeps, so a busy host only adds its wake-up delay)
    assert elapsed < 0.52


def test_expired_deadline_skips_the_remaining_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    rf = parse("one\ntwo")
    clock = iter([0.0, 0.01, 5.0])  # deadline set, first rule runs, then the budget is gone
    monkeypatch.setattr("asspng.checks.regexfile.time.monotonic", lambda: next(clock))
    hits = rf.search("one two", timeout_s=1.0, max_hits=5)
    assert hits.timed_out
    assert [rule.line for rule in hits.rules] == [1]


def test_dot_matches_a_newline_as_in_v1() -> None:
    rf = parse("foo.bar")
    assert rf.matches_any("foo\nbar", timeout_s=1)


def test_search_with_an_absolute_deadline() -> None:
    """Review I8: callers share one absolute deadline between several texts."""
    rf = parse("one\ntwo")
    found = rf.search("one two", deadline=time.monotonic() + 1, max_hits=5)
    assert [r.line for r in found.rules] == [1, 2]
    expired = rf.search("one two", deadline=time.monotonic() - 1, max_hits=5)
    assert expired.rules == () and expired.timed_out and expired.timeout_line is None
    with pytest.raises(TypeError):
        rf.search("one", max_hits=1)


def test_search_reports_its_progress() -> None:
    """A caller that stops waiting can read the rules hit so far and the rule being
    searched (the regex job that overran its wait)."""
    rf, errors = RegexFile.parse("black", "aaaaab\nzzz\nab\n")
    assert not errors
    progress = SearchProgress()
    hits = rf.search("aaaaab", timeout_s=1, max_hits=5, progress=progress)
    assert [rule.line for rule in progress.rules] == [rule.line for rule in hits.rules] == [1, 3]
    assert progress.line == 3
