# SPDX-License-Identifier: GPL-3.0-or-later
import threading
import time
from pathlib import Path

import pytest

from asspng.checks.regexfile import REGEX_FILES, RegexFile, RegexLibrary, Rule, SearchProgress
from tests.support.timing import scaled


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


def test_an_in_process_search_releases_the_gil_for_a_slow_rule() -> None:
    """The searches left in the proxy process (the short texts on the event loop, the test
    workers) release the GIL for each rule (``concurrent=True``, the default), so a slow
    rule keeps another thread waiting a few milliseconds at most, not the file's 250 ms.
    (Re-taking the GIL after each rule is what made a whole file slow in a thread while
    another one ran Python code; ruling R39 moved the content searches to worker
    processes, which search with ``concurrent=False``.)"""
    rf, errors = RegexFile.parse("black", "(a|aa)+$\n")
    assert not errors
    gaps: list[float] = []
    stop = threading.Event()

    def ticker() -> None:
        last = time.monotonic()
        while not stop.is_set():
            time.sleep(0.001)
            now = time.monotonic()
            gaps.append(now - last)
            last = now

    thread = threading.Thread(target=ticker)
    thread.start()
    try:
        time.sleep(0.02)
        found = rf.search("a" * 40 + "b", timeout_s=0.25, max_hits=1)
    finally:
        stop.set()
        thread.join()
    assert found.timed_out
    assert max(gaps) < scaled(0.05), max(gaps)


def test_a_search_without_the_gil_release_finds_the_same() -> None:
    """A regex worker searches with ``concurrent=False``: the same rules, deadline and
    progress."""
    rf = parse("aaaaab\nzzz\nab\n^(a|aa)+$\n")
    for concurrent in (True, False):
        progress = SearchProgress()
        hits = rf.search("aaaaab", timeout_s=1, max_hits=5, progress=progress,
                         concurrent=concurrent)
        assert [r.line for r in hits.rules] == [1, 3] and progress.line == 4
        slow = rf.search("a" * 40 + "!", timeout_s=0.05, max_hits=5, concurrent=concurrent)
        assert slow.timed_out and slow.timeout_line == 4


def library_of(**files: str) -> RegexLibrary:
    return RegexLibrary({name: RegexFile.parse(name, text)[0] for name, text in files.items()})


def test_a_library_version_follows_its_rules() -> None:
    """Ruling R39: a worker compiles a library version once; the version is a hash of the
    rule sources, weights and line numbers, so loading the same files again keeps it."""
    base = library_of(black="viagra\ncasino=>2\n", bomb="x\n")
    assert library_of(black="viagra\ncasino=>2\n", bomb="x\n").version == base.version
    assert library_of(bomb="x\n", black="viagra\ncasino=>2\n").version == base.version
    for changed in (library_of(black="viagra\ncasino=>2.5\n", bomb="x\n"),
                    library_of(black="viagra\ncasinos=>2\n", bomb="x\n"),
                    library_of(black="# moved\nviagra\ncasino=>2\n", bomb="x\n"),
                    library_of(black="viagra\ncasino=>2\n", bomb="x\n", sender="y\n"),
                    library_of(black="viagra\n", bomb="casino=>2\nx\n")):
        assert changed.version != base.version
    assert len(base.version) == 64


def test_a_library_compiled_from_its_sources_searches_alike() -> None:
    """The sources a worker gets compile with the same flags (case-insensitive, ``.``
    matching a newline) and the same rule lines and weights; a source that does not compile
    is skipped as ``parse`` skips a bad line."""
    base = library_of(black="# c\nViagra\nfoo.bar=>2\n\nx=>-0.5\n", charsets="^koi8-r$\n")
    copy = RegexLibrary.from_sources(base.sources())
    assert copy.version == base.version
    assert base.sources() == (
        ("black", ((2, "Viagra", 1.0), (3, "foo.bar", 2.0), (5, "x", -0.5))),
        ("charsets", ((1, "^koi8-r$", 1.0),)))
    for text in ("VIAGRA", "foo\nbar x", "nothing"):
        assert ([r.line for r in copy.get("black").search(text, timeout_s=1, max_hits=5).rules]
                == [r.line for r in base.get("black").search(text, timeout_s=1, max_hits=5)
                    .rules])
    assert copy.get("black").rule_at(3).weight == 2.0
    with pytest.raises(KeyError):
        copy.get("black").rule_at(1)
    broken = RegexLibrary.from_sources((("black", ((1, "ok", 1.0), (2, "(unclosed", 1.0))),))
    assert [rule.line for rule in broken.get("black").rules] == [1]
