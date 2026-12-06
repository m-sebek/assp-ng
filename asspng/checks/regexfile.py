# SPDX-License-Identifier: GPL-3.0-or-later
"""Admin-editable regular-expression files with weights and a hard search time limit.

One rule per line: ``regex`` or ``regex=>weight``. Matching uses python3-regex, whose
``search(timeout=...)`` bounds a pathological pattern; a whole file shares one deadline.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

import regex  # type: ignore[import-untyped]

REGEX_FILES = ("black", "bomb", "suspicious", "charsets", "header", "subject", "sender",
               "invalid-helo", "valid-helo", "invalid-ptr", "valid-ptr", "same-subject-skip")
# The deadline of one search that runs on the event loop over a short text (a HELO or PTR
# name, a subject, the header field names): a pathological rule stalls the loop this long.
LOOP_SEARCH_S = 0.05
_FLAGS = regex.IGNORECASE | regex.DOTALL | regex.VERSION0


@dataclass(frozen=True)
class Rule:
    pattern: regex.Pattern[str]
    weight: float
    line: int


@dataclass(frozen=True)
class RegexHits:
    rules: tuple[Rule, ...]
    timed_out: bool
    timeout_line: int | None = None  # the rule being searched when the deadline expired

    @property
    def weight(self) -> float:
        return sum(rule.weight for rule in self.rules)


@dataclass
class SearchProgress:
    """Where a search in a pool thread is, for a caller that may stop waiting before it
    returns: the rules hit so far and the line of the rule being searched. Only the search
    writes it; appends and attribute writes are atomic under the GIL."""

    rules: list[Rule] = field(default_factory=list)
    line: int | None = None


def _split_weight(line: str) -> tuple[str, float]:
    head, sep, tail = line.rpartition("=>")
    if sep and head:
        try:
            return head.strip(), float(tail)
        except ValueError:
            pass
    return line, 1.0


class RegexFile:
    def __init__(self, name: str, rules: tuple[Rule, ...] = ()) -> None:
        self.name = name
        self.rules = rules

    @classmethod
    def parse(cls, name: str, text: str) -> tuple[RegexFile, list[str]]:
        rules: list[Rule] = []
        errors: list[str] = []
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            source, weight = _split_weight(line)
            try:
                rules.append(Rule(regex.compile(source, _FLAGS), weight, number))
            except (regex.error, ValueError, OverflowError, RecursionError) as exc:
                errors.append(f"{name}.txt:{number}: {exc}")
        return cls(name, tuple(rules)), errors

    @classmethod
    def load(cls, path: Path) -> RegexFile:
        """The file at ``path`` (empty when missing or unreadable), ignoring bad lines."""
        return cls._read(path.stem, path)[0]

    @classmethod
    def _read(cls, name: str, path: Path) -> tuple[RegexFile, list[str]]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return cls(name), []
        except OSError as exc:
            return cls(name), [f"{name}.txt: cannot read: {exc.strerror or type(exc).__name__}"]
        return cls.parse(name, text)

    def search(self, text: str, *, max_hits: int, timeout_s: float | None = None,
               deadline: float | None = None,
               progress: SearchProgress | None = None) -> RegexHits:
        """Rules matching ``text`` (each at most once, up to ``max_hits``); one deadline
        covers the whole file and an expired one ends the search with ``timed_out``. The
        deadline is ``timeout_s`` from now, or the absolute ``deadline`` (``time.monotonic``)
        that a caller shares between several texts. ``progress``, when given, follows the
        search as it goes."""
        if deadline is None:
            if timeout_s is None:
                raise TypeError("search needs timeout_s or deadline")
            deadline = time.monotonic() + timeout_s
        hits: list[Rule] = []
        for rule in self.rules:
            if len(hits) >= max_hits:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return RegexHits(tuple(hits), True)
            if progress is not None:
                progress.line = rule.line
            try:
                # concurrent=True lets the search release the GIL, so a slow pattern in a
                # pool thread need not stall the event loop (the text is an immutable str)
                if rule.pattern.search(text, timeout=remaining, concurrent=True):
                    hits.append(rule)
                    if progress is not None:
                        progress.rules.append(rule)
            except TimeoutError:
                return RegexHits(tuple(hits), True, rule.line)
        return RegexHits(tuple(hits), False)

    def matches_any(self, text: str, *, timeout_s: float) -> bool:
        """True when some rule matches in time; a timeout counts as no match."""
        return bool(self.search(text, timeout_s=timeout_s, max_hits=1).rules)


def name_weight(invalid: RegexFile, valid: RegexFile, name: str) -> float:
    """The summed weight of the ``invalid`` rules that a HELO or PTR ``name`` matches, as v1
    weighs its regexes (review I9: a "weaker" rule of 0.5 alone is half a hit); 0 when a
    ``valid`` rule matches the name. Each file is searched once within ``LOOP_SEARCH_S``,
    and the rules found before a timeout count."""
    found = invalid.search(name, timeout_s=LOOP_SEARCH_S, max_hits=len(invalid.rules))
    if found.weight <= 0 or valid.matches_any(name, timeout_s=LOOP_SEARCH_S):
        return 0.0
    return found.weight


class RegexLibrary:
    def __init__(self, files: dict[str, RegexFile]) -> None:
        self._files = files

    @classmethod
    def load(cls, directory: Path) -> tuple[RegexLibrary, list[str]]:
        files: dict[str, RegexFile] = {}
        errors: list[str] = []
        for name in REGEX_FILES:
            files[name], found = RegexFile._read(name, directory / f"{name}.txt")
            errors.extend(found)
        return cls(files), errors

    @classmethod
    def empty(cls) -> RegexLibrary:
        return cls({})

    def get(self, name: str) -> RegexFile:
        return self._files.get(name) or RegexFile(name)
