# SPDX-License-Identifier: GPL-3.0-or-later
"""A regex worker process (ruling R39): it searches the rule files of the content checks for
``asspng.checks.regex_pool``, which starts it through multiprocessing's fork server and talks
to it over a pipe. It has no other thread, so it searches with ``concurrent=False``: no rule
waits to re-take the GIL (in a thread of the proxy each of 731 rules did, for seconds).

The pool sends pickled messages:

- ``("load", version, sources)``: the rule sources of a ``RegexLibrary`` (``sources()``),
  sent only when the worker does not hold that version, with a job or alone (at the start,
  after a reload); the worker compiles them (``RegexLibrary.from_sources``), keeps the last
  ``CACHED_VERSIONS`` versions and answers ``L <version>``.
- ``("job", version, plan, timeout_s, max_hits, deadline)``: search each ``(file name,
  texts)`` of ``plan`` in order, each file with one deadline of ``timeout_s`` from its start
  over all its texts, and none past ``deadline`` (a ``time.monotonic`` value of the proxy;
  the clock is system-wide). A job whose deadline has passed when the worker gets to it (it
  was compiling) is skipped: ``K``, and the worker is ready for the next one.
- ``("stop",)``, or the pipe's end, ends the worker.

The worker reports each step at once as an ASCII line written straight to the pipe, so what
it found before the pool kills it at the job's deadline is already there, and the pool's
driver thread reads all pending lines in one read:

- ``B <time>`` the search began (after any compile);
- ``S <index> <deadline>`` the file at ``index`` of the plan begins, with its own deadline;
- ``H <index> <line>`` a rule hit in that file, the first time in any of its texts;
- ``F <index> <timed out 0|1> <timeout line or 0> <cut 0|1>`` the file ended (cut: the job's
  deadline ended it before its own deadline);
- ``D`` the job is done; ``K`` the job was skipped, its deadline had passed.

Before each rule the worker writes the rule's line number into ``line``, memory it shares
with the pool, so the pool can tell which rule a worker killed in a search was on.

The worker never writes anything else: an exception could carry message text, so the
process ends silently instead (the pool sees the pipe close and starts another one). It
ignores SIGTERM and SIGINT, which systemd and a terminal send to the whole process group:
the proxy stops its workers itself, after its sessions are done.
"""
from __future__ import annotations

import collections
import os
import signal
import time
from collections.abc import Callable, Sequence
from multiprocessing.connection import Connection
from typing import Protocol

import regex  # type: ignore[import-untyped]

from asspng.checks.regexfile import Compile, RegexLibrary, Rule, SearchProgress

CACHED_VERSIONS = 2  # a reload's old and new rules: sessions keep the library they began with

Plan = Sequence[tuple[str, Sequence[str]]]
Emit = Callable[[str], None]


class SharedLine(Protocol):
    """A shared integer: ``multiprocessing``'s ``RawValue("i")`` or a ``ctypes.c_int``."""

    value: int


class _Unshared:
    value = 0


class _Reporter(SearchProgress):
    """Reports a file's hits as they are found, each rule once over all the file's texts,
    and keeps the line being searched in ``line``."""

    def __init__(self, emit: Emit, index: int, line: SharedLine) -> None:
        super().__init__()
        self._emit = emit
        self._index = index
        self._line = line
        self._seen: set[int] = set()
        line.value = 0

    def at(self, line: int) -> None:
        self._line.value = line

    def hit(self, rule: Rule) -> None:
        if rule.line not in self._seen:
            self._seen.add(rule.line)
            self._emit(f"H {self._index} {rule.line}")


def run_job(library: RegexLibrary, plan: Plan, timeout_s: float, max_hits: int,
            deadline: float, emit: Emit, line: SharedLine, concurrent: bool = False) -> None:
    """Search ``plan`` with ``library``'s files, reporting through ``emit`` (see the module
    text). A file's search ends at its own deadline or at ``deadline``, whichever comes
    first; its hits so far count."""
    emit(f"B {time.monotonic()!r}")
    for index, (name, texts) in enumerate(plan):
        rule_file = library.get(name)
        own = time.monotonic() + timeout_s
        emit(f"S {index} {own!r}")
        reporter = _Reporter(emit, index, line)
        timed_out, timeout_line = False, 0
        for text in texts:
            found = rule_file.search(text, deadline=min(own, deadline), max_hits=max_hits,
                                     progress=reporter, concurrent=concurrent)
            if found.timed_out:
                timed_out, timeout_line = True, found.timeout_line or 0
                break
        cut = timed_out and deadline < own
        emit(f"F {index} {int(timed_out)} {timeout_line} {int(cut)}")
    emit("D")


def _writer(conn: Connection) -> Emit:
    fd = conn.fileno()

    def emit(text: str) -> None:
        data = memoryview(f"{text}\n".encode("ascii"))
        while data:
            data = data[os.write(fd, data):]
    return emit


def serve(conn: Connection, line: SharedLine | None = None, *, concurrent: bool = False,
          compile: Compile = regex.compile) -> None:
    """Serve loads and jobs on ``conn`` until the pool says stop or closes its end.
    ``concurrent`` and ``compile`` are for in-process test workers."""
    shared: SharedLine = line if line is not None else _Unshared()
    emit = _writer(conn)
    cache: collections.OrderedDict[str, RegexLibrary] = collections.OrderedDict()
    while True:
        try:
            message = conn.recv()
            if not isinstance(message, tuple) or not message:
                return
            if message[0] == "load":
                _, version, sources = message
                cache[str(version)] = RegexLibrary.from_sources(sources, compile)
                cache.move_to_end(str(version))
                while len(cache) > CACHED_VERSIONS:
                    cache.popitem(last=False)
                emit(f"L {version}")
            elif message[0] == "job":
                _, version, plan, timeout_s, max_hits, deadline = message
                library = cache[str(version)]  # the pool sends what the worker lacks
                cache.move_to_end(str(version))
                if time.monotonic() >= float(deadline):
                    emit("K")  # it waited for a compile: "no worker in time"
                    continue
                run_job(library, plan, float(timeout_s), int(max_hits), float(deadline),
                        emit, shared, concurrent)
            else:
                return
        except Exception:  # the pipe ended, the protocol broke, or a bug: end quietly
            return


def process_main(conn: Connection, line: SharedLine | None = None) -> None:
    """The worker process: ``serve``, then end without running exit handlers or printing
    anything."""
    try:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        serve(conn, line)
    except BaseException:  # never a traceback: it could carry message text
        pass
    finally:
        os._exit(0)
