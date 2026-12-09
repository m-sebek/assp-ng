# SPDX-License-Identifier: GPL-3.0-or-later
"""The regex worker pool (ruling R39): the content checks' regex searches run in a few worker
processes, never in the proxy's threads. python3-regex releases the GIL for each rule's
search (``concurrent=True``), and re-taking it waits for the interpreter's switch interval
whenever another thread of the proxy runs Python code (a parse, pyspf, the event loop): the
shipped ``bomb.txt`` (731 rules) over 64 KiB took 14.6 s instead of 35 ms, and its 250 ms
deadline cut it after about 20 rules. A worker (``asspng.checks.regex_worker``) has no other
thread and searches with ``concurrent=False``.

``checks.regex.processes`` workers, each with a driver thread, behind ``pool.queue`` waiting
jobs and ``checks.regex.per_network`` jobs per client network (``asspng.checks.workers``,
rulings R33 and R34). The driver thread sends the job (the texts: header, decoded subject,
body text up to ``regex.max_body_bytes``, senders, charsets) and, when the worker does not
hold it yet, the library's rule sources first (a worker compiles a library version once);
then it reads the worker's reports as they come: when the search began, each file's start,
each hit, each file's end. A job has a hard deadline: a worker still busy then (python3-regex
counts its timeout in CPU time, so a starved worker overruns) is killed and replaced, and
what it reported counts: the file it was in and the files after it are cut by the deadline.

``search`` gives a ``RegexJob``; the regex checks judge it by ruling R34 (and its review N1)
and ruling R36 (``asspng.checks.regexchecks``).

Memory: each worker holds the compiled rule files of two library versions and one job's
texts (measured in the R39 report).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from asspng.checks.pool import Ticket
from asspng.checks.regex_worker import CACHED_VERSIONS, SharedLine, process_main
from asspng.checks.regexfile import RegexFile, RegexHits, RegexLibrary, Rule
from asspng.checks.workers import (
    KILL_GRACE_S,
    ProcessWorker,
    Slot,
    Worker,
    WorkerFactory,
    WorkerPool,
    fork_server,
)

_log = logging.getLogger("asspng.checks")

READ_BYTES = 65536  # one read takes every report the worker has written

Plan = Sequence[tuple[str, tuple[str, ...]]]  # a rule file name and the texts it is searched in


class RegexProcessWorker(ProcessWorker):
    """A regex worker process; ``line`` is the memory it shares with the pool."""

    def __init__(self) -> None:
        self.line: SharedLine = fork_server().RawValue("i", 0)
        super().__init__(process_main, "asspng-regex", self.line)


@dataclass(frozen=True)
class RegexJob:
    """What a regex job found: per file of its plan the rules hit (at most ``max_hits``),
    whether it timed out and on which line; ``cut`` whether the job's deadline ended a file
    before that file's own deadline (a file it never reached counts as cut); ``began`` when
    the worker began the search (``time.monotonic``; None: it never did). A job that did not
    finish (its worker was killed at the deadline, or the wait for it ended first,
    ``waited_out``) is read as it was reported: the file it was in timed out with its hits so
    far, the files after it timed out without hits. ``failure`` says why a job is not
    evaluated although it began (its worker failed)."""

    files: tuple[RegexHits, ...]
    cut: bool
    began: float | None
    waited_out: bool = False
    failure: str | None = None


class _ProtocolError(Exception):
    """The worker reported something the job cannot hold."""


class _Progress:
    """A job's reports as the driver thread reads them; ``result`` may be read from the
    event loop while the job still runs."""

    def __init__(self, library: RegexLibrary, plan: Plan, max_hits: int,
                 deadline: float) -> None:
        self._lock = threading.Lock()
        self._files: list[RegexFile] = [library.get(name) for name, _ in plan]
        self._max_hits = max_hits
        self._deadline = deadline
        self._began: float | None = None
        self._found: list[RegexHits] = []
        self._cut = False
        self._current: dict[int, Rule] | None = None
        self._own = 0.0
        self._done = False
        self._failure: str | None = None
        self._line: SharedLine | None = None

    def watch(self, line: SharedLine | None) -> None:
        """The memory where the job's worker keeps the line it is searching."""
        self._line = line

    def fail(self, reason: str) -> None:
        with self._lock:
            self._failure = reason

    def feed(self, record: bytes) -> bool:
        """Take one report; True when the job is done."""
        try:
            kind, *fields = record.decode("ascii").split()
            with self._lock:
                if kind == "B":
                    self._began = float(fields[0])
                elif kind == "S":
                    self._expect(int(fields[0]))
                    self._current, self._own = {}, float(fields[1])
                elif kind == "H":
                    index, line = int(fields[0]), int(fields[1])
                    if self._current is None or index != len(self._found):
                        raise _ProtocolError(record)
                    self._current[line] = self._files[index].rule_at(line)
                elif kind == "F":
                    index, timed_out, line, cut = (int(field) for field in fields)
                    if self._current is None or index != len(self._found):
                        raise _ProtocolError(record)
                    rules = tuple(self._current.values())[:self._max_hits]
                    self._found.append(RegexHits(rules, bool(timed_out), line or None))
                    self._cut = self._cut or bool(cut)
                    self._current = None
                elif kind == "D":
                    if len(self._found) != len(self._files):
                        raise _ProtocolError(record)
                    self._done = True
                else:
                    raise _ProtocolError(record)
                return self._done
        except (ValueError, IndexError, KeyError, UnicodeDecodeError) as exc:
            raise _ProtocolError(record) from exc

    def _expect(self, index: int) -> None:
        if self._current is not None or index != len(self._found) or index >= len(self._files):
            raise _ProtocolError(index)

    def result(self, waited_out: bool = False) -> RegexJob:
        line = self._line.value if self._line is not None else 0
        with self._lock:
            found, cut = list(self._found), self._cut
            if not self._done:
                if self._current is not None:
                    rules = tuple(self._current.values())[:self._max_hits]
                    found.append(RegexHits(rules, True, line or None))
                    cut = cut or self._deadline < self._own
                missing = len(self._files) - len(found)
                if missing:
                    cut = True
                    found.extend(RegexHits((), True) for _ in range(missing))
            return RegexJob(tuple(found), cut, self._began, waited_out, self._failure)


def _read(worker: Worker, progress: _Progress) -> bool:
    """Read the worker's reports into ``progress`` until the job is done (True) or the pipe
    ends (False: the worker is gone)."""
    fd = worker.conn.fileno()
    pending = b""
    while True:
        data = os.read(fd, READ_BYTES)
        if not data:
            return False
        *records, pending = (pending + data).split(b"\n")
        for record in records:
            if progress.feed(record):
                return True


class RegexPool(WorkerPool):
    """``processes`` regex worker processes behind a bounded queue (see the module text);
    a client network holds at most ``per_network`` of them at a time (ruling R33).

    ``worker`` makes the workers (tests: in-process ones). ``on_overflow`` hears of every
    job refused because the pool and its queue are full."""

    label = "regex"

    def __init__(self, processes: int, queue_size: int, *, per_network: int = 1,
                 on_overflow: Callable[[], None] = lambda: None,
                 worker: WorkerFactory = RegexProcessWorker) -> None:
        super().__init__(processes, queue_size, per_network=per_network,
                         on_overflow=on_overflow, worker=worker, name="asspng-regex")
        # per slot: its worker and the library versions that worker holds (as it will
        # once it has read what was sent), the most recently used last
        self._held: dict[Slot, tuple[Worker, list[str]]] = {}

    def start(self, library: RegexLibrary | None = None) -> None:
        """Start every worker, and have each compile ``library`` (in the background: the
        first job on a worker waits for it); raises when a worker cannot start."""
        super().start()
        if library is not None:
            for slot in self._slots:
                self._send_library(slot, slot.ensure(), library)

    def _versions(self, slot: Slot, worker: Worker) -> list[str]:
        held = self._held.get(slot)
        if held is None or held[0] is not worker:
            held = self._held[slot] = (worker, [])
        return held[1]

    def _send_library(self, slot: Slot, worker: Worker, library: RegexLibrary) -> None:
        """Make ``library`` the version ``worker`` used last, sending its sources first
        when the worker does not hold it."""
        versions = self._versions(slot, worker)
        version = library.version
        if version in versions:
            versions.remove(version)
        else:
            worker.conn.send(("load", version, library.sources()))
        versions.append(version)
        del versions[:-CACHED_VERSIONS]

    def _job(self, library: RegexLibrary, plan: Plan, timeout_s: float, max_hits: int,
             deadline: float, progress: _Progress) -> None:
        """A driver thread's job: there is a driver thread per slot, so one is idle."""
        if self.closed or time.monotonic() >= deadline:
            return  # it waited past its deadline: it never began
        slot = self._take()
        try:
            self._run(slot, library, plan, timeout_s, max_hits, deadline, progress)
        finally:
            self._give(slot)

    def _run(self, slot: Slot, library: RegexLibrary, plan: Plan, timeout_s: float,
             max_hits: int, deadline: float, progress: _Progress) -> None:
        try:
            worker = slot.ensure()
        except Exception as exc:
            if not self.closed:
                _log.warning("cannot start a regex worker process: %s", type(exc).__name__)
            progress.fail("no regex worker process could start")
            return
        progress.watch(getattr(worker, "line", None))
        killed = threading.Event()

        def kill() -> None:
            killed.set()
            worker.kill()
        timer = threading.Timer(max(0.0, deadline + KILL_GRACE_S - time.monotonic()), kill)
        timer.daemon = True
        timer.start()
        try:
            self._send_library(slot, worker, library)
            worker.conn.send(("job", library.version, plan, timeout_s, max_hits, deadline))
            done = _read(worker, progress)
        except Exception as exc:  # the pipe broke, or the worker reported nonsense
            done, error = False, type(exc).__name__
        else:
            error = "the pipe ended"
        finally:
            timer.cancel()
        if done and not killed.is_set():
            return
        if done:  # the deadline's kill came just after the job's end
            pass
        elif killed.is_set():  # the deadline cut the files not reported: they count as cut
            _log.info("a regex worker process overran its job's deadline and was replaced")
        else:
            if not self.closed:
                _log.warning("a regex worker process failed (%s) and was replaced", error)
            progress.fail("the regex worker process failed")
        successor = slot.discard(worker)
        if successor is not None:
            try:  # it compiles while the slot waits for its next job
                self._send_library(slot, successor, library)
            except (OSError, ValueError):
                pass  # the next job finds it gone and starts another

    async def search(self, library: RegexLibrary, plan: Plan, *, timeout_s: float,
                     max_hits: int, deadline: float, wait_s: float, net: str = "",
                     ticket: Ticket | None = None) -> RegexJob:
        """Search each ``(file name, texts)`` of ``plan`` with ``library``'s files in a
        worker process: per file the distinct rules hit in any of its texts (at most
        ``max_hits``), one deadline of ``timeout_s`` per file over all its texts, and no
        file past the job's ``deadline`` (``time.monotonic``), when a worker still busy is
        killed. The wait for the job ends after ``wait_s``; ``net`` is the client network the
        job counts for; ``ticket``, when given, is kept up to date by the admission. Raises
        ``PoolBusy`` when the pool and its queue are full."""
        progress = _Progress(library, plan, max_hits, deadline)
        try:
            await self._drivers.run(self._job, library, plan, timeout_s, max_hits, deadline,
                                    progress, timeout_s=wait_s, net=net, ticket=ticket)
        except TimeoutError:  # the job may still run: what it reported so far
            return progress.result(waited_out=True)
        return progress.result()
