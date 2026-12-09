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
then it reads the worker's reports as they come, through the worker's Connection: when the
search began, each file's start, each hit, each file's end. A job has a hard deadline once
its search began: a worker still searching then (python3-regex counts its timeout in CPU
time, so a starved worker overruns) is killed by its driver and replaced, and what it
reported counts: the file it was in and the files after it are cut by the deadline.

Ruling R39b (review I1): a worker that is still compiling is never killed for a job's
deadline. Such a job is "no worker in time"; the worker skips it once compiled (its deadline
has passed), so the next job finds it ready. Otherwise a library that compiled longer than a
job's window was never compiled under load: each job killed the compiling worker. A compile
has its own bound (``COMPILE_LIMIT_S``): a worker past it is replaced and the failure
logged. The rule sources go to every idle worker at the start and at a reload (``prime``),
to a busy one right after its job, so the first job after a reload does not compile.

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
from dataclasses import dataclass, field
from multiprocessing.reduction import ForkingPickler

from asspng.checks.pool import Ticket
from asspng.checks.regex_worker import CACHED_VERSIONS, SharedLine, process_main
from asspng.checks.regexfile import RegexFile, RegexHits, RegexLibrary, Rule
from asspng.checks.workers import (
    KILL_GRACE_S,
    STOP_WAIT_S,
    ProcessWorker,
    Slot,
    Worker,
    WorkerFactory,
    WorkerPool,
    fork_server,
)

_log = logging.getLogger("asspng.checks")

READ_BYTES = 65536  # one read takes every report the worker has written
COMPILE_LIMIT_S = 10.0  # a worker whose compiles take longer is replaced (shipped: 0.13 s)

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
    far, the files after it timed out without hits. ``complete`` says whether the driver had
    read the worker's reports to their end (review M2: if not, the proxy's own driver was
    late). ``failure`` says why a job is not evaluated although it was sent (its worker
    failed)."""

    files: tuple[RegexHits, ...]
    cut: bool
    began: float | None
    waited_out: bool = False
    failure: str | None = None
    complete: bool = True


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
        self._complete = False
        self._failure: str | None = None
        self._line: SharedLine | None = None

    @property
    def began(self) -> bool:
        return self._began is not None

    def watch(self, line: SharedLine | None) -> None:
        """The memory where the job's worker keeps the line it is searching."""
        self._line = line

    def fail(self, reason: str) -> None:
        with self._lock:
            self._failure = reason

    def finish(self) -> None:
        """The driver has read the worker's reports to their end."""
        with self._lock:
            self._complete = True

    def feed(self, record: bytes) -> bool:
        """Take one report; True when the job is done (or skipped)."""
        try:
            kind, *fields = record.decode("ascii").split()
            with self._lock:
                if self._done:
                    raise _ProtocolError(record)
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
                elif kind == "K" and self._began is None:  # skipped: its deadline had passed
                    self._done = True
                else:
                    raise _ProtocolError(record)
                return self._done
        except (ValueError, IndexError, KeyError, UnicodeDecodeError) as exc:
            raise _ProtocolError(record) from exc

    def _expect(self, index: int) -> None:
        if (self._began is None or self._current is not None or index != len(self._found)
                or index >= len(self._files)):
            raise _ProtocolError(index)

    def result(self, waited_out: bool = False) -> RegexJob:
        line = self._line.value if self._line is not None else 0
        with self._lock:
            found, cut = list(self._found), self._cut
            if self._current is not None:
                rules = tuple(self._current.values())[:self._max_hits]
                found.append(RegexHits(rules, True, line or None))
                cut = cut or self._deadline < self._own
            missing = len(self._files) - len(found)
            if missing:
                cut = True
                found.extend(RegexHits((), True) for _ in range(missing))
            return RegexJob(tuple(found), cut, self._began, waited_out, self._failure,
                            self._complete)


@dataclass(eq=False)
class _Held:
    """What the pool knows of a slot's worker: the library versions it holds (as it will
    once it has read what was sent; the most recently used last), how many loads it has not
    acknowledged yet, by when those compiles must be done, and when it last acknowledged
    one."""

    worker: Worker
    versions: list[str] = field(default_factory=list)
    pending: int = 0
    ready_by: float = 0.0
    compiled_at: float = 0.0


# What reading the worker's reports gave: the job ended (done or skipped), the pipe ended,
# or nothing yet within the time asked for.
_ENDED, _EOF, _WAIT = "ended", "eof", "wait"


class _Stream:
    """The worker's report lines, read through its Connection (review M5: a descriptor taken
    once could be closed under the driver by ``close()`` and reused by another file)."""

    def __init__(self, held: _Held, progress: _Progress | None) -> None:
        self._held = held
        self._progress = progress
        self._pending = b""

    def read(self, timeout_s: float) -> str:
        conn = self._held.worker.conn
        if not conn.poll(max(0.0, timeout_s)):
            return _WAIT
        data = os.read(conn.fileno(), READ_BYTES)
        if not data:
            return _EOF
        *records, self._pending = (self._pending + data).split(b"\n")
        for record in records:
            if record.startswith(b"L "):  # a compile is done
                held = self._held
                held.pending = max(0, held.pending - 1)
                held.compiled_at = time.monotonic()
                if not held.pending:
                    held.ready_by = 0.0
            elif self._progress is None or self._progress.feed(record):
                if self._progress is None:
                    raise _ProtocolError(record)  # a report without a job
                return _ENDED
        return _WAIT


class RegexPool(WorkerPool):
    """``processes`` regex worker processes behind a bounded queue (see the module text);
    a client network holds at most ``per_network`` of them at a time (ruling R33).

    ``worker`` makes the workers (tests: in-process ones). ``on_overflow`` hears of every
    job refused because the pool and its queue are full. ``compile_limit_s`` bounds a
    worker's compiles."""

    label = "regex"

    def __init__(self, processes: int, queue_size: int, *, per_network: int = 1,
                 on_overflow: Callable[[], None] = lambda: None,
                 worker: WorkerFactory = RegexProcessWorker,
                 compile_limit_s: float = COMPILE_LIMIT_S) -> None:
        super().__init__(processes, queue_size, per_network=per_network,
                         on_overflow=on_overflow, worker=worker, name="asspng-regex")
        self._compile_limit_s = compile_limit_s
        self._held: dict[Slot, _Held] = {}
        # a slot's lock: its driver holds it for a job, ``prime`` takes it only when free
        self._locks = {slot: threading.Lock() for slot in self._slots}
        self._latest: RegexLibrary | None = None  # the configuration's library
        self._payloads: dict[str, bytes] = {}  # pickled loads, by version

    def start(self, library: RegexLibrary | None = None) -> None:
        """Start every worker, and have each compile ``library`` (in the background: the
        first job on a worker waits for it); raises when a worker cannot start."""
        super().start()
        if library is not None:
            self.prime(library)

    def prime(self, library: RegexLibrary) -> None:
        """``library`` is the configuration's now (the start, a reload): every idle worker
        that does not hold it gets its sources at once, a busy one right after its job.
        Pickles the sources: call it off the event loop at a reload."""
        self._latest = library
        for slot in self._slots:
            lock = self._locks[slot]
            if not lock.acquire(blocking=False):
                continue  # its driver offers it after the job
            try:
                worker = slot.worker
                if worker is not None and worker.alive():
                    self._offer(self._state(slot, worker), library)
            except (OSError, ValueError):
                pass  # the next job finds the worker gone and starts another
            finally:
                lock.release()

    def _state(self, slot: Slot, worker: Worker) -> _Held:
        held = self._held.get(slot)
        if held is None or held.worker is not worker:
            held = self._held[slot] = _Held(worker)
        return held

    def _payload(self, library: RegexLibrary) -> bytes:
        version = library.version
        payload = self._payloads.get(version)
        if payload is None:
            payload = bytes(ForkingPickler.dumps(("load", version, library.sources())))
            self._payloads[version] = payload
            while len(self._payloads) > CACHED_VERSIONS + 1:
                del self._payloads[next(iter(self._payloads))]
        return payload

    def _load(self, held: _Held, library: RegexLibrary) -> None:
        held.worker.conn.send_bytes(self._payload(library))
        held.versions.append(library.version)
        del held.versions[:-CACHED_VERSIONS]
        held.pending += 1
        held.ready_by = max(held.ready_by, time.monotonic()) + self._compile_limit_s

    def _offer(self, held: _Held, library: RegexLibrary) -> None:
        """Load ``library`` without a job when the worker does not hold it."""
        if library.version not in held.versions:
            self._load(held, library)

    def _use(self, held: _Held, library: RegexLibrary) -> None:
        """Make ``library`` the version the worker uses last (the job's), loading it first
        when the worker does not hold it."""
        if library.version in held.versions:
            held.versions.remove(library.version)
            held.versions.append(library.version)
        else:
            self._load(held, library)

    def _job(self, library: RegexLibrary, plan: Plan, timeout_s: float, max_hits: int,
             deadline: float, progress: _Progress) -> None:
        """A driver thread's job: there is a driver thread per slot, so one is idle."""
        if self.closed or time.monotonic() >= deadline:
            return  # it waited past its deadline: it never began
        slot = self._take()
        try:
            with self._locks[slot]:
                self._run(slot, library, plan, timeout_s, max_hits, deadline, progress)
        except Exception as exc:  # review M4: never an exception the engine reads as no hit
            _log.warning("a regex job failed in the proxy: %s", type(exc).__name__)
            progress.fail("the regex job failed in the proxy")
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
        held = self._state(slot, worker)
        outcome, error = _EOF, "the pipe ended"
        try:
            _Stream(held, None).read(0.0)  # acknowledgements of compiles sent before
            held.compiled_at = 0.0  # only a compile this job waits for counts below
            self._use(held, library)
            worker.conn.send(("job", library.version, plan, timeout_s, max_hits, deadline))
            outcome = self._follow(held, progress, deadline)
        except Exception as exc:  # the pipe broke or was closed, or the worker reported nonsense
            outcome, error = "error", type(exc).__name__
        if outcome == _ENDED:
            latest = self._latest
            if latest is not None:
                try:
                    self._offer(held, latest)  # the rules of a reload during the job
                except (OSError, ValueError):
                    pass
            return
        if outcome == "stuck":
            _log.warning("a regex worker process did not compile the rules within %g s and "
                         "was replaced", self._compile_limit_s)
        elif outcome == "killed":  # the deadline cut what it did not report
            _log.info("a regex worker process overran its job's deadline and was replaced")
        else:
            if not self.closed:
                _log.warning("a regex worker process failed (%s) and was replaced", error)
            progress.fail("the regex worker process failed")
        successor = slot.discard(worker)
        if successor is not None:
            try:  # it compiles while the slot waits for its next job
                self._offer(self._state(slot, successor), self._latest or library)
            except (OSError, ValueError):
                pass  # the next job finds it gone and starts another

    def _follow(self, held: _Held, progress: _Progress, deadline: float) -> str:
        """Read the job's reports until it ends (``_ENDED``) or the pipe ends (``_EOF``).
        Once the search began, the job's deadline is hard: a worker still searching then is
        killed ("killed"). Before it began the worker may be compiling: it is not killed for
        the job's deadline (ruling R39b) but only when its compiles overrun their bound
        ("stuck"); a worker that has just compiled gets a moment to begin or skip the job,
        one with nothing to compile is killed at the deadline (a starved worker)."""
        stream = _Stream(held, progress)
        while True:
            now = time.monotonic()
            compiling = held.pending > 0 and not progress.began
            if compiling:
                limit = max(deadline, held.ready_by) + KILL_GRACE_S
            elif not progress.began:
                limit = max(deadline + KILL_GRACE_S, held.compiled_at + STOP_WAIT_S)
            else:
                limit = deadline + KILL_GRACE_S
            if now >= limit:
                stuck = compiling and now >= held.ready_by + KILL_GRACE_S
                held.worker.kill()
                try:
                    if self._drain(stream):
                        progress.finish()
                except (OSError, EOFError):
                    # a worker killed with our messages unread (it was compiling) resets the
                    # pipe: nothing more to read, and the reports not read stay unread (late)
                    pass
                return "stuck" if stuck else "killed"
            read = stream.read(limit - now)
            if read == _ENDED:
                progress.finish()
                return _ENDED
            if read == _EOF:
                progress.finish()
                return _EOF

    @staticmethod
    def _drain(stream: _Stream) -> bool:
        """After a kill, the reports the worker wrote before it; True when read to the
        pipe's end."""
        end = time.monotonic() + STOP_WAIT_S
        while True:
            read = stream.read(end - time.monotonic())
            if read != _WAIT:
                return True
            if time.monotonic() >= end:
                return False

    async def search(self, library: RegexLibrary, plan: Plan, *, timeout_s: float,
                     max_hits: int, deadline: float, wait_s: float, net: str = "",
                     ticket: Ticket | None = None) -> RegexJob:
        """Search each ``(file name, texts)`` of ``plan`` with ``library``'s files in a
        worker process: per file the distinct rules hit in any of its texts (at most
        ``max_hits``), one deadline of ``timeout_s`` per file over all its texts, and no
        file past the job's ``deadline`` (``time.monotonic``), when a worker still searching
        is killed. The wait for the job ends after ``wait_s``; ``net`` is the client network
        the job counts for; ``ticket``, when given, is kept up to date by the admission.
        Raises ``PoolBusy`` when the pool and its queue are full."""
        progress = _Progress(library, plan, max_hits, deadline)
        try:
            await self._drivers.run(self._job, library, plan, timeout_s, max_hits, deadline,
                                    progress, timeout_s=wait_s, net=net, ticket=ticket)
        except TimeoutError:  # the job may still run: what it reported so far
            return progress.result(waited_out=True)
        return progress.result()
