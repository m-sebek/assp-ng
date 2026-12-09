# SPDX-License-Identifier: GPL-3.0-or-later
"""Regex worker pools for tests (ruling R39).

``thread_pool`` is the in-process executor for unit and session tests, as the DKIM tests have
one: the real ``RegexPool`` (admission, protocol, versions, deadline, partial results) whose
workers serve the real worker loop in a thread instead of a process. Its searches release the
GIL (``concurrent=True``, as the proxy's pool threads did before ruling R39), so a slow rule
in a thread worker does not stall the test's event loop. It cannot be killed: a "kill" shuts
its end of the pipe down, so the driver stops waiting and the thread ends when its current
step returns.

A thread worker compiles a rule whose source is a marker made by ``fake`` to the registered
test double instead (a rule that sleeps, blocks or overruns on the wall clock), shares the
compiled real rules with the other thread workers of the test process (python3-regex patterns
are immutable), and records the kinds of the messages the pool sent it (``sent``).

``process_pool`` gives real worker processes.
"""
from __future__ import annotations

import ctypes
import multiprocessing
import os
import pickle
import socket
import threading
import time
from collections.abc import Sequence
from typing import Any, cast

import regex  # type: ignore[import-untyped]

from asspng.checks.base import WAIT_MARGIN_S
from asspng.checks.pool import Ticket
from asspng.checks.regex_pool import RegexJob, RegexPool
from asspng.checks.regex_worker import serve
from asspng.checks.regexfile import RegexFile, RegexLibrary, Rule

_FAKES: dict[str, Any] = {}
_fake_lock = threading.Lock()


def fake(pattern: Any) -> Any:
    """Register ``pattern``, an object with ``search(text, timeout, concurrent)``, as a rule
    a thread worker compiles from its marker source; returns it with that source."""
    marker = f"(?#test-double-{id(pattern)})"
    pattern.pattern = marker
    with _fake_lock:
        _FAKES[marker] = pattern
    return pattern


def fake_rule(pattern: Any, line: int, weight: float = 1.0) -> Rule:
    return Rule(cast(Any, fake(pattern)), weight, line)


_COMPILED: dict[tuple[str, int], Any] = {}  # thread workers share compiled rules


def _compile(source: str, flags: int) -> Any:
    with _fake_lock:
        double = _FAKES.get(source)
        if double is None and (source, flags) in _COMPILED:
            return _COMPILED[source, flags]
    if double is None:
        pattern = regex.compile(source, flags)
        with _fake_lock:
            _COMPILED[source, flags] = pattern
        return pattern
    delay = getattr(double, "compile_s", 0.0)
    if delay:
        time.sleep(delay)
    return double


class ThreadWorker:
    """A ``Worker`` that serves the regex worker loop in a daemon thread."""

    def __init__(self) -> None:
        self.conn, self._child = multiprocessing.Pipe(duplex=True)
        self.pid: int | None = None
        self.line = ctypes.c_int(0)
        self.sent: list[str] = []
        self._lock = threading.Lock()
        self._killed = False
        self._stopping = threading.Lock()
        self._stopped = False
        real_send, real_send_bytes = self.conn.send, self.conn.send_bytes

        def send(message: Any) -> None:
            self.sent.append(str(message[0]))
            real_send(message)

        def send_bytes(data: Any, offset: int = 0, size: int | None = None) -> None:
            self.sent.append(str(pickle.loads(bytes(data))[0]))  # a pickled message
            real_send_bytes(data, offset, size)
        self.conn.send = send  # type: ignore[method-assign]
        self.conn.send_bytes = send_bytes  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._run, name="regex-test-worker",
                                        daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            serve(self._child, self.line, concurrent=True, compile=_compile)
        finally:
            with self._lock:
                self._killed = True
                self._child.close()

    def alive(self) -> bool:
        return self._thread.is_alive() and not self._killed

    def kill(self) -> None:
        """Shut the thread's end of the pipe down: the driver's reads and writes end at
        once, and so do the thread's own on its next step."""
        with self._lock:
            if self._killed:
                return
            self._killed = True
            dup = socket.socket(fileno=os.dup(self._child.fileno()))
            try:
                dup.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            finally:
                dup.close()

    def stop(self, timeout_s: float) -> None:
        """Idempotent, as a process worker's: at shutdown the pool and a driver thread may
        both stop a worker."""
        with self._stopping:
            if self._stopped:
                return
            self._stopped = True
            try:
                self.conn.send(("stop",))
            except OSError:
                pass
            self._thread.join(timeout_s)
            self.kill()
            self.conn.close()


def thread_pool(processes: int = 2, queue: int = 4, *, library: RegexLibrary | None = None,
                **kwargs: Any) -> RegexPool:
    """A started ``RegexPool`` of thread workers; with ``library``, each compiles it at once,
    as the application's workers compile the configuration's files."""
    pool = RegexPool(processes, queue, worker=ThreadWorker, **kwargs)
    pool.start(library)
    return pool


def process_pool(processes: int = 1, queue: int = 4, *, library: RegexLibrary | None = None,
                 **kwargs: Any) -> RegexPool:
    """A started ``RegexPool`` of real worker processes; with ``library``, each compiles it
    at once."""
    pool = RegexPool(processes, queue, **kwargs)
    pool.start(library)
    return pool


def library(**files: str) -> RegexLibrary:
    """A library of the files given as text."""
    return RegexLibrary({name: RegexFile.parse(name, text)[0] for name, text in files.items()})


async def search(pool: RegexPool, regex_library: RegexLibrary,
                 plan: Sequence[tuple[str, tuple[str, ...]]], *, budget_s: float = 5.0,
                 timeout_s: float = 1.0, max_hits: int = 3, net: str = "",
                 ticket: Ticket | None = None) -> RegexJob:
    """``pool.search`` as a regex check with an engine budget of ``budget_s`` calls it: the
    job's deadline two margins and the wait's end one margin before the budget ends."""
    end = time.monotonic() + budget_s
    return await pool.search(regex_library, plan, timeout_s=timeout_s, max_hits=max_hits,
                             deadline=end - 2 * WAIT_MARGIN_S,
                             wait_s=budget_s - WAIT_MARGIN_S, net=net, ticket=ticket)


def lines(job: RegexJob) -> list[list[int]]:
    """The lines hit, per file."""
    return [[rule.line for rule in hits.rules] for hits in job.files]
