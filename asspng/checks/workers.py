# SPDX-License-Identifier: GPL-3.0-or-later
"""Pools of worker processes for check work that must not run in the proxy process: DKIM
verification (ruling R31, ``asspng.auth.dkim_pool``) and the regex content searches (ruling
R39, ``asspng.checks.regex_pool``).

A pool has ``processes`` slots, each with a worker process started through multiprocessing's
fork server (forking the multi-threaded proxy itself is unsafe), and as many driver threads
behind the bounded, per-network admission of ``asspng.checks.pool`` (ruling R33): at most
``processes`` jobs run, at most ``queue`` more wait, and a job beyond that is refused at once
(``PoolBusy``). A driver thread takes an idle slot and talks to its worker over a pipe, so the
event loop never pickles or copies a job's data. A worker that overran its job's deadline is
killed by its driver; a worker that is gone for any reason is replaced, so the pool never
shrinks. The pool stops its workers when it is closed.

The fork server preloads every worker module (``WORKER_MODULES``): it is started once, by the
first pool that starts a worker, and a worker forked from it has its imports ready.
"""
from __future__ import annotations

import logging
import multiprocessing
import multiprocessing.context
import queue
import threading
from collections.abc import Callable
from multiprocessing.connection import Connection
from typing import Protocol

from asspng.checks.base import WAIT_MARGIN_S
from asspng.checks.pool import CheckPool

_log = logging.getLogger("asspng.checks")

WORKER_MODULES = ["asspng.auth.dkim_worker", "asspng.checks.regex_worker"]
KILL_GRACE_S = WAIT_MARGIN_S / 2  # a worker still busy this long after the deadline is killed
STOP_WAIT_S = 1.0  # how long close() waits for a worker to stop before it kills it


class Worker(Protocol):
    """One worker: ``conn`` is the proxy's end of its pipe."""

    conn: Connection
    pid: int | None

    def alive(self) -> bool: ...

    def kill(self) -> None:
        """End the worker at once; callable from any thread."""

    def stop(self, timeout_s: float) -> None:
        """Ask the worker to end, wait up to ``timeout_s``, then kill it; free its
        resources."""


WorkerFactory = Callable[[], Worker]

_context_lock = threading.Lock()


def fork_server() -> multiprocessing.context.ForkServerContext:
    """multiprocessing's fork server context; the server preloads the worker modules, so
    starting a worker forks a ready process."""
    with _context_lock:
        context = multiprocessing.get_context("forkserver")
        context.set_forkserver_preload(WORKER_MODULES)
        return context


class ProcessWorker:
    """A worker process, forked by multiprocessing's fork server: ``target(conn, *args)``
    with ``conn`` the worker's end of the pipe."""

    def __init__(self, target: Callable[..., None], name: str, *args: object) -> None:
        context = fork_server()
        self.conn, child = context.Pipe(duplex=True)
        self._process = context.Process(target=target, args=(child, *args), name=name,
                                        daemon=True)
        try:
            self._process.start()
        except BaseException:
            self.conn.close()
            raise
        finally:
            child.close()
        self.pid: int | None = self._process.pid
        self._stopping = threading.Lock()
        self._stopped = False

    def alive(self) -> bool:
        try:
            return self._process.is_alive()
        except ValueError:  # released by stop()
            return False

    def kill(self) -> None:
        try:
            self._process.kill()
        except (OSError, ValueError):  # already gone, or already released
            pass

    def stop(self, timeout_s: float) -> None:
        """Idempotent: at shutdown the pool and a driver thread may both stop a worker."""
        with self._stopping:
            if self._stopped:
                return
            self._stopped = True
            try:
                self.conn.send(("stop",))
            except (OSError, ValueError):
                pass
            self._process.join(timeout_s)
            if self._process.exitcode is None:
                self.kill()
                self._process.join(STOP_WAIT_S)
            self.conn.close()
            if self._process.exitcode is not None:
                self._process.close()


class Slot:
    """One place in a pool: a worker, started again whenever it is gone."""

    def __init__(self, pool: WorkerPool) -> None:
        self.worker: Worker | None = None
        self._pool = pool
        self._lock = threading.Lock()

    def ensure(self) -> Worker:
        """The slot's live worker; a new one when it has none or it died."""
        with self._lock:
            if self._pool.closed:
                raise RuntimeError(f"the {self._pool.label} pool is closed")
            worker = self.worker
            if worker is not None and worker.alive():
                return worker
            self.worker = None
            if worker is not None:
                worker.stop(0)
            worker = self.worker = self._pool.new_worker()
            return worker

    def discard(self, worker: Worker) -> Worker | None:
        """Kill ``worker`` (a job overran or failed) and start its successor; None when
        none could start (the next job tries again)."""
        worker.kill()
        with self._lock:
            if self.worker is worker:
                self.worker = None
        worker.stop(0)
        try:
            return self.ensure()
        except Exception as exc:
            if not self._pool.closed:
                _log.warning("cannot start a %s worker process: %s", self._pool.label,
                             type(exc).__name__)
            return None

    def stop(self) -> None:
        with self._lock:
            worker, self.worker = self.worker, None
        if worker is not None:
            worker.stop(STOP_WAIT_S)


class WorkerPool:
    """``processes`` slots behind ``processes`` driver threads and a bounded queue of
    ``queue_size`` jobs; a client network holds at most ``per_network`` of them at a time
    (ruling R33). ``worker`` makes the workers (tests: in-process ones); ``on_overflow``
    hears of every job refused because the pool and its queue are full; ``label`` names the
    pool in log lines."""

    label = "worker"

    def __init__(self, processes: int, queue_size: int, *, per_network: int,
                 on_overflow: Callable[[], None], worker: WorkerFactory, name: str) -> None:
        processes = max(1, processes)
        self.closed = False
        self._factory = worker
        self._drivers = CheckPool(processes, queue_size, on_overflow, name=name,
                                  per_network=max(1, per_network))
        self._slots = [Slot(self) for _ in range(processes)]
        self._idle: queue.SimpleQueue[Slot] = queue.SimpleQueue()
        for slot in self._slots:
            self._idle.put(slot)

    def new_worker(self) -> Worker:
        return self._factory()

    def start(self) -> None:
        """Start every worker; raises when one cannot start."""
        for slot in self._slots:
            slot.ensure()

    def pids(self) -> list[int]:
        """The process ids of the live workers."""
        found = []
        for slot in self._slots:
            worker = slot.worker
            if worker is not None and worker.pid is not None and worker.alive():
                found.append(worker.pid)
        return found

    def close(self) -> None:
        """Stop the workers (a busy one is killed after ``STOP_WAIT_S``) and the drivers."""
        if self.closed:
            return
        self.closed = True
        for slot in self._slots:
            slot.stop()
        self._drivers.close()

    def _take(self) -> Slot:
        """An idle slot, for a driver thread: there is a driver thread per slot, so one is
        idle whenever a driver runs; give it back with ``_give``."""
        return self._idle.get_nowait()

    def _give(self, slot: Slot) -> None:
        self._idle.put(slot)
