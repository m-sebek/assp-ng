# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM pools for tests (ruling R31).

``thread_pool`` is the in-process executor the ruling allows for unit and session tests: the
real ``DkimPool`` (admission, protocol, deadline, partial results) whose workers serve the
real worker loop in a thread instead of a process. A thread worker without a DNS table looks
the keys up through ``asspng.auth.dkim.txt_lookup``, which the tests patch (``FakeDns``,
slow resolvers). It cannot be killed: a "kill" closes its end of the pipe, so the driver
stops waiting and the thread ends when its current step returns.

``process_pool`` gives real worker processes; tests must pass a static key table (no test
may query real DNS, also in a worker).
"""
from __future__ import annotations

import multiprocessing
import os
import socket
import threading
from collections.abc import Mapping
from typing import Any

from asspng.auth.dkim_pool import DkimPool
from asspng.auth.dkim_worker import DnsTable, serve


class ThreadWorker:
    """A ``Worker`` that serves the worker loop in a daemon thread."""

    def __init__(self, dns_table: DnsTable | None) -> None:
        self.conn, self._child = multiprocessing.Pipe(duplex=True)
        self.pid: int | None = None
        self._lock = threading.Lock()
        self._killed = False
        self._thread = threading.Thread(target=self._run, args=(dns_table,),
                                        name="dkim-test-worker", daemon=True)
        self._thread.start()

    def _run(self, dns_table: DnsTable | None) -> None:
        try:
            serve(self._child, dns_table)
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
        try:
            self.conn.send(("stop",))
        except OSError:
            pass
        self._thread.join(timeout_s)
        self.kill()
        self.conn.close()


def thread_pool(processes: int = 2, queue: int = 4, **kwargs: Any) -> DkimPool:
    """A started ``DkimPool`` of thread workers."""
    pool = DkimPool(processes, queue, worker=ThreadWorker, **kwargs)
    pool.start()
    return pool


def process_pool(dns_table: Mapping[str, bytes | float], processes: int = 1,
                 queue: int = 4, **kwargs: Any) -> DkimPool:
    """A started ``DkimPool`` of real worker processes that look keys up in ``dns_table``."""
    pool = DkimPool(processes, queue, dns_table=dict(dns_table), **kwargs)
    pool.start()
    return pool


def alive(pid: int) -> bool:
    """Whether a process with ``pid`` exists and is not a zombie."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            state = f.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return False
    return state != "Z"
