# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM pools for tests (rulings R31 and R33).

``thread_pool`` is the in-process executor the ruling allows for unit and session tests: the
real ``DkimPool`` (admission, protocol, deadline, partial results) whose workers serve the
real worker loop in a thread instead of a process. It cannot be killed: a "kill" closes its
end of the pipe, so the driver stops waiting and the thread ends when its current step
returns.

``process_pool`` gives real worker processes. Neither does DNS (ruling R33): the key records
come with each job, as the proxy's lookups found them (``verify_message`` builds them from a
table for the pool's own tests).
"""
from __future__ import annotations

import io
import multiprocessing
import os
import socket
import threading
import time
from collections.abc import Callable, Collection, Mapping
from typing import Any, BinaryIO

from asspng.auth.dkim import header_signatures, signature_order
from asspng.auth.dkim_pool import DkimPool
from asspng.auth.dkim_worker import serve
from asspng.auth.results import DkimSignature
from asspng.smtp.headers import split_header


class ThreadWorker:
    """A ``Worker`` that serves the worker loop in a daemon thread."""

    def __init__(self) -> None:
        self.conn, self._child = multiprocessing.Pipe(duplex=True)
        self.pid: int | None = None
        self._lock = threading.Lock()
        self._killed = False
        self._thread = threading.Thread(target=self._run, name="dkim-test-worker", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            serve(self._child)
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


def process_pool(processes: int = 1, queue: int = 4, **kwargs: Any) -> DkimPool:
    """A started ``DkimPool`` of real worker processes."""
    pool = DkimPool(processes, queue, **kwargs)
    pool.start()
    return pool


def key_table(records: Mapping[str, bytes | None], message: bytes,
              max_signatures: int = 5,
              priority: Callable[[str], int] | None = None,
              unanswered: Collection[str] = ()
              ) -> tuple[list[tuple[int, str, str]], dict[str, bytes | None]]:
    """What the DKIM check hands the pool for ``message``: its signatures ranked and capped,
    and their key table from ``records`` (key name, lower case without the final dot ->
    record; a name not in ``records`` has no record). The ``unanswered`` names stay out of
    the table: their lookups did not answer in time."""
    found = header_signatures(split_header(message)[0])
    order = signature_order([(s.domain, s.selector) for s in found], priority, max_signatures)
    chosen = [found[idx] for idx in order]
    keys: dict[str, bytes | None] = {}
    for sig in chosen:
        if sig.key is None or sig.over_bound or sig.key in unanswered:
            continue
        keys[sig.key] = records.get(sig.key) if sig.query else None
    return [(s.index, s.domain, s.selector) for s in chosen], keys


async def verify_message(pool: DkimPool, message: bytes | BinaryIO,
                         records: Mapping[str, bytes | None], *, timeout_s: float = 5.0,
                         max_signatures: int = 5, max_body_variants: int = 2,
                         priority: Callable[[str], int] | None = None,
                         unanswered: Collection[str] = (),
                         data: bytes | None = None, **kwargs: Any
                         ) -> list[DkimSignature] | None:
    """``pool.verify`` of ``message`` (bytes, or a reader whose content is ``data``) with
    the key ``records`` as the proxy would hand them over."""
    content = message if isinstance(message, bytes) else data
    assert content is not None, "a reader needs its content as data"
    signatures, keys = key_table(records, content, max_signatures, priority, unanswered)
    reader = io.BytesIO(message) if isinstance(message, bytes) else message
    return await pool.verify(reader, signatures=signatures, keys=keys,
                             max_body_variants=max_body_variants, timeout_s=timeout_s, **kwargs)


def slow_verification(monkeypatch: Any, seconds: float, marker: bytes,
                      release: threading.Event | None = None) -> None:
    """In thread workers, verifying a signature whose field contains ``marker`` (for example
    ``b"s=slow;"``) first takes ``seconds``, or until ``release`` is set, as a large body hash
    would. ``monkeypatch`` is pytest's fixture."""
    import asspng.auth.dkim
    real = asspng.auth.dkim._verify_one

    def slow(d: Any, idx: int, dnsfunc: Any, deadline: float) -> str:
        sigs = [value for name, value in d.headers if name.lower() == b"dkim-signature"]
        if marker in sigs[idx]:
            if release is not None:
                release.wait(seconds)
            else:
                time.sleep(seconds)
        return real(d, idx, dnsfunc, deadline)  # type: ignore[no-any-return]
    monkeypatch.setattr(asspng.auth.dkim, "_verify_one", slow)


def alive(pid: int) -> bool:
    """Whether a process with ``pid`` exists and is not a zombie."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            state = f.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return False
    return state != "Z"
