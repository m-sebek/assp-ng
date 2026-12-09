# SPDX-License-Identifier: GPL-3.0-or-later
"""The DKIM worker pool (ruling R31): DKIM verification runs in a few worker processes, never
in the proxy process. dkimpy does its linear work on the message in C and holds the GIL all
the while, so in a thread of the proxy one 50 MiB message froze every session for seconds.

``checks.dkim.processes`` workers (``asspng.auth.dkim_worker``) are started through
multiprocessing's fork server (forking the multi-threaded proxy itself is unsafe), each with a
driver thread of its own: at most ``processes`` jobs run, at most ``pool.queue`` more wait, and
a job beyond that is refused at once (``PoolBusy``: DKIM is not evaluated). A client network
has at most ``checks.dkim.per_network`` jobs in the workers; its further jobs wait behind its
own, never in front of other networks' (ruling R33, ``asspng.checks.pool``). A job that cannot
start before its deadline, whoever's load held it back, is not evaluated (ruling R34: the check
then tempfails the message). The driver thread reads the message from the reader opened on the
event loop (ruling R7b) and writes it to the worker's pipe in chunks, so the event loop never
copies or pickles it, together with the signatures to verify (ranked by the proxy, ruling R28b)
and their key records (looked up by the proxy: the workers never do DNS, ruling R33), and
collects each result as the worker reports it. A job has a hard deadline: a worker still busy
then is killed (the results it reported count; the caller learns which through ``reported``)
and replaced, so the pool never shrinks. A worker that fails otherwise (it crashed or was
killed from outside) is replaced too, and its job is not evaluated. The slots, the driver
threads and the worker lifecycle are shared with the regex worker pool
(``asspng.checks.workers``, ruling R39).

Memory: each busy worker holds one message (at most ``max_message_size``) plus a few MiB
for its pieces (measured in the R31 report); the proxy process holds one 1 MiB chunk per job.
"""
from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections.abc import Callable, Sequence
from multiprocessing.connection import Connection
from typing import BinaryIO

from asspng.auth.dkim import KeyTable
from asspng.auth.dkim_worker import process_main
from asspng.auth.results import DkimSignature
from asspng.checks.base import WAIT_MARGIN_S, wait_budget
from asspng.checks.pool import PoolBusy
from asspng.checks.workers import (
    KILL_GRACE_S,
    ProcessWorker,
    Slot,
    Worker,
    WorkerFactory,
    WorkerPool,
)

_log = logging.getLogger("asspng.checks")

CHUNK_BYTES = 1024 * 1024  # the message goes to a worker in chunks of this size


def dkim_process() -> Worker:
    """A DKIM worker process, forked by multiprocessing's fork server."""
    return ProcessWorker(process_main, "asspng-dkim")


# The signatures of a job: (index of the field, d=, s=) in the order to verify them.
JobSignatures = Sequence[tuple[int, str, str]]


class _MessageUnreadable(Exception):
    """The reader failed while the message was sent."""


def _message_size(reader: BinaryIO) -> int:
    reader.seek(0, os.SEEK_END)
    size = reader.tell()
    reader.seek(0)
    return size


def _send_message(conn: Connection, reader: BinaryIO, size: int) -> None:
    sent = 0
    while sent < size:
        try:
            chunk = reader.read(min(CHUNK_BYTES, size - sent))
        except (OSError, ValueError) as exc:  # an I/O error, or the caller closed it
            raise _MessageUnreadable from exc
        if not chunk:
            raise _MessageUnreadable
        conn.send_bytes(chunk)
        sent += len(chunk)


def _run(pool: DkimPool, slot: Slot, reader: BinaryIO, signatures: JobSignatures,
         keys: KeyTable, max_body_variants: int, timeout_s: float, end: float,
         progress: list[DkimSignature], reported: set[int]) -> list[DkimSignature] | None:
    """One job on ``slot``'s worker (see ``DkimPool.verify``); ``progress`` holds a
    ``temperror`` per signature, replaced as the worker reports results, and ``reported``
    the positions reported. None (not evaluated) when the message cannot be read, no worker
    can start, or the worker failed for another reason than the job's deadline."""
    try:
        size = _message_size(reader)
    except (OSError, ValueError):
        return None
    try:
        worker = slot.ensure()
    except Exception as exc:
        if not pool.closed:
            _log.warning("cannot start a DKIM worker process: %s", type(exc).__name__)
        return None
    killed = threading.Event()

    def kill() -> None:
        killed.set()
        worker.kill()
    timer = threading.Timer(max(0.0, end + KILL_GRACE_S - time.monotonic()), kill)
    timer.daemon = True
    try:
        timer.start()  # a thread that cannot start fails the job (R39 review M4)
        conn = worker.conn
        conn.send(("job", size, max_body_variants, float(timeout_s), float(end),
                   [index for index, _, _ in signatures], dict(keys)))
        _send_message(conn, reader, size)
        while True:
            report = conn.recv()
            if report[0] == "done":
                return list(progress)
            _, pos, result = report
            _, domain, selector = signatures[pos]
            progress[pos] = DkimSignature(domain, selector, str(result))
            reported.add(pos)
    except _MessageUnreadable:
        slot.discard(worker)
        return None
    except Exception as exc:
        slot.discard(worker)
        if killed.is_set():
            _log.info("a DKIM worker process overran its job's deadline and was replaced")
            return list(progress)  # the deadline cut the signatures not reported
        if not pool.closed:
            _log.warning("a DKIM worker process failed (%s) and was replaced",
                         type(exc).__name__)
        return None
    finally:
        # R39 review M3: a kill that fired as the job ended lands before the slot goes to
        # the next job, and the killed worker is replaced, not handed on
        timer.cancel()
        if timer.ident is not None:
            timer.join()
        if killed.is_set() and slot.worker is worker:
            slot.discard(worker)


class DkimPool(WorkerPool):
    """``processes`` DKIM worker processes behind a bounded queue (see the module text);
    a client network holds at most ``per_network`` of them at a time (ruling R33).

    ``worker`` makes the workers (tests: in-process ones). ``on_overflow`` hears of every
    job refused because the pool and its queue are full."""

    label = "DKIM"

    def __init__(self, processes: int, queue_size: int, *, per_network: int = 1,
                 on_overflow: Callable[[], None] = lambda: None,
                 worker: WorkerFactory = dkim_process) -> None:
        super().__init__(processes, queue_size, per_network=per_network,
                         on_overflow=on_overflow, worker=worker, name="asspng-dkim")

    def _job(self, reader: BinaryIO, signatures: JobSignatures, keys: KeyTable,
             max_body_variants: int, timeout_s: float, end: float,
             progress: list[DkimSignature], reported: set[int], begun: threading.Event
             ) -> list[DkimSignature] | None:
        """A driver thread's job: there is a driver thread per slot, so one is idle."""
        try:
            if self.closed or time.monotonic() >= end:
                return None  # it waited past its deadline: not evaluated
            begun.set()
            slot = self._take()
            try:
                return _run(self, slot, reader, signatures, keys, max_body_variants,
                            timeout_s, end, progress, reported)
            finally:
                self._give(slot)
        finally:
            reader.close()

    async def verify(self, reader: BinaryIO, *, signatures: JobSignatures, keys: KeyTable,
                     max_body_variants: int, timeout_s: float,
                     deadline: float | None = None, net: str = "",
                     reported: set[int] | None = None) -> list[DkimSignature] | None:
        """Verify the ``signatures`` of the message of ``reader`` (opened on the event loop;
        the pool reads it and closes it) in a worker process, with the key records
        ``keys`` the proxy looked up (ruling R33). ``signatures`` are ``(index, d=, s=)`` in
        the order to verify them (``asspng.auth.dkim.header_signatures``, ranked and capped);
        ``net`` is the client network the job counts for; among its network's waiting jobs
        the smallest message goes first (ruling R34).

        The job's ``deadline`` (``time.monotonic``) is by default ``timeout_s`` less two
        margins from now; the wait for it ends a margin after it, so one margin before
        ``timeout_s`` (re-review M1). One result per signature: those not verified when the
        job or the wait ends are ``temperror``, and ``reported`` (when given) receives the
        positions the worker did report, so the caller can tell a signature the deadline
        cut from one the worker answered. ``None`` (not evaluated) when the pool and its
        queue are full, the job did not start before its deadline (whoever's load held it
        back), the message cannot be read or the worker failed (ruling R34)."""
        end = (time.monotonic() + wait_budget(timeout_s, 2 * WAIT_MARGIN_S)
               if deadline is None else deadline)
        progress = [DkimSignature(domain, selector, "temperror")
                    for _, domain, selector in signatures]
        seen: set[int] = set()  # filled by the driver thread, after each progress entry
        begun = threading.Event()
        try:
            size = _message_size(reader)  # a seek: the job's cost among its network's
        except (OSError, ValueError):
            size = 0  # the driver finds the reader broken: not evaluated
        try:
            found = await self._drivers.run(
                self._job, reader, signatures, keys, max_body_variants, timeout_s, end,
                progress, seen, begun,
                timeout_s=max(0.0, end + WAIT_MARGIN_S - time.monotonic()), net=net,
                cost=size)
        except PoolBusy:
            reader.close()
            return None
        except asyncio.TimeoutError:  # the job may still run: the positions first
            reader.close()
            done = set(seen)
            found = list(progress) if begun.is_set() else None
        except BaseException:
            reader.close()
            raise
        else:
            done = seen
        if reported is not None:
            reported.update(done)
        return found
