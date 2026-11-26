# SPDX-License-Identifier: GPL-3.0-or-later
"""A DKIM worker process (ruling R31): it verifies the signatures of one message at a time
for ``asspng.auth.dkim_pool``, which starts it through multiprocessing's fork server and
talks to it over a pipe. It never does DNS (ruling R33): the proxy looked the keys up and
sends them with the job.

The protocol, one job at a time (the pool's side in brackets):

1. [``("job", size, max_body_variants, timeout_s, deadline, order, keys)``, then the message
   in ``send_bytes`` chunks of together ``size`` bytes; ``order`` lists the indexes of the
   signature fields to verify, ranked and capped by the proxy, ``keys`` is the job's
   ``asspng.auth.dkim.KeyTable``]
2. ``("sig", position, result)`` for each position of ``order`` as soon as its result is
   known, so what was found before the pool kills an overrunning worker still counts
3. ``("done",)``

``("stop",)`` between jobs, or the pipe's end, ends the worker. ``deadline`` is a
``time.monotonic`` value of the proxy process (the clock is system-wide).

The worker never writes anything: an exception could carry message text, so the process
ends silently instead (the pool sees the pipe close and starts another one). It ignores
SIGTERM and SIGINT, which systemd and a terminal send to the whole process group: the proxy
stops its workers itself, after its sessions are done.
"""
from __future__ import annotations

import os
import signal
from multiprocessing.connection import Connection

from asspng.auth.dkim import parse_signatures, table_lookup, verify_signatures

_JOB_FIELDS = 7


def _serve_job(conn: Connection, job: tuple[object, ...]) -> None:
    _, size, max_body_variants, timeout_s, deadline, order, keys = job
    assert isinstance(size, int) and isinstance(max_body_variants, int)
    assert isinstance(timeout_s, float) and isinstance(deadline, float)
    assert isinstance(order, list) and isinstance(keys, dict)
    message = bytearray(size)
    with memoryview(message) as view:
        got = 0
        while got < size:
            got += conn.recv_bytes_into(view[got:])
    found = parse_signatures(message, timeout_s=timeout_s, max_body_variants=max_body_variants)
    if found is not None:
        def report(pos: int, result: str) -> None:
            conn.send(("sig", pos, result))
        verify_signatures(found, [int(idx) for idx in order], table_lookup(keys), deadline,
                          report)
    conn.send(("done",))


def serve(conn: Connection) -> None:
    """Serve jobs on ``conn`` until the pool says stop or closes its end."""
    while True:
        try:
            job = conn.recv()
            if not isinstance(job, tuple) or len(job) != _JOB_FIELDS or job[0] != "job":
                return
            _serve_job(conn, job)
        except Exception:  # the pipe ended, the protocol broke, or a bug: end quietly
            return


def process_main(conn: Connection) -> None:
    """The worker process: ``serve``, then end without running exit handlers or printing
    anything."""
    try:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        serve(conn)
    except BaseException:  # never a traceback: it could carry message text
        pass
    finally:
        os._exit(0)
