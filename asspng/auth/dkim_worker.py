# SPDX-License-Identifier: GPL-3.0-or-later
"""A DKIM worker process (ruling R31): it verifies the signatures of one message at a time
for ``asspng.auth.dkim_pool``, which starts it through multiprocessing's fork server and
talks to it over a pipe.

The protocol, one job at a time (the pool's side in brackets):

1. [``("job", size, max_body_variants, timeout_s, deadline)``, then the message in
   ``send_bytes`` chunks of together ``size`` bytes]
2. ``("tags", [(d, s), ...])``: the signatures in header order (none when the message
   cannot be parsed)
3. [``("order", [index, ...])``: the signatures to verify, ranked and capped by the pool]
4. ``("sig", position, result)`` for each signature as soon as it is known, so what was
   found before the pool kills an overrunning worker still counts
5. ``("done",)``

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
import time
from collections.abc import Callable, Mapping
from multiprocessing.connection import Connection

from asspng.auth.dkim import default_dns, parse_signatures, verify_signatures

# Test only: key records by key name ("sel._domainkey.example.com", lower case, no final
# dot); a float is a lookup that hangs that many seconds, whatever its lifetime, and then
# times out. Production passes none and the worker uses the real resolver.
DnsTable = Mapping[str, bytes | float]


def table_lookup(table: DnsTable) -> Callable[..., bytes | None]:
    """A key lookup that answers from ``table``; a name not in it has no key record."""
    def lookup(name: bytes, timeout: float = 5) -> bytes | None:
        found = table.get(name.decode("ascii", "replace").rstrip(".").lower())
        if isinstance(found, float):
            time.sleep(found)
            raise TimeoutError("no answer")
        return found
    return lookup


class _Ended(Exception):
    """The pool sent something other than what the protocol expects next."""


def _serve_job(conn: Connection, job: tuple[object, ...],
               lookup: Callable[..., bytes | None]) -> None:
    _, size, max_body_variants, timeout_s, deadline = job
    assert isinstance(size, int) and isinstance(max_body_variants, int)
    assert isinstance(timeout_s, float) and isinstance(deadline, float)
    message = bytearray(size)
    with memoryview(message) as view:
        got = 0
        while got < size:
            got += conn.recv_bytes_into(view[got:])
    found = parse_signatures(message, timeout_s=timeout_s, max_body_variants=max_body_variants)
    conn.send(("tags", [] if found is None else found.tags))
    reply = conn.recv()
    if not isinstance(reply, tuple) or len(reply) != 2 or reply[0] != "order":
        raise _Ended
    if found is not None:
        def report(pos: int, result: str) -> None:
            conn.send(("sig", pos, result))
        verify_signatures(found, list(reply[1]), lookup, deadline, report)
    conn.send(("done",))


def serve(conn: Connection, dns_table: DnsTable | None) -> None:
    """Serve jobs on ``conn`` until the pool says stop or closes its end; the key lookups
    use ``dns_table`` (tests) or else ``asspng.auth.dkim.txt_lookup`` (the resolver)."""
    lookup = default_dns if dns_table is None else table_lookup(dns_table)
    while True:
        try:
            job = conn.recv()
            if not isinstance(job, tuple) or len(job) != 5 or job[0] != "job":
                return
            _serve_job(conn, job, lookup)
        except Exception:  # the pipe ended, the protocol broke, or a bug: end quietly
            return


def process_main(conn: Connection, dns_table: DnsTable | None) -> None:
    """The worker process: ``serve``, then end without running exit handlers or printing
    anything."""
    try:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        serve(conn, dns_table)
    except BaseException:  # never a traceback: it could carry message text
        pass
    finally:
        os._exit(0)
