# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-session registry of early lookups (spec 5.1), keyed by name.

A check starts a lookup as soon as its input is known (usually from its ``prefetch``) and
awaits it later, with its own timeout, through ``get``. Keys name their lifetime: ``s:...``
lookups belong to the session, ``t<number>:...`` ones to transaction ``number``. The session
cancels a transaction's lookups when the transaction ends and every lookup when it ends.

A lookup is shared: a caller that stops waiting (its check timed out) leaves it running for
the others. A failure is kept and raised to every caller of ``get``; one that no caller
fetches is never reported as unretrieved.
"""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from functools import partial
from typing import TYPE_CHECKING

from asspng.log.debug import DNS
from asspng.net.looplag import late
from asspng.net.lookup import Answer, Dns

if TYPE_CHECKING:
    from asspng.checks.base import TransactionInfo
    from asspng.checks.services import CheckServices


class Lookups:
    """Keyed lookup tasks of one session; ``tap(direction, text)`` is its debug tap."""

    def __init__(self, tap: Callable[[str, str], None] | None = None) -> None:
        self._tap = tap
        self._tasks: dict[str, asyncio.Task[object]] = {}

    def start(self, key: str, factory: Callable[[], Awaitable[object]]) -> None:
        """Start ``factory()`` as the lookup ``key``, unless ``key`` is already running or
        done (the first one is kept). ``factory`` is called inside the new task, so even an
        exception it raises at once reaches the callers of ``get``."""
        if key in self._tasks:
            return
        task = asyncio.get_running_loop().create_task(_call(factory))
        task.add_done_callback(_retrieve)
        self._tasks[key] = task

    def start_dns(self, key: str, dns: Dns, name: str, rdtype: str) -> None:
        """``start`` a DNS query; its ``Answer`` is the result. When the query finishes the
        tap gets one ``DNS`` line: ``<rdtype> <name> <status>[ <values>] ms=<n.n>``."""
        self.start(key, partial(self._query, dns, name, rdtype))

    async def get(self, key: str) -> object:
        """The result of lookup ``key``, waiting for it; its exception if it failed.

        Raises ``KeyError`` for a key that was never started or was cancelled (also when it
        is cancelled while this call waits). Cancelling the caller never cancels the lookup.
        """
        task = self._tasks[key]
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if task.cancelled() and (current is None or not current.cancelling()):
                raise KeyError(key) from None
            raise

    def cancel(self, prefix: str) -> None:
        """Cancel and forget every lookup whose key starts with ``prefix``."""
        for key in [key for key in self._tasks if key.startswith(prefix)]:
            self._tasks.pop(key).cancel()

    def cancel_all(self) -> None:
        """Cancel and forget every lookup (the session ends)."""
        tasks, self._tasks = self._tasks, {}
        for task in tasks.values():
            task.cancel()

    async def _query(self, dns: Dns, name: str, rdtype: str) -> Answer:
        started = time.perf_counter()
        try:
            answer = await dns.query(name, rdtype)
        except Exception as exc:
            self._line(f"{rdtype} {name} failed: {type(exc).__name__} "
                       f"ms={(time.perf_counter() - started) * 1000:.1f}")
            raise
        values = f" {','.join(answer.values)}" if answer.values else ""
        self._line(f"{rdtype} {name} {answer.status}{values} "
                   f"ms={(time.perf_counter() - started) * 1000:.1f}")
        return answer

    def _line(self, text: str) -> None:
        if self._tap is not None:
            self._tap(DNS, text)


def note_late(txn: TransactionInfo | None, services: CheckServices | None,
              check: str) -> None:
    """Note that ``check`` saw a LATE DNS answer or wait (ruling R36): the maillog field
    ``late`` lists such checks and the health counter ``dns_late`` counts them. A diagnostic
    only since ruling R37a: the answer is read like an error."""
    if txn is not None:
        seen = txn.log.get("late", "")
        if check not in seen.split(","):
            txn.log["late"] = f"{seen},{check}" if seen else check
    if services is not None:
        services.health("dns_late")


async def collect_answers(lookups: Lookups, keys: Sequence[str], timeout_s: float
                          ) -> list[Answer | None]:
    """The answers of the DNS lookups ``keys`` that arrived within ``timeout_s``, in order.
    A lookup that failed, or that was still pending when the wait ended on time, is None;
    one still pending when the wait ended LATE (ruling R36: the timer fired 100 ms after
    its deadline, or the wait held 100 ms of event-loop stall) is ``Answer("late")``, as is
    a query whose own lifetime expired late (``AsyncDns``)."""
    tasks = [asyncio.ensure_future(lookups.get(key)) for key in keys]
    if not tasks:
        return []
    started = time.monotonic()
    pending: set[int] = set()
    try:
        await asyncio.wait(tasks, timeout=timeout_s)
    finally:
        pending = {pos for pos, task in enumerate(tasks) if not task.done()}
        for pos in pending:
            tasks[pos].cancel()  # the wait only: the query itself is shared
    late_wait = bool(pending) and late(started, started + timeout_s)
    found: list[Answer | None] = []
    for pos, task in enumerate(tasks):
        if pos in pending:
            found.append(Answer("late") if late_wait else None)
            continue
        result = None if task.cancelled() or task.exception() is not None else task.result()
        found.append(result if isinstance(result, Answer) else None)
    return found


async def _call(factory: Callable[[], Awaitable[object]]) -> object:
    return await factory()


def _retrieve(task: asyncio.Task[object]) -> None:
    """Mark a failure as retrieved: a lookup nobody waited for is not an error. ``get``
    still raises it."""
    if not task.cancelled():
        task.exception()
