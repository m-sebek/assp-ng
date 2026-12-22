# SPDX-License-Identifier: GPL-3.0-or-later
"""List entries in the database (synchronous; callers use asyncio.to_thread).

A deleted entry keeps its row, with ``deleted_at`` set, for a week: the other instances see the
deletion in their incremental read, and a message sent before it cannot bring the entry back.
Times are Unix times in the interface and whole seconds in UTC in the table.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DataError, DBAPIError, IntegrityError

from asspng.db.repository import insert_audit
from asspng.db.schema import MAX_NAME, list_entry, make_engine, utc_now
from asspng.lists.model import (
    MAX_PATTERN,
    MAX_SCOPE,
    Batch,
    Changes,
    EntryKey,
    ListEntry,
    ListName,
    Loaded,
    Sent,
    covers,
    scope_within,
)

_T = TypeVar("_T")

_AUTO = "auto"
_MANUAL = "manual"
# A transaction that commits this long after its statements ran is still seen by `changes`.
_OVERLAP = timedelta(seconds=10)
_KEEP_DELETED = timedelta(days=7)
_LATEST = datetime(9999, 12, 31, tzinfo=UTC).timestamp()  # the last day the table can hold
_DEADLOCK = 1213  # ER_LOCK_DEADLOCK of MySQL and MariaDB
# The lists a new blacklist entry is stronger than: it removes what it covers there.
_REPLACED_BY = {
    ListName.BLACKLIST: (ListName.NOPROCESSING, ListName.WHITELIST),
    ListName.BLACKLISTIP: (ListName.NOPROCESSINGIP, ListName.WHITELISTIP),
}

# What a value raises that has no form in the table: a time that is no date, or (as DataError)
# whatever the server refuses.
_UNUSABLE = (ValueError, OverflowError, DataError)

_c = list_entry.c
_LIVE = sa.and_(_c.deleted_at.is_(None),
                sa.or_(_c.expires_at.is_(None), _c.expires_at > utc_now()))
_SELECT = sa.select(list_entry, _LIVE.label("live"))
# A newer version sharing the database may have more lists.
_KNOWN = _c.list.in_([name.value for name in ListName])
_MAX_TARGET = 255  # audit_log.target
_STREAMED_ROWS = 1000


@dataclass(frozen=True)
class ListRow:
    """An entry with what only the command line shows."""

    entry: ListEntry
    source: str
    note: str
    created_by: str
    hits: int
    last_hit: float | None


@dataclass(frozen=True)
class AddResult:
    created: bool
    removed: tuple[EntryKey, ...]  # the entries a blacklist entry replaced


class ListRepository:
    def __init__(self, url: str, instance: str) -> None:
        engine = make_engine(url)
        if engine.dialect.name != "sqlite":
            # Every statement reads the rows as they are now, and looking for a missing row
            # locks nothing: of two instances that add the same entry, the second waits and
            # then gets a duplicate key (see _transaction).
            engine = engine.execution_options(isolation_level="READ COMMITTED")
        self._engine = engine
        self._instance = instance
        # How many changes ``write`` has left out because the table cannot take them.
        self.skipped = 0

    def close(self) -> None:
        self._engine.dispose()

    def add(self, name: ListName, pattern: str, scope: str, *, note: str | None,
            expires_at: float | None, actor: str) -> AddResult:
        """Create the manual entry or replace what it says; a blacklist entry removes the
        whitelist and noprocessing entries it covers."""
        key = (name, pattern, scope)
        actor = actor[:MAX_NAME]
        values = {"source": _MANUAL, "note": note, "expires_at": _to_db(expires_at)}

        def work(conn: Connection) -> AddResult:
            row = _locked(conn, key)
            removed = self._remove_covered(conn, key, actor)
            created = row is None or not row.live
            if row is None or not row.live:
                _create(conn, key, row, created_by=actor, **values)
            else:
                author = row.created_by if row.source == _MANUAL else actor
                _update(conn, [row.id], created_by=author, updated_at=utc_now(), **values)
            self._audit(conn, actor, "list.add", key, note=note, expires_at=expires_at)
            return AddResult(created, removed)

        return self._transaction(work)

    def _remove_covered(
        self, conn: Connection, key: EntryKey, actor: str
    ) -> tuple[EntryKey, ...]:
        name, outer, outer_scope = key
        if name not in _REPLACED_BY:
            return ()
        query = (_SELECT.where(_c.list.in_([n.value for n in _REPLACED_BY[name]]), _LIVE)
                 .order_by(_c.list, _c.pattern, _c.scope).with_for_update())
        if not name.is_ip:
            domain = outer[outer.rfind("@") + 1:].removeprefix(".")
            query = query.where(_c.pattern.endswith(domain, autoescape=True))
        covered = [row for row in conn.execute(query)
                   if covers(name, outer, row.pattern) and scope_within(outer_scope, row.scope)]
        keys = tuple(_key(row) for row in covered)
        for removed in keys:
            self._audit(conn, actor, "list.del", removed)
        if covered:
            _update(conn, [row.id for row in covered],
                    deleted_at=utc_now(), updated_at=utc_now())
        return keys

    def remove(self, name: ListName, pattern: str, scope: str, *, actor: str) -> bool:
        key = (name, pattern, scope)

        def work(conn: Connection) -> bool:
            if not _delete_live(conn, _is(key)):
                return False
            self._audit(conn, actor, "list.del", key)
            return True

        return self._transaction(work)

    def erase(self, name: ListName, scope: str, *, actor: str) -> int:
        """Remove every entry of one list in exactly this scope."""
        def work(conn: Connection) -> int:
            count = _delete_live(conn, sa.and_(_c.list == name.value, _c.scope == scope))
            if count:
                insert_audit(conn, instance=self._instance, actor=actor, action="list.erase",
                             target=scope[:_MAX_TARGET],
                             details={"list": name.value, "scope": scope, "count": count})
            return count

        return self._transaction(work)

    def rows(self, names: Collection[ListName], *, scope: str | None = None,
             patterns: Collection[str] | None = None) -> list[ListRow]:
        """The live entries of these lists, ordered by list, pattern and scope."""
        query = _SELECT.where(_LIVE, _c.list.in_([name.value for name in names]))
        if scope is not None:
            query = query.where(_c.scope == scope)
        if patterns is not None:
            query = query.where(_c.pattern.in_(list(patterns)))
        with self._engine.connect() as conn:
            return [ListRow(_entry(row), row.source, row.note or "", row.created_by, row.hits,
                            _to_unix(row.last_hit))
                    for row in conn.execute(query.order_by(_c.list, _c.pattern, _c.scope))]

    def load(self) -> Loaded:
        """Every live entry. This runs once a day beside the index in use, so it needs little
        memory: the rows are streamed, and equal patterns and scopes share one string."""
        shared: dict[str, str] = {}
        with self._engine.connect() as conn:
            cursor = _clock(conn)  # before the rows, so that nothing falls between two reads
            rows = conn.execute(_SELECT.where(_LIVE, _KNOWN),
                                execution_options={"yield_per": _STREAMED_ROWS})
            entries = [_entry(row, shared) for row in rows]
        return Loaded(entries, cursor)

    def changes(self, since: datetime) -> Changes:
        """What changed after the read that returned ``since``, or shortly before it. An entry
        whose new expiry has already passed counts as removed."""
        entries: list[ListEntry] = []
        removed: dict[EntryKey, float | None] = {}
        with self._engine.connect() as conn:
            cursor = _clock(conn)
            for row in conn.execute(_SELECT.where(_c.updated_at >= since - _OVERLAP, _KNOWN)):
                if row.live:
                    entries.append(_entry(row))
                else:
                    removed[_key(row)] = _to_unix(row.deleted_at)
        return Changes(entries, removed, cursor)

    def write(self, batch: Batch) -> int:
        """Store the automatic entries and the hit counters of one instance; returns the number
        of entries created or extended.

        A change that the table cannot take is left out and counted in ``skipped``: failing the
        batch, which is repeated until it succeeds, it would stop all writes of the instance."""
        # An address from SMTP can be longer than the table allows.
        sent = {(ListName.WHITELIST, address, scope): message
                for (scope, address), message in batch.sent.items()
                if len(address) <= MAX_PATTERN and len(scope) <= MAX_SCOPE}
        skipped = len(batch.sent) - len(sent)

        def write_one(conn: Connection, key: EntryKey) -> list[int]:
            written = self._write_sent(conn, key, sent[key]) if key in sent else []
            if key in batch.hits:
                _add_hits(conn, key, *batch.hits[key])
            return written

        def work(conn: Connection, one_by_one: bool = False) -> tuple[int, int]:
            written: list[int] = []
            refused = 0
            # In one order in every instance, so that no two wait for each other's rows.
            for key in sorted(sent.keys() | batch.hits.keys()):
                if not one_by_one:
                    written += write_one(conn, key)
                    continue
                try:
                    with conn.begin_nested():
                        written += write_one(conn, key)
                except _UNUSABLE:
                    refused += 1
            if written:
                # A full queue takes longer than _OVERLAP: date the changes when they commit.
                # Finding the rows can wait for other transactions (a small table is scanned):
                # do that first, for the reason given in _delete_live.
                conn.execute(sa.select(_c.id).where(_c.id.in_(written)).with_for_update()).all()
                _update(conn, written, updated_at=utc_now())
            return len(written), refused

        try:
            count, refused = self._transaction(work)
        except _UNUSABLE:  # rare: only now is it worth a savepoint for each change
            count, refused = self._transaction(lambda conn: work(conn, one_by_one=True))
        self.skipped += skipped + refused
        return count

    def _write_sent(self, conn: Connection, key: EntryKey, sent: Sent) -> list[int]:
        """Create or extend one automatic entry; the id of its row, or nothing when a manual
        entry, a later expiry or a later deletion stands."""
        expires_at = _to_db(min(sent.expires_at, _LATEST))
        row = _locked(conn, key)
        if row is not None and row.live:
            if row.source != _AUTO or row.expires_at is None or row.expires_at >= expires_at:
                return []
            _update(conn, [row.id], expires_at=expires_at)
            return [row.id]
        if row is not None and row.deleted_at is not None and _to_db(sent.at) <= row.deleted_at:
            return []
        return [_create(conn, key, row, source=_AUTO, note=None, expires_at=expires_at,
                        created_by=self._instance[:MAX_NAME])]

    def purge(self) -> int:
        """Drop the expired entries, and the deleted ones after a week."""
        def work(conn: Connection) -> int:
            expired = sa.and_(_c.deleted_at.is_(None), _c.expires_at <= utc_now())
            old = _c.deleted_at < _clock(conn) - _KEEP_DELETED
            return conn.execute(sa.delete(list_entry).where(sa.or_(expired, old))).rowcount

        return self._transaction(work)

    def _transaction(self, work: Callable[[Connection], _T]) -> _T:
        """Run ``work`` in a transaction, and once more from the start when it lost a race."""
        try:
            with self._engine.begin() as conn:
                return work(conn)
        except DBAPIError as exc:
            if not _lost_race(exc):
                raise
        with self._engine.begin() as conn:
            return work(conn)

    def _audit(self, conn: Connection, actor: str, action: str, key: EntryKey,
               **details: object) -> None:
        name, pattern, scope = key
        insert_audit(conn, instance=self._instance, actor=actor, action=action,
                     target=pattern[:_MAX_TARGET],
                     details={"list": name.value, "pattern": pattern, "scope": scope, **details})


def _lost_race(exc: DBAPIError) -> bool:
    """Whether another instance added the same entry between our look and our insert, or the
    server ended a deadlock by rolling this transaction back."""
    return isinstance(exc, IntegrityError) or (
        exc.orig is not None and exc.orig.args[:1] == (_DEADLOCK,))


def _is(key: EntryKey) -> sa.ColumnElement[bool]:
    name, pattern, scope = key
    return sa.and_(_c.list == name.value, _c.pattern == pattern, _c.scope == scope)


def _locked(conn: Connection, key: EntryKey) -> sa.Row[Any] | None:
    """The row of the entry, live or not, locked until the transaction ends."""
    return conn.execute(_SELECT.where(_is(key)).with_for_update()).one_or_none()


def _create(conn: Connection, key: EntryKey, dead: sa.Row[Any] | None, **values: object) -> int:
    """Insert the entry, or start it anew in the row of a deleted or expired one; its id."""
    values |= {"hits": 0, "last_hit": None, "created_at": utc_now(), "updated_at": utc_now(),
               "deleted_at": None}
    if dead is not None:
        _update(conn, [dead.id], **values)
        return int(dead.id)
    name, pattern, scope = key
    result = conn.execute(sa.insert(list_entry).values(
        list=name.value, pattern=pattern, scope=scope, **values))
    return int(result.inserted_primary_key[0])


def _update(conn: Connection, ids: Iterable[int], **values: object) -> None:
    conn.execute(sa.update(list_entry).where(_c.id.in_(ids)).values(**values))


def _delete_live(conn: Connection, which: sa.ColumnElement[bool]) -> int:
    # Locked first: MySQL fixes the time when a statement starts, so an UPDATE that waits for
    # another transaction would date the deletion before the wait.
    ids = conn.execute(sa.select(_c.id).where(which, _LIVE).with_for_update()).scalars().all()
    if ids:
        _update(conn, ids, deleted_at=utc_now(), updated_at=utc_now())
    return len(ids)


def _add_hits(conn: Connection, key: EntryKey, count: int, last: float) -> None:
    """Hits leave ``updated_at`` alone: they are no change the other instances must read."""
    last_hit = _to_db(last)
    newest = sa.case((_c.last_hit > last_hit, _c.last_hit), else_=last_hit)
    conn.execute(sa.update(list_entry).where(_is(key), _LIVE).values(
        hits=_c.hits + count, last_hit=newest))


def _clock(conn: Connection) -> datetime:
    return conn.execute(sa.select(utc_now())).scalar_one()


def _key(row: sa.Row[Any]) -> EntryKey:
    return (ListName(row.list), row.pattern, row.scope)


def _entry(row: sa.Row[Any], shared: dict[str, str] | None = None) -> ListEntry:
    name, pattern, scope = _key(row)
    if shared is not None:
        pattern, scope = shared.setdefault(pattern, pattern), shared.setdefault(scope, scope)
    return ListEntry(name, pattern, scope, auto=row.source == _AUTO,
                     expires_at=_to_unix(row.expires_at))


def _to_db(at: float | None) -> datetime | None:
    return None if at is None else datetime.fromtimestamp(int(at), UTC).replace(tzinfo=None)


def _to_unix(at: datetime | None) -> float | None:
    return None if at is None else at.replace(tzinfo=UTC).timestamp()
