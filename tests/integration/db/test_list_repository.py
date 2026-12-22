# SPDX-License-Identifier: GPL-3.0-or-later
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa

from asspng.db.lists import ListRepository
from asspng.db.schema import audit_log, list_entry
from asspng.lists.model import SERVER, Batch, EntryKey, ListEntry, ListName, Sent

JANO = "user:jano@example.sk"
PARTNER = "partner@firma.sk"
PARTNER_KEY = (ListName.WHITELIST, PARTNER, JANO)
DAY = 86400.0


@pytest.fixture
def repo(migrated_url: str) -> Iterator[ListRepository]:
    repository = ListRepository(migrated_url, "mx1")
    yield repository
    repository.close()


def add(repo: ListRepository, name: ListName, pattern: str, scope: str = SERVER,
        *, note: str | None = None, expires_at: float | None = None):
    return repo.add(name, pattern, scope, note=note, expires_at=expires_at, actor="alice")


def sent(at: float, *addresses: str, scope: str = JANO, days: float = 365) -> Batch:
    """The batch of messages sent at ``at`` to ``addresses``."""
    return Batch({(scope, address): Sent(at, at + days * DAY) for address in addresses}, {})


def hits(*keys: EntryKey, count: int = 1, at: float = 0.0) -> Batch:
    return Batch({}, {key: (count, at) for key in keys})


def stored(url: str, table: sa.Table) -> list[sa.Row[tuple[object, ...]]]:
    """Every row of the table, the deleted and the expired ones too."""
    engine = sa.create_engine(url)
    try:
        with engine.connect() as conn:
            return list(conn.execute(sa.select(table).order_by(table.c.id)))
    finally:
        engine.dispose()


def change_row(url: str, pattern: str, **values: object) -> None:
    engine = sa.create_engine(url)
    try:
        with engine.begin() as conn:
            result = conn.execute(
                sa.update(list_entry).where(list_entry.c.pattern == pattern).values(**values))
            assert result.rowcount == 1
    finally:
        engine.dispose()


def keys(entries: Iterable[ListEntry]) -> set[EntryKey]:
    return {entry.key for entry in entries}


def utc_now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def test_add_update_remove(repo: ListRepository, migrated_url: str) -> None:
    cursor = repo.load().cursor
    first = add(repo, ListName.WHITELIST, PARTNER, JANO, note="one")
    assert (first.created, first.removed) == (True, ())
    second = add(repo, ListName.WHITELIST, PARTNER, JANO, note="two")
    assert (second.created, second.removed) == (False, ())
    [row] = repo.rows([ListName.WHITELIST])
    assert row.entry == ListEntry(*PARTNER_KEY)
    assert (row.source, row.note, row.created_by) == ("manual", "two", "alice")
    assert (row.hits, row.last_hit) == (0, None)
    assert repo.load().entries == [row.entry]
    changes = repo.changes(cursor)
    assert (changes.entries, changes.removed) == ([row.entry], {})

    assert repo.remove(*PARTNER_KEY, actor="bob") is True
    assert repo.remove(*PARTNER_KEY, actor="bob") is False
    assert repo.load().entries == []
    assert repo.rows([ListName.WHITELIST]) == []
    changes = repo.changes(cursor)
    [row] = stored(migrated_url, list_entry)
    assert changes.entries == []
    assert changes.removed == {PARTNER_KEY: row.deleted_at.replace(tzinfo=UTC).timestamp()}

    audit = stored(migrated_url, audit_log)
    assert [(r.action, r.target, r.actor, r.instance) for r in audit] == [
        ("list.add", PARTNER, "alice", "mx1"),
        ("list.add", PARTNER, "alice", "mx1"),
        ("list.del", PARTNER, "bob", "mx1"),
    ]
    assert audit[1].details == {"list": "whitelist", "pattern": PARTNER, "scope": JANO,
                                "note": "two", "expires_at": None}
    assert audit[2].details == {"list": "whitelist", "pattern": PARTNER, "scope": JANO}


def test_a_removed_entry_can_be_added_again(repo: ListRepository, migrated_url: str) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO, note="old")
    repo.write(hits(PARTNER_KEY, at=time.time()))
    repo.remove(*PARTNER_KEY, actor="bob")
    assert add(repo, ListName.WHITELIST, PARTNER, JANO).created is True
    [row] = repo.rows([ListName.WHITELIST])
    assert (row.note, row.hits, row.last_hit) == ("", 0, None)
    assert len(stored(migrated_url, list_entry)) == 1


def test_manual_add_takes_over_an_automatic_entry(
        repo: ListRepository, migrated_url: str) -> None:
    assert repo.write(sent(time.time(), PARTNER)) == 1
    repo.write(hits(PARTNER_KEY, count=3, at=time.time()))
    [automatic] = repo.rows([ListName.WHITELIST])
    assert (automatic.source, automatic.entry.auto) == ("auto", True)
    assert add(repo, ListName.WHITELIST, PARTNER, JANO).created is False
    [row] = repo.rows([ListName.WHITELIST])
    assert (row.source, row.created_by, row.hits) == ("manual", "alice", 3)
    assert row.entry == ListEntry(*PARTNER_KEY, auto=False, expires_at=None)
    assert len(stored(migrated_url, list_entry)) == 1


def test_rows_are_filtered_by_list_scope_and_pattern(repo: ListRepository) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    add(repo, ListName.WHITELIST, "@firma.sk")
    add(repo, ListName.NOPROCESSING, "@firma.sk")
    both = [ListName.WHITELIST, ListName.NOPROCESSING]
    assert [r.entry.key for r in repo.rows(both)] == [
        (ListName.NOPROCESSING, "@firma.sk", SERVER),
        (ListName.WHITELIST, "@firma.sk", SERVER),
        PARTNER_KEY,
    ]
    assert [r.entry.key for r in repo.rows(both, scope=JANO)] == [PARTNER_KEY]
    assert [r.entry.key for r in repo.rows([ListName.WHITELIST], patterns=["@firma.sk"])] == [
        (ListName.WHITELIST, "@firma.sk", SERVER)]
    assert repo.rows([]) == [] and repo.rows(both, patterns=[]) == []


def test_expired_entries_are_not_live(repo: ListRepository) -> None:
    soon = float(int(time.time()) + 3600)
    cursor = repo.load().cursor
    add(repo, ListName.WHITELIST, PARTNER, JANO, expires_at=soon)
    assert repo.load().entries == [ListEntry(*PARTNER_KEY, expires_at=soon)]
    add(repo, ListName.WHITELIST, PARTNER, JANO, expires_at=time.time() - 1)
    assert repo.load().entries == [] and repo.rows([ListName.WHITELIST]) == []
    # An instance that still has the entry without its new expiry must drop it.
    changes = repo.changes(cursor)
    assert (changes.entries, changes.removed) == ([], {PARTNER_KEY: None})
    assert repo.remove(*PARTNER_KEY, actor="bob") is False
    assert add(repo, ListName.WHITELIST, PARTNER, JANO).created is True


def test_erase_empties_one_scope_of_one_list(repo: ListRepository, migrated_url: str) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    repo.write(sent(time.time(), "other@firma.sk"))
    add(repo, ListName.WHITELIST, PARTNER)
    add(repo, ListName.REDLIST, PARTNER, JANO)
    cursor = repo.load().cursor
    assert repo.erase(ListName.WHITELIST, JANO, actor="bob") == 2
    assert repo.erase(ListName.WHITELIST, JANO, actor="bob") == 0
    kept = {(ListName.WHITELIST, PARTNER, SERVER), (ListName.REDLIST, PARTNER, JANO)}
    assert keys(repo.load().entries) == kept
    assert set(repo.changes(cursor).removed) == {
        PARTNER_KEY, (ListName.WHITELIST, "other@firma.sk", JANO)}
    [erased] = [r for r in stored(migrated_url, audit_log) if r.action == "list.erase"]
    assert (erased.target, erased.actor) == (JANO, "bob")
    assert erased.details == {"list": "whitelist", "scope": JANO, "count": 2}


@pytest.mark.parametrize("scope, removed", [
    (SERVER, {PARTNER_KEY, (ListName.NOPROCESSING, "@.x.firma.sk", SERVER),
              (ListName.WHITELIST, "@firma.sk", SERVER)}),
    ("domain:example.sk", {PARTNER_KEY}),
])
def test_blacklist_removes_covered_entries(
        repo: ListRepository, migrated_url: str, scope: str, removed: set[EntryKey]) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    add(repo, ListName.NOPROCESSING, "@.x.firma.sk")
    add(repo, ListName.WHITELIST, "a@mojafirma.sk")
    add(repo, ListName.WHITELIST, "@firma.sk")
    add(repo, ListName.REDLIST, "@firma.sk")
    before = repo.load()
    result = add(repo, ListName.BLACKLIST, "@.firma.sk", scope)
    assert result.created is True
    assert len(result.removed) == len(removed) and set(result.removed) == removed
    blacklisted = (ListName.BLACKLIST, "@.firma.sk", scope)
    assert keys(repo.load().entries) == keys(before.entries) - removed | {blacklisted}
    assert set(repo.changes(before.cursor).removed) == removed
    deleted = [r for r in stored(migrated_url, audit_log) if r.action == "list.del"]
    assert {(r.details["list"], r.details["pattern"], r.details["scope"])
            for r in deleted} == removed
    assert len(deleted) == len(removed) and {r.actor for r in deleted} == {"alice"}


def test_blacklisted_address_removes_only_itself(repo: ListRepository) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    add(repo, ListName.WHITELIST, "xpartner@firma.sk", JANO)
    add(repo, ListName.WHITELIST, "@firma.sk")
    assert add(repo, ListName.BLACKLIST, PARTNER).removed == (PARTNER_KEY,)


def test_blacklistip_removes_contained_networks(repo: ListRepository) -> None:
    add(repo, ListName.WHITELISTIP, "203.0.113.7/32")
    add(repo, ListName.NOPROCESSINGIP, "203.0.113.8/32")
    add(repo, ListName.NODELAYIP, "203.0.113.9/32")
    add(repo, ListName.WHITELISTIP, "203.0.0.0/16")
    add(repo, ListName.WHITELISTIP, "2001:db8::/32")
    result = add(repo, ListName.BLACKLISTIP, "203.0.113.0/24")
    assert set(result.removed) == {
        (ListName.WHITELISTIP, "203.0.113.7/32", SERVER),
        (ListName.NOPROCESSINGIP, "203.0.113.8/32", SERVER),
    }
    assert keys(repo.load().entries) == {
        (ListName.BLACKLISTIP, "203.0.113.0/24", SERVER),
        (ListName.NODELAYIP, "203.0.113.9/32", SERVER),
        (ListName.WHITELISTIP, "203.0.0.0/16", SERVER),
        (ListName.WHITELISTIP, "2001:db8::/32", SERVER),
    }


def test_accents_and_case_are_distinct_patterns(
        repo: ListRepository, migrated_url: str) -> None:
    for pattern in ("josé@firma.sk", "jose@firma.sk", "Jose@firma.sk"):
        assert add(repo, ListName.WHITELIST, pattern).created is True
    assert len(stored(migrated_url, list_entry)) == 3
    [row] = repo.rows([ListName.WHITELIST], patterns=["josé@firma.sk"])
    assert row.entry.pattern == "josé@firma.sk"


def test_times_are_utc(repo: ListRepository, migrated_url: str) -> None:
    if not migrated_url.startswith("sqlite"):
        @sa.event.listens_for(repo._engine, "connect")
        def _set_time_zone(connection, record) -> None:
            with connection.cursor() as cursor:
                cursor.execute("SET time_zone = '+05:00'")

    expires = float(int(time.time()) + 3600)
    add(repo, ListName.WHITELIST, PARTNER, expires_at=expires)
    hit = float(int(time.time()))
    repo.write(hits((ListName.WHITELIST, PARTNER, SERVER), at=hit))
    second = timedelta(seconds=5)
    [row] = stored(migrated_url, list_entry)
    assert abs(row.created_at - utc_now()) < second
    assert abs(row.updated_at - utc_now()) < second
    loaded = repo.load()
    assert abs(loaded.cursor - utc_now()) < second
    assert [e.expires_at for e in loaded.entries] == [expires]
    assert [r.last_hit for r in repo.rows([ListName.WHITELIST])] == [hit]
    repo.remove(ListName.WHITELIST, PARTNER, SERVER, actor="bob")
    [row] = stored(migrated_url, list_entry)
    assert abs(row.deleted_at - utc_now()) < second


def test_changes_overlap(repo: ListRepository, migrated_url: str) -> None:
    add(repo, ListName.WHITELIST, "late@firma.sk")
    add(repo, ListName.WHITELIST, "old@firma.sk")
    cursor = repo.load().cursor
    change_row(migrated_url, "late@firma.sk", updated_at=cursor - timedelta(seconds=5))
    change_row(migrated_url, "old@firma.sk", updated_at=cursor - timedelta(seconds=60))
    changes = repo.changes(cursor)
    assert [e.pattern for e in changes.entries] == ["late@firma.sk"]
    assert changes.cursor >= cursor


def test_a_long_transaction_dates_its_changes_at_the_end(
        repo: ListRepository, migrated_url: str) -> None:
    # Writing a full queue takes longer than the overlap of two reads: dated when each row is
    # written, the first rows would be too old for the next read of the other instances.
    resumed: list[datetime] = []

    @sa.event.listens_for(repo._engine, "before_cursor_execute")
    def _pause(conn, cursor, statement, parameters, context, executemany) -> None:
        if pause_at in statement and not resumed:
            time.sleep(1.2)
            resumed.append(utc_now().replace(microsecond=0))

    pause_at = "SET hits="
    batch = Batch(sent(time.time(), PARTNER).sent, {PARTNER_KEY: (1, time.time())})
    assert repo.write(batch) == 1
    [row] = stored(migrated_url, list_entry)
    assert row.updated_at >= resumed.pop()

    pause_at = "INSERT INTO audit_log"
    add(repo, ListName.BLACKLIST, "@firma.sk")
    for row in stored(migrated_url, list_entry):
        assert row.updated_at >= resumed[0], row.list


@pytest.mark.parametrize("delete", [
    lambda repo: repo.remove(*PARTNER_KEY, actor="bob"),
    lambda repo: repo.erase(ListName.WHITELIST, JANO, actor="bob"),
], ids=["remove", "erase"])
def test_a_deletion_is_dated_after_its_wait_for_the_row(
        repo: ListRepository, migrated_url: str, delete: Callable[[ListRepository], int]) -> None:
    # MySQL fixes the time when a statement starts, so one that waits for a lock is dated too
    # early for the next read of the other instances.
    if migrated_url.startswith("sqlite"):
        pytest.skip("SQLite has no row locks")
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    engine = sa.create_engine(migrated_url)
    try:
        with ThreadPoolExecutor(1) as pool:
            with engine.begin() as holder:
                holder.execute(sa.select(list_entry.c.id).with_for_update()).all()
                deletion = pool.submit(delete, repo)
                time.sleep(2.5)
                assert not deletion.done()
                released = holder.execute(sa.select(sa.func.utc_timestamp())).scalar_one()
            assert deletion.result(10) == 1
    finally:
        engine.dispose()
    [row] = stored(migrated_url, list_entry)
    assert row.deleted_at >= released and row.updated_at >= released


def test_automatic_entries_are_dated_after_a_wait_for_another_writer(
        repo: ListRepository, migrated_url: str) -> None:
    # In a small table MySQL scans every row to date the new ones, and waits for a row that
    # another instance has inserted and not yet committed.
    if migrated_url.startswith("sqlite"):
        pytest.skip("SQLite has no row locks")
    engine = sa.create_engine(migrated_url)
    other = {"list": "redlist", "pattern": "z@firma.sk", "scope": SERVER, "source": "manual",
             "created_by": "mx2", "created_at": utc_now(), "updated_at": utc_now()}
    addresses = [f"partner{n}@firma.sk" for n in range(20)]
    try:
        with ThreadPoolExecutor(1) as pool:
            with engine.begin() as holder:
                holder.execute(sa.insert(list_entry).values(**other))
                writing = pool.submit(repo.write, sent(time.time(), *addresses))
                time.sleep(2.5)
                waited = not writing.done()  # the server may also find the rows without a scan
                released = holder.execute(sa.select(sa.func.utc_timestamp())).scalar_one()
            assert writing.result(10) == len(addresses)
    finally:
        engine.dispose()
    if waited:
        assert all(row.updated_at >= released for row in stored(migrated_url, list_entry)
                   if row.source == "auto")


def test_transactions_read_committed_rows(repo: ListRepository, migrated_url: str) -> None:
    # With the server's default, REPEATABLE READ, instances that write the same entries run into
    # many more deadlocks.
    if migrated_url.startswith("sqlite"):
        pytest.skip("SQLite has no such isolation level")
    with repo._engine.connect() as conn:
        assert conn.get_isolation_level() == "READ COMMITTED"  # asks the server


def test_hits_do_not_count_as_changes(repo: ListRepository, migrated_url: str) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    long_ago = repo.load().cursor - timedelta(seconds=60)
    change_row(migrated_url, PARTNER, updated_at=long_ago)
    cursor = repo.load().cursor
    last = float(int(time.time()))
    assert repo.write(hits(PARTNER_KEY, count=3, at=last)) == 0
    assert repo.write(hits(PARTNER_KEY, count=2, at=last - 30)) == 0  # of a slower instance
    changes = repo.changes(cursor)
    assert (changes.entries, changes.removed) == ([], {})
    [row] = repo.rows([ListName.WHITELIST])
    assert (row.hits, row.last_hit) == (5, last)


def test_hits_without_a_live_entry_are_ignored(repo: ListRepository, migrated_url: str) -> None:
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    repo.remove(*PARTNER_KEY, actor="bob")
    unknown = (ListName.BLACKLIST, "@spam.example", SERVER)
    assert repo.write(hits(PARTNER_KEY, unknown, at=time.time())) == 0
    [row] = stored(migrated_url, list_entry)
    assert (row.hits, row.last_hit) == (0, None)


def test_a_new_entry_and_its_first_hit_in_one_batch(repo: ListRepository) -> None:
    now = float(int(time.time()))
    batch = Batch(sent(now, PARTNER).sent, {PARTNER_KEY: (1, now)})
    assert repo.write(batch) == 1
    [row] = repo.rows([ListName.WHITELIST])
    assert (row.hits, row.last_hit, row.created_by) == (1, now, "mx1")
    assert row.entry == ListEntry(*PARTNER_KEY, auto=True, expires_at=now + 365 * DAY)


def test_write_extends_but_never_shortens(repo: ListRepository, migrated_url: str) -> None:
    now = float(int(time.time()))
    assert repo.write(sent(now, PARTNER)) == 1
    cursor = repo.load().cursor
    assert repo.write(sent(now + 2 * DAY, PARTNER)) == 1
    assert [e.expires_at for e in repo.changes(cursor).entries] == [now + 367 * DAY]
    assert repo.write(sent(now + DAY, PARTNER)) == 0
    assert repo.write(sent(now + 2 * DAY, PARTNER)) == 0
    assert [e.expires_at for e in repo.load().entries] == [now + 367 * DAY]
    assert stored(migrated_url, audit_log) == []  # automatic entries are not audited


def test_write_leaves_manual_entries_alone(repo: ListRepository) -> None:
    now = time.time()
    add(repo, ListName.WHITELIST, PARTNER, JANO, note="supplier")
    add(repo, ListName.WHITELIST, "short@firma.sk", JANO, expires_at=now + DAY)
    before = repo.rows([ListName.WHITELIST])
    assert repo.write(sent(now, PARTNER, "short@firma.sk")) == 0
    assert repo.rows([ListName.WHITELIST]) == before


def test_write_takes_over_an_expired_manual_entry(repo: ListRepository) -> None:
    now = float(int(time.time()))
    add(repo, ListName.WHITELIST, PARTNER, JANO, note="trial", expires_at=now - DAY)
    assert repo.write(sent(now, PARTNER)) == 1
    [row] = repo.rows([ListName.WHITELIST])
    assert (row.source, row.note, row.entry.expires_at) == ("auto", "", now + 365 * DAY)


def test_a_deleted_entry_is_not_revived_by_an_older_message(repo: ListRepository) -> None:
    repo.write(sent(time.time() - DAY, PARTNER))
    assert repo.remove(*PARTNER_KEY, actor="bob") is True
    deleted = time.time()
    assert repo.write(sent(deleted - 5, PARTNER)) == 0
    assert repo.load().entries == []
    assert repo.write(sent(deleted + 5, PARTNER)) == 1
    [row] = repo.rows([ListName.WHITELIST])
    assert (row.source, row.entry.auto) == ("auto", True)


def test_a_message_in_the_second_of_the_deletion_does_not_revive(
        repo: ListRepository, migrated_url: str) -> None:
    # The database stores whole seconds, so which of the two came first is not known.
    add(repo, ListName.WHITELIST, PARTNER, JANO)
    repo.remove(*PARTNER_KEY, actor="bob")
    [row] = stored(migrated_url, list_entry)
    second = row.deleted_at.replace(tzinfo=UTC).timestamp()
    assert repo.write(sent(second + 0.9, PARTNER)) == 0
    assert repo.write(sent(second + 1, PARTNER)) == 1


def test_an_address_the_table_cannot_hold_does_not_block_the_batch(
        repo: ListRepository) -> None:
    # SMTP lines allow about 2000 characters; a failing batch would be retried for ever.
    now = time.time()
    batch = Batch(sent(now, "a" * 400 + "@firma.sk", PARTNER).sent
                  | sent(now, PARTNER, scope="user:" + "a" * 400 + "@example.sk").sent, {})
    assert repo.write(batch) == 1
    assert keys(repo.load().entries) == {PARTNER_KEY}


def test_an_expiry_no_date_can_hold_is_cut(repo: ListRepository, migrated_url: str) -> None:
    now = time.time()
    batch = sent(now, "far@firma.sk", days=9_999_999)
    assert repo.write(Batch(batch.sent | sent(now, PARTNER).sent, {})) == 2
    assert repo.skipped == 0
    [far] = [row for row in stored(migrated_url, list_entry) if row.pattern == "far@firma.sk"]
    assert far.expires_at == datetime(9999, 12, 31)


@pytest.mark.parametrize("bad", [
    Batch({(JANO, "x@firma.sk"): Sent(float("nan"), float("nan"))}, {}),  # no date at all
    Batch({(JANO, "x" * 400 + "@firma.sk"): Sent(1.8e9, 1.9e9)}, {}),
    Batch({}, {(ListName.BLACKLIST, "@spam.example", SERVER): (1, 1e30)}),
], ids=["time", "address", "hit"])
def test_a_value_the_table_cannot_take_is_skipped_and_counted(
        repo: ListRepository, bad: Batch) -> None:
    """Final review I1: one such value used to roll back the whole batch at every attempt."""
    now = time.time()
    for pattern in ("@spam.example", "@other.example"):
        add(repo, ListName.BLACKLIST, pattern)
    good = sent(now, "a@firma.sk", PARTNER, "z@firma.sk").sent
    counted = hits((ListName.BLACKLIST, "@other.example", SERVER), count=3, at=now).hits
    assert repo.write(Batch({**good, **bad.sent}, {**counted, **bad.hits})) == 3
    assert repo.skipped == 1
    assert {entry.pattern for entry in repo.load().entries if entry.auto} == {
        "a@firma.sk", PARTNER, "z@firma.sk"}
    assert {row.entry.pattern: row.hits for row in repo.rows([ListName.BLACKLIST])} == {
        "@other.example": 3, "@spam.example": 0}


def test_a_change_the_server_refuses_does_not_block_the_batch(
        repo: ListRepository, migrated_url: str) -> None:
    """Here the server says no, not the conversion; SQLite takes any number."""
    add(repo, ListName.BLACKLIST, "@spam.example")
    huge = hits((ListName.BLACKLIST, "@spam.example", SERVER), count=2**40, at=time.time())
    assert repo.write(Batch(sent(time.time(), "a@firma.sk", PARTNER).sent, huge.hits)) == 2
    assert repo.skipped == (0 if migrated_url.startswith("sqlite") else 1)
    assert {entry.pattern for entry in repo.load().entries} == {
        "@spam.example", "a@firma.sk", PARTNER}


def test_long_names_of_instance_and_actor_are_cut(migrated_url: str) -> None:
    """MySQL refuses what is longer than the column; ``instance`` has no limit of its own."""
    repo = ListRepository(migrated_url, "i" * 100)
    try:
        assert repo.write(sent(time.time(), PARTNER)) == 1
        repo.add(ListName.BLACKLIST, "@spam.example", SERVER, note=None, expires_at=None,
                 actor="a" * 100)
        [black, white] = repo.rows([ListName.BLACKLIST, ListName.WHITELIST])
        assert (black.created_by, white.created_by) == ("a" * 64, "i" * 64)
        [audit] = stored(migrated_url, audit_log)
        assert (audit.actor, audit.instance) == ("a" * 64, "i" * 64)
    finally:
        repo.close()


def test_concurrent_first_writes_make_one_entry(migrated_url: str) -> None:
    addresses = [f"partner{n}@firma.sk" for n in range(20)]
    now = time.time()
    batches = [sent(now, *addresses), sent(now, *reversed(addresses))]
    repos = [ListRepository(migrated_url, f"mx{n}") for n in (1, 2)]
    barrier = threading.Barrier(2)

    def write(repo: ListRepository, batch: Batch) -> int:
        repo.load()  # connected before the barrier
        barrier.wait(10)
        return repo.write(batch)

    try:
        with ThreadPoolExecutor(2) as pool:
            written = list(pool.map(write, repos, batches))
        assert sum(written) == len(addresses)
        assert sorted(e.pattern for e in repos[0].load().entries) == sorted(addresses)
    finally:
        for repo in repos:
            repo.close()


def test_concurrent_add_and_write_leave_the_manual_entry(migrated_url: str) -> None:
    repos = [ListRepository(migrated_url, f"mx{n}") for n in (1, 2)]
    barrier = threading.Barrier(2)

    def race(manual: bool) -> None:
        repo = repos[manual]
        repo.load()
        barrier.wait(10)
        if manual:
            add(repo, ListName.WHITELIST, PARTNER, JANO)
        else:
            repo.write(sent(time.time(), PARTNER))

    try:
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(race, (True, False)))
        assert repos[0].load().entries == [ListEntry(*PARTNER_KEY)]
    finally:
        for repo in repos:
            repo.close()


def test_purge(repo: ListRepository, migrated_url: str) -> None:
    now = time.time()
    add(repo, ListName.WHITELIST, "live@firma.sk", expires_at=now + DAY)
    add(repo, ListName.WHITELIST, "permanent@firma.sk")
    add(repo, ListName.WHITELIST, "expired@firma.sk", expires_at=now - 60)
    for pattern, age in (("old@firma.sk", 8), ("young@firma.sk", 6)):
        add(repo, ListName.WHITELIST, pattern)
        repo.remove(ListName.WHITELIST, pattern, SERVER, actor="bob")
        change_row(migrated_url, pattern, deleted_at=utc_now() - timedelta(days=age))
    # It still has to keep an older message from adding the entry again.
    change_row(migrated_url, "young@firma.sk", expires_at=utc_now() - timedelta(days=5))
    assert repo.purge() == 2
    assert [r.pattern for r in stored(migrated_url, list_entry)] == [
        "live@firma.sk", "permanent@firma.sk", "young@firma.sk"]
    assert repo.purge() == 0


def test_audit_target_is_cut_and_details_are_complete(
        repo: ListRepository, migrated_url: str) -> None:
    pattern = "a" * 310 + "@firma.sk"
    pattern = "a" * (320 - len(pattern)) + pattern
    assert len(pattern) == 320
    add(repo, ListName.WHITELIST, pattern)
    assert repo.remove(ListName.WHITELIST, pattern, SERVER, actor="bob") is True
    for row in stored(migrated_url, audit_log):
        assert row.target == pattern[:255]
        assert row.details["pattern"] == pattern


def test_load_keeps_one_copy_of_equal_strings(repo: ListRepository) -> None:
    """Every mailbox has several entries and popular addresses are in many: the copies would be
    a fifth to a third of the memory of 200 000 entries."""
    repo.write(sent(time.time(), PARTNER, "other@firma.sk"))
    repo.write(sent(time.time(), PARTNER, scope="user:eva@example.sk"))
    entries = repo.load().entries
    assert len(entries) == 3
    assert len({id(entry.pattern) for entry in entries}) == 2
    assert len({id(entry.scope) for entry in entries}) == 2


def test_a_list_this_version_does_not_know_is_ignored(
    repo: ListRepository, migrated_url: str
) -> None:
    """A newer instance may share the database (ruling P10: one row must not cost all lists)."""
    add(repo, ListName.BLACKLIST, "@new.example")
    add(repo, ListName.BLACKLIST, "@spam.example")
    change_row(migrated_url, "@new.example", list="bulkblock")
    loaded = repo.load()
    assert keys(loaded.entries) == {(ListName.BLACKLIST, "@spam.example", SERVER)}
    assert keys(repo.changes(loaded.cursor).entries) == keys(loaded.entries)
