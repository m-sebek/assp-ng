# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from asspng.lists.index import ListIndex
from asspng.lists.live import Lists
from asspng.lists.model import Batch, Changes, ListEntry, ListName, Sent
from tests.conftest import FakeClock

DAY = 86400.0
J = "jano@example.sk"
JANO = f"user:{J}"
PARTNER = "partner@firma.sk"
KEY = (ListName.WHITELIST, PARTNER, JANO)
CURSOR = None  # Lists does not read it


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(1_800_000_000.0)


@pytest.fixture
def lists(clock: FakeClock) -> Lists:
    return Lists(clock=clock.now)


def manual(pattern: str, scope: str = "server", name: str = "whitelist",
           expires_at: float | None = None) -> ListEntry:
    return ListEntry(ListName(name), pattern, scope, expires_at=expires_at)


def auto(pattern: str, expires_at: float, scope: str = JANO) -> ListEntry:
    return ListEntry(ListName.WHITELIST, pattern, scope, auto=True, expires_at=expires_at)


def changes(*entries: ListEntry, removed: dict | None = None) -> Changes:
    return Changes(list(entries), removed or {}, CURSOR)


def drain(lists: Lists) -> list[Batch]:
    """Every batch that waits, each written at once."""
    batches = []
    while (batch := lists.take()) is not None:
        lists.written(batch)
        batches.append(batch)
    return batches


def test_new_lists_are_empty(lists, clock):
    assert (len(lists.index), lists.origin) == (0, "none")
    assert lists.take() is None
    assert (lists.unwritten(), lists.unwritten_since()) == (0, clock.now())


# --- sent messages ---------------------------------------------------------------------------


def test_a_sent_address_is_trusted_at_once(lists, clock):
    lists.note_sent(JANO, [PARTNER], 365)
    expected = auto(PARTNER, clock.now() + 365 * DAY)
    assert lists.index.effective(PARTNER, J, clock.now()) == expected
    assert lists.index.effective(PARTNER, "eva@example.sk", clock.now()) is None
    batch = lists.take()
    assert batch == Batch({(JANO, PARTNER): Sent(clock.now(), expected.expires_at)}, {})


def test_renewal_within_a_day_writes_nothing(lists, clock):
    lists.note_sent(JANO, [PARTNER], 365)
    drain(lists)
    first = lists.index.get(KEY)
    clock.advance(DAY - 1)
    lists.note_sent(JANO, [PARTNER], 365)
    assert lists.take() is None
    assert lists.index.get(KEY) == first
    clock.advance(1)
    lists.note_sent(JANO, [PARTNER], 365)
    [batch] = drain(lists)
    assert batch.sent == {(JANO, PARTNER): Sent(clock.now(), clock.now() + 365 * DAY)}
    assert lists.index.get(KEY).expires_at == clock.now() + 365 * DAY


def test_a_shorter_lifetime_shortens_nothing(lists, clock):
    lists.note_sent(JANO, [PARTNER], 365)
    drain(lists)
    lists.note_sent(JANO, [PARTNER], 30)
    assert lists.take() is None
    assert lists.index.get(KEY).expires_at == clock.now() + 365 * DAY


def test_manual_entries_are_left_alone(lists, clock):
    entries = [manual(PARTNER, JANO), manual("other@firma.sk", JANO, expires_at=clock.now() + 1)]
    lists.replace(ListIndex(entries), "db")
    lists.note_sent(JANO, [PARTNER, "other@firma.sk"], 365)
    assert lists.take() is None
    assert lists.index.entries() == entries


def test_an_expired_entry_is_replaced(lists, clock):
    lists.replace(ListIndex([manual(PARTNER, JANO, expires_at=clock.now())]), "db")
    lists.note_sent(JANO, [PARTNER], 365)
    assert lists.index.get(KEY) == auto(PARTNER, clock.now() + 365 * DAY)
    assert list(lists.take().sent) == [(JANO, PARTNER)]


def test_what_does_not_fit_the_table_is_skipped(lists):
    """Ruling P8: the index never holds an automatic entry the database would not take."""
    fits = "a" * (320 - len("@firma.sk")) + "@firma.sk"
    lists.note_sent(JANO, ["a" + fits, fits], 365)
    assert [entry.pattern for entry in lists.index.entries()] == [fits]
    [batch] = drain(lists)
    assert list(batch.sent) == [(JANO, fits)]
    scope = "user:" + "a" * (330 - len("user:@x.sk")) + "@x.sk"
    lists.note_sent(scope + "k", [PARTNER], 365)
    assert lists.take() is None
    assert len(lists.index) == 1
    lists.note_sent(scope, [PARTNER], 365)
    assert list(lists.take().sent) == [(scope, PARTNER)]


# --- hits ------------------------------------------------------------------------------------


def test_hits_are_counted_per_entry(lists, clock):
    first, second = manual("@firma.sk"), auto(PARTNER, clock.now() + DAY)
    lists.note_hit(first)
    clock.advance(5)
    lists.note_hit(first)
    lists.note_hit(second)
    assert lists.take() == Batch({}, {first.key: (2, clock.now()), second.key: (1, clock.now())})


# --- batches ---------------------------------------------------------------------------------


def test_a_batch_holds_at_most_1000_changes(lists):
    """Ruling P5: a full queue takes 13 s to write, longer than a shutdown waits."""
    lists.note_sent(JANO, [f"p{i}@firma.sk" for i in range(1500)], 365)
    for i in range(700):
        lists.note_hit(manual(f"h{i}@firma.sk"))
    batches = drain(lists)
    assert [(len(b.sent), len(b.hits)) for b in batches] == [(1000, 0), (500, 500), (0, 200)]
    assert len({key for b in batches for key in b.sent}) == 1500
    assert len({key for b in batches for key in b.hits}) == 700


def test_a_change_during_the_write_is_written_next(lists, clock):
    hit = manual("@firma.sk")
    lists.note_sent(JANO, [PARTNER], 365)
    lists.note_hit(hit)
    batch = lists.take()
    clock.advance(2 * DAY)
    lists.note_sent(JANO, [PARTNER], 365)
    lists.note_hit(hit)
    lists.written(batch)
    assert lists.unwritten() == 2
    assert lists.take() == Batch({(JANO, PARTNER): Sent(clock.now(), clock.now() + 365 * DAY)},
                                 {hit.key: (1, clock.now())})


def test_give_back_keeps_the_newer_expiry(lists, clock):
    hit = manual("@firma.sk")
    lists.note_sent(JANO, [PARTNER, "other@firma.sk"], 365)
    lists.note_hit(hit)
    other = Sent(clock.now(), clock.now() + 365 * DAY)
    batch = lists.take()
    clock.advance(2 * DAY)
    lists.note_sent(JANO, [PARTNER], 365)
    lists.note_hit(hit)
    lists.give_back(batch)
    assert lists.unwritten() == 3
    assert lists.take() == Batch({(JANO, PARTNER): Sent(clock.now(), clock.now() + 365 * DAY),
                                  (JANO, "other@firma.sk"): other},
                                 {hit.key: (2, clock.now())})


def test_a_failing_batch_lets_the_others_go_first(lists):
    lists.note_sent(JANO, [f"p{i}@firma.sk" for i in range(1500)], 365)
    failed = lists.take()
    lists.give_back(failed)
    following = lists.take()
    assert set(list(following.sent)[:500]).isdisjoint(failed.sent)


# --- reload and changes ----------------------------------------------------------------------


def test_replace_keeps_unwritten_entries(lists, clock):
    lists.note_sent(JANO, ["taken@firma.sk"], 365)
    batch = lists.take()
    lists.note_sent(JANO, ["waiting@firma.sk"], 365)
    lists.replace(ListIndex([manual("@firma.sk")]), "db")
    assert lists.origin == "db"
    assert {entry.pattern for entry in lists.index.entries()} == {
        "@firma.sk", "taken@firma.sk", "waiting@firma.sk"}
    assert lists.index.effective("taken@firma.sk", J, clock.now()).pattern == "@firma.sk"
    lists.written(batch)
    lists.replace(ListIndex(), "db")
    assert [entry.pattern for entry in lists.index.entries()] == ["waiting@firma.sk"]


def test_replace_prefers_what_the_database_knows_better(lists, clock):
    """A manual entry, or a later expiry another instance wrote, is not overwritten."""
    addresses = ["manual@firma.sk", "later@firma.sk", "earlier@firma.sk"]
    lists.note_sent(JANO, addresses, 365)
    loaded = [manual("manual@firma.sk", JANO), auto("later@firma.sk", clock.now() + 366 * DAY),
              auto("earlier@firma.sk", clock.now() + 364.5 * DAY)]
    lists.replace(ListIndex(loaded), "db")
    assert lists.index.entries()[:2] == loaded[:2]
    assert lists.index.entries()[2:] == [auto("earlier@firma.sk", clock.now() + 365 * DAY)]


def test_changes_are_applied(lists, clock):
    lists.replace(ListIndex([manual("@firma.sk"), manual("@old.sk")]), "db")
    lists.change(changes(manual("@firma.sk", name="blacklist"), manual("@firma.sk", JANO),
                         removed={manual("@old.sk").key: 1.0, manual("@unknown.sk").key: 1.0}))
    assert lists.origin == "db"
    assert set(lists.index.entries()) == {manual("@firma.sk"), manual("@firma.sk", JANO),
                                          manual("@firma.sk", name="blacklist")}


@pytest.mark.parametrize("taken", [False, True])
@pytest.mark.parametrize("deleted_after, stays", [
    (60.0, False), (0.0, False),  # a whole second decides, as in the database
    (-1.0, True), (None, True),  # None: the stored entry expired
])
def test_the_later_of_message_and_deletion_wins(clock, taken, deleted_after, stays):
    """As the database will decide when the message is written."""
    clock.advance(0.5)
    lists = Lists(clock=clock.now)
    lists.note_sent(JANO, [PARTNER], 365)
    if taken:
        lists.take()
    deleted_at = None if deleted_after is None else clock.now() - 0.5 + deleted_after
    noted = lists.index.get(KEY)
    lists.change(changes(removed={KEY: deleted_at}))
    assert lists.index.get(KEY) == (noted if stays else None)
    assert lists.unwritten() == 1


def test_the_newest_message_counts_against_a_deletion(lists, clock):
    lists.note_sent(JANO, [PARTNER], 365)
    lists.take()
    clock.advance(2 * DAY)
    lists.note_sent(JANO, [PARTNER], 365)
    lists.change(changes(removed={KEY: clock.now() - DAY}))
    assert lists.index.get(KEY) == auto(PARTNER, clock.now() + 365 * DAY)


def test_a_deleted_manual_entry_gives_way_to_a_newer_message(lists, clock):
    """Noted while this instance did not know the manual entry yet."""
    lists.note_sent(JANO, [PARTNER], 365)
    lists.change(changes(manual(PARTNER, JANO)))
    lists.change(changes(removed={KEY: clock.now() - 5,
                                  manual(PARTNER, JANO, name="blacklist").key: clock.now() - 5}))
    assert lists.index.entries() == [auto(PARTNER, clock.now() + 365 * DAY)]


def test_only_the_whitelist_is_compared_with_messages(lists, clock):
    """An older removal from another list says nothing about the deleted whitelist entry."""
    lists.note_sent(JANO, [PARTNER], 365)
    lists.change(changes(removed={KEY: clock.now() + 60,
                                  manual(PARTNER, JANO, name="blacklist").key: clock.now() - 5}))
    assert len(lists.index) == 0


def test_unwritten_since_is_the_oldest_message(lists, clock):
    start = clock.now()
    lists.note_sent(JANO, ["a@firma.sk"], 365)
    batch = lists.take()
    clock.advance(10)
    lists.note_sent(JANO, ["b@firma.sk"], 365)
    lists.note_hit(manual("@firma.sk"))
    assert lists.unwritten_since() == start
    lists.written(batch)
    clock.advance(10)
    assert lists.unwritten_since() == start + 10


# --- the bound -------------------------------------------------------------------------------


def test_a_full_queue_drops_hits_before_entries(clock):
    dropped: list[str] = []
    lists = Lists(clock=clock.now, capacity=3, on_drop=dropped.append)
    lists.note_sent(JANO, ["a@firma.sk"], 365)
    lists.note_hit(manual("@one.sk"))
    lists.note_hit(manual("@two.sk"))
    assert dropped == []
    lists.note_hit(manual("@three.sk"))
    assert dropped == ["lists_dropped_hits"]
    lists.note_hit(manual("@one.sk"))  # already counted there: takes no room
    lists.note_sent(JANO, ["b@firma.sk", "c@firma.sk"], 365)
    assert dropped == ["lists_dropped_hits"] * 3
    lists.note_sent(JANO, ["d@firma.sk"], 365)
    assert dropped == ["lists_dropped_hits"] * 3 + ["lists_dropped_entries"]
    assert lists.take().sent.keys() == {(JANO, f"{name}@firma.sk") for name in "abc"}


def test_a_dropped_entry_is_tried_again_with_the_next_message(clock):
    """It is not in the index either: there, it would stop the next message from queueing it."""
    lists = Lists(clock=clock.now, capacity=1)
    lists.note_sent(JANO, ["a@firma.sk", PARTNER], 365)
    assert lists.index.get(KEY) is None
    drain(lists)
    lists.note_sent(JANO, [PARTNER], 365)
    assert lists.index.get(KEY) is not None


def test_a_renewal_that_waits_takes_no_more_room(clock):
    dropped: list[str] = []
    lists = Lists(clock=clock.now, capacity=1, on_drop=dropped.append)
    lists.note_sent(JANO, [PARTNER], 365)
    clock.advance(2 * DAY)
    lists.note_sent(JANO, [PARTNER], 365)
    assert dropped == []
    assert lists.take().sent[JANO, PARTNER].at == clock.now()


def test_a_batch_being_written_counts_towards_the_bound(clock):
    dropped: list[str] = []
    lists = Lists(clock=clock.now, capacity=2, on_drop=dropped.append)
    lists.note_sent(JANO, ["a@firma.sk", "b@firma.sk"], 365)
    batch = lists.take()
    lists.note_sent(JANO, ["c@firma.sk"], 365)
    assert dropped == ["lists_dropped_entries"]
    lists.written(batch)
    lists.note_sent(JANO, ["c@firma.sk"], 365)
    assert len(dropped) == 1
