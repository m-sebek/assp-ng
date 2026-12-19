# ASSP-NG Subproject 2b, Stage 1 — Lists and Trust Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give ASSP-NG its whitelist, noprocessing, blacklist, redlist and IP lists, trust only authenticated senders, take covered check results back at the end of a phase, and fill the whitelist from mail that logged-in users send.

**Architecture:** Entries live in one MySQL table and in an in-memory index per instance, kept fresh by Redis events and a one-minute incremental read. A pure function grades a message (index + identities + evidence → trust level). For a message that could be trusted the check engine records the HEADER results instead of applying them, learns the level once SPF, DKIM and DMARC are known, and then replays the records with that level; a message that could not be trusted takes today's path unchanged.

**Tech Stack:** Python 3.13, SQLAlchemy 2 and Alembic (Debian), python3-redis, dnspython, pytest with pytest-asyncio and hypothesis. No new package.

**Spec:** `docs/superpowers/specs/2026-12-12-lists-and-trust-design.md` ("§5.3" below refers to it). Stage 2 (§8, replies and bounces) gets its own plan. Background: `docs/superpowers/specs/2026-11-18-v1-checks-design.md`, rulings in `docs/superpowers/rulings/2026-12-06-v1-checks-rulings.md` ("ruling R34").

## Global Constraints

- Python 3.13. Dependencies only from the official Debian 13 repositories: no pip, no venv, no Docker. Never run apt or sudo.
- Run every check command with `PYTHONNOUSERSITE=1`.
- Code, comments, docstrings, docs, log messages and commit messages in English. Every new source file starts with `# SPDX-License-Identifier: GPL-3.0-or-later`.
- `python3 -m mypy asspng` (strict) and `python3 -m flake8` (line length 100) pass after every task. Coverage of `asspng.smtp`, `asspng.proxy`, `asspng.checks`, `asspng.state`, `asspng.auth` and the new `asspng.lists` stays ≥ 85 %.
- No test queries real DNS (`tests/support/fake_dns.py`). Database tests run on SQLite and, when `ASSPNG_TEST_DB_URL` is set, on MySQL. Never print, cat or commit anything from `~/.config/assp-ng-test/`.
- MySQL is never on the mail path: no code reached from a session awaits a database call.
- Nothing on the event loop may grow faster than linearly with its input.
- Log lines, check reasons, the maillog fields `trust`, `untrusted`, `covered` and alerts never contain a listed address. Addresses may appear in the audit log, in CLI output and in the snapshot file (mode 0640).
- No list grants relaying: `_relay_allowed` in `asspng/proxy/session_envelope.py` is not touched.
- Commits use conventional prefixes and carry **no** `Co-Authored-By` line. Work on branch `feat/lists-trust`; never push or merge without asking.

## Review Focus

1. **An entry deleted while its renewal waits in the write queue**: it stays deleted. Test in Task 3 (`test_a_deleted_entry_is_not_revived_by_an_older_message`).
2. **The server's clock changes to winter time, or a transaction commits a few seconds late**: no instance misses a change. Tests in Task 3 (`test_times_are_utc`, `test_changes_overlap`).
3. **Spelling**: `Partner@Firma.SK`, `partner@BÜCHER.example` and its `xn--` form are one entry, and `josé@` is not `jose@`. Tests in Tasks 2 and 3.
4. **A hostile sender name** with 126 labels sent to 100 recipients: the lookup work stays bounded. Test in Task 4 (`test_long_names_probe_only_stored_suffix_lengths`).
5. **Two instances learn the same address in the same second**: one entry, no error, nothing lost. Test in Task 3 (`test_concurrent_first_writes_make_one_entry`).

## Plan decisions (where the spec leaves a choice)

- **One table** (§3.4, changed after the approval). Addresses and networks share `list_entry`; a network's `pattern` is its canonical CIDR text. Nothing queries ranges in SQL, so a second table with the same columns would only double the code.
- **Record and replay** (§5.1, changed after the approval). For a candidate *no* HEADER result takes effect before settlement, not only the coverable rejections. Replaying with level NONE is then today's behaviour by construction, which is what invariants 1 and 2 of §11 ask for.
- **BODY needs no recording:** the level is already known, so results are covered as they arrive.
- **The bonus is recomputed** at the end of HEADER and of BODY (remove, compute, add), so it is never spent before the points it should offset exist. The message carries it once.
- **Trust evaluates DMARC itself** for all author domains, over the transaction's cached lookups and without `l=` signatures. It therefore works whatever `checks.dmarc.mode` says.
- **Blacklist matches the envelope address as sent and as decoded** (BATV, SRS), so a listed forwarder and a listed original sender both hit; the address as sent counts only when the decoded one has no entry in effect for the recipient (ruling P33).
- **Automatic renewals are coalesced:** an entry is written again only when its expiry moves by a day or more.
- **The scope name of an automatic entry** is the envelope sender (`Address.key`). Mail to an alias of that mailbox does not match a `user:` entry; the documentation says so.

## File Structure

```
asspng/lists/__init__.py
asspng/lists/model.py        ListName, ListEntry, patterns, coverage and scope rules (pure)
asspng/lists/index.py        ListIndex: which entry is in effect (pure, in memory)
asspng/lists/live.py         Lists: the current index and the queue of unwritten changes
asspng/lists/refresher.py    ListRefresher, snapshot file
asspng/db/lists.py           ListRepository
asspng/db/schema.py          list_entry (modified); migrations/versions/0002_lists.py
asspng/checks/coverage.py    Level, Effect, CHECK_ROWS, effect() = the table of §5.3
asspng/checks/identity.py    envelope, author and list addresses; Evidence and its lookups
asspng/checks/trust.py       grade(), Trust (the engine's gate), network protection
asspng/checks/blacklist.py   BlacklistCheck, BlacklistIpCheck
asspng/checks/feed.py        feed_whitelist: which sent messages fill the whitelist
asspng/checks/engine.py, base.py, registry.py, services.py, greylist.py, droplist.py,
    penalty_box.py, authchecks.py                                            (modified)
asspng/auth/results.py, dkim.py  DkimSignature.partial, HeaderSignature.partial (modified)
asspng/smtp/headers.py       field_values (modified)
asspng/cli/lists_cmd.py      the eight list commands
asspng/service/app.py, app_build.py, health.py, cli/ops_cmd.py (status)       (modified)
asspng/proxy/session.py, session_data.py, log/maillog.py                      (modified)
asspng/postfix/inspect.py, plan.py   rspamd milter                            (modified)
docs/installation.md, configuration.md, performance.md, acceptance-checklist.md
```

**Every task ends with the same two steps**, not repeated below: run
`PYTHONNOUSERSITE=1 python3 -m pytest <the task's test files> -q`, `python3 -m mypy asspng` and
`python3 -m flake8` (all pass), then commit the task's files with the given message.

---

### Task 1: Settings

**Files:**
- Modify: `asspng/config/settings.py`, `docs/configuration.md` (regenerate with `python3 -m asspng.cli config doc --output docs/configuration.md`)
- Test: `tests/unit/config/test_settings_pinned.py`, `tests/unit/config/test_policy.py`

**Interfaces:**
- Produces the settings below. R = recipient level; "split" = takes part in the policy fingerprint.

| Key | Kind | Default | Level | Split | Limits |
|---|---|---|---|---|---|
| `trust.enabled` | bool | true | R | yes | |
| `trust.bonus` | int | 30 | R | yes | 0 to 100 |
| `trust.protect_days` | int | 30 | system | | min 0 |
| `whitelist.auto` | bool | true | R | no | |
| `whitelist.auto_scope` | str | `user` | R | no | user, domain, server |
| `whitelist.auto_days` | int | 365 | R | no | min 1 |
| `whitelist.auto_trusted` | bool | false | R | no | |
| `whitelist.auto_max_recipients` | int | 50 | R | no | min 1 |
| `checks.blacklist.*` via `_check("blacklist", 0, …, R, msg_score=20)` | | block | R | yes | |
| `checks.blacklistip.*` via `_check("blacklistip", 0, …, R, msg_score=20)` | | block | R | yes | |

- [ ] **Step 1: Failing tests.** Add the rows above to `PINNED`. In `test_policy.py` add `test_auto_whitelist_settings_do_not_split_recipients`: two mailboxes that differ only in `whitelist.auto` have the same `fingerprint`; two that differ in `trust.bonus` do not.
- [ ] **Step 2: Run** `pytest tests/unit/config -q`. Expected: FAIL, unknown settings.
- [ ] **Step 3: Implement.** Descriptions state the meaning from §9. `whitelist.auto*` descriptions say that they are read for the local envelope sender.
- [ ] **Commit** `feat: settings for lists and trust`

---

### Task 2: List model

**Files:**
- Create: `asspng/lists/__init__.py`, `asspng/lists/model.py`
- Test: `tests/unit/lists/test_model.py`

**Interfaces:**
- Produces:
  - `class ListName(StrEnum)`: `WHITELIST="whitelist"`, `BLACKLIST`, `NOPROCESSING`, `REDLIST`, `WHITELISTIP`, `BLACKLISTIP`, `NOPROCESSINGIP`, `NODELAYIP` (values = the CLI command names); property `is_ip: bool`.
  - `EntryKey = tuple[ListName, str, str]` (list, pattern, scope).
  - `@dataclass(frozen=True, slots=True) class ListEntry`: `list: ListName`, `pattern: str`, `scope: str`, `auto: bool = False`, `expires_at: float | None = None` (Unix time); property `key: EntryKey`; `live(now: float) -> bool`.
  - `class ListError(ValueError)`: its text is shown to the admin.
  - `parse_pattern(name: ListName, text: str, psl: PublicSuffixList) -> str`: the stored form.
  - `address_patterns(address: str) -> list[str]`: every pattern that covers a normalised address, most specific first.
  - `covers(name: ListName, outer: str, inner: str) -> bool`: pattern `outer` covers everything `inner` covers.
  - `SERVER = "server"`; `scopes_of(mailbox: str) -> tuple[str, ...]`, narrowest first; `scope_within(outer: str, inner: str) -> bool`.
  - What travels between the database and the running lists (times are Unix time, `cursor` is the database's UTC clock):

```python
@dataclass(frozen=True)
class Loaded:
    entries: list[ListEntry]; cursor: datetime
@dataclass(frozen=True)
class Changes:
    entries: list[ListEntry]; removed: list[EntryKey]; cursor: datetime
@dataclass(frozen=True)
class Sent:
    at: float; expires_at: float                      # time of the newest message, new expiry
@dataclass(frozen=True)
class Batch:
    sent: Mapping[tuple[str, str], Sent]              # (scope, address)
    hits: Mapping[EntryKey, tuple[int, float]]        # count, time of the last one
```

- [ ] **Step 1: Failing tests**

```python
PSL = PublicSuffixList.parse("com\nsk\nuk\nco.uk\nexample\n")

@pytest.mark.parametrize("text, stored", [
    ("Partner@Firma.SK", "partner@firma.sk"),
    ("partner@BÜCHER.example", "partner@xn--bcher-kva.example"),
    ("josé@firma.sk", "josé@firma.sk"),
    ("@Firma.sk.", "@firma.sk"),
    ("@.firma.sk", "@.firma.sk"),
])
def test_address_patterns_are_normalised(text, stored):
    assert parse_pattern(ListName.WHITELIST, text, PSL) == stored

@pytest.mark.parametrize("text", [
    "", "firma.sk", "@", "@.", "@.sk", "@co.uk", "@.co.uk", "a@b@c.sk", "a b@c.sk",
    "a@[192.0.2.1]", "@*.firma.sk", "x" * 320 + "@firma.sk"])
def test_bad_address_patterns(text):
    with pytest.raises(ListError):
        parse_pattern(ListName.BLACKLIST, text, PSL)

def test_networks():
    assert parse_pattern(ListName.WHITELISTIP, "203.0.113.0/24", PSL) == "203.0.113.0/24"
    assert parse_pattern(ListName.WHITELISTIP, "203.0.113.7", PSL) == "203.0.113.7/32"
    assert parse_pattern(ListName.NODELAYIP, "2001:DB8::/48", PSL) == "2001:db8::/48"
    assert parse_pattern(ListName.NODELAYIP, "::ffff:203.0.113.7", PSL) == "203.0.113.7/32"
    for bad in ("203.0.113.5/24", "0.0.0.0/0", "::/0", "firma.sk"):
        with pytest.raises(ListError):
            parse_pattern(ListName.BLACKLISTIP, bad, PSL)

def test_address_patterns_most_specific_first():
    assert address_patterns("a@x.firma.sk") == [
        "a@x.firma.sk", "@x.firma.sk", "@.x.firma.sk", "@.firma.sk", "@.sk"]

def test_covers():
    W, I = ListName.WHITELIST, ListName.WHITELISTIP
    assert covers(W, "@.firma.sk", "@firma.sk") and covers(W, "@.firma.sk", "@.x.firma.sk")
    assert covers(W, "@firma.sk", "a@firma.sk") and not covers(W, "@firma.sk", "@.firma.sk")
    assert not covers(W, "@.firma.sk", "a@mojafirma.sk")
    assert covers(I, "203.0.113.0/24", "203.0.113.7/32")
    assert not covers(I, "203.0.113.7/32", "203.0.113.0/24")

def test_scopes():
    assert scopes_of("jano@example.sk") == ("user:jano@example.sk", "domain:example.sk", "server")
    assert scopes_of("@example.sk") == ("domain:example.sk", "server")
    assert scopes_of("") == scopes_of("postmaster@") == ("server",)
    assert scope_within("domain:example.sk", "user:jano@example.sk")
    assert not scope_within("domain:example.sk", "user:jano@sub.example.sk")
    assert not scope_within("user:jano@example.sk", "server")
```

- [ ] **Step 2: Run.** Expected: FAIL, no module `asspng.lists`.
- [ ] **Step 3: Implement.** Use `parse_path(f"<{text}>")` and `Address.key` for addresses, `normalize_domain` plus `is_ldh_domain` for domains, `parse_cidr_strict` for networks. A pattern is refused when its domain equals `psl.public_suffix(domain)`, a stored pattern over 320 characters is refused, and so is a prefix length of 0.
- [ ] **Commit** `feat: list entries, patterns and scopes`

---

### Task 3: Table and repository

**Files:**
- Create: `asspng/db/lists.py`, `asspng/db/migrations/versions/0002_lists.py`
- Modify: `asspng/db/schema.py`, `asspng/db/migrate.py` (`HEAD_REVISION = "0002"`), `asspng/db/repository.py` (make `_insert_audit` public as `insert_audit`)
- Test: `tests/integration/db/test_list_repository.py`, `tests/integration/db/test_repository.py` (revision `0002`)

**Interfaces:**
- Consumes: Task 2.
- Produces table `list_entry`: `id` int PK; `list` varchar(16); `pattern` varchar(320); `scope` varchar(330); `source` varchar(8); `note` varchar(255) null; `expires_at` datetime null; `created_by` varchar(64); `hits` int default 0; `last_hit` datetime null; `created_at`, `updated_at` datetime not null; `deleted_at` datetime null. `UNIQUE (list, pattern, scope)`, index on `updated_at`. MySQL: utf8mb4 with collation `utf8mb4_bin`. All times are UTC from the database's clock (`UTC_TIMESTAMP()` on MySQL, `CURRENT_TIMESTAMP` on SQLite), set by the repository's statements, not by column defaults.
- Produces in `asspng/db/lists.py`:

```python
@dataclass(frozen=True)
class ListRow:            # what the CLI shows
    entry: ListEntry; source: str; note: str; created_by: str; hits: int; last_hit: float | None
@dataclass(frozen=True)
class AddResult:
    created: bool; removed: tuple[EntryKey, ...]      # entries a blacklist entry replaced

class ListRepository:
    def __init__(self, url: str, instance: str) -> None
    def close(self) -> None
    def add(self, name: ListName, pattern: str, scope: str, *, note: str | None,
            expires_at: float | None, actor: str) -> AddResult
    def remove(self, name: ListName, pattern: str, scope: str, *, actor: str) -> bool
    def erase(self, name: ListName, scope: str, *, actor: str) -> int
    def rows(self, names: Collection[ListName], *, scope: str | None = None,
             patterns: Collection[str] | None = None) -> list[ListRow]
    def load(self) -> Loaded
    def changes(self, since: datetime) -> Changes
    def write(self, batch: Batch) -> int              # entries created or extended
    def purge(self) -> int                            # expired entries, tombstones over 7 days
```

- [ ] **Step 1: Failing tests** (parametrised over SQLite and MySQL like `test_repository.py`):
  - `test_add_update_remove`: `add` → `created` True, a second `add` with another note → False and one row with source `manual`; `remove` → True, then False; `load()` is empty; `changes(cursor_before)` lists the key in `removed`.
  - `test_manual_add_takes_over_an_automatic_entry`: after `write` of a `Sent`, `add` for the same key leaves one row, `source == "manual"`, `expires_at is None`.
  - `test_blacklist_removes_covered_entries`: with whitelist `partner@firma.sk` (`user:jano@example.sk`), noprocessing `@.x.firma.sk` (server), whitelist `a@mojafirma.sk` (server) and whitelist `@firma.sk` (server), adding blacklist `@.firma.sk` at `server` removes the first, second and fourth; the same at `domain:example.sk` removes only the first. One audit row per removed entry, action `list.del`.
  - `test_blacklistip_removes_contained_networks`: `blacklistip 203.0.113.0/24` removes `whitelistip 203.0.113.7/32` and `noprocessingip 203.0.113.8/32`, keeps `nodelayip 203.0.113.9/32` and `whitelistip 203.0.0.0/16`.
  - `test_accents_and_case_are_distinct_patterns`: `josé@firma.sk` and `jose@firma.sk` are two rows.
  - `test_times_are_utc`: the stored `updated_at` is within 5 s of `datetime.now(UTC)`; on MySQL after `SET time_zone = '+05:00'` on the pool's connections.
  - `test_changes_overlap`: a row whose `updated_at` is 5 s older than the cursor is still returned by `changes(cursor)`; one 60 s older is not.
  - `test_hits_do_not_count_as_changes`: after `write` with only hits, `changes(cursor)` has no entries, and the row has `hits` and `last_hit` raised.
  - `test_write_extends_but_never_shortens`, `test_write_leaves_manual_entries_alone`.
  - `test_a_deleted_entry_is_not_revived_by_an_older_message`: remove at time T, then `write` a `Sent(at=T-5)` → still deleted; `Sent(at=T+5)` → live again with source `auto`.
  - `test_concurrent_first_writes_make_one_entry`: two repositories write the same new `(scope, address)` from two threads behind a barrier → one row, no exception.
  - `test_purge`: removes expired rows and tombstones older than 7 days, keeps younger tombstones; returns the count.
  - `test_audit_target_is_cut_and_details_are_complete`: a 320-character pattern gives a 255-character `target` and the whole pattern in `details`.
- [ ] **Step 2: Run.** Expected: FAIL, no module `asspng.db.lists`.
- [ ] **Step 3: Implement.** `changes` reads `updated_at >= since - 10 s`. `erase` and `remove` set `deleted_at` and `updated_at`. `write` handles one row at a time in one transaction and, on `IntegrityError`, rolls back and repeats the batch once. Audit actions: `list.add`, `list.del`, `list.erase`; automatic writes are not audited. Covered entries are found by a `LIKE` on the pattern's domain (escaped) and decided by `covers` and `scope_within`.
- [ ] **Commit** `feat: list_entry table and repository`

---

### Task 4: In-memory index

**Files:**
- Create: `asspng/lists/index.py`
- Test: `tests/unit/lists/test_index.py`

**Interfaces:**
- Consumes: Task 2.
- Produces `class ListIndex`:
  - `__init__(self, entries: Iterable[ListEntry] = ())`, `put(entry: ListEntry) -> None` (replaces the same key), `drop(key: EntryKey) -> None`, `get(key: EntryKey) -> ListEntry | None`, `entries() -> list[ListEntry]`, `__len__`.
  - `effective(self, address: str, mailbox: str, now: float) -> ListEntry | None`: the whitelist, noprocessing or blacklist entry in effect (§3.3). `mailbox` is a normalised address, `"@domain"` for a domain scope or `""` for the server scope.
  - `effective_ip(self, ip: IPAddress, mailbox: str, now: float) -> ListEntry | None`: the same for `whitelistip`, `noprocessingip`, `blacklistip`.
  - `redlisted(self, address: str, mailbox: str, now: float) -> bool`; `nodelay(self, ip: IPAddress, mailbox: str, now: float) -> bool`.
  - `vouched(self, ip: IPAddress, now: float) -> bool`: the server-scope entry in effect is `whitelistip` or `noprocessingip`.
  - `has_narrower_ip(self, ip: IPAddress, now: float) -> bool`: some domain or mailbox scope has a live `whitelistip` or `noprocessingip` entry containing `ip`.

- [ ] **Step 1: Failing tests.** `E(list, pattern, scope, auto=False, expires=None)` builds an entry; `J = "jano@example.sk"`.

```python
@pytest.mark.parametrize("entries, winner", [
    # narrower scope before specificity
    ([E("blacklist", "partner@firma.sk", "server"),
      E("whitelist", "@.firma.sk", f"user:{J}")], "whitelist"),
    # specificity before list order
    ([E("blacklist", "@firma.sk", "server"), E("whitelist", "partner@firma.sk", "server")],
     "whitelist"),
    ([E("blacklist", "@.firma.sk", "server"), E("whitelist", "@firma.sk", "server")], "whitelist"),
    # list order last
    ([E("whitelist", "@firma.sk", "server"), E("noprocessing", "@firma.sk", "server"),
      E("blacklist", "@firma.sk", "server")], "blacklist"),
    ([E("whitelist", "@firma.sk", "server"), E("noprocessing", "@firma.sk", "server")],
     "noprocessing"),
    # automatic entries rank below every manual one
    ([E("noprocessing", "@firma.sk", "server"),
      E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "noprocessing"),
    ([E("blacklist", "@firma.sk", "server"),
      E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "blacklist"),
    ([E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "whitelist"),
    # an expired entry does not count
    ([E("blacklist", "partner@firma.sk", "server", expires=NOW), E("whitelist", "@firma.sk",
      "server")], "whitelist"),
])
def test_effective(entries, winner):
    found = ListIndex(entries).effective("partner@firma.sk", J, NOW)
    assert found is not None and found.list == winner
```

  - `test_effective_ip`: server `blacklistip 203.0.113.0/24` with server `whitelistip 203.0.113.7/32` → whitelist for `.7`, blacklist for `.8`; a domain-scope `whitelistip` wins for that domain only; IPv6 the same.
  - `test_other_mailboxes_do_not_match`, `test_redlist_covers_by_any_scope`, `test_nodelay_is_not_an_effective_entry` (`effective_ip` is None for a `nodelayip` network), `test_vouched_needs_server_scope`, `test_has_narrower_ip`.
  - `test_put_and_drop_equal_a_rebuild` (hypothesis): after random `put`/`drop` steps every lookup over a small address pool equals that of `ListIndex(index.entries())`.
  - `test_long_names_probe_only_stored_suffix_lengths`: an index whose longest `@.` pattern is `@.firma.sk`; `effective` for an address with a 126-label domain makes at most 12 dictionary lookups per scope (count them with a `dict` subclass given to the index's probe helper).
- [ ] **Step 2: Run.** Expected: FAIL, no module.
- [ ] **Step 3: Implement.** Addresses: a dictionary per scope keyed by pattern; only scopes that exist are probed, and domain suffixes longer than the longest stored `@.` pattern are skipped (see `asspng.domains.index._parent`). Networks: per scope and `(version, prefixlen)` a dictionary of network integers (see `DropList`). Selection: the best manual entry, and only if there is none the best automatic one.
- [ ] **Commit** `feat: in-memory list index`

---

### Task 5: Live lists, refresh and service wiring

**Files:**
- Create: `asspng/lists/live.py`, `asspng/lists/refresher.py`
- Modify: `asspng/checks/services.py` (`lists: Lists = field(default_factory=Lists)`), `asspng/service/app_build.py`, `asspng/service/app.py`, `asspng/service/health.py`, `asspng/cli/ops_cmd.py` (`status` shows `lists`), `tests/session/conftest.py` (a `lists` argument)
- Test: `tests/unit/lists/test_live.py`, `tests/unit/lists/test_refresher.py`, `tests/unit/service/test_app_helpers.py`, `tests/integration/test_lists_lifecycle.py`

**Interfaces:**
- Consumes: Tasks 2 to 4.
- Produces:

```python
class Lists:
    def __init__(self, *, clock: Callable[[], float] = time.time, capacity: int = 20_000,
                 on_drop: Callable[[str], None] = ...) -> None
    index: ListIndex
    origin: str                                        # "db", "snapshot" or "none"
    def note_sent(self, scope: str, addresses: Sequence[str], days: int) -> None
    def note_hit(self, entry: ListEntry) -> None
    def take(self) -> Batch | None                     # what to write next; stays "unwritten"
    def written(self, batch: Batch) -> None
    def give_back(self, batch: Batch) -> None
    def replace(self, index: ListIndex, origin: str) -> None
    def change(self, changes: Changes) -> None

EVENT_LISTS_CHANGED = "lists-changed"
class ListRefresher:
    def __init__(self, repo: ListRepository, lists: Lists, snapshot: Path,
                 on_db_down: Callable[[float], None], publish: Callable[[], Awaitable[None]],
                 clock: Callable[[], float] = time.monotonic) -> None
    async def refresh(self) -> None                    # never raises; overlapping calls coalesce
    async def flush(self) -> None                      # never raises
    async def purge(self) -> None
    async def on_event(self, msg: str) -> None
def save_list_snapshot(path: Path, entries: Sequence[ListEntry]) -> None
def load_list_snapshot(path: Path) -> list[ListEntry] | None
```

- `asspng/service/app_build.py`: the schema check of `LocalDomains` moves into `class SchemaGate` (`async matches(url) -> bool` at start, `check() -> None` in a loader thread, raising `_SchemaMismatch`), used by `LocalDomains` and the new `class ProxyLists` (`lists`, `refresher`, `start()`, `close()`). The existing tests of `LocalDomains` stay unchanged and pass.
- Health snapshot: `"lists": {"source": …, "count": …}`; status `degraded` when the source is not `db`. Counters `lists_dropped_hits`, `lists_dropped_entries`.

- [ ] **Step 1: Failing tests**
  - live: `test_a_sent_address_is_trusted_at_once` (after `note_sent("user:jano@example.sk", ["partner@firma.sk"], 365)` `index.effective` returns an automatic whitelist entry expiring in 365 days); `test_renewal_within_a_day_writes_nothing` (`take()` is None); `test_manual_entries_are_left_alone`; `test_replace_keeps_unwritten_entries` (also those of a batch taken but not yet written); `test_a_full_queue_drops_hits_before_entries` (capacity 3; `on_drop` hears `lists_dropped_hits`, then `lists_dropped_entries`); `test_give_back_keeps_the_newer_expiry`.
  - refresher, with a fake repository: full load first, then only `changes`; a full load again after 24 h; a failed load at start uses the snapshot (origin `snapshot`), with no snapshot origin `none` and an empty index; a failure after a successful load keeps the index; `flush` gives the batch back on an error and writes it at the next call; `flush` publishes only when `write` returned more than 0; a log line of a failure holds the exception type only.
  - snapshot: round trip, mode 0640, a corrupt or truncated file → None; it is written after a refresh that changed manual entries and at most every 10 minutes for automatic ones.
  - lifecycle (real `Application`, Redis, SQLite): an entry added through `ListRepository` plus the published event is in the running index within 2 s; a restart with an unreachable database serves the blacklist from the snapshot; shutdown writes the queued entries; a database at revision `0001` leaves lists and domains on their snapshots with one `schema-mismatch` alert.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Loops in `app.py`: refresh every 60 s, flush every 5 s, purge daily. Database calls run in `asyncio.to_thread`; indexes are built and snapshots serialised off the event loop. The event bus handler calls the domain and the list refresher. The snapshot is `<paths.cache>/lists.json`. Shutdown: one last `flush` bounded by 5 s before the repository closes.
- [ ] **Commit** `feat: lists in the running proxy`

---

### Task 6: Command line

**Files:**
- Create: `asspng/cli/lists_cmd.py`
- Modify: `asspng/cli/main.py`, `asspng/cli/config_cmd.py` (`Deps.list_repo_factory: Callable[[str, str], ListRepository]`), `asspng/cli/ops_cmd.py` (the publish helper takes the event name)
- Test: `tests/unit/cli/test_lists_cmd.py`

**Interfaces:**
- Consumes: `ListRepository`, `parse_pattern`, `address_patterns`, `parse_scope`.
- Produces the commands of §3.5 for all eight lists: `add PATTERN [SCOPE] [--note TEXT] [--expires DURATION]`, `del PATTERN [SCOPE]`, `del --all SCOPE`, `list [SCOPE]`, `show PATTERN`. Default scope `server`.

- [ ] **Step 1: Failing tests** (real repository on SQLite, recording store as in `test_ops_cmd.py`):
  - `add` prints `partner@firma.sk added to whitelist (server)`, writes the entry and then publishes `lists-changed`; a second `add` prints `… updated`.
  - a blacklist `add` prints one line per replaced entry: `removed from whitelist: partner@firma.sk (user:jano@example.sk)`.
  - `show partner@firma.sk` prints the header `LIST  ENTRY  SCOPE  SOURCE  EXPIRES  HITS  LAST HIT` and the rows of all address lists that cover it in the order of §3.3 (manual before automatic, then scope, specificity, list); `show 203.0.113.7` on an IP list the networks containing it; nothing found → `not listed`, exit code 0.
  - `list domain:example.sk` shows only that scope, sorted by entry; expired entries are not shown.
  - `del` of an entry that does not exist → exit 1, `not on whitelist`; `del --all` without a scope, or with `server` → exit 2.
  - exit 2 with the `ListError` text for a bad pattern, a bad scope (`sys`, `default`, `user:x`), `--expires 0`.
  - a scope whose domain is not a local domain → `warning: example.sk is not a local domain; the entry has no effect until it is`, exit 0.
  - Redis down → the entry is saved, a warning, exit 0; database down → exit 1, and no output contains the database URL or password.
- [ ] **Step 2: Run.** Expected: FAIL, invalid choice `whitelist`.
- [ ] **Step 3: Implement.** One parser function registers all eight commands; help texts say what each list does in one sentence (from §3.1).
- [ ] **Commit** `feat: list commands`

---

### Task 7: Coverage table and settlement in the engine

**Files:**
- Create: `asspng/checks/coverage.py`
- Modify: `asspng/checks/engine.py`, `asspng/checks/base.py`, `asspng/log/maillog.py`
- Test: `tests/unit/checks/test_coverage.py`, `tests/unit/checks/test_settlement.py`, `tests/unit/log/test_maillog.py`; every existing engine test passes unchanged

**Interfaces:**
- Produces in `coverage.py`:

```python
class Level(IntEnum): NONE = 0; BONUS = 1; WHITELIST = 2; NOPROCESSING = 3; NETWORK = 4
class Effect(Enum): COUNTS = "counts"; SCORES = "scores"; TAKEN = "taken"
class Row(Enum): REPUTATION; CONTENT; TECHNICAL; AUTHENTICATION; PROTECTED
CHECK_ROWS: Mapping[str, Row]            # every check of default_checks, the table of §5.3
def effect(check: str, level: Level) -> Effect        # an unknown check is PROTECTED
def floor_points(reasons: Sequence[tuple[str, int]], level: Level) -> int
    # the positive points of AUTHENTICATION and PROTECTED checks that the level does not cover
ABUSE_CHECKS: frozenset[str]             # conn_limits session_limits auth_limits user_rate
                                         # penalty_box droplist blacklistip (§5.5)
```

- Produces in `base.py`:

```python
@dataclass(frozen=True)
class TrustOutcome:
    level: Level = Level.NONE
    label: str = ""                      # maillog: "whitelist(author,user)", "none(author:fail)"
    protects: bool = False               # §5.5: protect this network from now on
    entries: tuple[ListEntry, ...] = ()  # the entries used, for the hit counters
class TrustGate(Protocol):
    def candidate(self, ctx: CheckContext) -> bool: ...
    async def settle(self, ctx: CheckContext) -> TrustOutcome: ...
    async def protected(self, ctx: CheckContext, net: str) -> bool: ...
```

  `TransactionInfo` gains `trust: TrustOutcome | None = None`, `covered: dict[str, int]`, `softened: list[str]`, `trust_bonus: int = 0`.
- `CheckEngine.__init__` gains `trust: TrustGate | None = None` (last, keyword).
- Maillog keys, right after `score=`: `untrusted`, `trust`, `covered`. The trust bonus is the reason `("trust: <level name lower case>", -n)`, so `X-ASSP-NG-Score` shows `trust=-30`.

**Behaviour** (§5.1 to 5.3, 5.5):
1. At the start of HEADER, `trust.candidate(ctx)` (an exception → `on_error("trust", exc)`, not a candidate). False: today's path, byte for byte.
2. True: each check runs as today. A result that hits or carries a bonus is appended to a local list instead of applied. An unevaluated one is handled at once as today (log, health, `affected`), because later checks read `affected`.
3. After the last check: `outcome = await trust.settle(ctx)` (an exception → `on_error`, level NONE with label `none(error)`), stored as `txn.trust`.
4. Results of earlier phases with effect TAKEN are taken back from `txn.reasons`, `score` and `would_reject` (matched by the `"<check>: "` prefix). `affected` loses the TAKEN checks.
5. The records are replayed in order through the same code that applies a result today: TAKEN → only `covered[check] += points`; SCORES → applied with `score_only=True, enforce=False`, and a rejection so softened is appended to `softened`; COUNTS → as today. A replayed result that ends the phase ends the replay.
6. Bonus: `n = min(trust.bonus, max(0, score_without_bonus - floor_points))` for a level above NONE, recomputed after HEADER and after BODY.
7. BODY uses the stored level directly, steps 4 to 6 otherwise alike.
8. IP score: a hit of a check outside `ABUSE_CHECKS` adds none when the network is protected: `outcome.protects` for this message, else `trust.protected(ctx, net)`, asked at most once per transaction and network.
9. For a candidate, `txn.log` gets `trust`, `untrusted` (final score without the bonus plus all covered points) and, when not empty, `covered` (`dnsbl:50,regex_black`: points for taken-back checks, the name alone for softened ones). The debug tap gets one `CHK … check=trust outcome=<level>` line.

- [ ] **Step 1: Failing tests**
  - `test_every_registered_check_has_a_row`: the names of `default_checks(...)` equal `set(CHECK_ROWS)` (Task 10 adds the two blacklist checks to both).
  - `test_effect_table`: all 25 combinations of row and level as literal data copied from §5.3.
  - `test_level_none_equals_no_trust` (hypothesis, invariants 1 and 2): random lists of `Stub` checks named after real ones, with random modes, scores, bonuses, marks, `enforce`, `temporary`, `unevaluated`, test mode on or off, HEADER then BODY. Run once without a gate, once with a gate whose `candidate` is False and once with one that is a candidate and settles at NONE. Outcome, reply, `score`, `reasons`, `would_reject`, `marks`, `warn` and the sink calls are equal in all three.
  - `test_floor` (hypothesis, invariant 3): for random hits and every level, the final score ≥ `min(score_without_bonus, floor_points)`, and the bonus is between `-trust.bonus` and 0.
  - `test_whitelist_example_of_the_spec`: `dnsbl` blocks with 50 points and `regex_black` blocks in BODY with 40; level WHITELIST → accepted, score 10, log `untrusted=90 covered=dnsbl:50,regex_black`.
  - `test_uncovered_rejection_wins`: `dnsbl` and `helo_forged` both block; WHITELIST → the reply of `helo_forged`; NONE → that of `dnsbl`.
  - `test_taken_back_check_no_longer_tempfails`: `dnsbl` unevaluated → no 451 at WHITELIST, 451 at BONUS; `spf` unevaluated → 451 at WHITELIST, none at NETWORK.
  - `test_earlier_phases_are_taken_back`: `early_talker` scored at GREETING is gone at NOPROCESSING and stays at WHITELIST.
  - `test_bonus_is_not_spent_before_body`: HEADER score −20, BODY `regex_black` scores 40 → final score 0 at WHITELIST (bonus 20), `reasons` has one `trust` entry.
  - `test_protected_network_gets_no_ip_score_from_message_checks`, and `droplist` still does; `protected` is awaited once for three hits.
  - `test_an_error_in_the_gate_is_no_trust`.
- [ ] **Step 2: Run.** Expected: FAIL, no module `asspng.checks.coverage`.
- [ ] **Step 3: Implement.** Extract today's handling of one result (bonus, IP score, `_apply`, whether it ends the phase) into one method used by the direct path, the replay and BODY; do not write a second copy of its rules.
- [ ] **Commit** `feat: settle trust at the end of a phase`

---

### Task 8: Identities and evidence

**Files:**
- Create: `asspng/checks/identity.py`
- Modify: `asspng/smtp/headers.py`, `asspng/auth/dkim.py` (`HeaderSignature.partial`), `asspng/auth/results.py` (`DkimSignature.partial: bool = field(default=False, compare=False)`), `asspng/checks/authchecks.py` (sets `partial` on the results; `_LookupsDns` becomes `LookupsDns`)
- Test: `tests/unit/checks/test_identity.py`, `tests/unit/smtp/test_headers.py`, `tests/unit/checks/test_dkim_check.py`

**Interfaces:**
- Produces:

```python
def field_values(header: bytes, name: str) -> list[str]      # smtp/headers.py: unfolded, any case,
                                                             # blanks before the colon allowed
def decode_sender(address: str) -> str                       # BATV prvs=, SRS0, SRS1; else unchanged
@dataclass(frozen=True)
class Identities:
    envelope: str = ""      # decoded, normalised; "" for the null sender
    raw_envelope: str = ""  # normalised as sent
    author: str = ""        # "" unless From: names exactly one usable address
    list: str = ""          # "" unless owns_list(envelope, list)
def envelope_identity(sender: Address | None) -> tuple[str, str]   # (as sent, decoded)
def identities(txn: TransactionInfo) -> Identities                 # only once txn.header is set
def owns_list(envelope: str, list_address: str) -> bool
class Status(Enum): PASS = "pass"; NONE = "none"; FAIL = "fail"
@dataclass(frozen=True)
class Evidence:
    envelope: Status; author: Status; list: bool; dmarc_failed: bool
def start_lookups(ctx: CheckContext, ids: Identities) -> None
async def gather(ctx: CheckContext, ids: Identities, deadline: float) -> Evidence   # loop time
```

Rules, all from §4.1 and 4.2:
- `decode_sender`: `prvs=<tag>=<local>@<domain>` → `<local>@<domain>`; `SRS0[=+-]<hash>=<tt>=<domain>=<local>@…` → `<local>@<domain>`; `SRS1[=+-]<hash>=<host>=[=+-]<hash>=<tt>=<domain>=<local>@…` → `<local>@<domain>`; case-insensitive; a decoded domain that is not a usable domain → unchanged.
- `owns_list`: same domain, and the envelope's local part is `name-bounces`, `name-bounce`, `name-owner` or `owner-name`, alone or followed by `+` or `=`. The list address comes from exactly one `List-Post:` field with exactly one `<mailto:…>`.
- `identities` reads the authors through `message.authors`, which keeps its first answer on the transaction. Before DATA there is no header, so it would keep "no author" and DMARC would fail the message. Checks that run at RCPT use `envelope_identity` only.
- Strong signatures are those with result `pass` and `partial` False.
- Envelope PASS: SPF `pass` with identity `mailfrom` for exactly the domain of `ids.envelope`, and the address as sent, after BATV removal, does not start with `SRS0` or `SRS1` and a separator (whether or not it can be decoded). DKIM never proves the envelope (§4.1): it does not cover `MAIL FROM`.
- `partial` is True for a signature with an `l=` tag and for one whose `h=` does not name `Subject` or `Reply-To` although the header has that field.
- `ids.author` is "" also when the header has one of `Subject`, `Reply-To`, `To`, `Cc`, `Date`, `Sender`, `Content-Type` twice.
- DMARC is evaluated with `evaluate_dmarc` over `LookupsDns` for every author domain (`transaction_author_domains`) with the non-partial signatures. `dmarc_failed` is True when the author set is malformed or any result is neither `pass` nor `none`. In this evaluation an SPF `pass` counts only when it makes the envelope PASS; any other SPF `pass` is read as `none`. Author PASS: the author's DMARC result is `pass` or `none`, and either the envelope is PASS and `ids.envelope == ids.author`, or a strong signature proves the author: DMARC gives `pass` with SPF read as `none`, or there is no record and a strong signature is aligned.
- `Evidence.list` is True when `ids.list` is set and the envelope is PASS, whatever DMARC says.
- NONE, for envelope and author alike: not PASS; the domain's TXT answer has status `ok`, `nodata` or `nxdomain` and no value starting with `v=spf1` (then a space or the end, any case); `evaluate_dmarc` says `none` for it; DKIM was evaluated (`txn.auth.dkim is not None`) and no signature, whatever its result, is aligned with it.
- Everything else is FAIL, including an answer missing at `deadline`. Answers already in count even when `deadline` has passed.

- [ ] **Step 1: Failing tests**
  - `test_decode_sender` as a table: the three forms above, upper-case `PRVS=` and `srs0=`, a plain address, `srs0=x@y.sk` (unchanged), an SRS address naming `[192.0.2.1]` (unchanged).
  - `test_owns_list`: `list-bounces@l.sk`, `list-bounces+jano=example.sk@l.sk`, `owner-list@l.sk` own `list@l.sk`; `evil@l.sk`, `list@l.sk`, `list-bounces@x.l.sk`, `otherlist-bounces@l.sk`, `list-bouncesx@l.sk` do not.
  - `test_envelope_identity_does_not_read_the_authors`: after it ran at RCPT, `txn.authors` is still None.
  - `test_author_needs_exactly_one_address`: two addresses, two `From:` fields, none, `[192.0.2.1]` → `""`.
  - `test_list_post`: two fields, `NO`, two `mailto:` → `""`.
  - `test_evidence` as a table over FakeDns records, each row one line: SPF pass for the exact domain; SPF pass for a parent domain (envelope FAIL, author PASS when relaxed); strong aligned signature; only an `l=` signature (FAIL); SPF softfail with an SPF record (FAIL); no SPF, no DMARC, no signature (NONE); the same with an aligned signature that failed (FAIL); no SPF but a DMARC record (FAIL); TXT answer `error` (FAIL); DKIM not evaluated (FAIL); SPF check off and the domain publishes SPF (FAIL).
  - `test_spf_of_another_domain_says_nothing` (the review's attack): `MAIL FROM:<x@nospf.example>` with SPF `none`, `From: partner@firma.sk`, where firma.sk publishes `v=spf1 -all` and no DMARC → author FAIL; the same through `SRS0=h=t=firma.sk=partner@nospf.example` → envelope FAIL.
  - `test_dmarc_failed`: one of two authors fails; a malformed author; a `_dmarc` lookup error; `p=none` with a failure → True. No record → False.
  - `test_slow_dns_ends_at_the_deadline`: FakeDns delay 5 s, deadline 0.2 s → FAIL within 1 s.
  - DKIM check: a message signed with `l=` gives `partial` True, one without gives False, and `dkim=pass(...)` is logged for both as today.
- [ ] **Step 2: Run.** Expected: FAIL, no module `asspng.checks.identity`.
- [ ] **Step 3: Implement.** Lookups use the keys `t<number>:dns:TXT:<name>` of `LookupsDns`, so nothing is asked twice.
- [ ] **Commit** `feat: sender identities and their evidence`

---

### Task 9: Trust

**Files:**
- Create: `asspng/checks/trust.py`
- Modify: `asspng/service/app_build.py` (`build_runtime` passes `trust=Trust()`), `tests/session/conftest.py` (the same)
- Test: `tests/unit/checks/test_trust.py`, `tests/session/test_trust_session.py`

**Interfaces:**
- Consumes: `ListIndex`, `Lists.note_hit`, `Identities`, `Evidence`, `TrustOutcome`, `TrustGate`.
- Produces:
  - `grade(index: ListIndex, ids: Identities, ip: IPAddress | None, mailboxes: Sequence[str], evidence: Evidence, now: float) -> TrustOutcome`: pure.
  - `class Trust` (a `TrustGate`). State key `trust:net:<net>`.

Rules of `grade` (§4.3), per mailbox, then the lowest level over all mailboxes:
- a blacklist entry in effect for the envelope or the author → NONE, label `none(blacklist)`;
- network: `noprocessingip` → NETWORK, `whitelistip` → WHITELIST;
- envelope and author: FAIL for both when `dmarc_failed`; PASS → the entry's level, NONE → BONUS, FAIL → nothing;
- list: only with `evidence.list`, only against a manual entry (`auto` False) for the exact address; not affected by `dmarc_failed`;
- `protects` is True when some mailbox reaches WHITELIST or more through envelope, author or list, `evidence.envelope` is PASS and, for the author, `ids.envelope` and `ids.author` have the same domain;
- label `<level>(<identity>,<scope kind>)` of the mailbox with the lowest level, with level `bonus`, `whitelist` or `noprocessing` and identity `envelope`, `author`, `list` or `network`; for NONE `none(<identity>:fail)`.

`Trust.candidate`: False for trusted and authenticated sessions, without services, with `trust.enabled` off; else True when `grade` with evidence "everything passes" is above NONE for at least one mailbox (ruling P30; the level stays the lowest, so a message that only some recipients trust settles at NONE, with label `none(recipients)`, and may still protect its network); it then calls `start_lookups` and remembers the deadline (now plus `wait_budget` of `checks.dmarc.timeout_ms`). `settle`: `gather`, `grade`, `note_hit` for each entry used; when `protects` and `trust.protect_days > 0`, `state.set_hash(key, {"last": …}, days * 86400)` for `net_for(ctx)`. A failing state store is logged by type and is no error. `protected`: the key exists; always False while `trust.protect_days` is 0 or the state store fails. The address graded for the network is `ip_for(ctx)`.

- [ ] **Step 1: Failing tests**
  - `test_grade` as a table with at least one row for each rule above, plus: two recipients of which one has no entry → NONE; two recipients with WHITELIST and NOPROCESSING → WHITELIST; an author on the noprocessing list with `dmarc_failed` → NONE, while `noprocessingip` in the same message → NETWORK.
  - `test_nothing_forged_reaches_whitelist` (hypothesis, invariant 4): random entries and identities with `Evidence(FAIL or NONE, FAIL or NONE, False, any)` and no IP entry → level ≤ BONUS.
  - session tests with FakeDns, each a whole SMTP dialogue against an entry `whitelist partner@firma.sk user:jano@example.com`:
    - a DNSBL-listed client with SPF and DMARC pass is delivered, with `trust=whitelist(author,user)`; the same with a forged author gets the DNSBL's 554 and `trust=none(author:fail)`;
    - the review's attacks, none of which is trusted: `List-Post: <mailto:partner@gmail.com>` from `evil@gmail.com`; an ESP on the whitelist with `From: info@bank.sk` failing DMARC; a genuine `l=` message with appended text; author forged behind a domain without SPF;
    - a mailing list on the whitelist whose DMARC fails for the author is trusted through `list`;
    - a relay session is graded by the originating address;
    - without any entry no additional DNS query is made (compare `FakeDns.calls` with and without `Trust`);
    - after a trusted message a spam message from the same address gets its 554 and the penalty box has no score for the network; a failed login still scores;
    - a raised exception inside `grade` → the message is handled without trust, health event `check_error`.
- [ ] **Step 2: Run.** Expected: FAIL, no module `asspng.checks.trust`.
- [ ] **Step 3: Implement.**
- [ ] **Commit** `feat: trust authenticated senders on the lists`

---

### Task 10: Blacklists

**Files:**
- Create: `asspng/checks/blacklist.py`
- Modify: `asspng/checks/registry.py` (`BlacklistIpCheck` after `DroplistCheck`, `BlacklistCheck` after `SpamtrapCheck`), `asspng/checks/coverage.py` (both PROTECTED)
- Test: `tests/unit/checks/test_blacklist.py`, `tests/session/test_blacklist_session.py`

**Interfaces:**
- Consumes: `ListIndex.effective`, `effective_ip`, `has_narrower_ip`, `envelope_identity`, `message.authors`, `ip_for`.
- Produces `R_BLACKLISTED = Reply.of(554, "5.7.1 Sender rejected by policy")`, `R_BLACKLISTED_IP = Reply.of(554, "5.7.1 Access denied")`, `BlacklistCheck` (`blacklist`; RCPT, HEADER), `BlacklistIpCheck` (`blacklistip`; CONNECT, RCPT, HEADER). Both exempt `{"trusted", "authenticated"}`; every hit has `skip_ip_score=True` and calls `Lists.note_hit`.

Rules (§6):
- `blacklist` at RCPT: either form of `envelope_identity(txn.mail_from)` has a blacklist entry in effect for `current_rcpt`; never for the null sender.
- `blacklist` at HEADER: for each distinct author address with a usable domain (at most `MAX_AUTHOR_DOMAINS`), in effect for every recipient → a normal hit; for some → `score_only=True`.
- `blacklistip` at CONNECT: listener kind `SMTP`, no relay session, the server-scope entry in effect is `blacklistip` and `has_narrower_ip` is False. At RCPT: the same listener, in effect for `current_rcpt`. At HEADER: relay sessions only, for the originating address, all or some recipients as above.
- Reasons name the list and the scope kind, never the address: `sender on the blacklist (user)`.

- [ ] **Step 1: Failing tests**
  - unit: each rule; an exception entry at mailbox scope (`whitelist partner@firma.sk user:jano@…` against server `blacklist @firma.sk`) lets jano's copy through at RCPT; an expired entry does nothing; a listed forwarder of an SRS address and a listed decoded sender both hit.
  - session: the refused recipient gets 554 and the second recipient of the same transaction is accepted; refused before greylisting (no `grey=` field); a blacklisted author with both recipients covered → 554 after DATA, with one of two covered → delivered with `blacklist=20` in the score header; a listed client gets 554 at connect, but reaches EHLO when a domain has a `whitelistip` exception, and then only that domain's recipients are accepted; a listed client on the submission listener can log in and send; a listed provider network behind a relay is refused after DATA; the penalty box has no score after any of these.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Commit** `feat: blacklists`

---

### Task 11: Trust before DATA

**Files:**
- Modify: `asspng/checks/greylist.py`, `asspng/checks/droplist.py`, `asspng/checks/penalty_box.py`, `asspng/checks/base.py` (`SessionInfo.vouched: bool = False`, read by `spared_from_ip_score`), `asspng/checks/engine.py` (`_spared` for a relay's originating address), `asspng/proxy/session.py` (sets `vouched` from `services.lists.index.vouched(client_ip, clock())`)
- Test: `tests/unit/checks/test_greylist.py`, `tests/unit/checks/test_droplist.py`, `tests/unit/checks/test_penalty_box.py`, `tests/session/test_greylist_session.py`

**Interfaces:**
- Consumes: `ListIndex.vouched`, `nodelay`, `effective`, `effective_ip`, `envelope_identity`, the lookup `t<number>:spf` that `SpfCheck` started at MAIL.
- Produces maillog `grey=listed` for a recipient that skipped greylisting through a list.

Rules (§5.4): `nodelayip` skips greylisting always; `whitelistip`, `noprocessingip` and an envelope entry only with `trust.enabled`. An envelope entry (whitelist or noprocessing in effect for `current_rcpt`) also needs SPF `pass` with identity `mailfrom` for exactly the domain of the decoded envelope. The SPF and RWL waits run side by side within the existing bound `_rwl_wait_s`; without an envelope entry nothing waits for SPF. A vouched client skips `PenaltyBoxCheck` and `DroplistCheck` and collects no IP score, in the engine and in `Session._penalize`; `conn_limits` still applies.

`assp-ng pb show IP` (§5.5) prints a line `protected` with `yes, 29d 4h left` or `no` (state key `trust:net:<net>`), `pb remove IP` deletes that key too; both in `asspng/cli/ops_cmd.py`, tests in `tests/unit/cli/test_ops_cmd.py`.

- [ ] **Step 1: Failing tests**
  - greylist: each list type; SPF pass → `grey=listed` and accepted at once; SPF fail, SPF pending after the bound, SPF off (no lookup started) → 451; with no entry `lookups.get` is never called for SPF; RWL and SPF both 0.3 s slow → the check takes under 0.5 s of its 1 s.
  - droplist, penalty box: a vouched client on the DROP list, or in the box, is accepted at connect; a domain-scope `whitelistip` does not do that; `test_vouched_client_never_scores` covers an engine hit and `_penalize`; a relay's vouched originating address collects none either.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Commit** `feat: listed senders skip greylisting and connect blocks`

---

### Task 12: Auto-whitelist

**Files:**
- Create: `asspng/checks/feed.py`
- Modify: `asspng/proxy/session_data.py` (`_deliver`, after the MTA's 2xx and before the transaction is reset)
- Test: `tests/unit/checks/test_feed.py`, `tests/session/test_feed_session.py`

**Interfaces:**
- Consumes: `Lists.note_sent`, `ListIndex.redlisted`, `ListIndex.effective`, `PolicyResolver.for_recipient`, `field_values`, `DomainIndex.local_name`.
- Produces `feed_whitelist(ctx: CheckContext, policies: PolicyResolver) -> int` (the number of addresses handed on; never raises: an error goes to the log by type and to health as `check_error`).

Rules (§7.1, 7.2), all settings read from `policies.for_recipient(mail_from)`:
- `whitelist.auto`; a login, or a trusted session with `whitelist.auto_trusted`;
- `mail_from` is an address in a local domain; with a login, the login contains `@` and its normalised domain is the sender's;
- `len(txn.recipients) <= whitelist.auto_max_recipients`; `txn.warn` is False;
- no `Auto-Submitted` other than `no` (parameters ignored), no `Precedence` of `bulk`, `junk`, `list`, `auto_reply`, `auto-reply`, `autoreply`, no `List-Unsubscribe`, `X-Autoreply` or `X-Autorespond`, no `Content-Type` of `multipart/report` (ruling P38), and `txn.would_reject` is empty (ruling P37);
- the sender is not redlisted;
- each recipient: not in a local domain, no address literal, not redlisted, no blacklist entry in effect for it in the target scope (`mailbox`, `"@domain"` or `""`).
- Scope text: `user:<mail_from key>`, `domain:<its domain>` or `server`.

- [ ] **Step 1: Failing tests**
  - unit, one test per rule, each changing one thing in a message that otherwise feeds (`jano@example.sk` logged in as `jano@example.sk`, to `partner@firma.sk`): expected call `("user:jano@example.sk", ["partner@firma.sk"], 365)` or none. Include: `Auto-Submitted: no (really)`, login `JANO@Example.SK`, login `jano` (none), login in another local domain (none), sender redlisted as `@example.sk`, recipient redlisted, blacklisted at server scope, 51 recipients, a local and an external recipient together (only the external one).
  - session: send as a logged-in user on the submission listener, then receive an authenticated reply from `partner@firma.sk` on port 25 from a DNSBL-listed client: delivered with `trust=whitelist(author,user)`; the same reply to another mailbox is refused. A message the MTA answers with 4xx or 5xx feeds nothing. A trusted network without login feeds nothing (the web form), and does after `whitelist.auto_trusted = true` in `domain.d`.
- [ ] **Step 2: Run.** Expected: FAIL, no module `asspng.checks.feed`.
- [ ] **Step 3: Implement.**
- [ ] **Commit** `feat: auto-whitelist from mail that users send`

---

### Task 13: Postfix assistant and rspamd

**Files:**
- Modify: `asspng/postfix/inspect.py` (`FEATURES` gains `"spam"`), `asspng/postfix/plan.py`
- Test: `tests/unit/postfix/test_postfix.py`

**Interfaces:**
- Produces: the `rspamd` finding is `can_disable` only when rspamd does not sign DKIM (`state.rspamd_dkim` False). `_MAIN_KINDS` gains `rspamd`; `_remove(main_text, *, milters: bool)` then also removes from `smtpd_milters` and `non_smtpd_milters` every entry that contains `rspamd` or ends in `:11332`.

- [ ] **Step 1: Failing tests**
  - `smtpd_milters = inet:localhost:11332, unix:/run/clamav/milter` keeps only the second entry; a continuation line and a value that becomes empty behave as in the restriction tests; `non_smtpd_milters` the same; a `{ inet:localhost:11332, connect_timeout=10s }` entry goes as a whole.
  - with rspamd as the DKIM signer `main.cf` keeps its milters, and the plan's note says `rspamd stays: it signs outgoing mail (DKIM)`.
  - amavis stays (it needs the antivirus feature), and every existing plan and apply test passes; a rollback restores `main.cf`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Keep the byte-faithful editing of the surrounding text (`strip_entries` shows how).
- [ ] **Commit** `feat: Postfix assistant removes the rspamd milter`

---

### Task 14: Size, documentation and the whole picture

**Files:**
- Create: `tests/unit/lists/test_index_size.py`, `tests/session/test_lists_e2e.py`
- Modify: `docs/installation.md`, `docs/performance.md`, `docs/acceptance-checklist.md`, `README.md` (feature list), `.github/workflows/ci.yml` (`--cov=asspng.lists`)

- [ ] **Step 1: Size.** `test_index_of_200000_entries`: build from 200 000 automatic user-scope entries in a subprocess; resident memory grows by less than 120 MB, and 10 000 `effective` lookups take less than 1 s. Write the measured memory per 100 000 entries into `docs/performance.md`, into the memory formula of `docs/installation.md` and, if it is not about 15 MB, into §3.4 of the spec. Above 60 MB per 100 000 entries, make the stored entry smaller before going on.
- [ ] **Step 2: End-to-end tests** with all checks in their default modes, the lists filled through `assp-ng` commands against a running `Application`:
  - `test_partner_with_a_bad_server_gets_through` (generic PTR, no TLS, DNSBL partial, a regex_black word; whitelisted and DMARC pass) and the same without the entry is refused;
  - `test_noprocessingip_invoicing_service` sends as the local domain without SPF: delivered;
  - `test_web_form_confirmation_does_not_whitelist`;
  - `test_one_customer_cannot_feed_anothers_whitelist` (login at customer A, `MAIL FROM` at customer B);
  - `test_database_outage_keeps_lists_and_mail_going`;
  - `test_lists_change_while_mail_flows`: 200 messages from 10 sessions while entries are added and removed; no session error, every message answered.
- [ ] **Step 3: Documentation.** New section "Lists and trust" in `docs/installation.md`: the eight lists with one example each; what trust covers (the table of §5.3); who is trusted and why a forged sender is not; how to read `trust=`, `untrusted=` and `covered=`; web forms and the redlist; webmail that sends without a login; aliases and `user:` scopes; a blacklisted provider domain refuses its customers at `RCPT TO`; the lists as personal data and `del --all`; `assp-ng db upgrade` before the restart. The rspamd paragraph of the Postfix section follows Task 13. The acceptance checklist gets five items: add and show an entry, an outgoing mail fills the whitelist, a forged whitelisted sender is refused, a blacklisted sender is refused, the lists survive a restart without the database.
- [ ] **Step 4: Full gate.** The whole suite with the MySQL URL (masked), coverage ≥ 85 % with `asspng.lists`, `mypy`, `flake8`, `shellcheck tests/load/run_load.sh packaging/install.sh`. Expected: everything passes.
- [ ] **Commit** `docs: lists and trust; end-to-end tests`

---

## After the last task

A security review of the whole branch before merging (§11), with the attacks of the design review as its starting point. Merging and pushing are the user's decision.
