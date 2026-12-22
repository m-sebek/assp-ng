# ASSP-NG Subproject 2b, Stage 2 — Replies and Bounces Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remember what users send, trust the replies to it, and mark bounces and automatic replies that answer mail nobody here sent.

**Architecture:** Every outbound message gets a signed token header (stateless proof for its bounce) and leaves a few hashes under its `Message-ID` in Redis. An inbound message that refers to a remembered one becomes a trust candidate through a new identity, `reply`, inside the existing gate. A new BODY check, `backscatter`, looks for the token or a remembered `Message-ID` in messages with a null sender and in automatic replies.

**Tech Stack:** Python 3.13 standard library (`hmac`, `hashlib`, `secrets`, `email`), python3-redis, pytest with pytest-asyncio and hypothesis. No new package.

**Spec:** `docs/superpowers/specs/2026-12-12-lists-and-trust-design.md`, section 8 with 4.3, 5, 9, 10 and 11 ("§8.3" below). Token format: `docs/superpowers/specs/2026-11-14-later-subprojects-decisions.md`, section 5.2. Rulings of stage 1: `docs/superpowers/rulings/2026-12-22-lists-and-trust-rulings.md` ("P26"). Where "Plan decisions" below differs from the spec, the plan wins; Task 10 brings the spec up to date.

## Global Constraints

- Python 3.13. Dependencies only from the official Debian 13 repositories: no pip, no venv, no Docker. Never run apt or sudo.
- Run every check command with `PYTHONNOUSERSITE=1`.
- Code, comments, docstrings, docs, log messages and commit messages in English. Every new source file starts with `# SPDX-License-Identifier: GPL-3.0-or-later`.
- `python3 -m mypy asspng` (strict) and `python3 -m flake8` (line length 100) pass after every task. Coverage of `asspng.smtp`, `asspng.proxy`, `asspng.checks`, `asspng.state`, `asspng.auth`, `asspng.lists` and the new `asspng.replies` stays ≥ 85 %.
- No test queries real DNS (`tests/support/fake_dns.py`). Never print, cat or commit anything from `~/.config/assp-ng-test/`; tests that need the database run only through the masked runner.
- Nothing on the event loop may grow faster than linearly with its input. Every wait for the state store ends after 1 s.
- Trouble of the state store never refuses, delays by more than 1 s, or tempfails a message.
- Log lines, check reasons, maillog fields, alerts and exception texts never contain an address, a `Message-ID`, a token or a key. Token keys never appear in any output, `repr` or audit entry; key ids may.
- Redis holds no address, domain or `Message-ID` in the clear.
- Exact values: token `v1.<key id>.<day>.<mac>` in `X-ASSP-NG-Thread-Token`; valid 14 days, at most 1 day in the future; `replies.days` = 90; `checks.backscatter.mode` = `score`, `.msg_score` = 20, `.score_unknown` = 10; grace period 14 days; key file `/etc/assp-ng/token-keys`, 0640, root:assp-ng.
- Commits use conventional prefixes and carry **no** `Co-Authored-By` line. Work on branch `feat/replies-bounces`; never push or merge without asking.

## Review Focus

1. **The correspondent's server runs ASSP-NG, too.** Its proxy strips `X-ASSP-NG-*` from incoming mail, so its bounce would return our header without the token and a real bounce would be refused in `block` mode. The token of a foreign message must stay. Test in Task 6 (`test_a_foreign_token_stays`).
2. **A bounce to an SRS address** (`SRS0=…@our-domain`), for mail that this server only forwarded: it never had our token and must not be judged. Test in Task 9 (`test_a_bounce_to_an_srs_address_is_not_judged`).
3. **One message in two transactions** (a client that repeats the `Message-ID` for the next recipients, or two users with the same `Message-ID`): nobody loses the memory of his own. Test in Task 5 (`test_senders_and_recipients_add_up`).
4. **The key file was deleted and created again**: all tokens that are still under way are worthless, so the grace period starts anew. Test in Task 4 (`test_replaced_keys_start_a_new_grace_period`).
5. **A hostile message**: 200 KiB of `References:`, thousands of token look-alikes, MIME nested 500 deep. The work stays bounded and the message gets its normal answer. Tests in Tasks 2 and 8 (`test_hostile_references_are_bounded`, `test_nested_messages_are_bounded`).

## Plan decisions (where the spec leaves a choice, or is changed)

- **What is stored** (§8.1). Key `sent:<mark(id)>`, a hash whose *field names* are the marks: `mark(id, sender)` for every outbound message, and `mark(id, sender, domain)` for each external domain, only when the message fed the whitelist. The value is `1`. `mark` is the first 16 bytes of SHA-256 over the parts, so every address hash is salted with a `Message-ID` that Redis does not hold: nobody can try addresses against it. Fields only add up, so a second transaction or a second sender takes nothing away.
- **"Meets the conditions of 7.1"** means exactly: `feed_whitelist` handed this recipient on. So `whitelist.auto = false` also ends trust in replies, and a redlisted recipient's domain is not remembered.
- **A reply never protects its network** (§5.5 lists envelope, author and list). Its secret is only a `Message-ID`.
- **A foreign token stays in incoming mail** (Review Focus 1). Everything else with `X-ASSP-NG-` is still removed; from an authenticated or trusted client the token, too.
- **The `Message-ID` inside returned headers counts as a reference** (§8.3 names only the three fields). It proves as much as the same value in `In-Reply-To:` and helps when a server drops unknown headers.
- **Bounces to SRS addresses are not judged** (Review Focus 2). The MTA's SRS service checks the address itself, and no mailbox has such a name.
- **No usable key means neutral as a whole**, also for references (§8.1).
- **Redis unavailable** is told apart from "not found" by a new store operation, `find_hashes`, which says whether its answer is complete. While Redis is down the fallback memory still proves what was sent meanwhile; what it lacks is neutral.
- **The grace record** is `<paths.cache>/tokens.json` with the time and the key ids. It is removed when the proxy starts without usable keys. Losing it only starts a new grace period.
- **`assp-ng token init`** exists besides `token rotate`, so that `install.sh` can create the file on hosts that were installed before stage 2.
- **Mode `test`**: a hit that `block` mode would only score is no longer noted as "would reject". `backscatter` would otherwise report rejections that never happen. This applies to every check that returns `score_only`.

## File Structure

```
asspng/replies/__init__.py
asspng/replies/ids.py        Message-IDs in header fields (pure)
asspng/replies/tokens.py     TokenKey, TokenKeys, Tokens, tokens_in (pure)
asspng/replies/keyfile.py    the key file, rotation, the grace record
asspng/replies/sent.py       what the state store remembers: remember, find, Sent
asspng/checks/settlement.py  moved out of engine.py: covering, taking back, the bonus
asspng/checks/statewait.py   ask_state (moved out of trust.py)
asspng/checks/automatic.py   is_automatic (moved out of feed.py), is_auto_reply
asspng/checks/outgoing.py    what an outbound message gets and leaves behind
asspng/checks/backscatter.py BackscatterCheck
asspng/cli/token_cmd.py      token init, token rotate
asspng/checks/engine.py, base.py, trust.py, feed.py, message.py, coverage.py, registry.py,
    services.py                                                              (modified)
asspng/state/base.py, controller.py, memory_store.py, redis_store.py         (modified)
asspng/smtp/headers.py, proxy/session_data.py, log/maillog.py                (modified)
asspng/config/loader.py, model.py, settings.py, editor.py                    (modified)
asspng/cli/config_cmd.py, main.py; service/app.py, app_build.py, app_tasks.py (modified)
packaging/install.sh, .github/workflows/ci.yml, docs/                        (modified)
```

**Every task ends with the same two steps**, not repeated below: run
`PYTHONNOUSERSITE=1 python3 -m pytest <the task's test files> -q`, `python3 -m mypy asspng` and
`python3 -m flake8` (all pass), then commit the task's files with the given message.

---

### Task 1: Move the settlement out of the engine

A pure move, asked for by the stage 1 backlog before stage 2 adds more. No behaviour changes.

**Files:**
- Create: `asspng/checks/settlement.py`, `asspng/checks/statewait.py`
- Modify: `asspng/checks/engine.py`, `asspng/checks/trust.py`
- Test: `tests/unit/checks/test_settlement.py`, `test_engine.py`, `test_trust.py`, `tests/session/test_trust_session.py` (unchanged except for imports)

**Interfaces:**
- Produces:

```python
# settlement.py
def level_of(ctx: CheckContext) -> Level                          # was engine._level
def cover(txn: TransactionInfo, check: str, points: int) -> None  # was engine._cover
def take_back(txn: TransactionInfo, level: Level) -> None         # was engine._take_back
def sum_up(txn: TransactionInfo, bonus: Callable[[], int]) -> None  # was _sum_up_trust; bonus() reads trust.bonus and is called only above level NONE
# statewait.py
STATE_WAIT_S = 1.0
async def ask_state(ctx: CheckContext, who: str, operation: Awaitable[T]) -> T | None  # was trust._ask_state; logs "s=%s <who>: the state store failed: <type>"
```

- [ ] **Step 1: Move** the four functions with their docstrings and `_ask_state`; `trust.py` calls `ask_state(ctx, "trust", …)`, so its log line stays the same.
- [ ] **Step 2: Run** `PYTHONNOUSERSITE=1 python3 -m pytest tests/unit/checks tests/session -q`. Expected: the same number of passed tests as before the move, and `engine.py` under 580 lines.
- [ ] **Commit** `refactor: move the trust settlement out of the check engine`

---

### Task 2: Message-IDs and tokens

**Files:**
- Create: `asspng/replies/__init__.py`, `asspng/replies/ids.py`, `asspng/replies/tokens.py`
- Modify: `.github/workflows/ci.yml` (`--cov=asspng.replies`)
- Test: `tests/unit/replies/test_ids.py`, `tests/unit/replies/test_tokens.py`

**Interfaces:**
- Produces:

```python
# ids.py
MAX_IDS = 10
def message_ids(value: str) -> list[str]         # the last MAX_IDS distinct ids of one field value, without <> and blanks
def own_id(header: bytes) -> str | None          # None: no Message-ID field; "": one that names no id
def references(header: bytes) -> tuple[str, ...] # In-Reply-To (last ten), then References (last ten), distinct
# tokens.py
TOKEN_FIELD = "X-ASSP-NG-Thread-Token"
VALID_DAYS = 14
GRACE_S = 14 * 86400
def day_of(now: float) -> int                    # days since 1970-01-01 UTC
@dataclass(frozen=True)
class TokenKey: id: str; created: int; secret: bytes  # secret: field(repr=False)
@dataclass(frozen=True)
class TokenKeys:
    keys: tuple[TokenKey, ...] = ()              # the newest first
    problem: str = ""                            # why there is none
    def __bool__(self) -> bool                   # whether a key is usable
    def sign(self, mailbox: str, day: int) -> str            # "" without a key; mailbox: Address.key
    def proves(self, token: str, mailbox: str, day: int) -> bool
@dataclass(frozen=True)
class Tokens:
    keys: TokenKeys = TokenKeys()
    since: float = 0.0                           # when tokens were first enabled
    def in_grace(self, now: float) -> bool       # now - since < GRACE_S
def tokens_in(text: str) -> list[str]            # the first 50 distinct look-alikes
```

- [ ] **Step 1: Failing tests**

```python
def test_ids() -> None:
    assert message_ids("<a@x>") == ["a@x"]
    assert message_ids("\r\n <a@x>\r\n\t<b@y>") == ["a@x", "b@y"]
    assert message_ids('Your message of "Mon, 1 Dec" <a@x>') == ["a@x"]
    assert message_ids("<long\r\n -id@x>") == ["long-id@x"]
    assert message_ids("a@x") == message_ids("<>") == message_ids("< >") == []
    assert message_ids("<A@X>") == ["A@X"]                       # case counts

def test_the_last_ten_references_count() -> None:
    ids = [f"{n}@x" for n in range(12)]
    header = ("References: " + " ".join(f"<{i}>" for i in ids) + "\r\n").encode()
    assert references(header) == tuple(ids[2:])

def test_in_reply_to_comes_first_and_doubles_are_dropped() -> None:
    assert references(b"References: <a@x> <b@x>\r\nIn-Reply-To: <b@x>\r\n") == ("b@x", "a@x")

def test_own_id() -> None:
    assert own_id(b"Subject: s\r\n") is None
    assert own_id(b"Message-ID:\r\n <a@x>\r\n") == "a@x"
    assert own_id(b"Message-Id : a@x\r\n") == own_id(b"Message-ID:\r\n") == ""

def test_hostile_references_are_bounded() -> None:
    # 200 KiB of "<" and of "<a@x>": under 50 ms (tests/support/timing.py), at most 20 ids

KEY = TokenKey("k1", 0, bytes(range(32)))
TOKEN = "v1.k1.20809.MZFL44RB6OIXFSPMFQUXOAMEKI"

def test_the_token_format() -> None:
    assert TokenKeys((KEY,)).sign("jano@example.sk", 20809) == TOKEN
    assert day_of(1797897600.0) == 20809          # 2026-12-22 00:00 UTC

@pytest.mark.parametrize("day, valid", [(20808, True), (20807, False), (20809, True), (20823, True), (20824, False)])
def test_validity(day: int, valid: bool) -> None:
    assert TokenKeys((KEY,)).proves(TOKEN, "jano@example.sk", day) is valid
```

  - `test_a_token_proves_one_mailbox` (`eva@example.sk` False); `test_a_changed_token_proves_nothing` (each of the four parts altered, lower-case mac, an unknown key id, `v2`, 27 letters: all False, none raises); `test_every_key_verifies_and_the_newest_signs`; `test_without_a_key` (`bool` False, `sign` `""`, `proves` False); `test_no_secret_in_repr` (`"0001" not in repr(...)`, also for `Tokens`).
  - `test_tokens_in_quoted_text`: `"> X-ASSP-NG-Thread-Token: " + TOKEN + "\r\n"` → `[TOKEN]`; `TOKEN + "A"` and `"x" + TOKEN` → `[]`; 5000 look-alikes → 50.
- [ ] **Step 2: Run.** Expected: FAIL (no module `asspng.replies`).
- [ ] **Step 3: Implement.** `<mac>` = base32 without padding of the first 16 bytes of HMAC-SHA256(secret, mailbox + "|" + day). Compare with `hmac.compare_digest`. Token pattern: `v1\.([a-z0-9]{1,16})\.([0-9]{1,6})\.([A-Z2-7]{26})`, with no letter, digit or dot before it and no letter or digit after it. `references` reads only the last 16 KiB of each field's joined values.
- [ ] **Commit** `feat: message ids and thread tokens`

---

### Task 3: The key file and its commands

**Files:**
- Create: `asspng/replies/keyfile.py`, `asspng/cli/token_cmd.py`
- Modify: `asspng/config/editor.py` (`write_secret`), `asspng/cli/config_cmd.py` (`cmd_init`, `cmd_check`, `_validated_copy`, `_finish`), `asspng/cli/main.py`, `packaging/install.sh`
- Test: `tests/unit/replies/test_keyfile.py`, `tests/unit/cli/test_token_cmd.py`, `tests/unit/cli/test_config_cmd.py`, `tests/unit/packaging/test_packaging.py`

**Interfaces:**
- Consumes: Task 2.
- Produces:

```python
# keyfile.py
KEY_FILE = "token-keys"
KEEP_S = 15 * 86400                                # 14 days of validity and one of margin
def load_token_keys(path: Path) -> TokenKeys       # never raises
def render_token_keys(keys: TokenKeys) -> str
def rotated(keys: TokenKeys, now: int) -> TokenKeys  # a new key first; without those whose successor is older than KEEP_S
# editor.py
def write_secret(path: Path, text: str) -> None    # atomic, mode 0640, group of the directory, no .bak
# config_cmd.py
def create_token_keys(etc: Path) -> Path | None    # None: it exists already
def reload_service(etc: Path, deps: Deps) -> int   # the second half of _finish
```

- File format, one key per line, `#` starts a comment line: `<id> <created> <secret>`, with `<id>` = 8 hex digits from `secrets`, `<created>` = `2026-12-22T10:00:00Z`, `<secret>` = 64 hex digits (32 random bytes). A comment at the top says what the file is, that it is secret, and that proxies that share mail need the same file.
- `problem` is one of: `missing`; `cannot be read (<exception type>)`; `line <n> is malformed`; `line <n> repeats a key id`; `it holds no key`. One bad line makes the whole file unusable: a key that signs elsewhere and is unknown here would turn real bounces into forged ones.

- [ ] **Step 1: Failing tests**
  - keyfile: round trip of `render_token_keys` and `load_token_keys`; the newest `created` comes first whatever the order of the lines; every `problem` above, and the text of a malformed line never appears in it.
  - `test_rotation_keeps_keys_while_their_tokens_live`: keys created on day 0 and day 10; rotating on day 24 keeps both and adds one; on day 26 the key of day 0 is gone (its successor is 16 days old) and the key of day 10 stays.
  - `token init` on an etc directory without the file: exit 0, one key, mode `0o640`; run again: exit 0, `… already exists`, the file is byte for byte the same.
  - `token rotate`: two keys, the new one first; prints the new id, how many keys were dropped, and `Copy <path> to every other proxy that shares this mail and reload it there.`; reloads the service through `deps.runner` as `config set` does; writes the audit action `token.rotate` with `{"added": id, "removed": [ids]}`; without the file it creates one; with a malformed file: exit 1, the problem, nothing written. No output, audit entry or `*.bak` file holds a secret.
  - `config init` creates the file and leaves an existing one alone, also when it then stops at an existing `default.toml`. `config check`: `OK   token-keys: 2 keys, the newest of 2026-12-22`; missing: `WARN token-keys: missing: run 'assp-ng token init'` and exit 0; any other problem: `FAIL token-keys: …` and exit 1. `_validated_copy` does not copy `token-keys`.
  - packaging: `install.sh` runs `"$WRAPPER" token init` after the configuration files, also on an update; `shellcheck packaging/install.sh` passes.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Both commands need root as `config set` does (`_require_root`) and hold `editor.locked(etc)`.
- [ ] **Commit** `feat: token keys and the token commands`

---

### Task 4: Tokens in the running proxy

**Files:**
- Modify: `asspng/config/model.py` (`token_keys: TokenKeys = field(default=TokenKeys(), repr=False)`), `asspng/config/loader.py`, `asspng/replies/keyfile.py`, `asspng/checks/services.py` (`tokens: Tokens = Tokens()`), `asspng/service/app_build.py`, `asspng/service/app.py`, `asspng/service/app_tasks.py` (`config_changes`)
- Test: `tests/unit/replies/test_keyfile.py`, `tests/unit/config/test_loader.py`, `tests/unit/service/test_app_helpers.py`, `tests/integration/test_replies_lifecycle.py`

**Interfaces:**
- Consumes: Tasks 2 and 3.
- Produces:

```python
# keyfile.py
def first_enabled(path: Path, keys: TokenKeys, now: float) -> float   # reads and keeps <paths.cache>/tokens.json; never raises
# app_build.py
def open_tokens(config: ConfigSnapshot, now: float) -> Tokens
def build_services(..., tokens: Tokens | None = None) -> CheckServices
```

- The record: `{"since": <unix time>, "keys": [<ids>]}`, mode 0640. It is kept when one of its ids is still in the key file (the ids are then brought up to date); otherwise, or when it is missing, unreadable or in the future, `since` is now.

- [ ] **Step 1: Failing tests**
  - `test_the_first_start_begins_the_grace_period` (returns `now`; a second call 5 days later returns the first time); `test_rotation_keeps_the_date`; `test_replaced_keys_start_a_new_grace_period`; `test_a_damaged_record_starts_a_new_grace_period` (not JSON, wrong types, a future time); `test_an_unwritable_record_is_no_error` (returns `now`, one warning with the exception type).
  - `open_tokens` without a usable key: `Tokens()`, the record is removed, one warning `no usable token keys (missing): outgoing mail gets no token and bounces are not judged`. A key file problem is never a `ConfigError`.
  - lifecycle (real `Application`): the running services have the key of the file; after `token rotate` and SIGHUP the new key signs and the old one still verifies; `config_changes` reports `token-keys changed`; after the file is deleted and SIGHUP the proxy keeps serving, with the warning and `bool(tokens.keys)` False.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** `load_config` always calls `load_token_keys(etc_dir / KEY_FILE)`. `Application` calls `open_tokens` in a thread, at start before `build_runtime` and at each reload after `load_config`.
- [ ] **Commit** `feat: token keys in the running proxy`

---

### Task 5: What was sent

**Files:**
- Create: `asspng/replies/sent.py`
- Modify: `asspng/state/base.py`, `memory_store.py`, `redis_store.py`, `controller.py`, `asspng/config/settings.py`, `docs/configuration.md` (generated)
- Test: `tests/support/store_contract.py`, `tests/unit/state/test_controller.py`, `tests/unit/replies/test_sent.py`, `tests/unit/config/test_settings_pinned.py`

**Interfaces:**
- Produces:

```python
# state/base.py
async def find_hashes(self, keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]
    """The hashes of ``keys`` ({} for a missing one), and whether a missing one is certain not to
    exist: False when only the fallback memory answered."""
# sent.py
def mark(*parts: str) -> str                       # 22 characters
async def remember(state: StateStore, message_id: str, sender: str, domains: Collection[str], days: int) -> None
@dataclass(frozen=True)
class Sent:
    found: Mapping[str, Collection[str]] = field(default_factory=dict)  # Message-ID -> its marks
    complete: bool = True
    def by(self, mailbox: str) -> bool             # this mailbox sent one of them
    def to(self, mailbox: str, domain: str) -> bool  # … to this domain, and a person wrote it
UNKNOWN = Sent(complete=False)
async def find(state: StateStore, ids: Sequence[str]) -> Sent
```

- Setting `replies.days`: int, 90, system level, 1 to 3650, "How many days sent messages are remembered, to recognise replies, bounces and automatic replies."

- [ ] **Step 1: Failing tests**

```python
def test_marks() -> None:
    assert mark("1@example.sk") == "bMUWdSezgDKRgJIq-K-rgQ"
    assert mark("1@example.sk", "jano@example.sk") == "EOQbnO-G0Tob66MqwrNtPA"
    assert mark("1@example.sk", "jano@example.sk", "firma.sk") == "eWUtyDBK23GjVng_9y3wNg"

async def test_senders_and_recipients_add_up() -> None:
    await remember(state, "1@x", "jano@example.sk", ["firma.sk"], 90)
    await remember(state, "1@x", "jano@example.sk", ["other.sk"], 90)
    await remember(state, "1@x", "eva@example.sk", [], 90)
    sent = await find(state, ["0@x", "1@x"])
    assert sent.by("jano@example.sk") and sent.by("eva@example.sk") and not sent.by("x@example.sk")
    assert sent.to("jano@example.sk", "firma.sk") and sent.to("jano@example.sk", "other.sk")
    assert not sent.to("eva@example.sk", "firma.sk") and not sent.to("jano@example.sk", "third.sk")
```

  - the TTL is `days * 86400` and is renewed by each `remember`; no key, field or value in the store contains `jano`, `example`, `firma` or `1@x`; an id with bytes that are not UTF-8 (surrogates) works; `find(state, [])` asks nothing and is complete.
  - contract, for all stores: `find_hashes(["a", "missing", "b"])` → `([{…}, {}, {…}], True)`; `[]` → `([], True)`; a counter among the keys → `StateTypeError`.
  - controller: NORMAL → `True`; a failing primary → the fallback's hashes and `False`; DEGRADED → `False`, and a hash written while degraded is found; TEMPFAIL → `StateError`; after the recovery → `True`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** `mark` is base64url without padding of the first 16 bytes of SHA-256 over the parts, joined by `"\0"` and encoded with `surrogateescape`. `RedisStore.find_hashes` sends all `HGETALL` in one pipeline without a transaction. `remember` uses `update_hash` with `add={}`, as `SameSubjectCheck` does; correct the sentence "`add` must not be empty" in `state/base.py`.
- [ ] **Commit** `feat: remember sent messages as hashes`

---

### Task 6: Outbound messages

**Files:**
- Create: `asspng/checks/outgoing.py`
- Modify: `asspng/checks/feed.py` (returns the addresses), `asspng/smtp/headers.py` (`strip_fields`), `asspng/proxy/session_data.py`
- Test: `tests/unit/checks/test_outgoing.py`, `tests/unit/checks/test_feed.py`, `tests/unit/smtp/test_headers.py`, `tests/session/test_outgoing_session.py`; `tests/session/*` where an exact delivered message now has a `Message-ID:`

**Interfaces:**
- Consumes: Tasks 1, 2, 4, 5.
- Produces:

```python
# feed.py
def feed_whitelist(ctx: CheckContext, policies: PolicyResolver) -> tuple[str, ...]   # the addresses handed on
# headers.py
def strip_fields(header: bytes, prefix: str, keep: str = "") -> bytes                # except the field called keep
# outgoing.py
@dataclass(frozen=True)
class Outgoing:
    sender: str        # Address.key of the envelope sender
    message_id: str    # what is remembered; "" when the message's own names no id
    added: bool        # the message had no Message-ID field: add message_id
    token: str         # "" without a key
def outgoing(ctx: CheckContext, header: bytes) -> Outgoing | None    # None: not outbound; never raises
async def remember_sent(ctx: CheckContext, out: Outgoing, addresses: Sequence[str]) -> None  # never raises
```

- **Outbound:** the session is authenticated or trusted, the envelope sender is a mailbox in a domain (not `<>`), and at least one recipient is not in a local domain. While the local domains are unknown every recipient counts as external.

- [ ] **Step 1: Failing tests**
  - session: `test_an_outbound_message_gets_a_token` (exactly one field, right after `X-ASSP-NG-ID`; `keys.proves(value, USER, day)`); `test_no_token` parametrised: only local recipients, null sender, an unauthenticated client, no key.
  - `test_a_missing_message_id_is_added` (matches `^<[0-9a-f]{32}@proxy\.test>$`, the harness's `HOSTNAME`, also without a key; the stored id is that one); `test_a_message_id_is_never_changed` (folded; without brackets; blank: the header arrives byte for byte, one `Message-ID` field); inbound and purely local mail gets none.
  - `test_a_client_cannot_supply_a_token` (a login sends a token field and `X-ASSP-NG-Score`: both replaced or removed); `test_a_foreign_token_stays` (an unauthenticated client sends both: the token arrives unchanged, the score does not).
  - `test_an_accepted_message_is_remembered`: after `250`, `find` gives `by(USER)` and `to(USER, "good.example")`; after `450`, `550` or a lost backend nothing is stored; without a token key it is remembered all the same; from a trusted network without login `by` True, `to` False (a web form); with `Auto-Submitted: auto-replied`, with `whitelist.auto = false` or with a redlisted recipient the same.
  - `test_a_hanging_store_does_not_hold_the_mail`: `update_hash` never returns → the client has its `250` within 1.5 s, `health` counted `sent_state`; a store that raises: the same at once.
  - no log line, tap line of the store or maillog record holds the `Message-ID` or an address beyond today's fields.
  - feed: the existing tests compare with the returned addresses instead of their count.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** `_process` computes `outgoing(ctx, header)` once and hands it to `_outgoing_head` and `_deliver`. `_deliver` awaits `remember_sent(ctx, out, addresses)` after `feed_whitelist` and before the reply, through `ask_state`. The domains are those of the returned addresses. The added id is `secrets.token_hex(16) + "@" + hostname`; its field stands directly before the client's header. The token stays in the header unless the session is authenticated or trusted.
- [ ] **Commit** `feat: tokens and memory for outbound mail`

---

### Task 7: Trust in replies

**Files:**
- Modify: `asspng/checks/trust.py`, `asspng/checks/base.py` (`TrustGate.candidate` is async; `trust_waits: tuple[Identities, float | None, Sent] | None`), `asspng/checks/engine.py` (`_gate` is async)
- Test: `tests/unit/checks/test_trust.py`, `tests/session/test_trust_session.py`

**Interfaces:**
- Consumes: `references`, `find`, `Sent`, `UNKNOWN`, `ask_state`.
- Produces: `grade(index, ids, ip, mailboxes, evidence, now, sent: Sent = Sent())` and `outlook(…, now, sent: Sent = Sent())`; `async def Trust.candidate(ctx) -> bool`.

- **The rule** (§4.3, §8.2), inside `_for_mailbox`: for the envelope and for the author, when `sent.to(mailbox, <domain of the address>)`, there is a match `reply`: level WHITELIST when that identity has status PASS and DMARC did not fail, otherwise NONE. It stands last in the order of the label, has no list entry (no hit is counted) and is never `tied`, so it protects nothing. Labels: `whitelist(reply,user)`, `none(reply:fail)`. A blacklist entry wins as before.

- [ ] **Step 1: Failing tests**
  - `grade`: `test_a_colleague_may_answer` (jano wrote to `firma.sk`; author `jan.novak@firma.sk` proved → WHITELIST, `whitelist(reply,user)`, no entries, `protects` False); the same through a proved envelope; status NONE and FAIL → `none(reply:fail)`; DMARC failed → `none(reply:fail)`; `sub.firma.sk` and `firma.com` → `none`; a reply to jano and eva when only jano wrote → `none(recipients)`; a blacklist entry → `none(blacklist)`; a whitelist entry for the author as well → `whitelist(author,…)` and its hit counts; a `noprocessing` entry → that level.
  - gate: `test_a_reply_is_a_candidate_with_empty_lists`; `test_without_entries_and_references_nothing_is_read` (no author read, no clock, no state call, no DNS); `test_references_without_a_memory_cost_one_question` (one `find_hashes`, no DNS query, not a candidate); a store that raises or hangs → not a candidate after at most 1 s, and with a list entry still a candidate; `trust.enabled = false`, a login or a trusted client → the store is not asked.
  - session, with `FakeDns` and signed mail: a reply that DNSBL and a `black.txt` rule would refuse is delivered with `trust=whitelist(reply,user)`; **attacks** refused as without the memory: the right `Message-ID` from another domain; the right domain without SPF or DKIM; the reply sent to eva; the confirmation of a web form (trusted network, no login) used as the reply key; a genuine reply sent through an SRS forwarder with a forged author.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** `candidate` first returns False when there are neither list entries nor references. The DMARC deadline is counted from the moment `candidate` is called, not from the store's answer. `settle` uses the `Sent` kept in `trust_waits`.
- [ ] **Commit** `feat: trust replies to mail that a user sent`

---

### Task 8: What a bounce brings back

**Files:**
- Create: `asspng/checks/automatic.py`
- Modify: `asspng/checks/message.py`, `asspng/checks/feed.py` (its header section moves to `automatic.py`)
- Test: `tests/unit/checks/test_message.py`, `tests/unit/checks/test_automatic.py`, `tests/unit/checks/test_feed.py` (unchanged)

**Interfaces:**
- Produces:

```python
# message.py, two new fields of ParsedMessage at its end, both with the default ()
returned: tuple[str, ...]      # the header blocks of returned messages: at most 5, each at most 64 KiB, unfolded "name: value" lines
original_ids: tuple[str, ...]  # Original-Message-ID of disposition notifications: at most 5 values
# automatic.py
def is_automatic(header: bytes) -> bool    # moved from feed.py, unchanged
def is_auto_reply(header: bytes) -> bool   # §8.3
```

- Returned headers are the parts `message/rfc822`, `message/global`, `text/rfc822-headers`, `message/rfc822-headers` and `message/global-headers` that hold at least one field. (RFC 6522 registers `text/rfc822-headers`; the name in the spec occurs, too.) Python parses the `message/*` ones into a message object and gives `text/rfc822-headers` as text.
- `is_auto_reply`: `Auto-Submitted:` whose bare value is `auto-replied`; `X-Autoreply:` or `X-Autorespond:` with any value but `no`; `Precedence:` with `auto_reply`, `auto-reply` or `autoreply`.

- [ ] **Step 1: Failing tests**
  - `test_returned_headers`: a `multipart/report` with each of the five types gives one block that contains `X-ASSP-NG-Thread-Token: <TOKEN>` (folded in the source) and `Message-ID: <1@x>`; an empty part gives none; a base64 `text/rfc822-headers` is decoded; plain mail gives `()` and `()`.
  - `test_a_read_receipt_names_the_original` (`message/disposition-notification` with `Original-Message-ID: <o@x>` → `("<o@x>",)`).
  - `test_nested_messages_are_bounded`: 500 nested `message/rfc822` → at most 5 blocks, the parse returns; 300 KiB of returned header → 64 KiB.
  - `is_auto_reply` true: `Auto-Submitted: auto-replied (vacation)`, `AUTO-REPLIED; owner-email="x"`, `X-Autoreply: yes`, `X-Autorespond: Re: s`, `Precedence: auto_reply`; false: `auto-generated`, `no`, `X-Autoreply: no`, `Precedence: bulk`, `list`, no field.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** in `_walk`, in the pool thread as today.
- [ ] **Commit** `feat: read the returned headers of bounces`

---

### Task 9: The check `backscatter`

**Files:**
- Create: `asspng/checks/backscatter.py`
- Modify: `asspng/checks/registry.py` (last), `asspng/checks/coverage.py` (`Row.PROTECTED`), `asspng/config/settings.py`, `asspng/log/maillog.py` (`_EXTRA_KEYS`: `backscatter` after `dnsbl`), `asspng/checks/engine.py` (mode `test`), `docs/configuration.md` (generated)
- Test: `tests/unit/checks/test_backscatter.py`, `test_engine.py`, `test_settlement.py`, `test_coverage.py`, `tests/unit/config/test_settings_pinned.py`, `tests/session/test_backscatter_session.py`

**Interfaces:**
- Consumes: Tasks 2, 4, 5, 8 and `is_forwarded` from `identity.py`.
- Produces: `class BackscatterCheck` — name `backscatter`, phase BODY, exempt `trusted` and `authenticated`, `maillog_field = "backscatter"`; reply `550 5.7.1 This answers a message that was not sent from here`.
- Settings: `_check("backscatter", 0, "backscatter (bounce or automatic reply to mail that was never sent)", R, mode="score", msg_score=20)` and `checks.backscatter.score_unknown` (int, 10, recipient level, minimum 0, "Score added to a bounce or automatic reply that gives nothing to judge it by; 0 adds nothing.").

- **When:** the sender is null, or `is_auto_reply(header)`. Otherwise neutral, without a parse and without a maillog field. Then, in this order:

| Case | Result | maillog |
|---|---|---|
| no usable key, or every recipient is an SRS address | neutral | `neutral` |
| every other recipient has a proof | neutral | `valid` |
| returned headers | hit: the mode applies, with mark | `missing` |
| at least one reference, the store's answer is complete | hit with mark, `score_only` | `missing` |
| at least one reference, not complete | neutral | `neutral` |
| else | hit without mark, `score_only`, `score_unknown` points | `unknown` |
| in the grace period, instead of either `missing` hit | hit without mark, `score_only`, `score_unknown` points | `missing` |

- **A proof for a mailbox:** one of `tokens_in` of the returned blocks and of the first 65536 characters of `body_text` proves it; or `sent.by(mailbox)`, with the ids of `references(header)`, the header's own `Original-Message-ID:`, `original_ids` and the `Message-ID` of the returned blocks.
- **Mark:** `backscatter: it answers a message that was not sent from here`. Reasons: `returned headers without a proof`, `references without a proof`, `nothing to judge`, with ` (grace period)` added where it applies.
- `score_unknown = 0` gives neutral, not a hit: the engine reads a score of 0 as "use the setting".

- [ ] **Step 1: Failing tests**
  - unit, one test per row of the table, each in modes `score` and `block`: `block` rejects only for returned headers after the grace period. Also: a token for eva with recipient jano → `missing`; an expired token → `missing`; jano and eva with a proof for jano only → `missing`; a token quoted in plain text → `valid`; a vacation reply with a remembered `In-Reply-To` → `valid`; a read receipt with a remembered `Original-Message-ID` → `valid`; returned headers without a token but with a remembered `Message-ID` → `valid`; returned headers without a proof while Redis is down → the mode applies.
  - `test_a_bounce_to_an_srs_address_is_not_judged` (`SRS0=abcd=XY=partner.example=eva@example.org`: neutral, `neutral`; together with jano the proof for jano decides).
  - `test_normal_mail_is_not_even_parsed`; `score_unknown = 0` → no hit; a parse that is not evaluated → `Unevaluated` as for the other content checks; no reason or log line holds an address or an id.
  - engine: `test_a_score_only_hit_in_test_mode_is_no_rejection` (nothing in `would_reject`, no points; the log line says `would score`, the tap outcome is `would-score`); the model in `test_settlement.py` follows.
  - session: default settings → a forged bounce is delivered with `X-ASSP-NG-Warning`, score 20 and `backscatter=missing`; mode `block` → `550 5.7.1` after DATA; the answer of the real `FakeBackend` round trip: a login sends, the delivered header comes back in a `multipart/report` with a null sender → delivered, `backscatter=valid`, no warning; two recipients whose modes differ are split by `452 4.5.3`; a whitelisted sender's forged bounce still counts (`covered` does not name it).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The store is asked once per message through `ask_state(ctx, "backscatter", find(…))`; None is `UNKNOWN`. It is not asked when the tokens already prove every recipient.
- [ ] **Commit** `feat: mark bounces of mail that was never sent`

---

### Task 10: The whole picture and the documentation

**Files:**
- Modify: `docs/installation.md` (section 8), `docs/acceptance-checklist.md`, `docs/performance.md`, `README.md` if it lists features, the spec (§4.3, §5.5, §8.1 to §8.3, §12), `tests/session/test_lists_e2e.py`
- Create: `tests/session/test_replies_e2e.py`
- Test: these, `tests/integration/test_replies_lifecycle.py`, `tests/unit/checks/test_trust.py` (properties)

- [ ] **Step 1: Tests**
  - properties of §11: generated messages now also carry `In-Reply-To:`, `References:`, returned headers and tokens that nobody here made. Invariant 1 holds outside `backscatter`; invariant 4: no such header reaches *whitelist*.
  - end to end with a real Redis, SQLite and the real application: jano writes to `info@firma.example`, `jan.novak@firma.example` answers and is trusted although he is on no list; the same answer to eva is not; the lists stay unchanged.
  - outage with a real Redis: stop it → outbound mail still gets `250`, a bounce with a token is `valid`, one with references only is `neutral`, a reply gets no trust; start it → a message sent before the outage proves its reply again.
  - size: 10 000 remembered messages with one recipient each on a real Redis; write the bytes per message (`INFO memory` before and after) into `docs/performance.md`, with the formula for `replies.days`.
- [ ] **Step 2: Documentation.** `docs/installation.md`, section 8, new parts "Replies" (who is trusted and why a colleague is; the limit at public mail providers; aliases; `whitelist.auto = false` ends it) and "Bounces and automatic replies": what the mark means and how a mailbox filter uses it; that web sites which send past the proxy get marked bounces, and why `block` is only for domains whose mail all goes through ASSP-NG; the 14 days of grace; `assp-ng token rotate`, several proxies need the same key file before the reload; what Redis holds about people and for how long; `assp-ng token init` after an update. The acceptance checklist gets five items: the token in a delivered message, a real bounce `valid`, a forged one marked, a vacation reply `valid`, a colleague's reply trusted. The spec takes over "Plan decisions", each change with the date.
- [ ] **Step 3: Full gate** as after the last task.
- [ ] **Commit** `docs: replies and bounces` (tests: `test: replies and bounces end to end`)

---

## After the last task

1. The whole suite with the coverage gate of CI, mypy, flake8 and `shellcheck tests/load/run_load.sh packaging/install.sh`.
2. A review of the whole branch and a security review (§11): forged proofs, the content of Redis and of the logs, the key file, work on the event loop.
3. The user decides about merge and push.
