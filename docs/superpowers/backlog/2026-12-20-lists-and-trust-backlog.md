# Subproject 2b, stage 1 (lists and trust) — deferred findings

| | |
|---|---|
| Source | Task reviews and their re-reviews, and the end-to-end tests of Task 14 |
| Date | 2026-12-20 |
| Related | [Spec](../specs/2026-12-12-lists-and-trust-design.md) |
| | [Plan](../plans/2026-12-12-lists-and-trust-stage1.md) |
| | [Subproject 2a backlog](2026-12-06-v1-checks-backlog.md) |

The reviewers found these small issues, hardening ideas and test gaps and deliberately left them
for later. "(T5)" names the plan task whose review found the item. Items marked ⚠ touch security or
privacy. The known limits that the spec names (4.1, 5.5) are not repeated here. Items were not all
checked again against the code after their review, so look at the code before working on one.

---

## 1. Found by the end-to-end tests (T14)

- **A refusal at `RCPT TO` is invisible in `maillog.log`.** When the only recipient is refused by
`blacklist` or `blacklistip` (also by `spamtrap`, so this is older than the lists), the log has
just the session line: `from=- rcpt=- result=quit`. An admin who is asked why a message did not
arrive finds only the `HITS` of the entry, and the next attempts in `debug.log`. Wanted: a record
with the sender, the recipient and the check, or at least an INFO line with the session id and the
reason (`sender on the blacklist (user)` holds no address).
- ⚠ **An address learned in the last seconds survives a deletion.** Automatic entries are written
to the database every 5 s, and `del` and `del --all` work on the database. An entry that still
waits is not found there (`del` answers `not on whitelist`) and is stored afterwards. During a
database outage this does not arise, because the commands fail too. The guide tells the admin to
repeat `del --all` after ten seconds. Better: the command asks the running proxies to write first.
- `test_an_older_schema_leaves_domains_and_lists_on_their_snapshots`
(`tests/integration/test_lists_lifecycle.py`) leaves a database connection open: `with
sqlite3.connect(…)` ends the transaction and does not close. With `-W error` the test after it
fails.

## 2. Lists: storage, index and commands

- Changes read from the database are applied on the event loop, whatever their number: 200 000
networks at once take 1.1 s. Without a bulk import this does not happen; the import of a later
subproject needs batches (T5).
- A lasting write failure shows one WARNING per outage, and `lists_write_failed` grows in health.
The number of unwritten changes would be a good health field, too (T5).
- `write_snapshot` is shared by domains and lists but lives in `asspng/domains/index.py` (T5).
- A refresh that returned early, because another one was waiting, is served only by the next event
or the 60 s refresh when the waiting call is cancelled. This can happen only during shutdown (T5).
- ⚠ `"partner"@firma.sk` and `partner@firma.sk` are different keys, because `Address.key` keeps the
quotes. A sender who writes a listed address with quotes passes an address entry of the blacklist
or redlist (T12).
- `address_patterns("@example.sk")` returns its first pattern twice. `ListName.is_ip` goes by the
end of the name. `_parse_address_pattern` has an unused `domain` in the branch for full addresses
(T2).
- C1 control characters in a note pass `sanitized_text`. A note of blanks only gives an empty
`NOTE` column (T6).
- The order of the imports in `asspng/cli/config_cmd.py` and `asspng/cli/lists_cmd.py` (T6).
- The `trust.*` and `whitelist.*` settings stand between `spamtrap` and `regex.*` in
`asspng/config/settings.py`. Move them behind `regex.*` and write `docs/configuration.md` again
(T1).

## 3. Trust and the check engine

- `asspng/checks/engine.py` has 620 lines. `_take_back`, `_cover` and `_sum_up_trust` could move to
a module of their own (T7).
- `_take_back` also subtracts points that were added after the peak that set the warning. Only a
future check that gives a bonus before HEADER could reach this; one sentence in the docstring is
enough (T7).
- A warning that stays can read `score 30 above warning level 35` (`asspng/proxy/session_data.py`);
this happens without trust, too (T7).
- `outlook()` can wait for evidence that only changes the label, for an SRS message that
`whitelistip` decides already or with `trust.protect_days = 0`. The wait ends with the DMARC budget
(T9).
- When the author is in another domain than the envelope and a network entry gives the same level,
the hit is counted for the network entry (T9).
- A single unsigned `Sender:` or `Cc:` that somebody adds to a genuine signed message leaves the
author proved. Spec 4.1 demands only that a signature covers `Subject:` and `Reply-To:` (T8).
- ⚠ `read_author_domains` does not see `ceo@ bank.sk` (a blank after the `@`) in a malformed
`From:`, so DMARC and `local_spoof` do not know that author. Older than this branch (T8).
- After a Redis failure between the two deletions of `pb remove`, the repeated command does not say
that the protection ended already (T11).

## 4. Automatic whitelist

- `_SIGNED_RECEIPT` does not skip comments (RFC 822) between the parameters of `Content-Type:`, so
such an S/MIME receipt counts as normal mail (T12).

## 5. Postfix assistant

- `detect()` reports postgrey as "can disable" for a text that only contains the digits 10023
elsewhere, such as `timeout=10023s`. The plan removes nothing there (T13).
- A value with a `{` that is never closed stays as it is, without a note (T13).
- When the configuration of rspamd is not on the host, `postfix check` still says `DKIM signing is
done by rspamd`, although nobody can know that (T13).

## 6. Tests

- `test_automatic_entries_are_dated_after_a_wait_for_another_writer` checks the times only when the
server really waited (T3).
- The helper `lookups()` in `tests/unit/lists/test_index.py` should assert that it counted
something (T4).
- `test_put_and_drop_equal_a_rebuild` (`tests/unit/lists/test_index.py`) compares the index with a
rebuilt one only after the last step, not after each (T9).
- `test_list_shows_one_scope_sorted_without_expired` sleeps for 1.2 s, and the assertion of
`test_every_list_has_its_commands` is weak (T6).
- One `ResourceWarning` was seen once under `-X dev` in Task 8 and not traced. The open connection
in section 1 may be its cause (T8).
