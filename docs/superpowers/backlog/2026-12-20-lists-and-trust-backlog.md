# Subproject 2b (lists and trust) — deferred findings

| | |
|---|---|
| Source | Task reviews and their re-reviews, and the end-to-end tests of Task 14; for stage 2 the final reviews |
| Date | 2026-12-20; stage 2 (section 8) 2026-12-23 |
| Related | [Spec](../specs/2026-12-12-lists-and-trust-design.md) |
| | [Plan of stage 1](../plans/2026-12-12-lists-and-trust-stage1.md) |
| | [Plan of stage 2](../plans/2026-12-22-replies-and-bounces-stage2.md) and its [rulings](../rulings/2026-12-23-replies-and-bounces-rulings.md) |
| | [Subproject 2a backlog](2026-12-06-v1-checks-backlog.md) |

The reviewers found these small issues, hardening ideas and test gaps and deliberately left them
for later. "(T5)" names the plan task whose review found the item. Items marked ⚠ touch security or
privacy. The known limits that the spec names (4.1, 5.5) are not repeated here. Items were not all
checked again against the code after their review, so look at the code before working on one.

---

## 1. Found by the end-to-end tests (T14)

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
- `address_patterns("@example.sk")` returns its first pattern twice. `ListName.is_ip` goes by the
end of the name. `_parse_address_pattern` has an unused `domain` in the branch for full addresses
(T2).
- C1 control characters in a note pass `sanitized_text`. A note of blanks only gives an empty
`NOTE` column (T6).
- `asspng/cli/lists_cmd.py` imports eight private helpers of `asspng/cli/ops_cmd.py` (`_actor`,
`_config`, `_db_call` and others). They belong in a module that both use (final review).
- The order of the imports in `asspng/cli/config_cmd.py` and `asspng/cli/lists_cmd.py` (T6).
- The `trust.*` and `whitelist.*` settings stand between `spamtrap` and `regex.*` in
`asspng/config/settings.py`. Move them behind `regex.*` and write `docs/configuration.md` again
(T1).

## 3. Trust and the check engine

- `asspng/checks/engine.py` has over 630 lines. Split it before stage 2 adds more: `_take_back`,
`_cover` and `_sum_up_trust` could move to a module of their own (T7, final review).
- The BATV pattern exists twice, with different rules: `_BATV` in `asspng/checks/greylist.py`
accepts an empty tag and works on a lower-case address, the one in `asspng/checks/identity.py`
needs a tag and a local part (final review).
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

## 7. Found by the last re-review

- ⚠ When the `From:` values together exceed 4096 characters, `_CANDIDATE` in
  `asspng/checks/message.py` reads a quoted local part as empty, so a long display name followed by
  `<"spam"@x.example>` passes an author entry for `spam@x.example`. Entries for the domain work.
- An author domain padded to more than 506 characters no longer matches an author entry on the
  blacklist. DMARC treats it as a malformed author, which only scores by default.
- In `write_one` (`asspng/db/lists.py`) one savepoint covers the renewal and the hits of a key, so
  hits that the table cannot take also lose the renewal.
- `debug on` for a sender or recipient compares the address as written: `"jano"@x` is missed.
- `a..b@x` and `"a..b"@x` are two keys, because only plain dot-atoms lose their quotes.
- A recipient refused by the score limit at `RCPT TO` gets no `refused=` in the maillog.
- Two lines `Task was destroyed but it is pending` (`asspng/checks/lookups.py`) were seen in one run
  of `tests/unit/checks` and not traced.

## 8. Stage 2 (replies and bounces)

- `asspng/checks/message.py` has over 770 lines. The part that reads returned messages (`_Returns`,
  `_returns`, `_message_of` and their helpers) deserves a module of its own. `_refers_to` in
  `asspng/checks/backscatter.py` encodes the text of the returned headers only to parse it again: the
  new module could hand over their `Message-ID` as well (final review).
- `find` in `asspng/replies/sent.py` loads whole hashes, up to 1000 marks for each of the ids. The
  callers know which mailboxes and domains they will ask for, so an `HMGET` of these marks would do
  (final review).
- Done on 2026-12-24 (final review, ruling F24; core design 4.11): a message of a logged-in user or a
  trusted network is no longer split (`452 4.5.3`) when its recipients differ only in settings that
  do not apply to it, such as `checks.backscatter.mode`. It is still split for `testmode`,
  `scoring.*` and `checks.mail_loop.*`, and a mail program shows that as an error. The `scoring.*`
  settings matter only when the message has points (or a limit is 0), which is rare for such a client,
  so they could be left out as well when it cannot get any. The guide names the settings that remain.
- No test measures the whole delay of a reply or a bounce while every operation of the state store
  hangs, with `same_subject` on. It should be about two seconds (final review, ruling F25).
