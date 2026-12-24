# Subproject 2a (v1 checks) — deferred findings

| | |
|---|---|
| Source | Task reviews, the final whole-branch review and the re-reviews of rounds R31 to R38f |
| Date | 2026-12-06 |
| Related | [Spec](../specs/2026-11-18-v1-checks-design.md) |
| | [Plan](../plans/2026-11-18-v1-checks.md) |
| | [Rulings](../rulings/2026-12-06-v1-checks-rulings.md) |
| | [Subproject 1 backlog](2026-11-16-core-proxy-backlog.md) |

The reviewers found these small issues, hardening ideas and test gaps and deliberately left them for
later. None of them blocked the merge. "(T18)" names the plan task whose review found the item;
"(R36 review)" names the re-review of a fix round; "(final review)" is the whole-branch review.
Items in section 1 were asked for by a review and no round did them.

Open items were **not re-checked against the code** after the last review, except where a note says
so. On 2026-12-06 these were looked at in the merged code and are still open: the missing `relay`
exemption of the TLS bonus, the `v=DMARC1` reading, the unused `log` in `lookup.py`, the `nan`
weight in regex files, the missing `try/finally` around `txn.policy` in the RCPT handler, the
raw-string strict alignment in DMARC, the hand-built `CheckServices` in the session harness, the
missing worker "ready" handshake and `Finalize` in the DKIM pool, the missing `KillMode=` in the
unit, and the missing `smtpd_timeout` in the Postfix assistant. A later change may already have
fixed any other item, so look at the code before working on it. Items marked ⚠ touch security or
privacy.

---

## 1. Asked for by a review, done by no round

- DKIM canonicalisation fast paths (R33 review M2; deferred out of R34). Relaxed canonicalisation
can be made about 2.3 times faster with equivalent C-level code: `compress_whitespace` as one
`re.sub` that turns every run of two or more blanks into one blank after tabs are translated to
blanks, and skip `strip_trailing_whitespace` when neither `b" \r\n"` nor `b"\t\r\n"` occurs.
Measured on 50 MiB, one variant, identical digests: `" x"` lines 2.22 s to 0.26 s, empty lines
2.23 s to 0.96 s, tabs 2.16 s to 0.26 s, base64 0.59 s to 0.13 s. It widens the margin of the DKIM
budget (spec 10, "replayed genuine signatures").
- DKIM early submit (R33 review M2; deferred out of R34). The worker job waits for every chosen
key lookup, also rank-2 keys in the sender's own DNS, which can make neither DMARC nor `local_spoof`
fail open but hold the job for the full wait. Submit once the rank-0/1 keys are in and read late
rank-2 keys as `temperror`. (The first point of M2, starting the lookups beside the parse, was done
by R34.)
- Postfix assistant: `smtpd_timeout` and process limit (R33 review M6, R31 review out-of-scope 4;
deferred out of R34). The proxy holds one idle backend connection through the upload and all checks,
now up to about 15 s of DKIM plus 3 s of DMARC. From about 100 concurrent sessions Postfix's default
process limit puts the internal `smtpd` service into stress mode, where `smtpd_timeout` is 10 s, and
a transaction idle that long ends in a 421 at delivery (fails closed, the sender retries). Have
`asspng/postfix/plan.py` set `-o smtpd_timeout=` to at least `timeouts.data_total` (600 s) and a
process limit of at least `limits.instance.concurrent` on the internal services, or document both.
Checked 2026-12-06: not in the plan code.
- ⚠ CommuniGate against a Postfix field with the reverse name `helo` or `EHLO` (R38e/f review M1).
CommuniGate's layout `from [A] (HELO|EHLO [B]) by` is textually the same as a Postfix or Sendmail
field whose client HELO is `[A]` and whose reverse name is exactly `helo` or `EHLO` (`from [1.2.3.4]
(helo [8.8.4.4]) by ... (Postfix)`), so a client HELO literal can still choose the origin there. It
needs a forward-confirmed single-label PTR named `helo` or `EHLO`, so it is rare (about 80 hits in
700 000 fuzzed fields, all this shape). Optional hardening: require `(CommuniGate Pro` after the
`by` host in the CommuniGate layout.
- ⚠ The first recipient's policy chooses the "off" exit (R37 review N4, spec 10 (d)). A
transaction's check modes are the first accepted recipient's. If any recipient has SPF or DKIM off
and DMARC on, a sender that lists that recipient first gets DMARC neutral and `local_spoof` "ok" for
every recipient. Take the modes from the strictest recipient, or evaluate per recipient. Documented,
not fixed.
- `parse_record` is stricter than RFC 7489's ABNF (R37 review N5, spec 10 (e)): `v = DMARC1`
(blanks around `=`) and `V=DMARC1` (tag name in another case) are read as no record, and DMARCbis
`np=` is ignored. Only the domain owner can publish such a record, so the effect is `none`. Checked
2026-12-06: `dmarc.py` still tests `tags[0] != "v=DMARC1"`.
- The TLS bonus applies to relayed mail (final review M7). `TlsBonusCheck.exempt` lacks `relay`,
so every relayed message gets the TLS bonus of the relay's connection, not the origin's. A one-word
change in `asspng/checks/connection.py`; spec 5.4 is silent. Checked 2026-12-06: still open.
- The session test harness builds `CheckServices` by hand instead of through `build_services`
(final review M9, `tests/session/conftest.py`). Drift in the production wiring would not show in the
session tests; the application-level end-to-end tests cover start-up only. Checked 2026-12-06: still
open.
- The installation guide does not list "a reverse name that is `HELO` or `EHLO` gives no origin"
among the no-origin forms (R38e/f review M2). R38f made a Postfix-shape comment that starts with
HELO or EHLO, and Sendmail's `(helo [address])`, give no origin; the docs list the other forms but
not this one. Checked 2026-12-06: still missing from `docs/installation.md`.
- Later DKIM and SPF hardening that the reviewers named (R34 review, concerns 2 and 4; R35 review,
concern 2):
  - a short-lived crash fingerprint (size plus signatures) that turns the retry's DKIM into
    `temperror`, so that a message that kills a worker is not tempfailed on every retry (spec 10
    names the limit);
  - a done callback through `call_soon_threadsafe` instead of the 10 ms polling for the session's
    previous SPF job;
  - SPF coalescing per hanging zone, which would remove most of the SPF-lane cost in spec 10 (a);
  - hierarchical fairness (the /48 for queue order, /64 sub-shares) or letting a network exceed
    its share on a free slot when no other network waits (R35 review N4).
- A linear RFC 2047 scanner (R35 review N6; since 2026-12-24 there is one,
  `asspng/checks/words.py`, not used for this yet) would remove the 4 KiB bound: an encoded word that
hides the `@` in a `From:` longer than 4 KiB is still "no author" (spec 10 (c)).
- Verify the relay-layout documentation against real MTAs (fix wave concern 6). The notes on qmail,
CommuniGate and the Postfix, Exim and Sendmail settings come from the reviews, not from running
those MTAs. The same holds for the unbound resolver sizing figures in spec 10 (b) and the
installation guide.

## 2. Open minor findings by area

### DKIM and the worker pools

Since R39 the DKIM pool and the regex pool share their slots, driver threads and worker lifecycle
(`asspng/checks/workers.py`), so the first three items below hold for both pools.

- ⚠ A worker that dies at start fails silently (R31 review M2, `asspng/auth/dkim_pool.py`).
`start()` returns once the processes are forked; workers that die at once make every job return "not
evaluated" (since R34 a 451 for DMARC-protected mail, no longer a bypass), each job spawns two
processes and logs one warning, and nothing is counted in health or alerted. Have the worker send a
ready message that `start()` waits for, and count `dkim_worker_failed` in health.
- The interpreter hangs at exit when a worker is alive and the pool was not closed (R31 review
M1). The workers are daemons that ignore SIGTERM and still hold the pipe, so multiprocessing's exit
handler waits forever. Production always closes the pool, so the hang is latent; register a
`multiprocessing.util.Finalize` in `WorkerPool.__init__`.
- `DkimPool.close()` stops the workers one after another (R31 review M4): up to 8 s with four busy
workers, on the loop, after the 30 s drain and against `TimeoutStopSec=45`; the regex pool's close
adds up to 2 s per busy regex worker (R39). Send `stop` to all, then join against one shared
deadline and kill the rest together.
- The unit has no `KillMode=mixed` (R31 review out-of-scope 5, agreed by the implementer). Without
it systemd would kill the fork server during the drain.
- Test hygiene in `tests/conftest.py` (R31 review M5): the session fixture silently kills workers a
test left running, which masks a leaking test, and it calls private multiprocessing API
(`forkserver._forkserver._stop`, `resource_tracker._resource_tracker._stop`) that a future Python
could break. Warn on live children and guard the private calls with `getattr`.
- `verify_dkim_pooled` has no test for the `BaseException` close path (T18).

### DMARC and the author reader

- Strict alignment compares raw strings (T20, `_aligned` in `asspng/auth/dmarc.py`): no A-label
normalisation, so only mixed U-label and A-label forms err, toward "not aligned". Checked
2026-12-06: still raw.
- A broad `except Exception` in `DmarcCheck.run` hides bugs in `evaluate_dmarc` (T20); route it to
`on_error`.
- No DMARC-specific monitor-mode test, and in test mode a quarantine mark is logged as "would
reject ... action mark" (T20, engine wording).
- No test for a failing `parsed()` or for domain de-duplication in `local_spoof` (T19).
- Heartbeat granularity: a stall is recorded from the previous beat now (R37), but stalls under
100 ms are never LATE (R36 concerns); a timer race needs slow DNS anyway.
- The PTR resolver's `wait_for` is not lateness-aware (R36 review N1, concern C-2). It feeds only
`ptr` and the HELO scores, so the worst case is a missing score for a sender during a stall;
document it.

### SPF and sender domain

- `auth/spf.py` imports `checks.pool` (T17); move `check_spf_pooled` to `authchecks`. R34's SPF
lane may have changed this; look first.
- The raw HELO is passed to pyspf (T17).
- Tests (T17, T16): equal message and IP scores cannot catch a swap; no exempt, off or
registry-order tests; no IDN sender test; the `lookups.get` raising path is untested; an
A-ok/AAAA-error case is not pinned; the registry position is untested; `_known_tld` is True when
`services` is None.
- pyspf and dkimpy lookups are absent from the debug tap (T28, spec 5.6): the debug output shows
the SPF and DKIM results but not the DNS queries pyspf and dkimpy make.

### Relay parser and relay sessions

- Check-internal debug lines (T25 M3, M5): the drop list's static phases add misleading `CHK HEADER`
lines, `relay.py` has a "never logged" wording nit, and a `t0` fallback is unreachable.
- Ident text on the relay (T25 M-c rest): Exim `ident=` with spaces or parentheses and qmail ident
with "@" give no origin and need ident lookups on the relay. Since R38d any of them fails safe.
- ⚠ Layouts the strict grammar does not read give no origin and so skip the IP checks (R38d
review M1, documented in the installation guide): Sendmail's ident form, `(authenticated bits=0)`,
Postfix's client-certificate and SASL comments, a `+` or `/` in a HELO, qmail's "invoked by uid".
Under the default score action a relayed `p=reject` spoof with no origin is delivered with 30 points
(spec 10 (f)); only `dmarc.action = "policy"` refuses it.
- A test gap (R38d review M2): a paren-less shape and Exim's `helo=` at the session level.
- The authenticated-session test fakes `auth_user` with a test-only check instead of a real AUTH
dialogue (T26). No test for a closing escaped-quote authserv-id (T26; behaviour verified correct).

### Regex checks and the regex files

- `float()` in `_split_weight` (`asspng/checks/regexfile.py`) accepts `nan` and `inf` weights
(T9). Admin input only, and the result is a logged neutral check error. Reject non-finite weights
when parsing. Checked 2026-12-06: still open. (The DNSBL weights already use `math.isfinite`.)
- Warnings repeat on every load; a useless last loader assertion; no compile-time limit; the
truthiness of `RegexLibrary.get` (T9).
- The fake `monotonic` patch in `test_regexfile` is process-global (StopIteration risk) (T9).
- `docs/v1-regex-conversion.md` needs a note that `^` anchors only match at the header start in the
combined text (T24); the union order prints "sender.txt:5,2" (sort by line); "line ?" shows when the
deadline expires between rules; soften the GIL wording in `regexfile.py` to "may" (T24).
- `config init` copies the regex files without cleaning up a truncated file on a write failure,
and does not wrap the `OSError` in `CliError`; the `install.sh` copy loop and `_require_dir` are
untested; the conversion table's count row for `invalid-ptr` is confusing (T10).

- The searches left on the event loop count process CPU time (2026-12-06 review; the content
searches were fixed by R39, section 4): the ones bounded by `LOOP_SEARCH_S` (HELO, PTR,
`same-subject-skip`) can stall the loop longer than 50 ms on a CPU-loaded host when a rule is
slow on their short text. Optional hardening for the cost of a job cut at its deadline (spec
11): search the small files first (`charsets`, `suspicious`, then `bomb`), so that one slow
`bomb.txt` rule cannot keep them unsearched (it changes the order of the files, which R39 kept).
- A regex worker keeps the memory of its largest job (R39 review M1): a 1 MiB header of 8-bit
bytes takes a worker from about 20 to about 50 MiB, and glibc keeps it; the unit's limits are
sized for it (55 MiB per worker). The job also carries the header twice (in `header + body`
and alone): about 6 MiB pickled for such a header. Optional: `malloc_trim(0)` in the worker
after a job above a size, and the header sent once with the plan naming it twice.

### Message parsing

- `open_reader` copies the whole in-memory message (it could slice to `raw_limit`); `header_text`
and the parser's header end may diverge; the deep-nesting test asserts only the type (T11).
- A broad `except` in `_walk` and in the fallback hides programming errors, also `MemoryError`; a
closed reader gives an empty `ParsedMessage`; `t<n>:parsed` caches `PoolBusy` and timeout for the
whole transaction (T11). Since R34 these are "unevaluated" outcomes; look at the code first.
- The HELO check (T12): the `client_ip` None equality edge; no session test for `info.ptr` and the
engine order; an unreachable `startswith("[")` branch; a bare "." HELO and a `rstrip` that strips
several trailing dots (harmless).

### Droplist and the DNS lists

- Droplist (T13): the app reload job (`_reload_droplist`) and the Application wiring are untested;
`load()` has a stat-after-read race (use `fstat`); the 100-address rule counts both families (check
IPv4 alone); no directory `fsync`; `ReadWritePaths` against a custom `paths.cache`; further unit
hardening; no `::ffff:` client test; no test that `DropList([])` does not alert; the size check runs
after the append (8 MiB plus 64 KiB), and the deadline is checked between chunks only.
- DNSBL (T14): more `classify` regression cases (127.0.1.2, 127.1.0.2, Spamhaus 127.0.1.2 and
127.255.0.2, DNSWL 127.1.5.2); the lookup-raises path is untested; the `dnsbl_error` health counter
ticks twice per message; `query_name` does not unmap `::ffff:` (`parse_ip` does it upstream); a
backwards clock; the reload test checks identity only; a trust-0 listing gives a zero bonus (fine).
- The `dnsbl` CLI (T15): the config error drops its detail and the exit code is 1 where 2 would be
consistent; "no answer" masks an error code on the other entry; success is read through
`line.endswith`; the notice goes to stdout; `Dns` is never closed.

### Greylisting, spamtrap and same_subject

- The RCPT handler restores `txn.policy` without `try/finally` (T21, `session_envelope.py`).
Checked 2026-12-06: still open. A raising engine would leave the previous policy unset, but the
session ends on an exception.
- `expire_on_spam` has no timeout of its own on the reject path (T21); it is bounded by
`redis.op_timeout_ms`.
- The test harness preamble uses dotted keys and is fragile (T21, noted at T28).
- A malformed trap such as `x@` skips the config check's WARN, and the missing-snapshot test
asserts only the last line, not exactly one WARN (T22).
- `same_subject` reads with `get_hash` and then `incr_window`, which is not atomic: off by at most
one under a race, as in v1 (T23). No test for a state exception propagating (T23).
- A later empty transaction shadows an earlier `grey=` in the session record (T28), and the
greylisted session record has no `from=` (T28).
- The RWL wait takes half the budget and still leaves the state store the rest of the engine
timeout (T28; bounded by Redis' 1000 ms, neutral outcome).

### Postfix assistant and packaging

- `master.cf` `-o` overrides and `smtpd_restriction_classes` are not edited (T27). A restriction
that a class or an override names stays in place.
- The unbound resolver instructions and the Barracuda registration steps in the installation guide
were not tried on a real host (final review, declined to judge).
- The Postfix assistant's items from the first subproject (N3 to N6, the test-server checks) are
still in the [subproject 1 backlog](2026-11-16-core-proxy-backlog.md).

### Settings and docs

- `_check` description parentheticals read awkwardly (T3f), and no test pins the choices, minimum
and maximum of the new settings (T3g).
- Session wiring and harness tests (T7, T8): the prefetch test does not prove "started, then
cancelled"; the check-refused candidate-cancel branch is untested; the end-to-end readiness match is
broad and hangs at its deadline; the harness `listener_addresses` ignores the `listener=` and
`health=` overrides; the greeting tests do not assert slot release or that the backend received
nothing; no check of the maillog record for early bytes.
- `docs/installation.md` has a line over 100 columns in the DMARC paragraph (checked 2026-12-06,
one line; the generated `docs/configuration.md` table is wide by design).
- Fix-wave concern 4: the engine's `CHK` line for a timeout still says `outcome=error`; only the
log and the health counter distinguish a timeout.
- `test_a_message_held_back_past_its_dkim_deadline_is_tempfailed[control]` got 554 once in CI
run #34 instead of 250 (score 25 locally, also under contention). The cause is unknown; the test
now reports the maillog record's score and fields when it fails.

### Lookup, pool and PSL

- The lookup module has an unused `log` (checked 2026-12-06: still there), does not narrow the
A/AAAA `isinstance` by the queried type, has an untested MX tie-break and cancellation, and a raw
`OSError` from the transport would escape the never-raises wrapper (dnspython maps it to
`NoNameservers`) (T4).
- `CheckPool` (T5): the release paths after an exception, a queued cancel and `close()` are
untested; the `overflows` counter is unlocked (single loop thread); the full flag is clumsy; a
`CancelledError` after `close()` cannot be told apart; the 0.2 s responsiveness threshold.
- `asspng/auth/psl.py` and the authres header (T6): the public suffix list splits twice and joins in
O(L²) (domains are bounded at 253); the `org_domain` against `public_suffix` asymmetry on invalid
input is undocumented; missing tests for an exception against a deeper wildcard, an empty input and
odd `mail_from` quoting.

## 3. Known limits accepted by ruling

These stay in the code on purpose. The spec records them in [section
10](../specs/2026-11-18-v1-checks-design.md#10-known-limits-and-risks); the rulings behind them are
in the [rulings file](../rulings/2026-12-06-v1-checks-rulings.md).

- Overload delays legitimate mail by 451 (spec 10 (a), R34 to R36): the SPF lane costs eight
networks and 32 idle sessions; one /48 holds one share, also co-tenants of a hosting /48; a network
never exceeds its share on an idle host.
- DNS-level overload tempfails DMARC-protected mail (spec 10 (b), R37a), and a domain whose
`_dmarc` or key DNS is broken gets 451 until it is fixed.
- Malformed authors fail DMARC with `reject` (spec 10 (c), R37b): an underscore in the domain, a
list of eleven companies, `From: root`; also a homoglyph domain that is valid IDNA is a different
domain (out of scope), and an encoded word next to another author is not decoded.
- The transaction's modes are the first recipient's (spec 10 (d)) and `_dmarc` records are read
strictly (spec 10 (e)); both are in section 1 as open fixes.
- The default `dmarc.action = score` does not reject on `p=reject` by itself, and a relayed spoof
with no readable origin scores 30 only (spec 10 (f), R38b, R38d).
- Replayed genuine signatures and own valid signatures on a host short of CPU are tempfailed
(spec 10, R31, R34); a worker that dies on a message tempfails it on every retry.
- SameSubject counts as v1 did, IP scores add up across messages (3 h penalty-box TTL), a single
DNSBL listing blocks in block mode, the v1 regex files date from 2009 to 2014, and threads cannot be
cancelled (spec 10 first bullets; user decisions).
- Known gaps in the DKIM order (R28b): `max_signatures` can be filled with forged local signatures
(only the attacker's own message loses signatures), and a parent of a local domain counts as local.
- Relayed mail with a layout the grammar does not read gives no origin (R38d, R38e); a legitimate
relayed message with an unreadable origin, aligned only by SPF, fails DMARC (R38b).

## 4. Fixed later (do not chase)

"Fix-wave item N" is the numbered fix list of the final review (14 items); "R34" and the like are
the fix rounds of the rulings file.

- Test timing margins (fix wave concern 7, R34 to R37 concerns, the flaky
  `test_the_process_count_changes_only_on_restart`, the `test_regexfile` and skip-file bounds) —
  fixed 2026-12-06 after CI runs #31 and #32: speed bounds go through `tests/support/timing.py`
  (`scaled`: the bound measured on the development machine, stretched by the host's current
  speed and by coverage tracing), wall-clock tests got wider separation, the log test waits for
  its line, and the lateness tests accept the 451 a busy host can give. Checked by full gates with
  one and with two CPU-bound processes per CPU.
- A regex job that overran the wait for it on a CPU-loaded host was not evaluated (a 451):
  python3-regex counts its timeout in process CPU time and returned 0.2-0.5 s late with two
  CPU-bound processes per CPU — fixed 2026-12-06: a job whose function ran counts the hits
  found by the end of the wait, judged by review N1 from when it began, unless the wait or the
  job's window was LATE (`regex_overrun` in health; spec 4.10). Its review found and the same
  change fixed: the snapshot lost the cut of a finished file (N1 bypassed in a race), the
  overrun path was not lateness-aware, a dispatched job that never ran was judged as started.
  The regex budget tests use a slow rule that keeps wall-clock time. (R39 replaced the overrun
  path: the job's worker is killed at the deadline and its job is the cut it is.)
- ⚠ Each regex rule released and re-took the GIL (`concurrent=True`) in a thread of the proxy,
  so while another thread ran Python code every rule waited for the switch interval: shipped
  `bomb.txt` (731 rules) over 64 KiB took 10-15 s instead of 35 ms and a hit at `bomb.txt:402`
  was NEUTRAL (overrun review, 2026-12-06) — fixed by R39 (2026-12-06, user: "Regex v
  procesoch"): the content checks' searches run in worker processes (`checks.regex.processes`),
  each searching with `concurrent=False`; the hit is found within the default budget with a
  Python-busy thread in the proxy (spec 4.10, 5.2).
- Regex timeouts counted process CPU time (2026-12-06 review): with N pool threads in slow
  searches each file's 250 ms became about 250/N ms of wall time, and a cut search returned
  0.2-0.5 s late on a CPU-loaded host — fixed by R39 for the content checks: each worker is a
  process of its own with one search at a time, a file's deadline is also checked on the wall
  clock before each rule, and a worker still searching at the job's deadline is killed (its
  reported hits count). The overrun path and `regex_overrun` are gone. The on-loop searches
  are still open (section 2).
- Postfix restriction names compared case-sensitively (T27, final review M2) — fixed by Fix-wave
  item 13.
- `_verify_reader` returned "no signatures" on a read error (T18, final review M3) — fixed by
  Fix-wave item 3 (the function no longer exists).
- The Task 3 setting descriptions contradicted the code (T3a to e, M1) — fixed by Fix-wave item 12.
- The skip regex deadline per field name, the private `_REGEX_TIMEOUT_S` import, the quadratic
  `helo=`/`ident=` check (T23, NB1) — fixed by Fix-wave item 6.
- The regex deadline per text instead of per file (T24, I8) — fixed by Fix-wave item 9.
- Relay PTR and RWL waits that never beat the engine timeout (T25 M1, I7) and `local_spoof` on a
  relay without an origin (T25 M2) — fixed by Fix-wave items 8 and 4, later R38b.
- The `invalid-ptr` keyword weights ignored (T10a, I9) — fixed by Fix-wave item 10.
- The relay "last candidate wins" rule steerable by the sender (NB3, M6) — fixed by R38c, then the
  strict grammar of R38d.
- The slow-DNS test's always-true assertion (T28, M4) — fixed by Fix-wave item 14.
- DKIM `d=` not IDN-normalised (T19) — fixed by R36 (normalised once per field).
- An unquoted comma display name or `From: root` refused (R37 review N1), `DomainIndex` built on the
  loop (N2), more dot look-alikes (N3), spec 4.6 wording (N6) — fixed by R38.
- The skeleton composition regression and the stale docstrings (R38 review F2, F3) — fixed by R38c.
- Postfix TLS comment with a curve or key size gave no origin; undocumented no-origin forms (R38d
  review I1, M1, M2) — fixed by R38e.
- Regex wait cut read as neutral, worker deadline cut reported as `temperror`, no aging, `is_local`
  IDNA cost, `MemoryHigh`, `same_subject` counting retries, overclaims (R34 review N1 to N7) — fixed
  by R35.
- IDNA 2003 for raw UTF-8 authors, the `timeouts.dns` guard, SPF-lane figures (R35 review N1 to N3,
  N7) — fixed by R36.
- SPF `temperror` from pyspf's threads deciding `local_spoof` (R36 review N1), `same_subject` store
  floor, heartbeat start, missing maillog fields, test doubles (N2 to N5) — fixed by R37.
- Self-inflicted outcomes invisible in the log, held-back regex or SPF, the check-pool tests at
  harness sizes, residual overclaims, `header_view` reading a long `From:` differently, the fork
  server missing from the sizing formula, resolver sizing (R33 review M3 to M9) — fixed by R34.
- The sizing formula and `MemoryHigh=384M` in the installation guide (R31 review M7), memory limits
  (R32) — fixed by R32, R35.
