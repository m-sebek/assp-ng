# Subproject 2a (v1 checks): controller rulings

Decisions taken during the subagent-driven implementation of
`docs/superpowers/plans/2026-11-18-v1-checks.md`, in the order of the execution ledger. Each entry
states what was decided, why, and what it costs if wrong. Several rulings were later replaced by a
stronger rule after a re-review found a new route; those are marked "Superseded" and name the ruling
that took over. Where the spec's [decision
log](../specs/2026-11-18-v1-checks-design.md#11-decision-log) already holds the full text, the entry
is short and points there. Known limits that follow from the rulings are in spec [section
10](../specs/2026-11-18-v1-checks-design.md#10-known-limits-and-risks). Deferred findings are in
[2026-12-06-v1-checks-backlog.md](../backlog/2026-12-06-v1-checks-backlog.md).

"Task N" is the plan task during which the ruling was made. "R-rounds" (R31 to R38f) are the fix
rounds that followed the final review: each one answered a re-review that found the previous round
not ready. R7b, R21b, R25b, R25c, R28b, R37a, R37b and R38a to R38f refine the ruling with the same
number or letter before them.

## Rulings

### Plan pre-flight (before Task 1)

- Ruling R1: Task 12 adds "relay" to `PtrCheck.exempt`; Task 25 removes it when it implements the
  originating-address PTR — the plan says relay sessions are exempt until Task 25 — if wrong, PTR is
  not scored for relayed mail until Task 25 (intended). Closed by Task 25.
- Ruling R2: Task 25 adds `ptr: PtrResolver` (the core's `DnsPtrResolver`, with forward
  confirmation) to `CheckServices` and uses it for the originating address — the spec requires the
  same PTR semantics for relayed mail and only the core resolver confirms forward — if wrong, one
  more field on `CheckServices`.
- Ruling R3: Task 13 implements `DroplistCheck` with phases {CONNECT} and skips sessions with
  `relay` set; Task 25 extends the phases to {CONNECT, HEADER} and checks the originating address at
  HEADER for relay sessions only — spec 5.4 lists the drop list among the origin-based checks — if
  wrong, nothing.
- Ruling R4: Task 21's session test file is `tests/session/test_greylist_session.py` — two test
  files with the same basename break pytest collection — if wrong, nothing.
- Ruling R5: Task 24's session test lives in `tests/session/test_regex_session.py` — the plan names
  the test but not its file — if wrong, nothing.

### Tasks 1 to 28

- Ruling R6 (Task 14): the first check that uses `services.dns` in `default_checks` adds an
  `Application` dns override (like `resolver_override`), and the integration and end-to-end harness
  passes a `FakeDns`. Global rule: no test queries real DNS — if wrong, end-to-end tests hit real
  DNS.
- Ruling R7 (Task 7): HEADER and BODY pool jobs (DKIM, regex, message parse) read the
  `MessageBuffer` into their own bytes before they go to the pool, never from a pool thread after
  `on_data` may have closed the buffer — reviewer finding on buffer lifetime — if wrong, a thread
  reads a closed buffer. Refined by R7b.
- Ruling R7b (Task 11, refines R7): `MessageBuffer.open_reader()` returns a `BinaryIO` created on
  the event loop: a `BytesIO` copy for an in-memory message, a new file object on the spool path for
  a spooled one (own offset, readable after `close()` unlinks the file). Pool jobs read only from
  such a reader and close it; no `MessageBuffer` method is called from a pool thread, because the
  spooled buffer shares one file object with seek and read and a thread reading during delivery
  could corrupt the delivered message — if wrong, one extra file descriptor per pool job.
- Ruling R8 (Task 9): use `^(a|aa)+$` (or another pattern verified to time out) wherever the plan
  says `(a+)+$` — `python3-regex` optimises `(a+)+$` — if wrong, nothing.
- Ruling R9 (Task 10): `RegexFile` compiles with `IGNORECASE | DOTALL | VERSION0` — v1 compiled its
  options with `(?is)` and the spec keeps v1 behaviour — if wrong, `.` matches newlines in
  multi-line texts, as in v1.
- Ruling R10 (Task 10): do not ship the LinuxMagic `invalid-ptr` list (licence "All Rights Reserved,
  non-commercial or under 500 addresses") in a public GPL repository; replace it with self-written
  generic dynamic and generic-PTR rules, and check every other shipped file for third-party licence
  notices — GPL redistribution — if wrong, generic-PTR detection differs from v1 until refined.
- Ruling R11 (Task 13): a missing or never-loaded DROP file gives no `droplist-stale` alert and one
  WARNING per process; `install.sh` does not download (no network in the installer); the docs tell
  the admin to run `assp-ng droplist update` once — spec 6.2 says neutral without a file — if wrong,
  no alert until the first successful download.
- Ruling R12 (Task 13): the drop-list unit uses `StateDirectory=assp-ng` (mode 0750) like the proxy
  unit, the update command creates the cache directory (0750) if missing, and
  `RestrictAddressFamilies` adds `AF_UNIX` — fresh installs must not fail with exit status 226 — if
  wrong, nothing.
- Ruling R13 (Task 16): the session harness keeps the DNS-dependent checks (sender_domain, spf,
  dkim, dmarc, local_spoof as they land) off in its default layer; Task 28 adds session tests with
  all checks on and `FakeDns` records, which cover wiring, prefetch and header output — reviewer
  finding on the Task 16 harness — if wrong, wiring regressions are caught only at Task 28.
- Ruling R14 (Task 17): `SpfCheck` exempts "relay" until Task 25 evaluates the originating address —
  the SPF of the relay's own address would be wrong — if wrong, no SPF for relayed mail until Task
  25. Closed by Task 25.
- Ruling R15 (Task 19): `LocalSpoofCheck` exempts relay until Task 25 — SPF exempts relay (R14), so
  `auth.spf` is None and every relayed local sender would hit — if wrong, forged local senders
  through relays are uncaught until Task 25. Closed by Task 25.
- Ruling R16 (Task 19): `local_spoof` treats a domain whose SPF (envelope) or matching DKIM result
  is `temperror` as neutral — spec 4.4 says DNS failures are neutral — if wrong, a forgery during
  our own DNS outage passes this check. Superseded in part by R34 (our own resource shortage is a
  451, not neutral) and R37a (a local author with no pass and a `temperror` input is a 451).
- Ruling R17 (Task 21): `checks.greylist.*` leaves the policy fingerprint (new `fingerprint=`
  keyword in `_add` and `_check`), and the RCPT phase sees the current recipient's policy
  (`txn.policy = policy` during RCPT) — spec 4.7 says the reply is per recipient, no grouping — if
  wrong, a later phase that read `checks.greylist.*` would see the first recipient's values (nothing
  does). Extended to `checks.spamtrap.*` in Task 22.
- Ruling R18 (Task 21): `greylist.window` counts from the first attempt (the new key's TTL, as the
  plan says), and the setting description was corrected — if wrong, retries are accepted 5 minutes
  less than in v1.
- Ruling R19 (Task 23): the marked path of `same_subject` gives the reason "same subject marked as
  repeated" without a count (the brief's "seen <n> times" only on the counting path); the marked
  path does not count — if wrong, a reason text changes.
- Ruling R20 (Task 24): `RegexFile.search` passes `concurrent=True` (`python3-regex` releases the
  GIL only then) and `RegexHits` gains `timeout_line` — spec 5.2 "without blocking the event loop"
  and "logged with the file and line number". The Task 24 implementer found that the premise did not
  reproduce (the installed `python3-regex` already yields the GIL with a timeout), and
  `concurrent=True` was kept as defence in depth — if wrong, nothing.
- Ruling R21 (Task 25): the session computes the relay origin from the buffered header block on the
  loop, right before the HEADER prefetch (the prefetch is synchronous, `parsed()` is async) — if
  wrong, one header-only parse per relayed message.
- Ruling R21b (Task 25, refines R21): relay SPF uses HELO "" (the origin's HELO is unreliable) — if
  wrong, relayed null-sender mail gets `spf=none`.
- Ruling R22 (Task 27): `remove_restrictions` also removes `postscreen_dnsbl_sites` — spec 7 names
  it, the plan omitted it — if wrong, one more removal the admin confirms anyway.
- Ruling R23 (Task 27): the load-test `default.toml` also turns off `same_subject` and `local_spoof`
  — identical load subjects would be marked and rejected, and `local_spoof` needs SPF and DKIM — if
  wrong, nothing.
- Ruling R24 (Task 25): accept the implementer's extensions: the relay itself is never scored or
  connection-limited, and every relay-session IP score goes to the origin (none while it is unknown)
  — spec 5.4 "the core's connection checks are not applied to the relay itself" and "the IP score
  goes to the originating network" — if wrong, a misbehaving relay is not throttled by the proxy (it
  is admin-listed, so trusted by definition).
- Ruling R25 (Task 25, security): replace spec 5.4's by-match selection of the originating address
  with a top-down walk over the trusted chain: skip loopback and relay-network hops, a private
  non-relay hop gives None, the first public non-relay hop is the origin, an unparseable hop gives
  None. Spec 5.4 was amended. The approved rule let a sender pick its own origin with a forged lower
  `by [relay]` field — if wrong, origins behind unlisted private internal hops become unknown (the
  admin lists those hops in `relay-networks.txt`). The walk stands; how each hop's address is read
  was replaced by R25c, R38c and R38d.
- Ruling R25b (Task 25, refines R25): keep only the `helo=` marker (Exim); the last-token rule
  already handles qmail's `(HELO [x]) (ip)`, and the space form `helo ` lets a sender-controlled
  reverse name such as Sendmail's `helo` hide the real address — if wrong, nothing known. Revisited
  by R38f (a Sendmail reverse name `helo` now gives no origin).
- Ruling R25c (Task 25): parse the `Received` from-part by MTA layout: skip the first token (the
  HELO), `by` only at depth 0, candidates only inside comments minus tokens right after `helo=` or
  `ident=`, the last candidate wins, and a literal first token is the fallback for Exim without rDNS
  — the token heuristics kept leaking sender control, and an attacker-induced None is also a bypass
  — if wrong, unusual MTA layouts give no origin (IP checks skipped for those relays). Superseded by
  R38c, then R38d.
- Ruling R26 (Task 26): a field whose authserv-id cannot be parsed cleanly (an unterminated comment
  or quoted string) is removed when our host name appears anywhere in its value before the first ";"
  (case-insensitive) — fail-safe against forged `Authentication-Results` — if wrong, a malformed
  foreign field that mentions our host name is dropped.
- Ruling R27 (Task 28, final-review wave): SPF `temperror` (including pool busy and timeout) and
  DKIM results that are all `temperror` are neutral — no message or IP score; SPF `permerror` keeps
  its error outcome. Spec 4.4 says SERVFAIL and timeouts are neutral, and R16 agrees; scoring our
  own DNS failures penalty-boxes legitimate senders (found in Task 28: five messages) — if wrong, a
  sender whose own DNS is briefly broken is not penalised. In the spec's decision log. Superseded in
  part by R34 (pool busy and timeout are "not evaluated", a 451) and R37a (a DMARC `temperror` is a
  451).
- Ruling N1/N2 (final-review fix wave, unnumbered): the two new Important findings of the fix-wave
  re-review are real and load-bearing, because both are cheap sender-side bypasses introduced by fix
  items 1 and 6b. N1: a sender could make the DKIM job overrun (two signatures with hanging key
  lookups), so `auth.dkim` was None and DMARC `temperror` let a spoofed `p=reject` domain through.
  N2: `normalize_subject` capped at 1000 characters before it stripped prefixes, so "Re: " repeated
  250 times gave an empty key and `same_subject` skipped it. The process had no second fix wave, so
  they went to the user, who decided to fix both before the merge. Fixes: strip prefixes over the
  whole left-stripped subject, then cap (N2); one DKIM job deadline, per-lookup remaining time,
  aligned signatures first (N1, see R28) — if wrong, nothing.
- Ruling R28 (follow-up N1): N1 is closed by one DKIM job deadline plus verifying the From:-aligned
  signatures first; no special handling of aligned signatures cut by the deadline — aligned keys
  live in the author domain's DNS, which a spoofer cannot make hang, and only an aligned `temperror`
  makes DMARC `temperror` — if wrong, a slow author-domain DNS leaves DMARC `temperror` (neutral),
  as intended. The deadline mechanism was replaced by R31 and R33.
- Ruling R28b (follow-up N1, refines R28): the verification order is (1) signatures whose `d=`
  covers a local domain, (2) From:-aligned signatures, (3) the rest — local-domain keys live in our
  DNS and aligned keys in the author's DNS, so a spoofer can slow neither group; the partial-results
  extension (a job that overruns keeps what it verified) is accepted — if wrong, nothing known.
  Known gap, kept: `max_signatures` can be filled with forged local signatures (only the attacker's
  own message loses signatures), and a parent of a local domain counts as local. The order stands
  through R31 to R34 (R34 adds "smallest job first" between jobs of one network).
- Ruling R29 (follow-up N1, round 2): before dkimpy sees a `DKIM-Signature`, bound it — a signature
  larger than 8192 bytes, with a whitespace or folding run above 64 characters, or with more than 64
  `h=` names is `permerror` and never reaches dkimpy; the bounds were chosen by measurement so that
  dkimpy's worst case for a bound-sized signature stays about 3 ms. This closes N1's CPU route (a
  long folding run in `h=` makes dkimpy's quadratic split overrun the job deadline) and a proxy-wide
  stall found by the re-review (one 256 KiB header held every session for 1 to 3 minutes). Inside
  the user's approval to fix N1 — if wrong, an absurdly large genuine signature is `permerror` (not
  seen in practice).
- Ruling R30 (follow-up N1, round 3): replace `dkim.canonicalization.strip_trailing_whitespace` and
  `dkim.rfc822_parse` at import with linear equivalents, proven equal to the originals by a
  hypothesis property test, and audit every dkimpy regex applied to message data (measure, patch the
  same way) — this keeps dkimpy's exact semantics, which a body pre-scan would not. Found by the
  re-review: the relaxed body canonicalisation was quadratic in a run of blanks and held the GIL (40
  000 blanks took 3.2 s; bodies go to 50 MB) — if wrong, a dkimpy upgrade could change a replaced
  function; the property test against the shipped original catches it. Stands; since R31 the body
  hash is computed by ASSP-NG in 16 KiB pieces with dkimpy's own functions.
- Ruling R31 (user decision 2026-11-22: DKIM in a process): DKIM runs in a minimal pool of
  forkserver worker processes with a hard per-job kill and respawn, streamed per-signature results
  and bounded admission (a full pool is `PoolBusy`); the message is handed over without copying on
  the loop (at most 50 ms stall for 50 MiB); one body hash per (canonicalisation, algorithm, `l=`),
  at most `checks.dkim.max_body_variants` = 2 variants (more is `permerror`); the DKIM budget is
  about three times the measured worst legitimate 50 MiB case. Spec 5.2 and 4.5 and the docs were
  updated. In the decision log. This closes the remaining GIL stall (the "architectural" residual of
  the round-3 work) — if wrong, more memory (processes times `max_message_size`) and a longer
  end-of-DATA wait for huge messages.
- Ruling R32 (R31 follow-up): raise the packaged unit's `MemoryHigh` to 768M and `MemoryMax` to 1G
  and document the sizing formula (proxy plateau plus processes times about 100 MiB peak); the
  default `checks.dkim.processes` stays `min(4, cpu)` — an out-of-memory kill of the whole service
  is worse than a larger limit — if wrong, a small test server uses more memory (admins can lower
  `processes`). `MemoryHigh` was raised again to 832M by R35.
- Ruling R33 (user decision 2026-11-25: keep closing routes): DKIM key lookups move to the event
  loop (`AsyncDns`, prefetched at HEADER from the bounded signature fields) and the workers get the
  key records as data; `b=` is verified before the body hash is computed; per-network admission
  (round robin, default one DKIM job per network) for the DKIM workers and the check thread pool; a
  job starved by its own network's share is "self-inflicted" and counts as no evidence; at most one
  outstanding SPF job per session; docs and spec corrected, with a fail-open note in spec 10. Mostly
  in the decision log — cost if wrong: a legitimate network that sends many huge messages at once
  can see its own DKIM or SPF evaluated as "no evidence" for the starved ones. Superseded in part by
  R34: the self-inflicted rule (it produced two regressions: SPF `none` scored better than an SPF
  fail, and a per-session SPF rule broke legitimate mail after a greylist 451) and the DKIM budget
  of 12 s. Key lookups on the loop, `b=` first and per-network admission stand.
- Ruling R34 (user decision 2026-11-27: "451 when it cannot be done in time"): a check the proxy
  could not evaluate because of its own resources (pool, admission, deadline, worker crash; not a
  DNS outcome) makes an affected block or score check answer `451 4.3.0 Message could not be checked
  now, try again later`, unless an evaluated block-mode hit rejects; R33's self-inflicted outcomes
  are removed; SPF gets its own lane (32 threads, queue 256, 4 per network) and waits for the
  session's previous job; DMARC, `local_spoof` and the DKIM ranking read the author on the loop from
  the header block; with several authors every author domain must pass and the strictest policy
  counts; the shortest DKIM job of a network goes first; no IP score on the 451; budgets at least
  twice the worst legitimate case under contention (`checks.dkim.timeout_ms` 15000). In the decision
  log — cost if wrong: under overload legitimate mail is delayed (retried), and a deterministic
  overrun on a legitimate message would be tempfailed until it bounces (guarded by the measurement
  requirement). Deferred out of R34: the DKIM canonicalisation fast paths and early submit, and the
  Postfix assistant's `smtpd_timeout` and process limit (backlog).
- Ruling R35 (R34 fix round): everything the R34 re-review found within R34's policy. Work on the
  loop is linear (a crafted header costs under 50 ms); lateness (an engine timeout, `PoolBusy`, a
  pending rank-0/1 key at the budget, a worker deadline cut) is "unevaluated"; a missing SPF or DKIM
  result defaults to unevaluated; the obsolete `From :` is read everywhere; From values decode as
  UTF-8; the RFC 2047 scan runs only when no author is found; IPv6 admission is keyed by the /48
  (`checks.admission.ipv6_prefix`, default 48, range 32 to 64) in all three pools; smallest-first
  jobs age after half their budget; `MemoryHigh` 832M; `same_subject` skips the increment on an
  affected transaction. In the decision log — cost if wrong: a provider whose outbound mail shares
  one /48 gets one admission share (more 451 under its bursts; the admin raises the prefix).
  Superseded in part by R36 (the lateness rules) and R37a.
- Ruling R36 (R35 fix round): timer-decided outcomes are lateness-aware. A loop-lag monitor (50 ms
  heartbeat, a ring of stalls) decides that a timeout is LATE when it fired at least 100 ms after
  its deadline or at least 100 ms of stall overlapped it; `AsyncDns` gets the status `late`; at the
  end of DATA a LATE result is "unevaluated" for rank-0/1 keys, every `_dmarc` lookup and every
  end-of-DATA check wait. The R35 guard on `timeouts.dns` is dropped. The author reader deduplicates
  raw domains before IDNA (at most ten normalised) and uses IDNA 2008 with UTS 46 through
  `python3-idna`; obsolete field names are normalised on the parser copy; state-store failures in
  end-of-DATA checks are neutral, not 451. In the decision log — cost if wrong: genuine slow DNS
  during a coincident stall gets 451 instead of neutral (a retry). Superseded in part by R37a (DNS
  lateness is a diagnostic only) and R37b.
- Ruling R37a (user decision 2026-11-30: "rules for whole classes"): a DMARC `temperror`, for any
  cause, in block or score mode is the 451 of R34; with several authors, a failure of any author
  decides, else a `temperror` of any author is the 451 (R38a later fixed this rule: a weaker failure
  must not beat another author's `temperror`); `local_spoof` with a local author, no aligned pass
  and a `temperror` or missing input is a 451; LATE stays a diagnostic (maillog `late`, `dns_late`),
  only an end-of-DATA check's wait for its own job turns LATE into "unevaluated", and other DNS
  consumers read late as error; the stall monitor counts a stall in progress. In the decision log —
  cost if wrong: a domain whose `_dmarc` DNS is broken gets 451 until it is fixed (intended, like
  Postfix on a sender-domain DNS failure).
- Ruling R37b (same decision, refines R37a): an unusable author set (no `From:`, empty or
  group-only, no domain, a non-normalising domain, an address literal, more than 10 domains) is a
  DMARC `fail` with `reject` and the reason `malformed-author`, without queries, never `permerror`;
  `local_spoof` matches raw author domains by skeleton (Default_Ignorable and Cf removed, NFKC,
  casefold, dot look-alikes mapped to ".") against a skeleton index of the local domains, at most 64
  distinct raw domains, more is a hit (`too-many-authors`). In the decision log — cost if wrong:
  legitimate mail with a broken `From:` gets DMARC fail (30 points under score, 550 under policy).
- Ruling R38a (user decision 2026-12-03: "R38 plus verification, then merge"): with several authors,
  a `fail` with `reject` decides; otherwise a failure decides only when no `temperror` author has an
  unknown or stricter policy, else the result is `temperror` (the 451). A `_dmarc` query name over
  253 characters or with a label over 63 cannot exist, so that author is malformed. In the decision
  log — fixes the R37 re-review's C1 (a weaker failure beat another author's `temperror`).
- Ruling R38b (same decision): "no originating address" is no longer a neutral exit. Of decision 1
  only "off" and "exempt" stay. Without an origin, DMARC decides on DKIM alone (SPF counts as
  `none`), and `local_spoof` reads a local sender as forged unless DKIM covers it. Also in the same
  round: `xn--` labels are validated (IDNA 2008, CONTEXTJ, round trip) or the set is malformed; the
  skeleton keeps only letters, digits, marks, "-" and "."; bare words next to addresses are ignored
  (`From: Doe, John <a@b>` is evaluated for b); `DomainIndex` is built in a thread. In the decision
  log — cost if wrong: legitimate relayed mail with an unreadable origin, aligned only by SPF, fails
  DMARC.
- Ruling R38c (R38 re-review F1): the relay parser reads only up to the first depth-0 `by`; a second
  depth-0 `by` anywhere in the field makes the origin unreadable (safe under R38b); plus an NFC fix
  in the skeleton and four stale docstrings. The R38 reading "the last `by`" let sender text after
  the MTA's own `by` (Exim `(envelope-from <...>)`, Postfix `for <...>`) choose the origin — if
  wrong, a relay whose `Received` legitimately holds a second depth-0 `by` gives no origin.
  Superseded by R38d: an unbalanced "(" in the HELO moved the MTA's own `by` to depth 1 and the
  payload after it chose the origin again.
- Ruling R38d (R38c re-check N1): the origin is read per layout only from a strict grammar anchored
  at the field start and ending at the MTA's own `by`: HELO, reverse name and `helo=` are plain
  tokens `[A-Za-z0-9._:-]`, an address literal only where the MTA writes it, no other special
  characters, nothing after `by` is read, and another word `by` after the matched part means no
  origin (a fuzz found 115 failures without that last rule). Anything else gives no origin (R38b).
  It replaces R38c's depth counting. In the decision log — default score mode: a relayed `p=reject`
  spoof with no origin scores 30 and is delivered (spec 10 (f)), documented; use `dmarc.action =
  policy`. Cost if wrong: relayed mail with an odd HELO or reverse name gives no origin and needs an
  aligned DKIM signature.
- Ruling R38e (R38d re-check I1): extend the Postfix TLS comment grammar to Postfix's documented
  format: `key-exchange`, `server-signature` and `client-signature` with an optional `(<curve>)` or
  `(<n> bits)`, and `server-digest` and `client-digest`, with MTA-written tokens only. The Postfix
  client-certificate CN comment stays "no origin" because the client chose the CN. The no-origin
  forms (Sendmail ident, `+` or `/` in a HELO, qmail's "invoked by uid") are documented. R38d had
  made a mainstream layout (an ECDSA certificate) give no origin — if wrong, an unlisted legitimate
  TLS comment variant still gives no origin.
- Ruling R38f (R38e concern): a Postfix-shape comment whose first token is HELO or EHLO (any case)
  never matches the Postfix layout; CommuniGate's form `from [IP] (HELO token-or-literal) by` reads
  the leading `[IP]` (written by the MTA), never the HELO's literal. A pre-existing hole (since Task
  25) let a CommuniGate client's HELO literal choose the origin. Side effects: a qmail NAME before
  `(HELO ...)` must be plain, and R25b's pinned Sendmail reverse name `helo` now gives no origin
  (fails safe) — if wrong, a CommuniGate layout variant that is not covered gives no origin. The
  last code round; the final check found no Critical or Important finding.

## User decisions that shaped the rulings

These were taken by the user in chat and are not counted as rulings.

- 2026-11-21, penalty box "as in v1": `penalty_box.score_ttl` defaults to 3 hours (v1's
  `BlackExpiration` of 180 minutes), the per-check IP scores stay as they are, and the docs say that
  `monitor` and `test` still add IP score and that forwarders belong in `relay-networks.txt`.
  Reason: with 24 hours the IP scores boxed regular correspondents within days (final review C2).
- 2026-11-21: fix N1 and N2 before the merge (see the unnumbered ruling above).
- 2026-11-22: DKIM in a process (R31). 2026-11-25: keep closing the routes (R33). 2026-11-27:
  tempfail what cannot be checked in time (R34). 2026-11-30: rules for whole classes, then one
  review and the merge (R37). 2026-12-03: one narrow R38 plus a verification-only review, then the
  merge. 2026-12-06: merge into `main` locally.

## Open at the merge

The findings that the reviewers deferred or parked, and the known limits the rulings accepted, are
in [2026-12-06-v1-checks-backlog.md](../backlog/2026-12-06-v1-checks-backlog.md).
