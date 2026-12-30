# ASSP-NG — Subproject 2a: v1 Checks — Design

| | |
|---|---|
| Status | Approved 2026-11-18 |
| Date | 2026-11-18 |
| Related | [Subproject 1: Core SMTP Proxy](2026-11-12-core-proxy-design.md), [Decisions for later subprojects](2026-11-14-later-subprojects-decisions.md), ASSP v1.10.1 analysis (`~/Claude/assp/ASSP-analyza.md`, not in the repo) |

---

## 1. Context

### 1.1 Why

Subprojects 1 and 2 together form the first release that "works like ASSP" (core spec 1.5).
Subproject 1 delivered the proxy, the check engine, limits and the penalty box, but no spam
checks. Subproject 2 brings ASSP v1's checks.

The user ran ASSP v1 with **every check enabled**, and the checks worked very well **as a
whole**. The goal is therefore not to pick the best checks but to carry v1's set over and keep
its balance: the same checks, modes and scores, so that the sum behaves as it did. Only checks
that depend on services that no longer exist are dropped. The user's production `assp.cfg` no
longer exists, so the defaults come from the v1.10.1 installation package.

### 1.2 Split of subproject 2

Subproject 2 is split into two parts, each with its own design, plan and implementation:

- **2a (this document): the checks.** HELO, PTR, sender domain, SPF, DKIM, DMARC, DNSBL, RWL,
  Spamhaus DROP, greylisting, spam traps, SameSubject, mail loops, regex filters, the TLS bonus.
- **2b (later): lists and trust.** Whitelist, blacklist, noprocessing, redlist, IP lists,
  sender identities, auto-whitelist, reply tracking, backscatter tokens (decisions doc 1–5).

2a comes first because 2b builds on its authentication results (decisions doc 4).

### 1.3 Goals

1. Every v1 check that runs before content analysis exists in ASSP-NG, with v1's default mode
   and score (section 4).
2. SPF, DKIM and DMARC are verified, and their results are exposed to later checks, to 2b and to
   the mailbox side (`Authentication-Results`).
3. No check can block the event loop: DNS is asynchronous or in a bounded thread pool, and regex
   searches have a time limit.
4. Network checks stay fast: lookups start as soon as their input is known, not when the check
   runs.
5. Every new setting follows the existing registry and levels (core spec 7.2). Check modes and
   scores are recipient-level, so a domain or mailbox can override them like any other check.

### 1.4 Non-goals

- Lists, identities, auto-whitelist, reply tracking, backscatter (2b).
- Bayes, ClamAV, attachments, URIBL, BlackHelo and GoodHelo (learned from the Bayes rebuild in
  v1), message collections (subproject 3).
- ARC, Spamhaus DQS (subproject 6). DMARC aggregate and failure reports (not planned yet).
- DKIM signing (OpenDKIM after Postfix, core spec 1.4).
- v1 checks that depend on dead services: SenderBase (organisation and country), GRIP and the
  griplist, the SORBS zone.
- v1 checks with no effect in v1's defaults: automatic penalty traps (`DoPenaltyMakeTraps`
  defaults to monitor) and duplicate recipients (`MaxDupRcpt` defaults to 0, off).
- v1 features that 2a replaces or other subprojects cover: MSGID signing (2b tokens), SRS
  bounce validation (ASSP-NG does no SRS), the email interface (dropped), IP frequency and AUTH
  checks (subproject 1 limits).

### 1.5 Anti-goals

The work fails, even if every check runs, when:

- legitimate mail is rejected because of an infrastructure condition. The known example is v1
  counting Spamhaus's "query through a public resolver" answers as listings, which blocks all
  mail;
- a slow DNS server or a pathological regex stalls all sessions (v1 was single-threaded and did);
- a message is modified in a way that breaks its DKIM signature for later verifiers. ASSP-NG
  only prepends header fields;
- greylisting loses mail (a retry must always pass after the embargo);
- personal data or secrets appear in logs beyond what the core already logs (addresses yes,
  message content no).

---

## 2. Constraints

- Python 3.13, Debian 13 packages only (core spec 1.3). New runtime dependencies:
  `python3-spf` (pyspf 2.0.14), `python3-dkim` (dkimpy 1.1.8, which brings `python3-nacl` for
  Ed25519), `python3-authres` (1.2.0), `python3-regex` (2024.11.6), `python3-idna` (3.10,
  IDNA 2008 for non-ASCII domain names, ruling R36), and the data package `publicsuffix`.
  `install.sh` and the CI package lists gain them.
- Existing engine semantics (core spec 5.1, 5.2): modes `off | block | monitor | score | test`,
  `[message, ip]` scores, `scoring.limit` 50, `scoring.warn` 35, checks run cheapest first in a
  phase, errors and timeouts are neutral (a check the proxy could not evaluate with its
  own resources tempfails the message since ruling R34, 5.2).
- Existing recipient grouping (core spec 4.11): any recipient-level setting that differs between
  recipients splits the transaction with `452 4.5.3`.
- Message content is never logged. Check reasons in logs may contain the matched rule name, the
  DNSBL zone, the HELO name and addresses, never matched message text.
- English code and documentation, GPL-3.0-or-later.

---

## 3. Approaches

Most checks are plain DNS queries, and the core already has an asynchronous dnspython resolver.
The open question was how to verify SPF and DKIM.

| | Approach | Trade-off |
|---|---|---|
| **1 (chosen)** | Debian's `python3-spf` and `python3-dkim` in a small bounded thread pool (dkimpy later moved to worker processes, ruling R31); DMARC and the public suffix lookup written in-house; all other DNS asynchronous on the core resolver | Mature implementations of the detail-heavy RFCs (SPF macros and lookup limits, DKIM canonicalisation, Ed25519), security fixes through `apt`. Costs threads, so the pool is bounded and a full pool counts as a temporary error. |
| 2 | Own asynchronous SPF and DKIM on dnspython | One event loop and one DNS cache, full control. Several hundred lines of RFC-sensitive code and tests; more risk for the first release. |

The user chose approach 1 (2026-11-18).

---

## 4. The checks

### 4.1 Overview and defaults

Scores are `message / ip`. In v1 a single valence served both, so both numbers equal the v1
valence unless noted. Checks that v1 shipped disabled are enabled here in `score` mode, because
in the user's production none was disabled (marked †).

| Check (`checks.<name>`) | v1 | Phase decided | Mode | Scores |
|---|---|---|---|---|
| `early_talker` | EarlyTalker | CONNECT (at the banner) | block | 20 / 20 |
| `droplist` | DoDropList | CONNECT | block | 40 / 40 |
| `helo_forged` | DoFakedLocalHelo | MAIL | block | 150 / 150 |
| `spamtrap` | spamtrapaddresses, stValencePB | RCPT | block | 50 / 50 |
| `greylist` | EnableDelaying | RCPT | block (temporary) | 0 / 0 |
| `helo_format` | DoInvalidFormatHelo | HEADER | score | 10 / 10 |
| `ptr` † | DoReversed, DoInvalidPTR | HEADER | score | missing 10 / 10, generic 15 / 15 |
| `sender_domain` | DoDomainCheck, invalid TLD | HEADER | score | no MX 10 / 10, no MX and no A 15 / 15, invalid TLD 15 / 15 |
| `spf` | ValidateSPF | HEADER | score | pass −5 / 0, neutral 5 / 5, softfail 20 / 20, fail 30 / 30, permerror 10 / 10, temperror neutral (ruling R27), none 0 / 0 |
| `dkim` | (new) | HEADER | score | pass −5 / 0, fail 5 / 0 (only temperror signatures: neutral, R27), none 0 / 0 |
| `dmarc` | (new) | HEADER | score, see 4.6 | fail with `p=reject` 30 / 0 (also a malformed author set, R37b), `p=quarantine` 15 / 0, `p=none` 0 / 0; temperror: the 451 (R37a) |
| `local_spoof` | DoNoSpoofing, DoNoValidLocalSender | HEADER | score | 20 / 20; a temperror input without a pass: the 451 (R37a) |
| `dnsbl` | ValidateRBL | HEADER | block | listed 100 / 100, partial 50 / 50 |
| `rwl` † | ValidateRWL | HEADER | score | bonus by trust level, 4.9 |
| `tls_bonus` | tlsValencePB | HEADER | score | −10 / 0 |
| `same_subject` | DoSameSubject | HEADER | score | 150 / 150 |
| `mail_loop` | detectMailLoop | HEADER | block | 0 / 0 |
| `mime_limits` | (new, 2026-12-24) | BODY | block | 40 / 20; the structure passes a limit of the reader ([message reading design](2026-12-24-message-reading-design.md)) |
| `regex_black` | DoBlackRe | BODY | block | 40 / 40 per weight unit |
| `regex_bomb` | DoBombRe | BODY | score | 20 / 20 per weight unit |
| `regex_header` | DoBombHeaderRe | HEADER | score | 20 / 20 per weight unit |

Why most checks decide in HEADER, as in v1: the transaction's recipient policy is known there
(per-domain modes apply), the full message is buffered (core spec 4.7), and 2b can later let a
`From:` whitelist skip them (decisions doc 4). Their network lookups still start much earlier
(5.1), so deciding late costs no waiting.

Exemptions: every check is exempt for `trusted` networks and `authenticated` sessions (the
existing `exempt` mechanism), except `mail_loop`, which applies to all mail.

### 4.2 Engine extensions

The core engine needs four small additions:

1. **Outcome scores.** A check with several outcomes (SPF, PTR, sender domain, DNSBL) returns
   the outcome's scores in `CheckResult.msg_score` and `ip_score`, which the engine already
   prefers over `checks.<name>.msg_score`. The outcome scores are settings of their own (4.11).
2. **Bonuses.** A new `CheckResult.bonus: int` (≤ 0) is added to the message score in `block`
   and `score` modes, logged in `monitor` and `test`, never rejects and never touches the
   penalty box. The total message score may go below zero. Bonus settings allow negative values
   down to −100; `checks.<name>.msg_score` keeps its minimum of 0.
3. **Forced marking.** A new `CheckResult.mark: str` (a reason) puts the message into the
   warning band (core spec 4.8) whatever its score: `X-ASSP-NG-Warning` carries the reason and
   the subject tag applies if configured. Used by DMARC `policy` mode for `p=quarantine`.
4. **Not evaluated (ruling R34).** A `CheckResult.unevaluated` reason (or the `Unevaluated`
   exception) says that the proxy could not produce the check's evidence because of its own
   resources. Such a result never scores; in `block` or `score` mode it tempfails the message
   at the end of DATA (5.2, "A message that could not be checked").

### 4.3 Connection and HELO

**`early_talker`.** When the banner is about to be sent, any bytes already received from the
client are a hit: reply `554 5.7.1 Misbehaved SMTP session (EarlyTalker)` and close, as v1
does. No artificial delay is added by default; the time the core already spends on CONNECT
(backend connection, PTR lookup) is the window. `checks.early_talker.wait_ms` (system, default
0) can add a pause before the banner. The bytes are discarded unread (they may be credentials).

**`droplist`.** The client address is in Spamhaus DROP (IPv4 and IPv6): `554 5.7.1 Access
denied` instead of the banner (RFC 5321 3.1). Data: section 6.2.

**`helo_forged`.** The HELO/EHLO name is one of ours: the configured hostname, a local domain
(core spec 5.8) or a host in one, or an address literal of one of the listener addresses. It is
decided at MAIL, so an authenticated session (exempt) is known. Reply `554 5.7.1` to `MAIL`;
every further `MAIL` of the session gets the same reply, and the IP score is added once per
session.

**`helo_format`.** The name fails v1's format rules: no dot, an IP address instead of a name
(bare or as an address literal that is not the client's own address), or characters outside
host-name syntax. The rules are regexes in `/etc/assp-ng/regex/invalid-helo.txt` and
`valid-helo.txt` (v1's `invalidHeloRe` and `validHeloRe` defaults).

**`ptr`.** The client address has no PTR record (`missing`) or the name looks generic or dynamic
(`generic`): it matches `/etc/assp-ng/regex/invalid-ptr.txt` and not `valid-ptr.txt` (v1's
`files/invalidptr.txt` and `files/validptr.txt`). A temporary DNS failure is neutral. The core's
PTR resolver returns only forward-confirmed names, so it must also expose the unconfirmed name
for this check; a PTR that does not confirm counts as `generic`.

**`tls_bonus`.** The session uses TLS: a bonus of −10 (v1's `tlsValencePB`).

### 4.4 Sender domain and spoofing

**`sender_domain`.** For a non-null envelope sender:

- the top-level domain is not in the public suffix list (`publicsuffix` package): `invalid_tld`;
- the domain has neither MX nor A/AAAA records: `no_mx_no_a`;
- it has no MX but A/AAAA: `no_mx`.

An MX of `.` (RFC 7505 null MX) counts as `no_mx_no_a`. NXDOMAIN is a result; SERVFAIL and
timeouts are neutral.

**`local_spoof`.** An unauthenticated message from outside the trusted networks uses a local
domain in its envelope sender or in `From:`, and that domain is not authenticated: neither SPF
pass for the envelope domain nor a valid DKIM signature for the local domain. This covers v1's
NoSpoofing and NoValidLocalSender. It hits only on definitive evidence (final review): DKIM was
evaluated without a covering pass and, for the envelope domain, SPF was evaluated and did not
pass. DKIM or SPF not run (off or exempt) is neutral, so the check needs `spf` and `dkim` on;
a relayed message without an originating address has no SPF evidence (`none`, ruling R38b),
so its local envelope sender needs a covering DKIM signature; a temporary error without a
pass is the 451 (ruling R37a). Evidence the proxy
could not produce with its own resources (ruling R34, 5.2) is neither evidence nor neutral:
unless a definitive hit or an authenticating pass decides, the check is not evaluated and the
message is tempfailed. The `From:` addresses come from the header block, read on the event
loop; any author address in a local domain counts (4.6). Forwarding services and web forms
that send as a local domain keep working if the domain's SPF or DKIM covers them.

### 4.5 SPF and DKIM

**`spf`.** `check_host()` (RFC 7208) for the envelope sender's domain; for a null sender, for
the HELO name (RFC 7208 2.3). It runs in the SPF lane, a thread pool of its own (5.2, ruling
R34), and starts right after `MAIL FROM` is accepted. The result is one of `pass, fail,
softfail, neutral, none, temperror, permerror`, each with its own score. pyspf's own time
limit is the check budget less four margins, counted from the job's start, so its DNS outcome
never depends on how long the job waited; its `temperror` (DNS trouble) is neutral for SPF's
own score (ruling R27); for an aligned domain it makes DMARC's `temperror`, and for a local
envelope domain without a pass `local_spoof`'s, the 451 (ruling R37a). A job outlives its transaction (`RSET` only stops waiting for it), so
a session runs at most one SPF job at a time per client network (ruling R33): a new
transaction waits for the previous job, within its own budget, and then evaluates. SPF is
**not evaluated** (ruling R34) when the proxy could not run it: the lane and its queue were
full, the job got no thread early enough to have pyspf's whole time before its result was due,
or the session's previous job was still running when that time was over.

**`dkim`.** Every `DKIM-Signature` field is verified, up to `checks.dkim.max_signatures`
(system, default 5), in the DKIM worker processes (5.2, ruling R31), with a minimum RSA key of
1024 bits and Ed25519 support. Outcome: `pass` if at least one signature verifies, `fail` if
there are signatures and none verifies, `none` without signatures. The per-signature results
(domain, selector, result) are kept for DMARC, `Authentication-Results` and 2b. All signatures
of a message share one budget, the check timeout. At the HEADER prefetch the proxy reads the
signature fields from the header block on the event loop (the same view as dkimpy's header
split, in C-level searches), ranks them and looks their keys up through the core resolver, all
at once (5.1, ruling R33). The job goes to a worker once every lookup is in, or when a quarter
of the budget is over, with the key records as data: a lookup that did not answer by then is a
`temperror` signature, and no worker ever waits for DNS, so a sender's slow name servers hold
no worker. A message whose signatures all have no key record (or are over the bounds below)
needs no worker at all. The key lookups start at the end of DATA without waiting for the
message parse: the authors that rank the signatures are read from the header block on the
event loop (4.6). The signatures are verified in this order (ruling R28b): those whose `d=`
covers a local domain (rank 0), then those aligned with any author domain (rank 1), then the
others (rank 2); the keys of the first two groups live in our DNS and the author domains',
which a forger cannot slow down. DKIM is **not evaluated** (ruling R34) when the message has a
signature and its job could not run or end (the DKIM pool and its queue full, no worker before
the deadline, an unreadable message, a worker that failed), or when the job's deadline (two
margins before the budget) cut a signature of rank 0 or 1 before its result. A cut signature
of rank 2 is `temperror`, as DNS trouble is. A `DKIM-Signature` field longer than 8 KiB, with a run of more than 64
whitespace characters or with more than 64 names in `h=` is `permerror` and never reaches
dkimpy, whose tag regexes are quadratic in such runs (ruling R29). At most 64
`DKIM-Signature` fields of a message are considered, in header order. dkimpy's canonicalisation
functions that are super-linear on message data (the relaxed body's trailing-blank removal and
the header split) are replaced at import by linear equivalents with the same results (ruling
R30). The body hash is computed by ASSP-NG in pieces of 16 KiB with dkimpy's own functions (the
same result as dkimpy, in bounded memory), once per distinct body variant (body
canonicalisation, hash algorithm, `l=`) of a message and reused for every signature of that
variant. At most `checks.dkim.max_body_variants` (system, default 2) variants are hashed per
message; a signature that needs another one is `permerror` ("too many body variants"), and the
order above decides which signatures get the variants. Each signature's `b=` is verified with
its key before its body hash (ruling R33), and only a signature whose `b=` verifies gets its
body hashed: a forged signature, made without the private key, costs its header hash and one
key operation whatever the body's size. The results stay those of unmodified dkimpy (a `b=`
that fails and a `bh=` that mismatches are both `fail`), except for a forged `b=` that makes
dkimpy's header step raise: an Ed25519 `b=` of the wrong length, or an RSA or Ed25519 `b=` with
invalid base64 padding (`b=A===`, review M1). Those are `permerror` without a body hash where
dkimpy, which hashes the body first, says `fail` on a mismatching `bh=` (with a matching `bh=`
both say `permerror`); both are definitive. The header is canonicalised once per message, the fields signed for `h=` are found
through an index, and an RSA key over 8192 bits or with a public exponent over 64 bits is
`permerror` before the key operation (a sender's own 5.5 KiB key record cost 6 s per
signature). What a sender can make a worker do is therefore bounded by what it can sign: the
body hashes of signatures that verify, its own (aligned only when `From:` is its own domain)
or genuine ones it replays, at most `checks.dkim.max_body_variants` per message.

The default budget, `checks.dkim.timeout_ms` 15000 (ruling R34; 12000 in R33), was calibrated
in a worker process (R34 report): since a cut local or aligned signature tempfails the message,
the worker's share must hold at least twice the worst legitimate case on a host with one
competing CPU-bound process, or a legitimate message would be tempfailed on every retry. A
50 MiB message of text with two valid relaxed body variants takes 2.9 s, 5.5 s on a CPU shared
with a CPU-bound process (a 50 MiB base64 attachment: 1.6 s and 2.9 s). The key lookups take
at most a quarter of the budget (they end with the core resolver's `timeouts.dns`, 3 s), so
the worker keeps at least 11.15 s, 2.0 times the shared-CPU case. The reviewer's forged CPU
route takes 0.32 s on a shared CPU (R33). What is guaranteed for the DKIM evidence (rulings
R34-R37): a job that its own network's or others' load keeps from its time, the worker's
deadline cutting a signature of rank 0 or 1 (also at its key probe: never a reported
`temperror`), and the engine ending its wait for the check (a stalled event loop) all make
DKIM not evaluated, and the message tempfailed in block or score mode. A key lookup that
ended with an error, timed out, ended LATE (5.2) or is still pending when the keys budget
ends is a `temperror` signature, whatever its rank; ruling R37a makes that the 451 where it
matters: an aligned signature's `temperror` is DMARC's `temperror`, a local one's is
`local_spoof`'s, and either is the 451 in block or score mode (4.6). The cost is intended: a
domain whose key DNS is broken (SERVFAIL, lame servers) gets 451 until it is fixed, and its
mail bounces after the sender's queue lifetime. What is not: an attacker-chosen body of a
sender's own valid signature, or a replay of genuine signatures, may take longer than the
budget on a host short of CPU; that message is then tempfailed (10). DMARC and `local_spoof`
run after DKIM, so their own budgets start once its result is in.

### 4.6 DMARC

In-house, following RFC 7489:

- **Author domains (rulings R34-R38):** the domains of every address in every `From`
  field, read by one bounded reader on the event loop over the buffered header block (never
  from the pooled parse). The field name may be followed by blanks before the colon (`From :`,
  RFC 5322 4.5.3 obs-from, which Postfix and MUAs read as `From:`), and the values are read as
  UTF-8 (RFC 6532), so a raw UTF-8 author domain normalises to its A-label, with IDNA 2008
  and UTS 46 non-transitional processing (`python3-idna`, ruling R36, as registries and MUAs
  do: `großbank` is `xn--grobank-2va`, not IDNA 2003's `grossbank`, a name anyone could
  register; the same for the local domains, DKIM `d=`, DMARC and the SPF subject; with the
  STD3 rules, so a name UTS 46 maps to a blank, as NBSP, is no domain). The raw domains are
  deduplicated (ASCII-lowercased) before any IDNA work, and the "more than 10" rule below
  counts them: such a message normalises no non-ASCII author (at most ten IDNA calls per
  message), and only the first 64 distinct domains are read at all. One extraction
  function serves the reader and the parse: up to 4 KiB of `From` values (and 64 fields) are
  parsed as address lists; longer values, and lists that do not parse, are scanned for
  `local@domain` candidates (the local part may be quoted or empty, the domain non-ASCII), and
  every candidate counts as an author, so padding with comments cannot hide one. Only when the
  raw text names no author at all, the RFC 2047 decoded text of values within the 4 KiB bound
  is scanned too (an address in an encoded word); a decoded display name never adds an author
  next to a raw one. A bare word that `getaddresses` splits off next to real addresses (an
  unquoted comma in a display name, `Doe, John <john@example.org>`) names no domain and is no
  author (review R37 N1).
  With several distinct author domains (RFC 7489 6.6.1, DMARCbis) each is evaluated: DMARC
  passes only when every author domain passes. **Ruling R38a** combines the outcomes: a
  failure with `reject` decides; another failure decides only when no `temperror` author has
  an unknown policy (its `_dmarc` lookup failed) or a policy stricter than the strongest
  failure; else the `temperror` (the 451, ruling R37a); then `none`, then `pass` (review R37
  C1: before R38a any failure beat a `temperror`, so a second author of the attacker's own
  `p=none` domain beat the bank's `temperror`). **Ruling R37b:** the author set is USABLE only
  when it names at least one address, every author domain normalises to valid LDH labels
  (every `xn--` label a valid A-label: it decodes under IDNA 2008 with the CONTEXTJ and
  CONTEXTO rules and encodes back to itself, ruling R38, review R37 C2), its `_dmarc` name
  can exist (at most 253 characters: the domain at most 246, ruling R38a), none is an address
  literal, and there are at most 10 distinct domains. Every other set is MALFORMED (no
  `From:`, an empty or group-only one, an address without a domain, a domain that does not
  normalise: ZWJ, ZWNJ, the direction marks LRM, RLM, PDF, LRI and other format code points,
  U+2024, NBSP before a dot, the same shapes spelled as invalid A-labels such as
  `xn--bank-676a`, a domain too long for DMARC, more than 10 distinct domains) and fails DMARC
  with the `reject` policy without a query (RFC 7489 6.6.1), maillog
  `dmarc_reason=malformed-author`: 550 under the policy action, the reject score under
  `score`. Never `permerror` for an author (R31 to R36 gave `permerror` without a policy, and
  a dropped author let a `p=reject` spoof through: review R36 C2).
- **local_spoof and malformed authors (rulings R37b, R38):** a malformed author set is read
  by skeleton: for each of the first 64 distinct raw domains (from the address-list reader
  and from the > 4 KiB scan alike, from the text right after the `@`), NFKC, case folded, the
  dot look-alikes U+3002, U+FF0E, U+FF61, U+2024, U+00B7, U+2027, U+0701 and U+2E3C as dots,
  and only letters, decimal digits, combining marks, `-` and `.` kept: every blank (NBSP,
  U+3000, trailing or after the `@`), blank glyph (U+2800, U+3164, U+FFA0), Default_Ignorable
  and format code point is dropped wherever it is; each `xn--` label of at most 63 characters
  is read punycode-decoded (`xn--example-j06c` is `exa` ZWJ `mple`); no final dot. A skeleton
  equal to a local domain's (either form), or under one served with its subdomains, names
  that local domain, and such an author can never be authenticated: `local_spoof` hits. A message with more than 64 distinct author domains is a
  `local_spoof` hit (`too-many-authors`). A usable set's local authors are found by their
  normalised names as before.
- **Policy discovery:** the `_dmarc` TXT record of the author domain, else of its organisational
  domain, through the core's asynchronous resolver. The organisational domain comes from the
  public suffix list in `/usr/share/publicsuffix/public_suffix_list.dat` (package
  `publicsuffix`), parsed in-house. The subdomain policy `sp=` applies to subdomains.
- **Alignment:** relaxed or strict per `aspf` and `adkim`, against the SPF-authenticated
  envelope domain and the domains of verified DKIM signatures.
- **Result:** `pass` (aligned SPF or DKIM pass), `fail` (neither) with the published policy,
  `none` (no record), `temperror`. Without an aligned pass the result is `temperror`, not
  `fail`, when SPF or DKIM was not evaluated (off, exempt, pool busy, timeout) or an aligned
  SPF or DKIM result is `temperror` (final review C1): DMARC never fails, and `policy` never
  rejects, on missing or temporary evidence. A `_dmarc` lookup of the author or its
  organisational domain that errors, times out or ends late, and DMARC's own wait expiring,
  are `temperror` too. **Ruling R37a:** in block or score mode a DMARC `temperror`, for any
  of these causes, is not evaluated: R34's 451 (unless an evaluated block-mode hit rejects).
  RFC 7489 permits a temporary failure here, as Postfix answers 450 for a sender domain whose
  DNS fails; every review since R33 found another way for the proxy's own lateness to read
  as DNS trouble and so as a neutral `temperror` (the last: two name servers and a stall
  ending just after a query's lifetime, review R36 C1), and R37a closes that class by
  outcome. Only a `temperror` because SPF or DKIM positively did not run (off or exempt for
  the recipient) stays neutral: a retry could not change it. **Ruling R38b:** a relayed
  message without an originating address is no such case (review R37 I1: the sender could
  make the origin unreadable with a HELO holding ` by `): SPF is `none` there, no evidence,
  so DMARC decides on DKIM alone and `local_spoof` reads a local envelope sender as forged
  unless DKIM covers it. Its cost: legitimate mail through a relay whose `Received` field
  cannot be read, and aligned only by SPF, fails DMARC. The cost is intended: a
  domain whose `_dmarc` DNS is broken (SERVFAIL, lame servers) gets 451 until it is fixed,
  and its mail bounces after the sender's queue lifetime.
- `pct` below 100 and `t=y` (DMARCbis testing mode) lower the applied policy by one step
  (`reject` → `quarantine` → `none`).

**`dmarc.action`** (recipient level: default, domain, mailbox), decided with the user:

- `score` (default): a failure adds the score for the published policy (4.1). Forwarded mail and
  mailing lists that break DKIM are not rejected on DMARC alone.
- `policy`: follow the author domain's policy. `p=reject` → `550 5.7.1 DMARC policy of <domain>
  rejects this message` at the end of DATA; `p=quarantine` → the score plus forced marking
  (4.2); `p=none` → the score only.

`checks.dmarc.mode` offers `off | monitor | score | test`; `block` is not offered, because the
policy behaviour is chosen by `dmarc.action`. In `monitor` and `test` the action that would have
been taken is logged. Recipients with different `dmarc.action` are split by the existing
grouping, so a rejection never affects another user's copy.

With the defaults, an SPF fail plus a DMARC fail for `p=reject` reaches 60 and is rejected
through the score, while a forwarded message with an intact DKIM signature passes DMARC: its
DKIM job is served before its own network's larger ones (5.2), and a job that still cannot run
in time tempfails the message instead of failing it.

### 4.7 Greylisting

As v1 (`EnableDelaying` and its `Delay*` settings), decided at RCPT:

- Key: the client network, the normalised envelope sender and the recipient. Networks are IPv4
  `/24` and IPv6 `/64` (`DelayUseNetblocks`), configurable (`greylist.ipv4_prefix`,
  `greylist.ipv6_prefix`). VERP and BATV parts of the sender are normalised
  (`DelayNormalizeVERPs`): `prvs=` tags are removed, and digits in the local part after a `+`,
  `-` or `=` separator are replaced.
- A new key gets `451 4.7.1 Please try again later` and is stored. A retry after the embargo
  (`greylist.embargo`, 5 minutes) and within the window (`greylist.window`, 28 hours) passes, and
  the key is kept for `greylist.expiry` (36 days) after its last use.
- **Expire on spam** (`DelayExpireOnSpam`): when a message of a passed key is rejected for spam
  (score or a blocking check), the key is deleted.
- State lives in the state store (Redis), shared between instances. In DEGRADED mode it lives in
  memory and is lost on recovery; senders then wait one embargo again, which loses no mail.
- Exempt: authenticated, trusted, relay networks (5.4), RWL trust medium or high (4.9). 2b
  adds whitelisted senders and `nodelayip`. A null sender is greylisted like any other, with an
  empty sender in the key, as in v1.
- `checks.greylist.mode` is recipient-level: a domain or mailbox can turn greylisting off. The
  reply is per recipient, so mixed recipients need no grouping.
- The maillog records `grey=new|early|passed|exempt`.

### 4.8 DNSBL

As v1 (`ValidateRBL`, `RBLServiceProvider`, `RBLmaxhits`, `RBLmaxweight`):

- `dnsbl.zones` (system): a list of `zone=>weight` entries. A zone's contribution is
  `weight × dnsbl.max_weight` (50). Default, v1's list without SORBS:
  `zen.spamhaus.org=>1`, `bl.spamcop.net=>1`, `dnsbl-1.uceprotect.net=>0.5`,
  `bl.spameatingmonkey.net=>0.8`, `b.barracudacentral.org=>1`, `v4.fullbogons.cymru.com=>1`. In
  v1 a weight below 6 is a divisor of the limit, so its `=>2` and `=>1.2` are 0.5 and 0.8 here
  (corrected on 2026-12-30): one of these two strict lists only scores. The builder checks that
  each zone still exists before shipping the default and documents Barracuda's free registration.
- **Outcome:** `listed` when the summed contribution reaches `dnsbl.max_weight` or the number of
  listing zones reaches `dnsbl.max_hits` (2); `partial` when some zone lists the address below
  both limits. `listed` blocks in `block` mode; `partial` always only scores.
- **Return codes.** Only answers in `127.0.0.0/8` count as listings, and never `127.0.0.1`.
  Per-zone code sets are built in for the zones that publish them. For Spamhaus,
  `127.0.0.2`–`127.0.0.11` list, and `127.255.255.252`–`.255` are errors (typo, public
  resolver, excessive queries). An error code is neutral, is logged and raises the alert
  `dnsbl-error` (at most once per zone and hour), so the v1 trap cannot happen.
- IPv6 clients are queried only in zones that support IPv6 (`zone=>weight=>v6` marks them; zen
  and uceprotect do).
- Lookups start at CONNECT (5.1). The maillog records `dnsbl=<zone>,<zone>`.

### 4.9 RWL

v1 shipped it disabled; here it is on (†). `rwl.zones` (system), default `list.dnswl.org`. The
DNSWL answer `127.0.<category>.<trust>` gives a bonus by trust level: none 0, low −5, medium
−10, high −15 (`checks.rwl.bonus_low|medium|high`). Medium and high also skip greylisting.
`127.0.0.255` (query limit exceeded) is an error: neutral, alert `dnsbl-error`. Lookups start
at CONNECT.

### 4.10 Content-based checks

**`same_subject`** (v1 `DoSameSubject`): more than `same_subject.limit` (5) messages with the
same normalised subject within `same_subject.interval` (1 hour), from senders that are not
exempt, mark that subject as spam for `same_subject.expiry` (360 days). Every later message
with that subject is a hit. Normalisation: RFC 2047 decoding, `Re:`/`Fwd:` and similar
prefixes removed, lower case, runs of digits replaced by `#`, whitespace collapsed. Subjects
matching `/etc/assp-ng/regex/same-subject-skip.txt` (v1's `SameSubjectSkipRe`: delivery
failures, newsletters, `List-Unsubscribe`) are skipped; that file is matched against the
subject and the header field names. Empty subjects are skipped. A message counts once,
whatever its number of recipients. State in the state store; its calls end a margin before the
check's budget, and a slow or failed store is neutral, logged and counted `same_subject_state`
(review N5: a slow Redis must not answer every message 451). The v1 counting is kept as is;
its known risk is in 10.

**`mail_loop`**: the message carries at least `mail_loop.max_own` (10) `Received` fields that
name our host name, or more than 100 `Received` fields in total (RFC 5321 6.3). Reply
`554 5.4.6 Routing loop detected`.

**Regex filters.** v1's regex files become files in `/etc/assp-ng/regex/` (root-owned like the
network lists, reloaded with the configuration):

| File | v1 source | Used by | Searched in |
|---|---|---|---|
| `black.txt` | `blackRe` | `regex_black` | header and body text |
| `bomb.txt` | `bombRe` | `regex_bomb` | header and body text |
| `suspicious.txt` | `bombSuspiciousRe` | `regex_bomb` | header and body text |
| `charsets.txt` | `bombCharSets`, `bombCharSetsMIME` | `regex_bomb` | MIME `charset` parameters |
| `header.txt` | `bombHeaderRe` | `regex_header` | header |
| `subject.txt` | `bombSubjectRe` | `regex_header` | decoded subject |
| `sender.txt` | `bombSenderRe` | `regex_header` | envelope sender and `From:` |

- A line is `regex` or `regex=>weight` (weight default 1, may be negative). A hit adds
  `weight × the check's score` to the message and `weight × the check's IP score` to the
  network (negative products add nothing to the network). Per check the message sum is capped
  at `regex.max_score` (70, v1 `maxBombValence`) and counting stops after `regex.max_hits` (3,
  v1 `maxBombHits`). In `block` mode the check blocks when the summed weight reaches 1;
  below that it scores.
- **Body text** means the decoded `text/*` parts (quoted-printable and base64, HTML as is) up to
  `regex.max_body_bytes` (64 KiB) in total; since 2026-12-24 also attached text, the reports in
  bounces, and every reading of a message that is not written correctly
  ([message reading design](2026-12-24-message-reading-design.md)).
- **Matching uses `python3-regex` with a timeout** (`regex.search_timeout_ms`, 250 ms per
  file and message), in the regex worker processes (5.2, ruling R39), never in the proxy's
  threads: there each rule gave up the GIL for its search and waited for the interpreter's
  switch interval to take it back while another thread ran Python code, so the shipped
  `bomb.txt` (731 rules) over 64 KiB took 14.6 s instead of 35 ms and its deadline cut it
  after about 20 rules. A worker has no other thread and searches with `concurrent=False`.
  Each check sends one job with all its files; a file's deadline is checked on the wall clock
  before each rule and given to python3-regex as the rule's timeout. A timeout stops that
  file's search, is logged with the file and line number, and counts the hits found so far.
  The job's deadline (two margins before the check's budget) ends a file too (the worker
  stops itself), and it is hard: python3-regex counts its timeout in the process's CPU time,
  so a worker starved of CPU overruns it, and a worker still searching at the job's deadline
  is killed and replaced. What it reported by then counts: the file it was in (logged with
  the rule it was on) and every later file are cut, and the R34 rules below decide. A job
  whose search never began before its deadline (no worker in time, a worker still compiling
  the rules) is "no worker in time"; a job whose worker died otherwise is not evaluated. A
  worker that is compiling is never killed for a job's deadline (ruling R39b): it skips the
  jobs whose deadline passed meanwhile and serves the next one, and only a compile past its
  own bound (10 s) gets it replaced. A job read after the wait for it ended is not evaluated
  when the proxy's driver thread had not read the worker's reports to their end (R39 review
  M2: our lateness). The wait is lateness-aware (5.2 below): a job read after a LATE wait, or
  a file cut while the job's window held a stall, is not evaluated. The searches over short texts on the event loop
  (HELO and PTR names, `same-subject-skip.txt`, each within 50 ms) stay in the proxy
  process.
- **Shipped content:** v1's default files, converted from Perl to Python regex syntax. A pattern
  that cannot be converted faithfully is dropped and listed in the conversion notes. The files
  are installed only if absent, so the admin's edits survive upgrades.
- Patterns that no longer compile after an edit are reported by `assp-ng config check` with file
  and line, and are skipped at runtime with a warning.

### 4.11 Settings

All checks get the standard `checks.<name>.mode|msg_score|ip_score|timeout_ms`, recipient-level
except `early_talker` and `droplist` (system, decided before any recipient exists). The timeout
counts from when the check starts waiting for its lookup, so prefetched results are usually
ready. Default timeouts: `dkim` 15000 ms (ruling R34, 4.5); `spf`, `dnsbl` 5000 ms; `dmarc`,
`rwl`, `sender_domain` 3000 ms; all others keep the core default of 1000 ms. Outcome and
bonus scores are recipient-level settings named after the outcome, for example
`checks.spf.score_softfail`, `checks.spf.ip_score_softfail`, `checks.spf.bonus_pass`,
`checks.dnsbl.score_partial`. Other new settings:

| Setting | Level | Default |
|---|---|---|
| `dmarc.action` | recipient | `score` |
| `pool.threads` | system | 8 (check thread pool size, 5.2) |
| `pool.queue` | system | 64 (waiting jobs before overflow; also the DKIM pool's queue) |
| `checks.dkim.processes` | system | `min(4, CPU count)` (DKIM worker processes, 5.2; read at start) |
| `checks.dkim.max_body_variants` | system | 2 (4.5) |
| `checks.dkim.per_network` | system | 1 (DKIM jobs of one client network in the workers, 5.2; read at start) |
| `checks.pool.per_network` | system | 0: a quarter of `pool.threads`, at least 1 (running check pool jobs of one client network, 5.2; read at start) |
| `checks.spf.threads` | system | 32 (the SPF lane's threads, 5.2; read at start) |
| `checks.spf.queue` | system | 256 (SPF jobs waiting for the lane; read at start) |
| `checks.spf.per_network` | system | 4 (running SPF jobs of one client network; read at start) |
| `checks.admission.ipv6_prefix` | system | 48 (the IPv6 prefix that groups clients for the three pools' fair sharing, 5.2; 32-64) |
| `dnsbl.zones`, `dnsbl.max_weight`, `dnsbl.max_hits` | system | 4.8 |
| `rwl.zones` | system | `list.dnswl.org` |
| `greylist.embargo`, `greylist.window`, `greylist.expiry` | system | 5m, 28h, 36d |
| `greylist.ipv4_prefix`, `greylist.ipv6_prefix` | system | 24, 64 |
| `same_subject.limit`, `same_subject.interval`, `same_subject.expiry` | system | 5, 1h, 360d |
| `mail_loop.max_own` | system | 10 |
| `spamtrap.addresses` | system | empty list |
| `regex.max_score`, `regex.max_hits`, `regex.max_body_bytes`, `regex.search_timeout_ms` | system | 70, 3, 64 KiB, 250 |
| `checks.early_talker.wait_ms` | system | 0 |
| `checks.dkim.max_signatures` | system | 5 |

`docs/configuration.md` is regenerated from the registry as usual.

**`spamtrap`** (v1 `spamtrapaddresses`): a recipient in `spamtrap.addresses` (addresses in local
domains). In `block` mode that recipient gets `550 5.1.1 User unknown` (v1's
`PenaltyTrapPolite`) and the network gets the IP score; the session continues and other
recipients are unaffected. In `score` mode the recipient is accepted and the transaction gets
the message score.

---

## 5. Architecture

### 5.1 Lookups start early

A per-session `Lookups` object starts asynchronous tasks as soon as their input is known and
caches the results for the session:

| When | Lookups started |
|---|---|
| CONNECT | DNSBL zones, RWL zones, DROP (local), PTR (already in the core) |
| MAIL FROM accepted | SPF (the SPF lane), MX and A/AAAA of the sender domain |
| end of DATA | the authors (header block, on the event loop); DKIM key records (core resolver), then DKIM (DKIM worker processes); DMARC records of the author domains |

Checks await the task they need with their own timeout. A task that is not needed (the
transaction ended, the session closed) is cancelled. The core's resolver settings and timeouts
apply. For a relay connection (5.4) the IP-based lookups start once the originating address is
known, at end of DATA.

### 5.2 Check thread pool, SPF lane, DKIM and regex worker processes

The message parse is synchronous; its time depends on the size of the message only (at most 1 MB is
read), not on its structure (message reading design). It runs in one dedicated `ThreadPoolExecutor` with
`pool.threads` threads; at most `pool.queue` jobs wait. pyspf is
synchronous too and waits for DNS in its thread, so it runs in a pool of its own, the **SPF
lane** (ruling R34, review B2: hanging SPF of four networks filled the shared pool and starved
a fifth network's parse): `checks.spf.threads` (32) threads, `checks.spf.queue` (256) waiting
jobs, at most `checks.spf.per_network` (4) running jobs per client network, the same
round robin as the check pool. A job that cannot be queued, or that does not start or end in
time, is abandoned and its thread finishes in the background (Python threads cannot be
stopped; the pool bounds keep them few). pyspf does its DNS through dnspython with the system
resolver, within its own time limit from the job's start (4.5).

dkimpy does not run in the proxy process at all (ruling R31). Its work on a message is linear
but done in C while it holds the GIL, so in a thread it froze every session: a 50 MiB message
held the event loop for seconds, and forged signatures could push the `From:`-aligned one
past the deadline. DKIM therefore runs in `checks.dkim.processes` worker processes
(`asspng.auth.dkim_pool`), started through multiprocessing's fork server (forking the
multi-threaded proxy is unsafe) when the application starts, and stopped on shutdown; the
count changes only on a restart. Each worker has a driver thread: at most `processes` jobs
run, at most `pool.queue` more wait, and a job beyond that is not evaluated
(`dkim_pool_overflow`). The driver thread reads the message from the reader opened on the
event loop and writes it to the worker's pipe in chunks of 1 MiB, so the event loop never
copies or pickles it, with the signatures to verify (ranked by the proxy, 4.5) and their key
records (looked up by the proxy: the workers do no DNS, ruling R33); the worker reports each
result as soon as it is known. A job has a hard deadline: a worker still busy then is killed,
the results it reported count (the check knows which ones the deadline cut, 4.5), and a new
worker takes its place. The deadline runs from the prefetch, so it also runs while the job
waits for a worker: a job that gets none before its deadline is not evaluated.
Measured with a 50 MiB message: the event loop never lagged more than 1 ms.
Memory: each busy worker holds one message (up to `max_message_size`) and a few MiB for the
body hash pieces (96 MiB peak with a 50 MiB message, 31 MiB idle); the proxy holds one 1 MiB
chunk per job.

The regex content searches do not run in the proxy process either (ruling R39). In a thread
of the proxy each rule gave up the GIL for its search (`concurrent=True`) and waited for the
interpreter's 5 ms switch interval to take it back whenever another thread ran Python code (a
parse, pyspf, the event loop under load), which a sender with several sessions can cause: the
shipped `bomb.txt` over 64 KiB took 11-15 s instead of 35 ms, and its 250 ms deadline left
"quality rolex" (`bomb.txt:402`) unsearched, so the message was NEUTRAL. The searches run in
`checks.regex.processes` worker processes (`asspng.checks.regex_pool`, default the number of
CPUs, at most 4) from the same fork server, with the same mechanics as the DKIM workers
(`asspng.checks.workers`): a driver thread per worker, at most `pool.queue` waiting jobs and a
full queue not evaluated (`regex_pool_overflow`), at most `checks.regex.per_network` (1) jobs
per client network, a hard deadline with a kill and a replacement, and a count fixed until a
restart. A worker has no other thread and searches with `concurrent=False`. Each check sends
one job: its plan (file names in order) and texts (the header, the decoded subject, the body
text up to `regex.max_body_bytes`, the senders, the charsets: at most a few hundred KiB,
pickled in the driver thread). A regex library has a version, a hash of its rule sources,
weights and line numbers, so loading unchanged files again keeps it; the driver sends a
worker the rule sources (never compiled patterns) only when the worker does not hold the
job's version, the worker compiles them with the flags and the bad-line handling of the
loader (about 0.13 s for the shipped files) and keeps the last two versions (a reload's old
and new rules: sessions keep the configuration they began with). The application has every
worker compile the configuration's files when it starts, and at a reload that changed a rule
file every idle worker at once and a busy one right after its job, so a job rarely waits for
a compile; one that does counts it as waiting (review N1). A worker that is compiling is never
killed for a job's deadline (ruling R39b, review I1): its jobs whose deadline passed are "no
worker in time" and skipped when it gets to them, and a compile has a bound of its own (10 s,
then the worker is replaced). Killing it instead had left a library that compiled longer than
a job's window never compiled under load: every regex job was a 451. The worker writes each step straight to the pipe as it happens (the
search began, a file began with its deadline, a hit, a file ended, the job is done) and the
rule line it is on into memory it shares with the driver, so a worker killed at the deadline
leaves what it found and where it was. Results equal those of the in-process search for any
input (a property test over the shipped files). Measured (R39 report): a 64 KiB body against
`bomb.txt` 33 ms idle and 86 ms with a Python-busy thread in the proxy (in a proxy thread:
cut at 250 ms, or 11.2 s unbounded); regex_bomb's three files 54 ms, regex_header's short
texts 0.4 ms per job; with eight jobs at once the event loop's longest gap was 1 ms (with a
Python-busy thread 20-44 ms, against 10 ms for that thread alone and 49 ms with the searches
in proxy threads). Memory: a worker is about 47 MiB RSS when idle, most of it shared with the
fork server, which charges the service's cgroup about 16-20 MiB per worker; its largest job
(a 1 MiB header of 8-bit bytes, held twice as surrogates) with two versions raises that to
about 46-55 MiB, which the worker keeps (installation guide: 55 MiB per worker).

**Per-network admission (rulings R33, R35, R39).** Every job of the check pool, the SPF lane,
the DKIM pool and the regex pool counts for a client network: the network of the client address (IPv4 by
`network.ipv4_prefix`; IPv6 by `checks.admission.ipv6_prefix`, a /48 by default, ruling R35:
one IPv6 allocation holds many /64s, and 64 idle sessions from 64 /64s of one /48 had held
every SPF thread), for a relay session the message's originating address grouped the same way
(5.4), and the relay's own address while that is unknown. A provider whose outgoing servers
share one /48 shares one share; raising the prefix (at most 64) gives its /56s or /64s a share
each. A network may hold at most `checks.pool.per_network`
running jobs in the check pool (default a quarter of `pool.threads`, at least 1),
`checks.spf.per_network` (default 4) in the SPF lane, `checks.dkim.per_network` (default
1) jobs in the DKIM workers and `checks.regex.per_network` (default 1) in the regex workers. Its further jobs wait behind its own, never in front of other
networks' jobs: a freed thread goes first to a network that runs nothing, then to the least
recently served one, so another network's job waits at most for the jobs running when it
arrives. Within a network the waiting DKIM jobs are served by message size, the smallest
first, equal sizes in arrival order (ruling R34, review B4: a genuine forwarded message is not
held behind its forwarder's large messages); a job that has waited half of its time goes ahead
of every younger job of its network, so a stream of smaller ones cannot starve it; the check
pool, the lane and the regex pool keep arrival order.
A job abandoned by its check keeps its network's share until its function returns (a hanging
SPF evaluation holds its own network's lane share). The scheduler only decides who waits: R33's
"self-inflicted" outcomes (SPF `none`, DKIM `permerror`, the parse's header view) are gone
(ruling R34); a job that cannot start or end before its deadline, whoever's load caused it, is
not evaluated.

**A message that could not be checked (ruling R34).** When the proxy cannot produce a check's
evidence because of its own resources, the message is neither accepted as if clean nor
rejected: the end of DATA answers `451 4.3.0 Message could not be checked now, try again later`
and the sender retries (the choice of Postfix's `milter_default_action = tempfail`). Not
evaluated ("unevaluated") are: DKIM and SPF as 4.5 says; the message parse that could not run
or end in time (a full pool, no thread in time, the budget) or could not read the message,
which makes every enabled content check that needs it (the regex checks, `same_subject`) not
evaluated; a regex job that could not start (a full pool, no worker in time) or whose worker
failed, or whose deadline cut a rule file after it waited for its worker or began (behind the
parse it waited for) with less than one rule file's budget left. A regex file that reaches its own deadline
(`regex.search_timeout_ms`), in a job that had its time, stays as before, content-dependent,
unless the job's window held a stall (LATE, below); so does a job whose worker was killed at
the job's deadline (a worker starved of CPU, 4.10): it counts what the worker reported, also
when the wait for the job ended before the proxy's driver thread returned it, unless that
wait or the job's window was LATE.
**The proxy's lateness at the end of DATA (rulings R35-R37).** When the engine ends its wait
for a check (its budget; a stalled event loop) or the check pool is full, the check is not
evaluated (with its maillog field); DMARC and `local_spoof` read a missing SPF or DKIM result
as not evaluated unless that check positively did not run (off or exempt: the engine records
them; a relayed message without an originating address has SPF `none`, ruling R38b), never
as neutral. A DMARC or `local_spoof`
`temperror`, for any cause, DNS or lateness, is not evaluated either (ruling R37a, 4.6): the
classification of a timeout as DNS trouble or lateness no longer decides a spoof. A
process-wide monitor runs a heartbeat on the event loop every 50 ms and records each stall
(the heartbeat ran more than 50 ms late, from the previous beat) in a ring of the last 256,
and counts a stall still in progress (an overdue beat: after a stall another task can run
before the heartbeat); a stall of 250 ms or more logs one warning and counts as
`loop_stall`. An outcome decided by a timer is LATE when its timer fired 100 ms or more after
its deadline, or its window held 100 ms or more of stall. The core resolver gives a lifetime
expiry the status `late` when its window held that stall only (dnspython raises after its
own backoff, up to 0.2 s past the lifetime with lame servers, so its raise time says
nothing), and with the stall in progress counted it does so also with two name servers,
where dnspython's attempt timer ends the query in the same task step as the lifetime
(review R36 C1); LATE is a diagnostic since ruling R37a: the maillog field
`late` lists the checks that saw a LATE answer or wait and the health counter `dns_late`
counts them. Only an end-of-DATA check's own wait for its job turns LATE into "not
evaluated": SPF's wait for its pyspf job, `same_subject`'s state calls, and the regex job's
wait (a job read after a LATE wait, or a file cut in a job window that held a stall; the
heartbeat counts a single loop block of 50-100 ms, so `content=unevaluated` with
`late=regex_*` can follow a short block). A LATE DNS answer
of any other consumer (a DKIM key, `_dmarc`, the DNS lists, the sender domain, the
originating PTR) is read like `error`, as before R36: so a list zone that has gone dark plus
an unrelated stall no longer tempfails legitimate mail (review R36 I2), while DMARC's and
`local_spoof`'s `temperror` is the 451 anyway. Never "unevaluated": a DNS outcome of the
other checks (SERVFAIL, NXDOMAIN, a timeout: neutral), a slow or failed state store
(`same_subject` is then neutral, logged and counted `same_subject_state`: review N5; but
when the parse left the store less than 100 ms, the timeout is the proxy's own budget: not
evaluated), a check that is off or exempt, DKIM without signatures, and the mail loop, which
reads the `Received` fields from the header block on the event loop. The PTR resolver's own
timeout (at connect, and for a relayed message's origin) is not lateness-aware; it feeds
only the `ptr` and HELO scores, so a stall can at worst remove a missing-PTR score. **Before
DATA (decision 1)** the engine's timeout of a check (CONNECT to RCPT:
greylisting and its RWL lookup, `helo_forged`, the rate limits) is logged and counted as
unevaluated, but the check decides as without it: a stalled loop can still let a message pass
greylisting, `helo_forged` or a rate limit, as before R35. No pre-DATA result feeds DMARC or
`local_spoof` (SPF and the sender domain's lookups start there as prefetches). Every on-loop
step over a message's authors is linear and its IDNA work bounded (rulings R35-R37; review
C1(a): a DKIM ranking quadratic in the authors stalled the loop 2.5-6 s, and the IDNA codec
over 15 000 raw UTF-8 authors 0.27-0.6 s): for the worst 255 KiB headers measured (64
signatures and 8 500-15 000 authors: ASCII under a signer with public suffixes below it or
`d=com` against a local domain with its subdomains; raw UTF-8 with one non-ASCII label,
distinct labels, 40 one-character labels or CJK labels, under a local IDN with its
subdomains; ASCII and UTF-8 mixed; 60 malformed 4 KiB domains of format and blank
characters; one 218 KiB malformed domain) the reader, the skeleton pass, the ranking and
the local-domain pass take 15-36 ms together (R38) (only the first 64 distinct authors are read).

A check is *affected* when its mode for the recipient is `block` or `score` and its own result,
or an input it needs (DMARC: DKIM, SPF; `local_spoof`: SPF, DKIM; the content checks: the
parse), is not evaluated; DMARC and `local_spoof` are affected only when no aligned pass, no
authenticating pass and no definitive hit decides without the missing input. `monitor`, `test`
and `off` never produce the 451, nor does `testmode` (it notes "would tempfail" in
`X-ASSP-NG-Test`). The end-of-DATA phases (HEADER, then BODY) run all their checks: a block-mode
check that was evaluated and rejects wins; otherwise any affected check gives the 451, and the
score limit never decides with an affected check (a missing check could carry a bonus).
Recipients of one transaction share their check modes (the policy fingerprint), so the 451
covers the transaction as a rejection would. The IP scores of the end-of-DATA phases are held
until the outcome is known and dropped with the 451 (the retry is checked and scored again);
those of CONNECT, HELO, MAIL and RCPT were added when they happened, as with a greylisting 451.
Other state a check updates while it runs stays: the greylist triplets and user rate counters
(RCPT, MAIL), the DNSBL error alert limiter, and the SameSubject counters and marks of a
transaction no earlier check made affected (`same_subject` runs after SPF, DKIM and DMARC in
HEADER and does not count an affected transaction, which is retried). Every
not-evaluated result writes one INFO line with the check, the client network and the reason,
counts the health event `unevaluated_<check>` and shows `outcome=unevaluated` in the debug tap;
the maillog has `dkim=unevaluated`, `spf=unevaluated` or `content=unevaluated`.

### 5.3 Results on the transaction

A new `AuthResults` record on the transaction holds the SPF result (with domain and identity),
the per-signature DKIM results and the DMARC result (with domain and policy). Checks read it;
2b and the header writer use it.

### 5.4 Relay networks (v1 `ispip`)

`/etc/assp-ng/relay-networks.txt` (root-owned, same format and handling as
`trusted-networks.txt`) lists mail servers that relay mail to us for others: a backup MX, a
provider's forwarding hosts. For a session from such a network:

- the **originating address** is found by walking the `Received` fields top-down along the
  trusted chain (ruling R25), never by what a field's `by` part says, since the fields below
  the origin may be forged by the sender. Start at the topmost field, the one the relay added.
  Read the address of its `from` part only from a strictly shaped field (ruling R38d,
  replacing R25c's and R38c's readings): from its start up to the MTA's own `by`, the field
  must match one of the layouts the MTAs write. Postfix and Sendmail write
  `from HELO (NAME [a.b.c.d])` (also `[a.b.c.d]:port`, Sendmail's `(may be forged)`, no
  NAME, Postfix's TLS comments `(using TLSv1.3 with cipher … key-exchange X25519
  server-signature ECDSA (P-256) server-digest SHA256)`, with the curve or the size such as
  `(2048 bits)` after the key exchange and signature names (ruling R38e), and `(No client
  certificate requested)` or `(Client did not present a certificate)`); Exim
  `from NAME ([a.b.c.d]:port helo=HELO ident=USER)` and, without a reverse name,
  `from [a.b.c.d] (port=N helo=HELO)`; CommuniGate Pro `from [a.b.c.d] (HELO HELO)` or
  `(EHLO HELO)`, read as the address it writes first, never a literal in the HELO comment
  (ruling R38f); Microsoft `from HELO (a.b.c.d)`; qmail `from NAME (HELO HELO) (a.b.c.d)` or
  `(user@a.b.c.d)`, its NAME a plain name; IPv6 as `[IPv6:…]` or bare. A comment that starts
  with `HELO` or `EHLO` (any case) holds the client's HELO, never Postfix's or Sendmail's
  reverse name (R38f: CommuniGate's `from [8.8.4.4] (HELO [1.2.3.4])` read as Postfix's let
  the client's literal be the origin; a reverse name `helo` now gives no origin). Every
  name the client or DNS chose (the HELO, the reverse name, Exim's `helo=` and `ident=`
  values) must be a plain token of letters, digits, `.`, `_`, `:` and `-` (a HELO may also be
  a whole address literal), and the address sits exactly where the MTA writes it. Nothing
  after the MTA's own `by` is read for the address (the MTA writes the sender's envelope
  addresses there: Exim's `envelope-from`, the `for` clause), and a further word `by`
  anywhere after it makes the field unreadable (a HELO can mimic a whole from part and its
  `by`, a quoted local part can hold one). Any other field gives no address: every review
  since R25 found another way for sender-controlled text (a HELO with blanks, `by`,
  parentheses or an unbalanced `(`, Exim's `helo=x[a.b.c.d]`, the envelope addresses after
  `by`; reviews R37 I1, R38 F1, R38c N1) to choose the origin, so only good shapes are
  accepted. The cost: relayed mail whose HELO or reverse name is not a plain token (blanks,
  parentheses, other punctuation), or an MTA layout not listed, gives no origin, so its SPF
  is no evidence (ruling R38b) and it passes DMARC only with an aligned DKIM signature. Forms
  of the listed MTAs that give no origin (R38d review M1): Sendmail's ident `(user@host
  [a.b.c.d])` and its `(authenticated bits=0)` comment; Postfix's client-certificate comment
  `(Client CN "…", Issuer "…")`, the one TLS form not read since the client chose the CN, and
  `(Authenticated sender: …)`; a HELO or reverse name with a `+`, a `/` or any other
  character outside the token; qmail's `(qmail N invoked by uid U)` in the same field (a
  further `by`). A loopback address (a content filter on the relay) or an address in the
  relay networks is a hop of the relay, so the walk goes on to the next field; the first
  other address is the origin. There is none when a field has no readable address, when
  that address is private, link-local, reserved, unspecified, documentation space or
  multicast (internal hops must be listed in `relay-networks.txt` to be walked past), when
  the fields run out (none at all, or only hops of the relay), or after 20 fields;
- `dnsbl`, `rwl`, `droplist`, `ptr` and `same_subject` use the originating address, and their IP
  score goes to the originating network;
- `early_talker`, `helo_*` and the core's connection checks are not applied to the relay
  itself, and greylisting is skipped (the originating address is not known at `RCPT`);
- SPF is evaluated for the originating address.

When no originating address can be read, the IP-based checks are skipped for that message, and
SPF is `none` (ruling R38b: no evidence, never "not run"), so DMARC and `local_spoof` rely on
DKIM. For
Spamhaus zones, PBL return codes (`127.0.0.10`, `127.0.0.11`) are ignored for originating
addresses, as Spamhaus requires.

### 5.5 Header fields

On accepted inbound mail (sessions that are neither authenticated nor trusted), ASSP-NG
prepends one `Authentication-Results` field (RFC 8601) with its `hostname` as authserv-id, built
with `python3-authres`:

```
Authentication-Results: mx.example.sk; spf=pass smtp.mailfrom=sender@example.com;
    dkim=pass header.d=example.com header.s=sel1; dmarc=pass (p=reject) header.from=example.com
```

It lists only the methods that ran; when none ran (all off or exempt), the field is not added.
Incoming `Authentication-Results` fields carrying our authserv-id are removed first (RFC 8601
5), like the core removes incoming `X-ASSP-NG-*` fields. `X-ASSP-NG-Score` lists the new
checks' contributions as today.

### 5.6 Logging and health

- Maillog fields: `spf=`, `dkim=`, `dmarc=`, `dnsbl=`, `grey=`, and `content=unevaluated`;
  `spf`, `dkim` and `content` say `unevaluated` for a result the proxy could not produce
  (5.2); check hits appear in the existing reasons.
- The debug tap (core spec 8.11) gets a `DNS` line per lookup (zone or record, result, time)
  and the existing `CHK` lines.
- Health counters: check pool, SPF lane, DKIM pool and regex pool overflows, regex timeouts,
  DNSBL error codes, `unevaluated_<check>` per check whose result was not evaluated (5.2).
- Alerts: `dnsbl-error` (4.8), `droplist-stale` (6.2).

---

## 6. Data files and CLI

### 6.1 Files

| Path | Owner | Content |
|---|---|---|
| `/etc/assp-ng/regex/*.txt` | root | regex files (4.3, 4.10) |
| `/etc/assp-ng/relay-networks.txt` | root | relay networks (5.4) |
| `/var/lib/assp-ng/cache/droplist.json` | assp-ng | downloaded DROP data (6.2) |

`assp-ng config init` creates the regex files from the shipped defaults when they are absent,
and an empty `relay-networks.txt` with comments.

### 6.2 Spamhaus DROP

`assp-ng droplist update` downloads Spamhaus DROP (IPv4 and IPv6; the builder takes the current
URLs and format from Spamhaus), validates it (parseable, at least a sane minimum of entries),
and writes `droplist.json` atomically. A systemd timer `assp-ng-droplist.timer` runs it daily
with a random delay; Spamhaus asks for no more than one download per hour. The proxy reloads
the file when its modification time changes (checked by housekeeping). If the file is older
than 7 days, the alert `droplist-stale` is raised and the data is still used. Without the file
the check is neutral.

### 6.3 CLI

- `assp-ng droplist update` (6.2).
- `assp-ng dnsbl test`: queries each configured DNSBL and RWL zone for its documented test
  entry (`127.0.0.2`) and a negative entry, and reports per zone: working, error code (with
  Spamhaus's meaning), or no answer. This is the first thing to run after installation, and the
  documentation says so.

---

## 7. Operations

- **Resolver.** The documentation requires a local recursive resolver (`unbound` from Debian,
  or the existing bind) for DNSBL use, because Spamhaus and others refuse public resolvers. The
  core resolver keeps using `/etc/resolv.conf`. `assp-ng dnsbl test` shows the problem.
- **Postfix assistant.** With 2a installed, `assp-ng postfix plan` also proposes to remove
  `postgrey` (its `check_policy_service`) and Postfix-level DNSBL (`reject_rbl_client`,
  `postscreen_dnsbl_sites`), with the same backup, confirmation and rollback as today. rspamd
  stays until 2b; amavis and clamav-milter until subproject 3 (decisions doc 10).
- **Load test.** The load test configuration turns the network checks off (`dnsbl`, `rwl`,
  `spf`, `dkim`, `dmarc`, `sender_domain`, `ptr`, `greylist`), so it measures the proxy and not
  the CI runner's DNS. A second configuration with the checks on and a local stub DNS is the
  builder's call.

---

## 8. Testing

- **Fake DNS.** The core resolver (which also looks the DKIM keys up, ruling R33) and pyspf
  (`spf.DNSLookup` hook) take an injected lookup in tests, backed by a dictionary of records;
  the in-process DKIM reference `verify_dkim` takes dkimpy's `dnsfunc`. The DKIM workers get
  the key records with each job and do no DNS; unit and session tests may run them in threads.
  No test queries real DNS.
- **Resource routes (rulings R33, R34).** Each probe of the R31 and R33 reviews is a regression
  test through the proxy, at the production pool sizes (8 threads, queue 64, share 2; the SPF
  lane at its defaults): tiny messages whose key lookups hang hold no worker; the forged CPU
  route at the default budget on a worker sharing its CPU with a CPU-bound process; one
  network's MAIL/RSET cycles with hanging SPF give 550, or the 451 when its sessions hold its
  whole lane share; four networks of hanging SPF (IPv4, and four /64s of one /48) cannot
  starve a fifth network's spoof (550); a MAIL/RSET before a spoof at the default score action
  gives 554 or the 451, never 250; a reused connection after a greylisted RCPT keeps its SPF
  pass; a forwarded message is not cut behind its network's large ones; a held-back parse
  tempfails; two authors, two `From:` fields, a padded long `From:`, `From :`, `From\t:` and a
  raw UTF-8 IDN author get the strictest policy; a loop stall across SPF's or DKIM's own wait
  and the engine's gives the 451 (R35); 64 idle sessions of one /48 with hanging SPF leave
  another network's mail 250 (R35). Monitor, test, off and exempt sessions never get the 451,
  which adds no IP score. Body hashes are counted, not timed. The on-loop author work has a
  cost bound of 50 ms on the worst crafted headers.
- **SPF:** RFC 7208 behaviour through pyspf with fake records: each result, the HELO identity for
  null senders, pyspf's own timeout as `temperror`, a full lane or no thread in time as not
  evaluated.
- **DKIM:** messages signed in the test with dkimpy (RSA 1024 and 2048, Ed25519), then altered
  header, altered body, missing key, revoked key, too short key, too many signatures.
- **DMARC:** alignment matrix (relaxed and strict, SPF and DKIM), organisational domain through
  a public suffix fixture, `sp=`, `pct`, `t=y`, no author, several authors (every domain, the
  strictest policy, more than 10 domains), both `dmarc.action` values with recipient grouping.
- **DNSBL/RWL:** weights and limits, return-code sets, Spamhaus error codes raising one alert and
  staying neutral, IPv6 zone selection, relay networks with PBL codes ignored.
- **Greylisting:** embargo, window, expiry, VERP and BATV normalisation, `/24` and `/64` keys,
  expire on spam, exemptions, DEGRADED mode.
- **Regex:** every shipped file compiles under `python3-regex`; a catastrophic pattern times out
  without blocking the event loop (a concurrent session keeps being served); weights, caps and
  hit limits; body decoding.
- **Engine:** bonuses never reject and never reach the penalty box; forced marking; outcome
  scores; recipient-level overrides of new checks.
- **End to end:** the existing session harness with all new checks on and fake DNS: a clean
  message passes with an `Authentication-Results` field; a spoofed local sender, a DNSBL-listed
  client, a forged HELO, a greylisted first attempt and a mail loop each get the expected reply.
- Coverage gate: the new packages join the existing ≥ 85 % gate.

---

## 9. Left to the builder

- Module layout under `asspng/checks/` and `asspng/auth/` (or similar), following the existing
  package style.
- The exact per-zone return-code tables, and verifying the default DNSBL zones still exist.
- The Perl-to-Python regex conversion and its notes; the HELO format rules as regex files.
- Subject normalisation details beyond 4.10, and VERP normalisation beyond 4.7.
- How the PTR resolver exposes the unconfirmed name.
- The Spamhaus DROP URLs and format.
- The order of checks within a phase (cheapest first; local checks before network checks).

---

## 10. Known limits and risks

- **SameSubject counts as v1 did:** any six messages with the same subject within an hour, from
  any senders, mark the subject for a year. Order confirmations with identical subjects from a
  shop to several local users can hit it. Mitigations: the skip file, 2b's whitelist, and the
  admin can lower the mode to `monitor`. `monitor` and `test` (like test mode) still add the
  IP score (core 5.2), so the admin also sets `checks.same_subject.ip_score` to 0 to keep the
  shop's server out of the penalty box. Kept because the user's v1 ran with it.
- **IP scores add up across messages.** Every check's IP score at the v1 valence goes to the
  penalty box, also in `monitor` and `test` mode. With `penalty_box.score_ttl` at v1's
  `BlackExpiration` of 3 hours (user, 2026-11-21) a correspondent with imperfect hygiene (a
  generic PTR, SPF `?all`) is boxed only for a burst of messages, not over days; the
  per-check IP scores stay as in v1. Forwarding hosts belong in `relay-networks.txt`,
  otherwise each forwarded message's SPF failure adds IP score to the forwarder.
- **DNSBL in block mode** rejects on a single listing in a weight-1 zone, as v1 did. A zone
  that starts listing everything (it has happened) would block all mail; the return-code checks
  and `dnsbl-error` catch the known cases, not a rogue zone.
- **The v1 regex files are from 2009–2014.** They are kept for the balance the user relied on;
  their hit rate on today's spam is unknown.
- **Threads cannot be cancelled.** A stuck pyspf call keeps its SPF lane thread until its
  own time limit; the lane bound limits the damage, per-network admission keeps it within its
  own network's lane share, and it never takes a thread of the parse (5.2); the regex searches
  run in worker processes, which are killed at their job's deadline (ruling R39).
- **Our own trouble: never a rejection; DMARC's and local_spoof's temperror tempfail
  (rulings R27, R34, R37a).** DNS trouble (ours or the sender's) never rejects legitimate
  mail. When the proxy could not evaluate a check with its own resources (threads, workers,
  the budget), the message is tempfailed with 451 4.3.0, never accepted as if checked and
  never rejected (5.2). Since R37a a DMARC `temperror` and a `local_spoof` without a pass but
  with a `temperror` input are tempfailed too, whatever their cause: the proxy can no longer
  tell its own lateness from DNS trouble reliably enough for a spoof decision. The cost is
  intended: a domain whose `_dmarc` or key DNS is broken (SERVFAIL, lame servers) gets 451
  until it is fixed, and its mail bounces after the sender's queue lifetime; so does mail
  whose SPF or DKIM DNS fails for an aligned domain. The other checks' DNS trouble stays
  neutral.
- **(a) Overload delays legitimate mail.** Per-network admission bounds what one client network
  can occupy, but under overload by many networks at once (or a network that holds its own
  share) a legitimate message can miss its deadline: it is answered 451 and delivered when its
  sender retries, not lost and not let through. A network is an IPv4 address (by
  `network.ipv4_prefix`) or an IPv6 /48 (by `checks.admission.ipv6_prefix`, ruling R35). The
  measured cost (R36 report, production sizes, pyspf ending each hanging job after its 4.8 s):
  for the SPF lane, eight networks with four idle sessions each (one `MAIL` whose SPF hangs)
  hold the 32 threads; a later network's job then gets its thread about 4.6 s after its
  `MAIL`, which leaves pyspf about 0.35 s before the result is due. A legitimate evaluation
  that takes longer (0.5 s: an uncached include chain) is then answered 451; an instant one
  still gets 250, after 4.6 s; with seven such networks a free thread remains (250 for both).
  So the cost for real SPF times is eight networks and 32 sessions, repeated every 4.8 s (R35
  counted 40 networks and 64 sessions with an instant legitimate evaluation). One /48 alone
  holds one share (64 sessions of one /48: 250). For the DKIM workers it is
  `checks.dkim.processes` networks (4) keeping them busy with work they can force (a valid
  signature of their own over a large body: 1.6-5.5 s per 50 MiB message with two variants),
  for the parse `pool.threads / checks.pool.per_network` networks (4), and for the regex
  workers `checks.regex.processes` networks (4) whose content keeps a rule file slow (a job
  ends at its check's budget, 1 s by default). A share
  is a hard cap, also on an idle host: a network never runs more than its share while the
  rest of the pool is free. Hosting co-tenants share one: providers assign their customers
  /64s out of shared /48s, so one rented machine can keep its /48's single DKIM job
  (`checks.dkim.per_network` 1) and its check-pool share busy with work it forces, and its
  neighbours' mail is tempfailed while that lasts; a provider whose outgoing servers share one
  /48 likewise gets one share (one DKIM worker for its whole burst of large messages). An admin
  can raise `checks.admission.ipv6_prefix` (at most 64). A sender that retries from another network, or after the load
  passed, is checked in full. A legitimate network that sends many large messages at once
  queues behind its own jobs too (smallest first, aged after half the budget): its large
  messages may be tempfailed and retried.
- **(b) DNS-level overload tempfails DMARC-protected mail.** A resolver saturated by many
  networks' queries (key lookups, `_dmarc`, SPF, DNSBL) drops or delays everyone's queries:
  the lists and the sender domain stay neutral, but DMARC's and `local_spoof`'s `temperror`
  is the 451 (R37a), so mail from domains that publish DMARC, and from local domains, is
  delayed until the resolver recovers.
  Size the local resolver (installation guide): each session may keep up to
  `checks.dkim.max_signatures` key queries (5), two `_dmarc` queries per author domain (up to
  10 domains), one query per DNSBL and RWL zone (7), the sender domain's MX, A and AAAA (3) and
  the PTR lookups outstanding, plus one query per running SPF evaluation (at most
  `checks.spf.threads`, 32): about 40 per session at worst, about 20 with one author; at
  `limits.instance.concurrent` (500) that is up to 20 000 outstanding queries. With unbound,
  `num-queries-per-thread: 4096` and `outgoing-range: 8192` per thread (Debian's defaults are
  1024 and 4096) on two threads cover the worst case.
- **(c) Malformed authors fail DMARC (ruling R37b).** A message whose `From` fields name no
  usable author (absent, empty, a group without members, an address literal, an address
  without a domain, a domain that does not normalise to LDH labels, more than 10 distinct
  domains, also an encoded word that hides the `@` in values longer than 4 KiB) fails DMARC
  with `reject`: 550 under the policy action, the reject score under `score`. A legitimate
  sender with such a `From:` (an underscore in its domain, a list of eleven companies, an
  author without any address such as `From: root`, a subdomain longer than 246 characters)
  is refused under the policy action. An unquoted comma in a display name (`From: Doe, John
  <john@example.org>`, common in mail that scripts build) is read as the address alone
  (R37 review N1). A local author in a malformed set is a `local_spoof` hit even when its
  own DKIM signature passes: a local domain's legitimate mail with an eleven-domain `From:`
  scores 45 under the default score action (dkim −5, dmarc 30, local_spoof 20). Any `local@domain` candidate counts as an author: also in
  a comment, a display name or an unparsable list, with blanks before the colon (`From :`),
  in raw UTF-8, and within 4 KiB in a decoded encoded word when nothing else names an author
  (4.6). An encoded word next to another author is not decoded for candidates (it would make
  a third party named in a display name an author and fail legitimate mail):
  `From: =?utf-8?b?…bank…?=, <x@attacker>` is evaluated for the attacker's domain only
  (review N8, ruling R35). A `From` field whose name carries other characters (`Fromage:`,
  `Resent-From:`) is no author field. Out of scope, like a display name that imitates a
  bank (N8): a homoglyph domain that IS valid IDNA (Cyrillic `а` for Latin `a`) is a
  different, registrable domain, evaluated as itself; showing it so that a reader notices
  is the MUA's task. So are visible confusables beyond the skeleton's eight dot look-alikes.
- **(d) The transaction's check modes are the first accepted recipient's (spec 4.11).** If a
  recipient's policy has SPF or DKIM off and DMARC on, a sender that lists that recipient
  first gets the off check's neutral exit (DMARC and `local_spoof` neutral for missing
  evidence) for every recipient of the transaction (R37 review N4).
- **(e) `_dmarc` records are read more strictly than RFC 7489's ABNF.** `v = DMARC1` (blanks
  around `=`) and `V=DMARC1` (the tag name in another case) are no record (`none`), and
  DMARCbis `np=` is ignored; only the domain owner can publish such a record (R37 review
  N5).
- **(f) The default `dmarc.action = score` does not reject on `p=reject` by itself** (R38c
  review N2). A DMARC failure with `p=reject` adds DMARC's fail score (30); it refuses the
  message only together with other scores, such as an SPF fail. Relayed mail with no origin has
  no SPF evidence (ruling R38b), so no SPF fail score either: a bank spoof through a relay
  whose `Received` field cannot be read is delivered with 30 points under the default
  action. Deployments that want `p=reject` enforced set `dmarc.action = "policy"`.
- **Replayed genuine signatures and own valid signatures on a host short of CPU.** A signature
  whose `b=` verifies is the only one whose body is hashed. A sender that signs (or replays a
  genuine signature with `l=` over) an adversarial 50 MiB body makes the worker hash it, at
  most `checks.dkim.max_body_variants` times: two such relaxed variants of one blank every two
  bytes took 4.9 s here, 9.6 s on a CPU shared with a CPU-bound process, within the 11.15 s the
  worker keeps; on a host shorter of CPU its local or aligned signature can be cut, and that
  message is tempfailed (it was `temperror`, neutral, before R34).
- **A worker that dies on a message tempfails it on every retry.** A worker that crashes (a
  dkimpy or python3-regex defect, the kernel's out-of-memory killer) leaves its job not
  evaluated, so the same message would be tempfailed until its sender gives up. No such message is known; the memory
  limits (installation guide) leave room for the workers' peaks.

---

## 11. Decision log

| Decision | Reason |
|---|---|
| Carry over all v1 checks with v1 defaults; enable those v1 shipped off | User: none was off in production, and the set worked as a whole (2026-11-18) |
| Split subproject 2 into 2a (checks) and 2b (lists and trust) | Size; 2b builds on 2a's authentication results |
| Debian pyspf and dkimpy in a bounded thread pool; own DMARC | User chose approach 1 (2026-11-18) |
| `dmarc.action = score` default, `policy` optional per default, domain, mailbox | User (2026-11-18): admins may choose to follow the sender's policy |
| Spamhaus error codes neutral plus alert | v1's trap of treating them as listings |
| Most checks decide in HEADER, lookups start at CONNECT and MAIL | Per-recipient policy known, 2b `From:` whitelist can skip them, no added latency |
| Regex matching with `python3-regex` timeouts | v1's regexes on untrusted mail must not block the event loop |
| `Authentication-Results` added, ours removed from input | Standard interface for Sieve, clients and later stages |
| Dead services dropped (SenderBase, GRIP, SORBS) | They no longer exist |
| DKIM pass −5, fail 5 (my call) | Symmetric with v1's SPF pass bonus; broken signatures are common on mailing lists, so the penalty is small |
| DMARC fail scores 30 / 15 / 0 for reject / quarantine / none (my call) | With SPF fail a spoof reaches the limit; forwarded mail with intact DKIM still passes |
| RWL bonuses 0 / −5 / −10 / −15, medium and high skip greylisting (my call) | v1 had no RWL score; DNSWL trust levels map naturally |
| Postfix assistant removes postgrey and Postfix DNSBL with 2a; rspamd after 2b (my call) | Remove only what the installed ASSP-NG replaces (decisions doc 10) |
| SPF `temperror` (also pool busy and timeout, which are not evaluated since R34) and DKIM results that are all `temperror` are neutral; DMARC and `local_spoof` never fail without definitive evidence (ruling R27, final review) | Our own DNS trouble or a full pool must never score, penalty-box or reject (anti-goal 1) |
| `penalty_box.score_ttl` defaults to 3 h, v1's `BlackExpiration`; per-check IP scores unchanged (user, 2026-11-21) | With 24 h, IP scores at the v1 valence added up across days and boxed regular correspondents |
| DKIM verification in worker processes; one body hash per variant, at most `checks.dkim.max_body_variants`; `checks.dkim.timeout_ms` 8000 (ruling R31, user 2026-11-22; the budget was 12000 in R33 and is 15000 since R34) | dkimpy holds the GIL while it works on a message: in a thread one large message froze every session, and forged signatures could cut the aligned evidence to `temperror` |
| Load a sender can create never makes its own spoof "not evaluated": DKIM key lookups in the proxy, `b=` before the body hash, per-network admission to the DKIM workers and the check pool, one outstanding SPF job per session, self-inflicted delays counted as no evidence; `checks.dkim.timeout_ms` 12000 (ruling R33, user 2026-11-25; the self-inflicted rule is superseded by R34) | The R31 review showed four tiny messages with hanging key lookups, CPU contention, or one session's MAIL/RSET cycles letting a `p=reject` spoof through as `dmarc=temperror` |
| Several authors: a failure with `reject` decides, another failure only when no `temperror` author has an unknown or stricter policy, else the `temperror` (the 451); an author whose `_dmarc` name cannot exist (over 253 characters) is malformed (R38a); every `xn--` label of an author must be a valid A-label, and the skeleton reads `xn--` labels decoded and keeps only letters, digits, marks, `-` and `.` (R38); without an originating address SPF is `none`, not "not run", so DMARC decides on DKIM alone (R38b); the relay origin is read only from a strictly shaped `Received` field: each layout's grammar up to the MTA's own `by`, plain tokens for every name the client or DNS chose, the literal where the MTA writes it, no further `by` (R38d, replacing R38c's depth-0 `by` counting after the R38c review's N1: an unbalanced `(` in the HELO let the payload after the MTA's `by` choose the origin again); Postfix's TLS comment with the curve or size after its names (R38e); a `HELO`/`EHLO` comment is never the reverse name, CommuniGate's form reads its leading address (R38f) (ruling R38, user 2026-12-03) | The R37 review: a second author with `p=none` beat the bank's `temperror` (C1, 250 under policy, also without a stall); the R36 C2 shapes spelled as invalid A-labels were usable authors (C2); `HELO a by x` at a relay hid the origin and reached decision 1's neutral exit (I1); blank glyphs and trailing blanks escaped the skeleton (I2). Cost: legitimate relayed mail with an unreadable origin, aligned only by SPF, fails DMARC |
| DMARC's `temperror`, for any cause, is the 451, and so is `local_spoof` with a local author, no pass and a `temperror` input (R37a); LATE stays a diagnostic (maillog `late`, `dns_late`), only an end-of-DATA check's wait for its job is not evaluated when LATE, a LATE DNS answer reads as `error`; the monitor counts a stall in progress; an author set that is not usable fails DMARC with `reject` (`malformed-author`, never `permerror`), and `local_spoof` reads malformed authors by skeleton, more than 64 a hit (R37b); `same_subject`'s store floor after the parse; maillog fields for `sender_domain`, `dnsbl`, `rwl`, `ptr` (ruling R37, user 2026-11-30: "rules for whole classes") | Every review since R33 found new routes in two classes: the proxy's lateness read as DNS trouble (the R36 review: two name servers and a stall just after a lifetime, routes A, B, C 250 again) and an author the reader cannot use (one invisible character in the bank's domain: `permerror`, 250 under policy). R37 closes both classes by outcome, so the classification no longer has to be perfect. Cost: a domain with broken `_dmarc` DNS gets 451 until fixed |
| Timer-decided outcomes are lateness-aware: a loop-lag monitor (50 ms heartbeat, the last 256 stalls, `loop_stall` at 250 ms); LATE (fired 100 ms after its deadline, or 100 ms of stall in its window) is the resolver status `late` and not evaluated at the end of DATA for a DKIM key of rank 0/1, any `_dmarc` lookup and every end-of-DATA check's own wait; R35's `timeouts.dns` guard removed; the author reader deduplicates raw domains before IDNA (at most ten IDNA calls per message) and normalises with IDNA 2008 (`python3-idna`); the pooled parse reads obsolete field names; `same_subject`'s state calls are bounded and a slow store is neutral (ruling R36, user 2026-11-29) | The R35 review: a stall made the resolver's own lifetime timer turn delivered answers into DNS trouble (C1: three spoof routes delivered), the IDNA codec over raw UTF-8 authors was the stall (C1(a)), IDNA 2003 read `großbank` as `grossbank` (N2), `X-Foo : bar` hid the subject and the MIME body (I1), and a slow Redis answered every message 451 (N5) |
| Engine lateness is not evidence: an engine-level timeout or full pool, a missing SPF or DKIM result that did not positively not run, a key lookup pending at the keys budget (rank 0/1) and the worker's deadline cut are not evaluated; the on-loop author work is linear; the author reader reads obs-from, UTF-8 and (without another author) encoded words; IPv6 admission by `checks.admission.ipv6_prefix` (48); smallest-first DKIM jobs age after half their budget; `MemoryHigh=832M`; `same_subject` skips an affected transaction (ruling R35, user 2026-11-28) | The R34 review: a crafted header stalled the loop 2.5-6 s and the stall turned "unevaluated" into neutral (C1); `From :` and a raw UTF-8 IDN author hid the author (C2, I1); 64 idle sessions of one /48 tempfailed everyone (I2) |
| A message the proxy could not check because of its own resources gets `451 4.3.0 Message could not be checked now, try again later` when a check that needs the missing evidence is in block or score mode (as Postfix's `milter_default_action = tempfail`); R33's self-inflicted outcomes are removed; SPF gets its own thread pool and a session's next transaction waits for its previous SPF job; one author reader on the event loop and DMARC for every author domain (strictest policy); a network's smallest DKIM message first; `checks.dkim.timeout_ms` 15000 (ruling R34, user 2026-11-27: tempfail what cannot be checked in time) | The R33 review: R33's SPF `none` scored better than the evaluation it replaced (B1), four networks still switched DMARC off through the shared pool (B2), the per-session rule and the self-inflicted DKIM rule rejected legitimate mail (B3, B4), a held-back parse scored as clean (B5), and a second author made a spoof's DMARC `permerror` |
| A regex job whose function ran and that overran the wait for it counts the hits found by the end of the wait, as a job that returned then, judged by review N1 from when it began; a job whose function never ran is "no thread in time"; a LATE wait or a stall in the job's window is not evaluated (`regex_overrun` in health; superseded by R39: a worker still searching at the job's deadline is killed and its job is the cut it is, `regex_overrun` is gone) | python3-regex counts its timeout in process CPU time and returns 0.2-0.5 s late (unbounded) under load from other processes; that was a 451 for content the job had in time to search (2026-12-06, user: no 451 for an overloaded regex search). Cost: on a CPU-loaded host a sender whose content makes a rule slow (shipped `bomb.txt` lines 44 and 68 on a long run of "a") keeps that file's later rules and the later files unsearched, where the 451 came before (the deadline path already did this when the late search returned just before the wait ended) |
| The regex content searches run in `checks.regex.processes` worker processes (`checks.regex.per_network` jobs per network), searching with `concurrent=False`; a regex library has a version (a hash of its rule sources, weights and line numbers), a worker gets the sources only for a version it lacks, compiles them and keeps two; the worker reports each step and hit as it happens and is killed at the job's deadline, whose job is then the cut it is (the overrun path and `regex_overrun` are gone); results, scores, reasons and the order of rules and files unchanged; the on-loop searches over short texts stay in the proxy (ruling R39, user 2026-12-06: "Regex v procesoch") | In the proxy's threads each rule re-took the GIL after its search and waited for the switch interval while another thread ran Python code: the shipped `bomb.txt` over 64 KiB took 11-15 s instead of 35 ms and a body with "quality rolex" (`bomb.txt:402`) was NEUTRAL; holding the GIL for every rule made the event loop wait up to 58 ms with eight jobs and cut throughput to 40 %, holding it adaptively cascaded (85 ms), a combined alternation per chunk of rules was 4-6 times slower. Cost: four more processes, about 16-27 MiB each charged to the service (`MemoryHigh` 960M, `MemoryMax` 1152M; 1056M and 1248M since its review), a job's round trip through a driver thread (0.4 ms for short texts, a few GIL hand-offs in the proxy), a fork and a compile of the rules (about 0.13 s of CPU) for every worker killed at a deadline and at each worker's first job after a rule edit (which counts as that job's wait), and a worker that dies on a message tempfails it on every retry |
| A worker that is compiling is never killed for a job's deadline: the job is "no worker in time" and the worker skips it once compiled; a compile has its own bound (10 s, then the worker is replaced and the failure logged); the rule sources go to idle workers at once at a reload and to a busy one after its job; a job read after its wait whose reports the driver had not read to their end is not evaluated; the driver enforces the deadline itself (no kill-timer thread), reads through the Connection, and turns its own failures into a failed job; the DKIM pool's kill timer starts inside the job's `try` and is joined after its cancel (ruling R39b, review of R39, 2026-12-09) | Review I1: killing a compiling worker at a job's deadline left a library that compiles longer than a job's window (a few thousand rules on a slow or loaded host, or a short `timeout_ms`) never compiled under load, its successor killed by the next job, so every regex check was a 451 for as long as mail came; M2 to M5: a late driver's unread reports read as content, a kill timer firing into the next job, an exception read as no hit, a closed descriptor read after its number was reused. Cost: a compile (about 0.13 s for the shipped files, more for large lists) still leaves that worker's jobs not evaluated while it lasts, and a pathological library holds a slot for up to 10 s per attempt |
