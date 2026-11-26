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
  Ed25519), `python3-authres` (1.2.0), `python3-regex` (2024.11.6), and the data package
  `publicsuffix`. `install.sh` and the CI package lists gain them.
- Existing engine semantics (core spec 5.1, 5.2): modes `off | block | monitor | score | test`,
  `[message, ip]` scores, `scoring.limit` 50, `scoring.warn` 35, checks run cheapest first in a
  phase, errors and timeouts are neutral.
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
| `dmarc` | (new) | HEADER | score, see 4.6 | fail with `p=reject` 30 / 0, `p=quarantine` 15 / 0, `p=none` 0 / 0 |
| `local_spoof` | DoNoSpoofing, DoNoValidLocalSender | HEADER | score | 20 / 20 |
| `dnsbl` | ValidateRBL | HEADER | block | listed 100 / 100, partial 50 / 50 |
| `rwl` † | ValidateRWL | HEADER | score | bonus by trust level, 4.9 |
| `tls_bonus` | tlsValencePB | HEADER | score | −10 / 0 |
| `same_subject` | DoSameSubject | HEADER | score | 150 / 150 |
| `mail_loop` | detectMailLoop | HEADER | block | 0 / 0 |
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

The core engine needs three small additions:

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
pass. DKIM or SPF not evaluated (off, exempt, pool busy, timeout, a relayed message without an
originating address) or a temporary error is neutral, so the check needs `spf` and `dkim` on.
Work held back by the sending network's own load is not "not evaluated" (ruling R33, 5.2): its
DKIM signatures are `permerror`, its SPF `none` and its parse the header view, which is
evidence. Forwarding services and web forms that send as a local
domain keep working if the domain's SPF or DKIM covers them.

### 4.5 SPF and DKIM

**`spf`.** `check_host()` (RFC 7208) for the envelope sender's domain; for a null sender, for
the HELO name (RFC 7208 2.3). It runs in the check thread pool (5.2) and starts right after
`MAIL FROM` is accepted. The result is one of `pass, fail, softfail, neutral, none, temperror,
permerror`, each with its own score. A thread pool overflow or timeout counts as `temperror`,
which is neutral like every `temperror` (ruling R27: our DNS trouble never scores). A job
outlives its transaction (`RSET` only stops waiting for it), so a session has at most one SPF
job outstanding per client network (ruling R33): a new transaction's SPF while the previous
one still runs is `none` at once, and so is an SPF job that could not finish because it
waited for its own network's share of the pool (5.2). `none` is no evidence: DMARC can fail
on it, `local_spoof` hits on it.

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
needs no worker at all. The signatures are verified in this order (ruling R28b): those whose
`d=` covers a local domain, then those aligned with the `From:` domain, then the others; the
keys of the first two groups live in our DNS and the author domain's, which a forger cannot
slow down. A signature not verified by the end of the job (two margins before the budget) is
`temperror`. A `DKIM-Signature` field longer than 8 KiB, with a run of more than 64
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
that fails and a `bh=` that mismatches are both `fail`), except for a forged Ed25519 `b=` of
the wrong length, which is `permerror` without a body hash where dkimpy says `fail`; both are
definitive. The header is canonicalised once per message, the fields signed for `h=` are found
through an index, and an RSA key over 8192 bits or with a public exponent over 64 bits is
`permerror` before the key operation (a sender's own 5.5 KiB key record cost 6 s per
signature). What a sender can make a worker do is therefore bounded by what it can sign: the
body hashes of signatures that verify, its own (aligned only when `From:` is its own domain)
or genuine ones it replays, at most `checks.dkim.max_body_variants` per message.

The default budget, `checks.dkim.timeout_ms` 12000, was calibrated in a worker process
(R33 report): the reviewer's forged CPU route takes 0.17 s, 0.32 s on a CPU shared with a
CPU-bound process; the worst legitimate case, a 50 MiB message of text with two valid relaxed
variants, takes 2.7 s, 5.3 s on such a shared CPU, and the 8.9 s left after a full key budget
(3 s, the core resolver's `timeouts.dns`) cover it 1.7 times. What is guaranteed: a message's
own content and its sender's name servers cannot make the aligned or local evidence "not
evaluated" or cut it; load the sender's own network creates counts against its message as no
evidence (5.2). What is not: load from many networks at once, and replayed genuine signatures
on a host short of CPU (10). DMARC and `local_spoof` run after DKIM, so their own budgets
start once its result is in.

### 4.6 DMARC

In-house, following RFC 7489:

- **Author domain:** exactly one `From:` field with exactly one address. Anything else gives
  `permerror` and no policy (v1 has no equivalent; the score is that of `none`).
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
  rejects, on missing or temporary evidence. Late `_dmarc` answers are `temperror` too. Work
  held back by the sending network's own share of the pools is evaluated without evidence
  (ruling R33): SPF `none`, the unverified DKIM signatures `permerror`, and a held-back parse
  gives the header view, from which the author domain is read (5.2). DMARC then fails when the
  author domain publishes a policy.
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
through the score, while a forwarded message with an intact DKIM signature passes DMARC.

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
  `zen.spamhaus.org=>1`, `bl.spamcop.net=>1`, `dnsbl-1.uceprotect.net=>2`,
  `bl.spameatingmonkey.net=>1.2`, `b.barracudacentral.org=>1`, `v4.fullbogons.cymru.com=>1`. The
  builder checks that each zone still exists before shipping the default and documents
  Barracuda's free registration.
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
whatever its number of recipients. State in the state store. The v1 counting is kept as is;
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
  `regex.max_body_bytes` (64 KiB) in total.
- **Matching uses `python3-regex` with a timeout** (`regex.search_timeout_ms`, 250 ms per
  file and message, run in the check thread pool). A timeout stops that file's search, is logged
  with the file and line number, and counts the hits found so far.
- **Shipped content:** v1's default files, converted from Perl to Python regex syntax. A pattern
  that cannot be converted faithfully is dropped and listed in the conversion notes. The files
  are installed only if absent, so the admin's edits survive upgrades.
- Patterns that no longer compile after an edit are reported by `assp-ng config check` with file
  and line, and are skipped at runtime with a warning.

### 4.11 Settings

All checks get the standard `checks.<name>.mode|msg_score|ip_score|timeout_ms`, recipient-level
except `early_talker` and `droplist` (system, decided before any recipient exists). The timeout
counts from when the check starts waiting for its lookup, so prefetched results are usually
ready. Default timeouts: `dkim` 12000 ms (ruling R33, 4.5); `spf`, `dnsbl` 5000 ms; `dmarc`,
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
| MAIL FROM accepted | SPF (check pool), MX and A/AAAA of the sender domain |
| end of DATA | DKIM key records (core resolver), then DKIM (DKIM worker processes); DMARC record of the `From:` domain |

Checks await the task they need with their own timeout. A task that is not needed (the
transaction ended, the session closed) is cancelled. The core's resolver settings and timeouts
apply. For a relay connection (5.4) the IP-based lookups start once the originating address is
known, at end of DATA.

### 5.2 Check thread pool and DKIM worker processes

pyspf, the message parse and the regex searches are synchronous. They run in one dedicated
`ThreadPoolExecutor` with `pool.threads` threads. At most `pool.queue` jobs wait. A job that
cannot be queued, or exceeds its check's timeout, is abandoned: the check result is the
temporary-error outcome, and the thread finishes in the background (Python threads cannot be
stopped; the pool bound keeps them few). pyspf does its DNS through dnspython with the system
resolver; its per-query timeout is set from the check timeout.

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
the results it reported count, the rest are `temperror`, and a new worker takes its place. The
deadline runs from the prefetch, so it also runs while the job waits for a worker: a job that
gets none before its deadline is not evaluated, unless its own network held it back (below).
Measured with a 50 MiB message: the event loop never lagged more than 1 ms.
Memory: each busy worker holds one message (up to `max_message_size`) and a few MiB for the
body hash pieces (96 MiB peak with a 50 MiB message, 31 MiB idle); the proxy holds one 1 MiB
chunk per job.

**Per-network admission (ruling R33).** Every job of the check pool and of the DKIM pool counts
for a client network: the network of the client address (`network.ipv4_prefix`,
`network.ipv6_prefix`), for a relay session the message's originating network (5.4), and the
relay's own network while that is unknown. A network may hold at most `checks.pool.per_network`
running jobs in the check pool (default a quarter of `pool.threads`, at least 1) and
`checks.dkim.per_network` (default 1) jobs in the DKIM workers. Its further jobs wait behind
its own, never in front of other networks' jobs: a freed thread goes first to a network that
runs nothing, then to the least recently served one, so another network's job waits at most
for the jobs running when it arrives. A job abandoned by its check keeps its network's share
until its function returns (a hanging SPF evaluation holds its own network's share, not the
pool). A job that did not finish in time after waiting, for more than half of its time, while
its own network held its whole share is self-inflicted: the sender's own load, counted against
its message as no evidence (DKIM: the signatures it did not verify are `permerror`; SPF:
`none`; the parse: the header view below). A job delayed by other networks keeps the neutral
outcome (`temperror`, not evaluated). The rule is decided from the job's own record, so another
network can never make a job self-inflicted.

The header view of a message whose parse was self-inflicted is read on the event loop from the
header block: the `From:` fields and their addresses as the parse reads them (a `From:` longer
than 4 KiB in all is read for its `local@domain` forms only, getaddresses on 256 KiB took up
to 0.4 s), and the `Received` fields; no subject, field list or text, so the content checks
find nothing.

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
  Read the address of its `from` part by the layout the relay MTA writes (ruling R25c): the
  word after `from` is the client's HELO and is skipped, the from part ends at the first `by`
  outside every parenthesised comment, and the address is the last address literal (not one
  that Exim writes right after `helo=` or `ident=`) or bare address filling a group
  (`(a.b.c.d)`, qmail's `(user@a.b.c.d)`) inside those comments; without one, a literal as
  the first word (Exim: `from [a.b.c.d] (helo=x)`). A loopback address (a content filter on
  the relay) or an address in the relay networks is a hop of the relay, so the walk goes on
  to the next field; the first other address is the origin. There is none when a field has no
  readable address, when that address is private, link-local, reserved, unspecified,
  documentation space or multicast (internal hops must be listed in `relay-networks.txt` to
  be walked past), when the fields run out (none at all, or only hops of the relay), or after
  20 fields;
- `dnsbl`, `rwl`, `droplist`, `ptr` and `same_subject` use the originating address, and their IP
  score goes to the originating network;
- `early_talker`, `helo_*` and the core's connection checks are not applied to the relay
  itself, and greylisting is skipped (the originating address is not known at `RCPT`);
- SPF is evaluated for the originating address.

When no originating address can be read, the IP-based checks are skipped for that message. For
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

- Maillog fields: `spf=`, `dkim=`, `dmarc=`, `dnsbl=`, `grey=`; check hits appear in the
  existing reasons.
- The debug tap (core spec 8.11) gets a `DNS` line per lookup (zone or record, result, time)
  and the existing `CHK` lines.
- Health counters: check pool and DKIM pool overflows, regex timeouts, DNSBL error codes.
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
- **Resource routes (ruling R33).** Each probe of the R31 review is a regression test through
  the proxy: tiny messages whose key lookups hang hold no worker; the forged CPU route at the
  default budget on a worker sharing its CPU with a CPU-bound process; MAIL/RSET cycles with
  hanging SPF cannot switch DMARC off; a legitimate message of another network is not delayed
  by an attacking network's queue; the self-inflicted rule end to end. Body hashes are counted,
  not timed.
- **SPF:** RFC 7208 behaviour through pyspf with fake records: each result, the HELO identity for
  null senders, timeouts and pool overflow mapping to `temperror`.
- **DKIM:** messages signed in the test with dkimpy (RSA 1024 and 2048, Ed25519), then altered
  header, altered body, missing key, revoked key, too short key, too many signatures.
- **DMARC:** alignment matrix (relaxed and strict, SPF and DKIM), organisational domain through
  a public suffix fixture, `sp=`, `pct`, `t=y`, missing and multiple `From:`, both
  `dmarc.action` values with recipient grouping.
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
- **Threads cannot be cancelled.** A stuck pyspf call keeps its thread until its DNS
  timeout; the pool bound limits the damage, and per-network admission keeps it within its own
  network's share (5.2).
- **DMARC and `local_spoof` fail open on our own trouble.** When SPF or DKIM was not evaluated
  or has a temporary error because of our DNS trouble, a full pool or other networks' load,
  both are neutral (rulings R27, R33): we never reject legitimate mail because we could not
  finish our own work. Work the sending network itself held back counts as no evidence (5.2).
- **Global overload by many networks.** Per-network admission bounds what one client network
  can occupy. Under overload created by many networks at once, a message delayed past its
  deadline by other networks' jobs keeps the neutral outcome, so DMARC and `local_spoof` stay
  neutral for it (fail open): the deliberate trade-off against rejecting legitimate mail on our
  own failure. "Many" is `checks.dkim.processes` networks for the DKIM workers (4 by default)
  and `pool.threads / checks.pool.per_network` for the check pool (4 by default), each keeping
  its jobs busy with work it can force: a valid signature of its own over a large body (about
  2.7-4.8 s per 50 MiB message with two variants), or SPF lookups of its own domain that hang.
  A network is an IPv4 address and an IPv6 /64 by default, and one IPv6 allocation holds many
  /64s.
- **Replayed genuine signatures.** A signature whose `b=` verifies is the only one whose body is
  hashed. A sender that replays genuine signed mail of a domain (the signed header fields
  unchanged, the body its own) makes the worker hash its body, at most
  `checks.dkim.max_body_variants` times. Two such variants over an attacker-chosen 50 MiB body
  took 4.7 s here, 9.1 s on a CPU shared with a CPU-bound process; with a lookup of its own
  hanging for the whole key budget the job keeps 8.9 s, so on a host that short of CPU the
  replayed signature can end `temperror` and DMARC (for that author domain) or `local_spoof`
  neutral. It needs genuine mail of the target domain carrying two signatures with different
  body variants over the same header fields.
- **The message parse races the message's own content.** The parse that gives DMARC its
  author domain reads at most 1 MiB, in at most `PARSE_TIMEOUT_S` (0.95 s); the worst content
  measured (25 000 MIME parts) took 0.34 s here. A parse that started in time and still did not
  finish (content, or a host short of CPU) is a timeout, not self-inflicted, so DMARC stays
  neutral for that message (R31 review, out-of-scope observation 2; ruling R33 covers the
  parse held back by its network's share).
- **The self-inflicted rule hits busy legitimate networks too.** A network that sends many
  messages at once (a provider's outgoing server, a relay whose originating addresses cannot
  be read) queues behind its own jobs; one held back past its deadline is counted as no
  evidence. DMARC then fails it only without an aligned SPF pass. Small messages take
  milliseconds in a worker, so this takes a burst of large messages from one network.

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
| SPF `temperror` (also pool busy and timeout) and DKIM results that are all `temperror` are neutral; DMARC and `local_spoof` never fail without definitive evidence (ruling R27, final review) | Our own DNS trouble or a full pool must never score, penalty-box or reject (anti-goal 1) |
| `penalty_box.score_ttl` defaults to 3 h, v1's `BlackExpiration`; per-check IP scores unchanged (user, 2026-11-21) | With 24 h, IP scores at the v1 valence added up across days and boxed regular correspondents |
| DKIM verification in worker processes; one body hash per variant, at most `checks.dkim.max_body_variants`; `checks.dkim.timeout_ms` 8000 (ruling R31, user 2026-11-22; the budget is 12000 since R33) | dkimpy holds the GIL while it works on a message: in a thread one large message froze every session, and forged signatures could cut the aligned evidence to `temperror` |
| Load a sender can create never makes its own spoof "not evaluated": DKIM key lookups in the proxy, `b=` before the body hash, per-network admission to the DKIM workers and the check pool, one outstanding SPF job per session, self-inflicted delays counted as no evidence; `checks.dkim.timeout_ms` 12000 (ruling R33, user 2026-11-25) | The R31 review showed four tiny messages with hanging key lookups, CPU contention, or one session's MAIL/RSET cycles letting a `p=reject` spoof through as `dmarc=temperror` |
