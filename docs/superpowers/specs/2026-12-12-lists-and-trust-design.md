# ASSP-NG — Subproject 2b: Lists and Trust — Design

| | |
|---|---|
| Status | Approved by the user on 2026-12-12 |
| Date | 2026-12-12 |
| Related | [Decisions for later subprojects](2026-11-14-later-subprojects-decisions.md) (sections 1 to 5), [Subproject 2a: v1 Checks](2026-11-18-v1-checks-design.md), [Subproject 1: Core SMTP Proxy](2026-11-12-core-proxy-design.md) |

The decisions document stays the source for everything it already settles. This design adds what
it left open and says how the parts fit the code of subproject 2a. Where the two differ, this
document wins and section 12 lists the difference. "(my call)" marks a choice the user has not
discussed; everything else is the user's decision.

---

## 1. Context

### 1.1 Why

Subproject 2a brought strict checks. Nothing yet tells the proxy whom its users trust, so a
partner with a badly configured server or an unlucky word in the text can lose a message. ASSP
v1 solved this with its whitelist: whoever a local user writes to is trusted. 2b brings that
"web of trust" back without v1's weakness, which matched plain sender addresses that anyone can
forge.

### 1.2 Goals

1. Mail from people the users write to survives the checks of 2a.
2. Trust is given only to a sender who proved their identity (SPF, DKIM, DMARC, or their IP
   address). Forging a listed address gains nothing beyond what 4.3 allows.
3. The admin manages every list from the command line, with the same grammar for all of them.
4. A message without any link to a list is processed exactly as today.
5. Users see which bounces do not belong to mail they sent.

### 1.3 Non-goals

- List management by end users (subproject 5, web interface). Until then a user adds trust only
  by writing to somebody.
- Import of ASSP v1 lists, `nodelayip` maintained from SPF records, the `bulkblock` list
  (subproject 3), BATV or SRS on our own outgoing mail.
- Per-recipient switches for "no checks for this mailbox": the settings of 2a already do this
  (`domain.d/`, `user.d/`).

### 1.4 Anti-goals

- A list that lets a forged sender through. That would be worse than having no lists.
- Trust rules spread over the checks, as in v1. They live in one place (section 5).
- A list that can turn the server into an open relay: no list grants relaying.

### 1.5 Constraints

As in 2a: Debian 13 packages only, English code and docs, no MySQL on the mail path, no work on
the event loop that grows faster than its input, every setting in the registry with its level.

---

## 2. Approaches considered

**How trust takes effect:**

| | Trust first | **Settle at the end (chosen)** | Each check asks itself |
|---|---|---|---|
| How | After SPF, DKIM and DMARC the proxy fixes the trust level; later checks are skipped or softened | All checks run as today; at the end the points of the checks that trust covers are taken back | Every check looks at the whitelist |
| For | Rules in one place; no work for trusted mail | Today's flow hardly changes; the log shows what the message would have scored without trust | Flexible |
| Against | The order of the checks changes | Immediate rejections must wait for the settlement; greylisting needs its own rule | Rules in fifteen places, v1's source of bypasses |

The user chose to settle at the end (2026-12-12). Its cost, deferred rejections, is limited to
messages that could be trusted at all (5.2).

**Stages.** One design, built and merged in two stages (my call), because the first one is useful
alone and is what the first test server needs:

1. **Lists and trust:** sections 3 to 7.
2. **Replies and bounces:** section 8.

---

## 3. Lists

### 3.1 The lists

| List | Entries | Effect |
|---|---|---|
| `whitelist` | addresses, domains | trust level *whitelist* (5.3) for an authenticated sender |
| `noprocessing` | addresses, domains | trust level *noprocessing*: an authenticated sender is never rejected as spam |
| `blacklist` | addresses, domains | rejection (section 6) |
| `redlist` | addresses, domains | never feeds the auto-whitelist (7.2) |
| `whitelistip` | networks | trust level *whitelist*; no greylisting; never any penalty-box points |
| `noprocessingip` | networks | trust level *noprocessing*; otherwise as `whitelistip` |
| `blacklistip` | networks | rejection (section 6) |
| `nodelayip` | networks | no greylisting, nothing else |

`noprocessingip` is new against the decisions document (my call): a sender whose domain publishes
neither SPF nor DKIM can only be identified by IP address, and v1 had the same list.

### 3.2 Entries and scopes

- **Address patterns:** `someone@example.com`, `@example.com` (the domain only) and
  `@.example.com` (the domain and its subdomains), stored in lower case and IDNA form. A pattern
  that covers a whole public suffix (`@.sk`, `@co.uk`) is refused.
- **Networks:** single addresses and CIDR ranges; a range with host bits set is refused.
- **Scope:** `server`, `domain:<local domain>` or `user:<local mailbox>`.
- **Optional expiry** (`--expires 90d`) and note (`--note`). Manual entries are permanent without
  an expiry.

### 3.3 Which entry wins

For one recipient and one sender identity exactly one entry is in effect:

1. the narrower scope: mailbox, then domain, then server;
2. within a scope the more specific pattern: address, then `@domain`, then the longest
   `@.parent`; for networks the longest prefix;
3. within both: `blacklist`, then `noprocessing`, then `whitelist`.

So a manual mailbox entry can override a server-wide blacklist entry. **Automatic entries rank
below all manual ones:** they count only when no manual entry is in effect. An address the user
writes to therefore never falls from a server-wide `noprocessing` entry to a plain whitelist
entry, and a blacklisted address never becomes trusted by itself (none is added either).

Adding a blacklist entry removes the whitelist and noprocessing entries it covers, at the same and
narrower scopes, each with an audit record. An expired or removed entry restores nothing.

### 3.4 Storage

One MySQL table, shared by all instances of one database:

```
list_entry(id, list, pattern, scope, source, note, expires_at NULL, created_by, hits, last_hit,
           created_at, updated_at, deleted_at NULL)         UNIQUE (list, pattern, scope)
  pattern  an address pattern, or a network in CIDR form for the IP lists
  source   auto | manual | import | web | learn
```

- Every proxy keeps all live entries in memory (measured: about 40 MiB per 100 000 entries, and 30
  MiB more for the seconds of the daily full read; the memory formula in the installation guide has
  this term).
- **Updates:** a Redis event after every change, plus an incremental read by `updated_at` every
  minute with a few seconds of overlap, on the database's clock. Deletion sets `deleted_at`, so
  the incremental read sees it; such rows are purged after 7 days.
- **Expired entries** stop counting at once and are purged nightly.
- **Snapshot:** like local domains, a file in `/var/lib/assp-ng` (mode 0640) is used when the
  database is down at start, so a restart never loses the blacklist. Without both, the lists are
  empty, the alert of the core is raised, and mail is checked as without lists.
- **Writes from the mail path** (automatic entries, hit counters) go to a bounded in-memory queue
  and are written in batches every few seconds. The writing proxy puts a new automatic entry into
  its own index at once, so a quick reply already benefits. A full queue drops hit counters first,
  then new entries, and counts both in health.

The lists say who writes to whom. They are personal data: the snapshot and the CLI are for root
and the service only, and `assp-ng whitelist del --all user:<mailbox>` erases a mailbox's entries.

### 3.5 Command line

```
assp-ng whitelist add partner@firma.sk                            # scope server
assp-ng whitelist add @firma.sk domain:example.sk --note "supplier"
assp-ng noprocessing add @bank.sk
assp-ng blacklist add @spam.example user:jano@example.sk --expires 90d
assp-ng redlist add info@example.sk                               # a web form's mailbox
assp-ng whitelistip add 203.0.113.0/24 --note "partner company"
assp-ng <list> del PATTERN [SCOPE] | list [SCOPE] | show PATTERN

$ assp-ng whitelist show partner@firma.sk
LIST       ENTRY             SCOPE                 SOURCE  EXPIRES     HITS  LAST HIT
whitelist  @firma.sk         server                manual  never         52  2026-12-12
whitelist  partner@firma.sk  user:jano@example.sk  auto    2027-12-11    14  2026-12-10
```

`show` lists every entry that covers the address, also those on other lists, in the order of 3.3.
Every change is written to the audit log.

---

## 4. Sender identities

### 4.1 Identities

| Identity | Taken from | Authenticated by |
|---|---|---|
| envelope | `MAIL FROM`, with a BATV `prvs=` tag removed and SRS decoded | SPF pass for exactly the domain of the address, unless it is an SRS address |
| author | the `From:` header, only when it names exactly one usable address | a DKIM signature aligned with it, or an authenticated envelope with the same address; DMARC must not fail |
| list | the `List-Post: <mailto:…>` address | an authenticated envelope that visibly belongs to the list (below) |
| network | the client's address; in a relay session the originating address | nothing else needed: it cannot be forged |

"Aligned" is DMARC's relaxed alignment (the same organisational domain). The rules below were
tightened on 2026-12-13, after attacks found while building them.

- **SPF proves the envelope address and nothing else.** It says that the domain's own servers sent
  the mail, and they control `MAIL FROM`. It proves the author only when both addresses are equal:
  a provider that forwards outside mail under an own address would otherwise vouch for a forged
  author at its domain.
- **In an SRS address (`SRS0`, `SRS1`) SPF speaks for the forwarder**, so it proves nothing here.
  The decoded address still counts for the blacklist and for status none.
- **DKIM proves the author and never the envelope**, because a signature covers `From:` but not
  `MAIL FROM`: any user of a shared provider could replay an own signed message with a whitelisted
  colleague's address in `MAIL FROM`.
- **A signature counts only when it covers what the reader sees:** not with a body length limit
  (`l=`), and not when the message has a `Subject:` or `Reply-To:` that it does not name in `h=`.
  Anyone could add text, a subject or a reply address to a genuine message. (DMARC itself is
  unchanged; that a signature must cover `From:` at all now holds for DMARC too.)
- **The author must be written plainly:** one `From:` field, in the form `name <address>` or
  `address (comment)`, no header line that starts with `From `, and none of `Subject:`,
  `Reply-To:`, `To:`, `Cc:`, `Date:`, `Sender:`, `Content-Type:` and
  `Content-Transfer-Encoding:` twice. Mail programs and verifiers read such headers differently.
- **The list identity is narrow on purpose**, because nobody checks `List-Post:`. The envelope must
  be in exactly the same domain, have status pass, and its local part must be one of the usual
  bounce forms of the list's name (`name-bounces`, `name-bounce`, `name-owner`, `owner-name`, each
  also with a `+` or `=` suffix). It counts only against **manual entries for the exact address**:
  at a provider that allows hyphens, anyone can register `partner-bounces` and claim a colleague's
  address that was learned automatically.
- Known limits: whoever can send as any user of a domain with the provider's consent, or controls a
  subdomain of it, can claim its addresses. A provider that signs the outside mail it forwards
  vouches for it. An old genuine message can be sent again unchanged, or with its
  `Content-Type:` or `Content-Transfer-Encoding:` replaced (a second one leaves no author), which
  large providers do not sign: somebody whose own text the correspondent once quoted in full could
  make only that text visible. A
  person's address that the admin whitelists at a provider with hyphenated names can be claimed as
  a list.
- `Reply-To:`, `Sender:` and `Errors-To:` are not identities.

### 4.2 Status

The envelope and the author are each **pass**, **none** or **fail**:

- **none:** the identity's own domain publishes nothing to check against: it has no SPF record, no
  DMARC record exists for it, and no signature is aligned with it. The proxy looks up the SPF and
  DMARC records of that domain itself, because the results of 2a may describe another domain
  (the one in `MAIL FROM`). These lookups run only for a candidate (5.1) and within the time
  budget of DMARC.
- **fail:** everything else, including a failed or late lookup. A check that is off gives no
  evidence: switching SPF off must not make forged addresses trustworthy.

### 4.3 From identity to trust level

For one recipient, over all identities:

| Match | Status pass | Status none | Status fail |
|---|---|---|---|
| `noprocessing` entry | *noprocessing* | *bonus* | ignored |
| `whitelist` entry | *whitelist* | *bonus* | ignored |
| reply to the recipient's own message (8.2) | *whitelist* | ignored | ignored |
| `noprocessingip`, `whitelistip` entry | *noprocessing (network)*, *whitelist* | | |

- The best level counts, in the order of the columns in 5.3.
- If a blacklist entry is in effect for the envelope or the author, the recipient has no trust.
- **If DMARC fails, the envelope and the author give no trust** (my call), whatever policy the
  domain publishes. Otherwise a customer of a trusted bulk-mail provider could send as any bank.
  The list identity still counts, because mailing lists break signatures routinely, and so do
  networks.
- **Several recipients:** the transaction gets the lowest level of its recipients. Recipients are
  not split for this.

---

## 5. Settling trust at the end

### 5.1 When

1. At the start of the HEADER phase the proxy looks whether the message is a **candidate**: whether
   it would have trust for at least one recipient if every identity passed. This needs only the
   in-memory index, and Redis when the message refers to another one. (The message's own level is
   still the lowest of its recipients, 4.3; but one recipient's trust protects the network, 5.5.)
   The waits for the memory of sent mail and for trust share one second for each message
   (2026-12-22). `same_subject` has its own wait, also of about a second, so a Redis that hangs can
   cost a reply or a bounce about two seconds in all (2026-12-23).
2. Without a candidate the message takes today's path. The only thing lists can still change for
   it is the IP score of a protected network (5.5).
3. With a candidate the checks run as today, but their results are only recorded: nothing is
   scored, marked or rejected yet.
4. After the last HEADER check the authentication results are final. The level is fixed for the
   rest of the transaction, and the HEADER phase is settled.
5. After the last BODY check the BODY phase is settled with the same level.

Settling the HEADER phase applies the recorded results in their order, leaving out or softening
what the level covers. The first rejection that remains is the answer, as it would be today. Then
the bonus is added (once per message) and the score limit decides. In the BODY phase the level is
known, so each result is covered as it arrives.

### 5.2 Deferral is limited to candidates

Only a candidate's rejections wait. The vast majority of spam has none and is refused at the same
moment as today. When a candidate turns out to have no trust, the sender gets the reply it would
have got without the lists.

### 5.3 What each level covers

| Checks | *bonus* | *whitelist* | *noprocessing* | *noprocessing (network)* |
|---|---|---|---|---|
| `dnsbl`, `same_subject` (later Bayes) | counts | **taken back** | **taken back** | **taken back** |
| `regex_black`, `regex_bomb`, `regex_header` | counts | **only scores** | **taken back** | **taken back** |
| `ptr`, `helo_format`, `sender_domain`, `early_talker`, `droplist` | counts | counts | **taken back** | **taken back** |
| `spf`, `dkim`, `dmarc`, `local_spoof` | counts | counts | counts | **taken back** |
| `helo_forged`, `spamtrap`, `mail_loop`, `blacklist`, `blacklistip`, `backscatter`, `mime_limits`, limits, penalty box (later antivirus, attachments, URLs, phishing) | counts | counts | counts | counts |
| Bonus | −30 | −30 | −30 | −30 |

- **Taken back** means the points, the noted rejection, the warning mark and the IP score. **Only
  scores** means that a rejection becomes the check's points.
- **`noprocessingip` also covers the authentication checks** (my call). The admin vouches for the
  machine itself, typically an invoicing service that sends as the user's own domain without being
  in its SPF record. An address entry never covers them.
- A new check belongs to the last row unless its author places it elsewhere, and a test enforces
  that every registered check has a place.
- The bonus is `trust.bonus`, 30 points. The limit is 50, so one unlucky hit is forgiven, but not
  everything at once. **The bonus never takes the total below the points of the checks that the
  level does not cover in the last two rows**, so it cannot pay for a failed authentication or a
  forged local sender.
- **Not evaluated (ruling R34):** a check that the level takes back no longer causes the 451. A
  missing SPF or DKIM result still does, because trust depends on it.
- Counters that a check keeps while it runs (SameSubject) count trusted messages as today.

### 5.4 Before DATA

Trust is settled only after DATA, so rejections before it stand, with these exceptions:

- **Greylisting** is skipped for a recipient when an envelope entry gives it *whitelist* or
  *noprocessing* and SPF has passed. Greylisting waits for SPF only when such an entry exists, at
  most half of its own time budget, together with its wait for the DNS allowlist. Senders
  authenticated by DKIM only are greylisted once, as any new sender.
- **Networks:** `whitelistip`, `noprocessingip` and `nodelayip` skip greylisting without waiting.
  A server-wide `whitelistip` or `noprocessingip` entry also skips the Spamhaus DROP check and
  an existing penalty-box block at connect, and the network collects no IP score. It does not
  skip connection limits (`exempt-networks.txt` does).

### 5.5 Trusted mail protects its network

A penalty-box block is decided at connect, before anyone knows who writes. A partner on a shared
server could so be locked out by a stranger's spam. The network is therefore protected (user,
2026-12-12). v1 had a similar 30-day "white box", but the next spam from the address removed it
from there, which would not help a partner on a shared server; here the protection stays.

- When a message reaches *whitelist* or *noprocessing* for at least one recipient through an
  authenticated envelope, author or list identity, its network is noted in the state store for 30
  days (`trust.protect_days`).
- SPF must tie the sender to that network: the envelope has status pass and, when the trust comes
  from the author, is in the author's domain. DKIM proves a message, not the server that delivers
  it: one genuine signed message, sent again, would otherwise protect a spammer's own server.
- A reply (8.2) never protects its network (2026-12-22): its secret is only a `Message-ID`.
- Message checks add no IP score for a protected network, also for that same message, so spam from
  it is refused message by message but never blocks the whole server.
- Abuse still counts: failed logins, address guessing, protocol errors and manual blocks work as
  today, and so do `blacklistip` and the Spamhaus DROP list.
- `assp-ng pb show` tells whether a network is protected, and `pb remove` also ends the protection.
- Known limit: a spammer to whom a user has written is on that user's whitelist and can protect an
  own server this way. Its mail is still checked and refused message by message.

### 5.6 What the admin sees

```
maillog:  ... score=10 untrusted=90 trust=whitelist(author,user) covered=dnsbl:50,regex_black ...
header:   X-ASSP-NG-Score: 10 (regex_black=40; trust=-30)
```

`untrusted` is the score the message would have had without the lists. `trust` names the level, the
identity and the scope of the entry, never the address. The fields are absent without a candidate.
A candidate that failed shows `trust=none(author:fail)`, which explains why a whitelisted sender
got no help; `trust=none(recipients)` means that another recipient does not trust the sender.

---

## 6. Blacklists

- **`blacklist`, envelope:** checked at `RCPT TO` before greylisting, without any authentication;
  `554 5.7.1` refuses that recipient only. The null sender is never matched. The decoded address
  (BATV, SRS) decides; the address as sent counts only when the decoded one has no entry for that
  recipient, so a listed forwarder is refused but a mailbox exception for its original sender wins.
- **`blacklist`, author:** checked in the HEADER phase. It rejects when the entry covers every
  recipient of the transaction, otherwise it adds `checks.blacklist.msg_score` (20; my call), so
  one user's blacklist cannot reject another user's copy.
- **`blacklistip`:** on the port 25 listener only, so a user in a blocked range can still log in to
  send. A server-wide entry refuses at connect, unless a narrower entry or a longer prefix on any
  of the IP lists touches the address; then, and for domain and mailbox entries, 3.3 decides at
  `RCPT TO` for each recipient. In a relay session the originating address is checked in the
  HEADER phase like an author.
- Both are normal checks with modes; the default is `block`. They add no IP score (my call): the
  admin already decided about the network.
- Known consequence: when a provider's envelope domain is blacklisted, its customers are refused
  at `RCPT TO`, before a whitelisted author could be seen. The documentation says so.

---

## 7. Auto-whitelist

### 7.1 When an address is added

A message adds its external envelope recipients when all of this holds:

- the sender is **authenticated with a name and password**. Mail from trusted networks adds
  nothing unless `whitelist.auto_trusted` is true for the sender's domain or mailbox;
- the envelope sender is a local address and, when there is a login, **in the same domain as the
  login** (my call). Otherwise one customer, or a thief with one stolen password, could fill
  another customer's whitelist. A login that is not an address feeds nothing;
- neither the envelope sender nor the recipient is on the redlist;
- the MTA accepted the message with `250`;
- it has at most 50 recipients;
- it is not automatic or bulk: no `Auto-Submitted:` other than `no`, no `Precedence:` of `bulk`,
  `junk`, `list` or `auto_reply` (also `auto-reply`, `autoreply`), no `List-Unsubscribe:`, no
  `X-Autoreply:` or `X-Autorespond:`, and its `Content-Type:` is not `multipart/report` (all but
  the first are my call). The last one is a read receipt or a delivery report: a spammer could
  otherwise whitelist itself by asking for a receipt, which some mail clients send by themselves;
- ASSP-NG did not mark it as suspicious, and it did not pass only because of test mode;
- no blacklist entry is in effect for the recipient in that scope.

Why trusted networks are excluded: web sites send confirmations to whatever address a visitor
typed into a form. A spammer could whitelist itself that way. If a webmail sends without logging
in, its users fill no whitelist until the admin allows it for their domain.

### 7.2 The entry

- Pattern: the exact address. Scope: the envelope sender's mailbox, or its domain or the server
  when `whitelist.auto_scope` says so.
- Expires 365 days after the last message to that address. Inbound mail never extends it.
- Existing manual entries are left alone.
- **Redlist:** a local address or domain on it does not feed the whitelist (an application that
  logs in with the password of `info@`); an external one is never added automatically. A manual
  whitelist entry for such an address still works.

---

## 8. Replies and bounces (stage 2)

### 8.1 What the proxy remembers and adds

For every **outbound message** (from an authenticated user or a trusted network, to at least one
external recipient, accepted by the MTA):

- it stores in Redis for 90 days, under a hash of the `Message-ID`, hashes of the envelope sender
  and of the recipients' domains, and whether the message meets the conditions of 7.1. No
  addresses are stored in the clear (my call). In detail (2026-12-22):
  - the key is `sent:<mark(id)>`, a hash whose field names are the marks: `mark(id, sender)` for
    every outbound message, and `mark(id, sender, domain)` for each external domain when the message
    meets the conditions of 7.1. A mark is the first 16 bytes of SHA-256 over its parts. So every
    address is hashed together with a `Message-ID` that Redis does not hold, and nobody can try
    addresses against the marks;
  - fields only add up: a second transaction or a second sender with the same `Message-ID` takes
    nothing away. One `Message-ID` holds at most 1000 marks; further ones are not remembered;
  - "meets the conditions of 7.1" means that the automatic whitelist was given this recipient. So
    with `whitelist.auto = false` new messages are not remembered for trust, and neither is the
    domain of a redlisted recipient. Replies to earlier messages stay trusted for up to
    `replies.days`, because the setting is read only when a message is sent. `trust.enabled = false`
    ends the trust at once, that of the lists too (corrected 2026-12-23);
  - a message with any `Resent-*` field is remembered for its sender, but for no domain
    (2026-12-23). The user only passed it on: somebody else wrote it and may have chosen its
    `Message-ID`, so a reply that names it must not be trusted. The sender is enough to recognise
    its bounce (8.3);
- it never changes a `Message-ID`, but adds one when the client sent none (my call): Postfix would
  add its own after the proxy, and replies to it could not be recognised;
- it adds the header `X-ASSP-NG-Thread-Token` with the signed token of the decisions document
  (5.2): `v1.<key id>.<day>.<mac>`, bound to the envelope sender, valid for 14 days.

**Incoming mail keeps a foreign token** (2026-12-22). Other `X-ASSP-NG-*` fields are removed from it,
but when the correspondent's server runs ASSP-NG too, its token must come back in our bounce. From
an authenticated or trusted client the token is removed as well.

The keys are in `/etc/assp-ng/token-keys` (0640, root:assp-ng), created by `assp-ng config init`, or
by `assp-ng token init` on hosts that were installed earlier (2026-12-22; the installer runs it).
`assp-ng config check` warns when others can read the file or its group can write it (2026-12-23).
`assp-ng token rotate` adds a new key and keeps the old one for at least 30 days (2026-12-23; first
15). It is refused while the clock is behind the date of the newest key. Instances that share mail
need the same file: `token rotate --no-reload` leaves the running proxy alone until the file is on
all of them, then all are reloaded (all 2026-12-22). Until then the old key goes on signing. With 30
days no valid token loses its key when the reload comes at most 15 days late. Without a usable key
no token is added and the check below is neutral as a whole, also for references (2026-12-23), with a
warning at start.

The start of the grace period (8.3) is in `<paths.cache>/tokens.json`, with the ids of the keys
(2026-12-22). It counts only while the key that signed last, the first id of the record, is still in
the key file: without it all tokens under way are worthless, and a new grace period starts. A running
proxy keeps the date when the record cannot be written. The record is removed when there is no usable
key. Losing it only starts a new grace period.

### 8.2 Replies

Whoever a user writes to is on the whitelist already. What is missing is the colleague: the user
writes to `info@firma.sk` and `jan.novak@firma.sk` answers. A reply gives trust (4.3) when all of
this holds (user, 2026-12-12):

- its `In-Reply-To:` or one of its last ten `References:` is a stored `Message-ID` of a message
  that met the conditions of 7.1 (see 8.1): a person wrote it, not a web form. A message that he
  only resent does not count (2026-12-23);
- the recipient is the one who sent that message. Other recipients of the reply get nothing from
  it;
- the envelope or the author has status pass, and its domain is one that message went to.

It adds nothing to the whitelist and protects no network (5.5). Known limit: at a public mail
provider "the same domain" is everybody, so there the secret is only the `Message-ID`, which the
correspondent may pass on.

**When Redis is down** (2026-12-22), the memory of the process still proves what was sent meanwhile.
The state store says whether its answer is complete, so that "not found" and "could not be asked"
differ, and what is missing from an incomplete answer is neutral. Complete means only that Redis
answered, not that the message was never sent: what was remembered during an outage is lost when
Redis is back. That is why references alone never reject (8.3).

### 8.3 Bounces and automatic replies

The check `backscatter` runs in the BODY phase on messages with a null sender and on automatic
replies (`Auto-Submitted: auto-replied`, `X-Autoreply:`, `X-Autorespond:`,
`Precedence: auto_reply`). It looks for proof that we sent the original:

- a valid token for the recipient, in the returned original headers (`message/rfc822-headers` or
  `message/rfc822`) or quoted in the first 64 KiB of the text;
- or a stored `Message-ID` in `In-Reply-To:`, `References:` or `Original-Message-ID:`, or in the
  returned headers (2026-12-23), whose stored sender is the recipient. In the returned headers it
  proves as much as in `In-Reply-To:`, and it helps when a server drops fields that it does not know.

A recipient in BATV form (`prvs=…`) is judged as the mailbox in it. A recipient in SRS form
(`SRS0=…`) is not judged: the message was only forwarded by this server and never had a token, and
the MTA checks such an address itself (both 2026-12-23).

| Found | Result | maillog |
|---|---|---|
| a proof | passes, no bonus | `backscatter=valid` |
| returned original headers without a proof | the mode applies: marked and 20 points, or the rejection | `backscatter=missing` |
| references without a proof | marked and 20 points, also in `block` mode | `backscatter=missing` |
| nothing to judge | 10 points, also in `block` mode | `backscatter=unknown` |
| returned original headers without a proof, and Redis is unavailable | marked and 20 points, also in `block` mode (2026-12-23) | `backscatter=missing` |
| references only, and Redis is unavailable | neutral | `backscatter=neutral` |
| no usable key, or only recipients in SRS form | neutral (2026-12-23) | `backscatter=neutral` |

- **Default: marked and delivered** (user, 2026-12-12). The check sets the warning mark itself, so
  the message always arrives with `X-ASSP-NG-Warning` and a mailbox filter can move it to Junk.
  The plan was to reach the warning level with 35 points, but that does not work: forged bounces
  come from well-configured servers, whose bonuses for TLS, SPF and DKIM pull them below it, and a
  real bounce from a badly configured server could reach 50 and be lost. The points are therefore
  only 20.
- Rejecting by default would lose real bounces for mail that web sites send through PHP straight to
  Postfix, which gets no token.
- **References alone never reject.** The store can have gaps: after a Redis outage, or for mail
  that did not pass the proxy.
- **An outage never rejects** (2026-12-23). While the answer of the store is incomplete, returned
  headers that name a `Message-ID` only score. Without a `Message-ID` there is nothing that the store
  could know, and the mode applies.
- **IP score** (2026-12-23): only returned headers without a proof add `checks.backscatter.ip_score`,
  and neither in the grace period nor in the case of an outage. The servers that send forged bounces
  also send genuine ones, and would otherwise be locked out for references and unjudged messages.
- A domain whose mail all goes through ASSP-NG, and has done so for at least 14 days (2026-12-23),
  sets the mode to `block` (`550 5.7.1` after DATA). The grace period does not cover a domain or a
  web site that joins later: it belongs to the key.
- **Grace period:** for 14 days after tokens were first enabled (recorded as 8.1 says)
  `block` acts as `score`, and the result is 10 points without the mark (my call), because every
  older message lacks a token.
- A message to several recipients passes only if the proof fits all of them.
- Trust never covers this check.

---

## 9. Settings

All are recipient level (default, domain, mailbox) unless noted. `whitelist.auto*` is resolved for
the local envelope sender.

| Setting | Default | Meaning |
|---|---|---|
| `trust.enabled` | true | false: lists and replies give no trust to this recipient's mail; blacklists still work |
| `trust.bonus` | 30 | points taken off at every trust level |
| `trust.protect_days` (system) | 30 | how long trusted mail protects its network; 0 turns it off |
| `whitelist.auto` | true | feed the auto-whitelist |
| `whitelist.auto_scope` | `user` | `user`, `domain` or `server` |
| `whitelist.auto_days` | 365 | lifetime after the last outbound message |
| `whitelist.auto_trusted` | false | also mail from trusted networks without login |
| `whitelist.auto_max_recipients` | 50 | larger messages add nothing |
| `checks.blacklist.*`, `checks.blacklistip.*` | `block`, 20 | mode and scores as for every check |
| `checks.backscatter.mode` | `score` | the standard check modes |
| `checks.backscatter.msg_score` | 20 | original headers or references without a proof |
| `checks.backscatter.score_unknown` | 10 | nothing to judge, and no proof in the grace period |
| `checks.backscatter.ip_score` | 0 | only for returned headers without a proof (8.3) |
| `replies.days` (system) | 90 | how long sent messages are remembered |

**Mode `test`** (2026-12-23): a hit that `block` would only score is logged as "would score" and no
longer noted as "would reject". Otherwise `backscatter` would report rejections that never happen.
This holds for every check with such hits.

---

## 10. Failure behaviour

| Failure | Effect |
|---|---|
| MySQL down | the index in memory keeps working; automatic entries wait in the queue |
| MySQL down at start | the snapshot; without one, empty lists and an alert |
| Redis down | changes arrive by the one-minute read; replies give no trust, except to what was sent during the outage; references are neutral; returned headers without a proof are marked and scored, never refused (2026-12-23; exception in 8.3) |
| Redis hangs | the waits for the memory of sent mail and for trust together end after one second (2026-12-22), that of `same_subject` after another one: about two seconds in all for a reply or a bounce (2026-12-23). The hanging counts as a failure of Redis (core design 6.2) |
| no usable token key | mail leaves without a token, `backscatter` is neutral, a warning in the log |
| SPF or DKIM not evaluated | 451 as today; trust is never assumed |
| an error in the trust code | the message is treated as having no candidate, counted in health |

---

## 11. Testing

- **The central invariants**, as property tests over generated messages and lists:
  1. without a candidate and a blacklist entry, and outside the `backscatter` check, replies,
     scores and headers equal those without this subproject;
  2. a candidate whose identities all fail gets the same reply as without the lists;
  3. the final score is never below the points of the checks the level does not cover in the last
     two rows of 5.3;
  4. no combination of forged headers reaches *whitelist* or *noprocessing*.
- **The attacks found while reviewing this design**, each as a regression test: `List-Post:` of
  another user of a shared domain; a bulk-mail customer sending as a bank; a forged author behind a
  `MAIL FROM` domain without SPF, also SRS-encoded; a login of one customer with another customer's
  envelope sender; a web-form confirmation used as a reply key; text appended to a message signed
  with `l=`.
- Also: BATV addresses, several `From:` fields, internationalised domains and lookalike forms (2a's
  rulings R37b and R38), relay sessions, a partner on a shared server that also sends spam.
- The index under load: 200 000 entries, lookup time and memory, an update while mail flows.
- Real MySQL and Redis in CI as today, including deletion, expiry, outage and restart.
- A security review before each stage is merged, as for 2a.

---

## 12. Differences from the decisions document

- Trusted networks no longer feed the auto-whitelist by default (user, 2026-12-12).
- `noprocessing` is defined: authenticated senders only, never rejected as spam (user,
  2026-12-12). `noprocessingip` is added.
- "Skips DNSBL and Bayes" becomes "their result is taken back at the end" (user, 2026-12-12).
- SameSubject is covered and the regex checks only score for a whitelisted sender (user,
  2026-12-12).
- Trusted mail protects its network from the penalty box (user, 2026-12-12).
- A reply is trusted from the whole domain the user wrote to, but only for that user (user,
  2026-12-12), not from the stored recipient only.
- The `List-Post:` identity needs an envelope that belongs to the list. The decisions document
  accepted any authenticated mail from the list's domain, which every user of a shared domain
  could forge.
- Bounces without original headers and unjudged automatic replies get 10 points; references alone
  never reject.
- `backscatter.mode = off | score | reject` becomes the standard check setting
  `checks.backscatter.mode`, where `block` is the rejection, so `monitor` and `test` work too.
- Messages with a null sender that are not delivery reports (vacation replies, read receipts) are
  also accepted on a stored `Message-ID`, and so are returned headers that contain one (2026-12-23).
- The token of a foreign ASSP-NG stays in incoming mail (2026-12-22), and bounces to SRS addresses
  are not judged (2026-12-23).
- Old keys stay for at least 30 days, not 14 (2026-12-23).

---

## 13. Other work in this subproject

- **Postfix assistant:** with stage 1 installed it may propose removing rspamd, as 2a announced.
- **Documentation:** the lists, what trust covers, web forms and the redlist, webmail without
  login, bounces of web sites, keys, and the personal data in the lists.

## 14. Left to the builder

Module layout, the index structure, batch sizes, the exact queue bounds, the order of the two new
checks within their phases beyond what section 6 fixes, wording of log lines and replies, and how
the check table of 5.3 is expressed in code.
