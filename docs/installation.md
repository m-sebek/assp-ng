# Installation (Debian 13)

This guide installs ASSP-NG in front of an existing Postfix on Debian 13 (trixie). ASSP-NG uses
only Debian packages: no pip, no virtualenv, no Docker. It is the only spam filter on the host
(see [DKIM signing](#dkim-signing) for what that means for outbound mail).

## Release-blocking items

The design leaves three details that **must be confirmed on the test server before the first
release**, because they depend on real Postfix and ISPConfig installations. Until then, treat the
Postfix assistant output as a proposal that you read and check by hand.

- **The `postfix@-` unit.** Debian starts Postfix through `postfix.service`, which wraps the
  per-instance unit `postfix@-.service`. Confirm which unit `assp-ng postfix apply` must restart
  and reload on Debian 13, and that the restart ordering (Postfix first, then ASSP-NG) holds.
- **Real `postconf -M` and `postconf -P` captures.** The assistant reads `master.cf` services
  with `postconf -M` and per-service parameters with `postconf -P`. Capture the real output of
  both on the test server (plain Debian and an ISPConfig host) and confirm that the parser and
  the rendered plan match it.
- **The ISPConfig template mechanism.** ISPConfig regenerates the Postfix configuration during
  updates, so the assistant's changes must be stored through ISPConfig's custom template
  mechanism. Confirm the exact mechanism and file locations for the installed ISPConfig version.

## 1. Install the program

Run the installer as root from a checkout of the repository:

```
sudo ./packaging/install.sh
```

It is safe to run again. It:

1. installs the runtime packages (`python3-dnspython`, `python3-redis`, `python3-pymysql`,
   `python3-sqlalchemy`, `python3-alembic`, `python3-systemd`, `python3-cryptography`,
   `python3-tomlkit`, and for the v1 checks `python3-spf`, `python3-dkim`, `python3-authres`,
   `python3-regex`, `python3-nacl`, `python3-idna` and the data package `publicsuffix`);
2. creates the `assp-ng` system user and group;
3. creates `/etc/assp-ng` (`root:assp-ng`, mode 0750) with `domain.d/`, `user.d/` and `tls/`;
4. copies the code to `/opt/assp-ng` and installs the `/usr/local/bin/assp-ng` command;
5. installs the systemd units, the logrotate configuration and the certbot deploy hook;
6. creates `/etc/assp-ng/assp-ng.toml` from the example and `default.toml` with
   `assp-ng config init`, but only if they do not exist yet. Existing files are never changed.
   Files are `root:assp-ng`, mode 0640;
7. creates `/etc/assp-ng/token-keys`, the secret key for
   [bounces](#bounces-and-automatic-replies), if it does not exist yet.

It does not touch Postfix, it does not create database users, and it does not start the service.

## 2. Database

Create the database and its user in MariaDB. Replace `PASSWORD` with a strong password:

```
CREATE DATABASE asspng CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'asspng'@'localhost' IDENTIFIED BY 'PASSWORD';
GRANT ALL PRIVILEGES ON asspng.* TO 'asspng'@'localhost';
FLUSH PRIVILEGES;
```

Put the same password into `database.url` in `/etc/assp-ng/assp-ng.toml`, then validate the
configuration and create the tables:

```
assp-ng config check
assp-ng db upgrade
```

`assp-ng config check` validates every file in `/etc/assp-ng`. `assp-ng config doc` writes the
reference of all settings.

After every update of the program run `assp-ng db upgrade` again, before you restart the service. It
changes nothing when the tables are up to date.

A database on another host must be reached over TLS with a password: the configuration is
refused otherwise. Give the TLS options as `ssl_*` query parameters of the URL, for example
`mysql+pymysql://asspng:PASSWORD@db.example.com/asspng?ssl_ca=/etc/ssl/certs/ca-certificates.crt`.
A loopback host (`localhost`, `127.0.0.1`, `::1`) or a Unix socket (`?unix_socket=...`) needs
no TLS.

## 3. Redis persistence

ASSP-NG keeps rate counters, penalty-box scores and the memory of sent messages in Redis. That
memory takes the most space: about 20 MB for a server that sends 1000 messages a day to outside
addresses, about 1 GB for one that sends 50 000 (see
[performance.md](performance.md#sent-messages)).

Redis serves requests while it persists data, because a forked child process writes the RDB
snapshots. Only the fork itself stops Redis for a moment, and the more data, the longer. With 1 GB
it took 20 ms on a development machine (2026-12-23); a virtual machine may need longer.
`redis-cli info stats` shows the last pause in microseconds (`latest_fork_usec`). ASSP-NG waits for
up to a second, so mail is only delayed by the pause. Leave some memory free as well: during a
snapshot Redis keeps a second copy of whatever changes meanwhile.

Without persistence a restart of Redis forgets the sent messages. Answers to them then get no trust,
and vacation notices for them are marked. With `checks.backscatter.mode = "block"` even a real
bounce is refused if the foreign server kept the `Message-ID` of your message but dropped the token
line. Recommended setup:

- Keep Debian's default RDB snapshots (the `save` lines in `/etc/redis/redis.conf`).
- Optionally enable AOF with background fsync, in `/etc/redis/redis.conf`:

  ```
  appendonly yes
  appendfsync everysec
  ```

- Set `vm.overcommit_memory = 1` so that the fork cannot fail on a busy host. Create
  `/etc/sysctl.d/90-redis.conf` containing `vm.overcommit_memory = 1`, then run
  `sysctl --system` and `systemctl restart redis-server`.

If Redis is down or no longer answers, ASSP-NG keeps working in a degraded mode with in-memory
state.

A Redis on another host must use TLS and a password, so `redis.url` must then look like
`rediss://:PASSWORD@redis.example.com:6380/0`; the configuration is refused otherwise. A
loopback host or a Unix socket (`unix:///run/redis/redis-server.sock?db=0`) needs neither.

## 4. TLS certificates

ASSP-NG reads certificates from `/etc/assp-ng/tls/<name>/{fullchain,privkey}.pem`, as listed in
the `[[tls.certificate]]` entries of `assp-ng.toml`. The installer puts a certbot deploy hook in
`/etc/letsencrypt/renewal-hooks/deploy/assp-ng`. After every renewal it copies the lineage
`/etc/letsencrypt/live/<name>/` to `/etc/assp-ng/tls/<name>/` (`root:assp-ng`, 0640, replaced
atomically) and reloads the service if it is running.

Obtain the certificate with certbot as you normally do, then copy it once by hand:

```
certbot certonly --standalone -d mx1.example.com
RENEWED_LINEAGE=/etc/letsencrypt/live/mx1.example.com /etc/letsencrypt/renewal-hooks/deploy/assp-ng
```

The lineage name must contain only letters, digits, `.`, `_` and `-`, and must not start with a
dot; the hook refuses anything else. Make sure `hostname` and the `[[tls.certificate]]` entry in
`/etc/assp-ng/assp-ng.toml` match.

## 5. Configuration

`/etc/assp-ng/assp-ng.toml` holds the system settings: instance name, database, Redis, listeners,
certificates, penalty box and alerts. The example created by the installer follows the design.
Policy lives in `default.toml`, `domain.d/<domain>.toml` and `user.d/<mailbox>.toml`.

### Settings for one domain or mailbox

A file in `domain.d/` or `user.d/` holds only what differs from `default.toml`. The command
`assp-ng config set` writes it when you name the domain (`domain:example.com`) or the mailbox
(`user:jano@example.com`) after the value.

**If a setting holds for all your domains, put it into `default.toml`.** SMTP has one answer for a
whole message, so ASSP-NG takes only recipients with the same settings together. When one message
goes to recipients whose settings differ, the later ones get
`452 4.5.3 Too many recipients, try again`, and the client has to send them the message again. A
mail server does that by itself. A mail program shows its user an error instead.

These settings may differ without this effect: greylisting (`checks.greylist.*`), spam traps
(`checks.spamtrap.*`), the automatic whitelist (`whitelist.auto*`) and the limits of your own users
(`checks.user_rate.*`, `limits.user.*`).

For users who log in and for the networks in `trusted-networks.txt`, only a few settings have this
effect, because most checks do not run for their mail: `testmode`, `scoring.limit`, `scoring.warn`,
`scoring.add_header`, `scoring.warn_subject_tag` and `checks.mail_loop.*`. When one domain has its
own value of one of these, your users can still see the error: somebody writes to a colleague in
that domain and, in the same message, to somebody outside. Outside addresses have the settings of
`default.toml`. Any other setting, such as `checks.backscatter.mode`, you can set for one domain
without this effect on your users.

### A local resolver, and `assp-ng dnsbl test`

The DNS blocklist and allowlist checks need a **local recursive resolver**. Spamhaus and other
operators refuse queries that arrive through large public resolvers and answer with an error
code instead of a verdict, so pointing the server at a public resolver silently disables the
checks. The ASSP-NG core resolves through `/etc/resolv.conf`, so the resolver the host uses
must be your own. `unbound` from Debian is enough (an existing local `bind` works too):

```
apt install unbound
```

A minimal `/etc/unbound/unbound.conf.d/assp-ng.conf` that answers the host only:

```
server:
    interface: 127.0.0.1
    interface: ::1
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    hide-identity: yes
    hide-version: yes
    prefetch: yes
```

```
systemctl enable --now unbound
```

Then make `/etc/resolv.conf` use it (`nameserver 127.0.0.1`; on a host where DHCP or
`systemd-resolved` manages the file, configure that service instead of editing the file) and
check with `dig +short 2.0.0.127.zen.spamhaus.org @127.0.0.1`.

**Size the resolver for the busiest moment.** The checks of one SMTP session may keep up to
about 40 queries outstanding at once: the DKIM keys of up to `checks.dkim.max_signatures` (5)
signatures, two `_dmarc` queries per author domain (up to 10), one per DNS blocklist and
allowlist zone (7 by default), the sender domain's MX, A and AAAA, the PTR lookups, and one per
running SPF evaluation (at most `checks.spf.threads`, 32, in all). With one author it is about
20. At `limits.instance.concurrent` (500) that is up to 20 000 outstanding queries. A resolver
that runs out of room drops or delays everyone's queries; those count as DNS trouble
(temporary errors): the DNS lists and the sender domain check stay neutral, but a DMARC
temporary error is answered 451 (the sender retries), so a starved resolver delays the mail
of every domain that publishes DMARC.
For a busy server give unbound more room than Debian's defaults (1024 queries per thread,
4096 outgoing ports per thread):

```
server:
    num-threads: 2
    num-queries-per-thread: 4096
    outgoing-range: 8192
```

**The first step after installation** is to let ASSP-NG check every configured DNSBL and RWL
zone against its documented test entries (`127.0.0.2` must be listed, `127.0.0.1` must not):

```
assp-ng dnsbl test
```

It prints one line per zone and exits 0 only when every zone is `ok`. A zone that answers
`127.255.255.254` (or another error code) refuses your resolver: fix the resolver before you
turn the DNSBL checks on. Run it again after any change of the resolver or of `dnsbl.zones`
and `rwl.zones`.

Start in test mode, so that rejections are only logged:

```
assp-ng config set testmode true
assp-ng config show testmode
```

Test mode, and the `monitor` and `test` modes of a single check, still add the check's IP
score to the sending network, so a network can still end up in the penalty box. An IP score
decays `penalty_box.score_ttl` (3 hours, as ASSP v1's `BlackExpiration`) after the network's
last offence. To defuse a check completely, set its `ip_score` (and any `ip_score_<outcome>`)
to 0 as well as its mode, for example in `default.toml`:

```
checks.same_subject.mode = "monitor"
checks.same_subject.ip_score = 0
```

The mode `test` of a check logs what `block` would do. `would reject` in `assp-ng.log` means that
`block` would refuse the message; only this is also noted in the message (`X-ASSP-NG-Test`).
`would score` means that `block` would only add points for this hit.

Register your local domains:

```
assp-ng domain add example.com
assp-ng domain list
```

Run `assp-ng config set testmode false` once the logs show no false positives.

### Trusted, exempt and relay networks

Three optional files in `/etc/assp-ng` are security policy, so only root may change them:

- `trusted-networks.txt`: clients in these networks may **relay without AUTH**. They are also
  spared the penalty box and never collect IP score.
- `exempt-networks.txt`: clients in these networks skip the per-network connection limits
  (concurrent connections and connections per minute) and never collect IP score. This does
  **not** allow relaying.
- `relay-networks.txt`: mail servers that relay mail to you for others, such as your backup
  MX or a provider's forwarding hosts. List every host that forwards mail to you here: mail
  forwarded by an unlisted host fails SPF, and each such message adds SPF's IP score to the
  forwarder's network until the penalty box refuses it. For their mail ASSP-NG reads the
  originating address from the `Received` fields, top-down from the one the relay added: hops
  from loopback (a content filter on the relay) or from the relay networks are passed over,
  and the first other sending address is the origin. It is read from a field the relay
  wrote, in the place where the relay's mail server writes the connecting address; the walk
  stops at the origin, so the fields below it, which the sender may have written, never
  choose it. List every internal hop of the relay, such as the inbound hosts of a forwarding
  farm, here as well, and only hosts that relay for you: a private address that is not listed
  ends the search without an origin. The DNS blocklist and allowlist, Spamhaus DROP, PTR, SPF
  and same-subject checks evaluate the origin (Spamhaus PBL answers are ignored for it), and
  its network collects the IP score. When no originating address can be read, these checks
  add no score and SPF counts as `none`, no evidence: DMARC then decides on DKIM alone, and
  `local_spoof` still sees a forged local sender. The relay itself never collects IP score,
  is never refused by the penalty box and skips the per-network connection limits;
  greylisting, the early-talker and HELO checks do not apply to it. This does **not** allow
  relaying. A network listed in `trusted-networks.txt` as well is trusted.
  `assp-ng config init` creates this file with comments only.

  **Which relays are supported.** The address is read only from a `Received` field in the
  exact shape that Postfix (also with its TLS comments), Sendmail, Exim, CommuniGate Pro,
  Microsoft Exchange or qmail-smtpd writes with their default settings. The sender controls
  the HELO name, the reverse DNS name and ident text there: each must be a plain name
  (letters, digits, `.`, `_`, `:`, `-`; a HELO may also be a whole address literal), and the
  address is taken only from the place where the MTA writes it. Any other field gives no
  origin: the message skips the IP-based checks, its SPF is no evidence, and it passes DMARC
  only with an aligned DKIM signature. These forms give no origin even from the listed MTAs:
  - a HELO or reverse name with any other character, such as a blank, `+`, `/` or `(`;
  - Sendmail's ident form `(user@host [address])` and its `(authenticated bits=0)` comment;
  - Postfix's client-certificate comment `(Client CN "…", Issuer "…")`, written with
    `smtpd_tls_ask_ccert = yes` (the client chose those names), and `(Authenticated sender:
    …)`, written with `smtpd_sasl_authenticated_header = yes`;
  - a field with a further word `by` after the MTA's own, such as qmail's `(qmail N invoked
    by uid U)`; qmail-queue also puts its own `(qmail N invoked from network)` field on top,
    so a qmail relay normally yields no origin.

  CommuniGate Pro writes `from [address] (HELO name)`: the origin is that first address,
  never an address literal in the client's HELO name. Its other forms, such as `(account …
  HELO …)` for authenticated clients or `([address] verified)`, give no origin. Exim's ident
  lookups and `helo_accept_junk_hosts` and Sendmail's `AllowBogusHELO` let more sender text
  into the field, which then gives no origin. Keep these settings off on the relays you list.
  A debug rule for the relay shows the address read from each message as a
  `SES origin ip=<address>` line (`origin ip=-` when none was read; see
  [Start and verify](#7-start-and-verify)).

All three hold one network per line in CIDR notation, IPv4 or IPv6, for example `192.0.2.0/24`
or `2001:db8:1::/48`. A bare address is a single host. Host bits must be zero (`192.0.2.0/24`,
not `192.0.2.1/24`). `#` starts a comment and blank lines are ignored. An invalid line makes the
whole configuration invalid; `assp-ng config check` names the file and the line. After a
change, check and reload:

```
assp-ng config check
systemctl reload assp-ng-proxy
```

New sessions use the new lists; sessions in progress keep the lists they started with.

**Postfix `mynetworks`.** ASSP-NG passes the real client address to Postfix with XCLIENT, so
Postfix applies its own relay rules (`permit_mynetworks`) to that address. A trusted network
that should relay without AUTH must therefore also be in Postfix's `mynetworks`, or Postfix
refuses the relay that ASSP-NG allowed. `assp-ng postfix check` prints a note listing the
trusted networks that `mynetworks` does not cover; it changes nothing. To add one:

```
postconf mynetworks
postconf -e "mynetworks = 127.0.0.0/8 [::1]/128 192.0.2.0/24"
systemctl reload postfix
```

### Spamhaus DROP list

The `droplist` check reads a local copy of the Spamhaus DROP lists. The installer enables
`assp-ng-droplist.timer`, which starts `assp-ng-droplist.service` daily (with up to an hour of
random delay) to download the lists with `assp-ng droplist update`. A failed download keeps the
old file and sends a failure alert. Check the timer and update by hand with:

```
systemctl list-timers assp-ng-droplist.timer
assp-ng droplist update
```

### Regex files

The regex filters read their rules from `/etc/assp-ng/regex/`. The installer creates the
shipped files (`black.txt`, `bomb.txt`, `suspicious.txt`, `charsets.txt`, `header.txt`,
`subject.txt`, `sender.txt`, and the HELO, PTR and same-subject files `invalid-helo.txt`,
`valid-helo.txt`, `invalid-ptr.txt`, `valid-ptr.txt`, `same-subject-skip.txt`) and never
overwrites a file that exists. They are security policy, so only root may change them. A line
is `regex` or `regex=>weight`; `#` starts a comment. An invalid regex makes the whole
configuration invalid, and `assp-ng config check` names the file and the line. Reload after a
change:

```
assp-ng config check
systemctl reload assp-ng-proxy
```

### How messages are read

The rules see a message as its reader does: every text part, decoded, wherever it is in the
message. After the text of the message itself they also see text that is attached (`.txt`, `.csv`,
`.html`) and the technical part of a bounce, so a rule can match in an attached text file, too. In
all, they look at the first 1 MB of a message and at no more than `regex.max_body_bytes` characters
of its text (default 64 KiB).

Mail programs repair a message that is not written correctly, and not all of them in the same way.
When a message can be read in several ways, the rules see each of them, and at the end the body as it
is written.

The structure of a message has fixed limits, far above ordinary mail: 100 levels of parts within
parts (as in Postfix), 1000 parts, 1000 parameters in one header field, 5 encoded messages within
each other, and 100,000 lines that begin with `--`. A message above a limit cannot be read to its
end, so the check `mime_limits` refuses it for good: the sender gets
`554 5.6.0 Message structure is too complex` and does not try again. This holds for senders on the
whitelist, too, but not for trusted networks and authenticated users. The limits themselves cannot
be changed. To deliver such messages, let the check only add its 40 points
(`checks.mime_limits.msg_score`), for all or for one domain or mailbox:

```
assp-ng config set checks.mime_limits.mode score
```

The points alone mark the message with `X-ASSP-NG-Warning`; the rules then judge the part of it that
could be read, and its body as it is written.

### DMARC action

`dmarc.action` decides what a DMARC failure leads to. The default `score` adds the outcome
scores (`checks.dmarc.score_reject`, `score_quarantine` and `score_none`, by the domain's
policy) to the message score. `policy` follows the sender domain's policy: `reject` rejects
the message, `quarantine` adds the score and marks the message as suspicious, `none` adds the
score. It is a recipient-level setting, so you can choose it per installation
(`default.toml`), per domain (`domain.d/<domain>.toml`) or per mailbox
(`user.d/<mailbox>.toml`):

```
dmarc.action = "policy"
```

DMARC is evaluated for every author domain: the domains of every address in the `From`
fields, read from the message header, also with blanks before the colon (`From :`, which
Postfix and mail programs accept) and in raw UTF-8 (international domain names). With a long
or malformed `From:`, every `name@domain` in it counts, and an address hidden in an encoded
word counts when nothing else names an author. It passes only when every author domain passes, and the strictest policy of a
failing one applies; more than 10 author domains fail with the `reject` policy. A message
without any author address is a permanent error that adds the `none` score (0).

DMARC fails only on evidence, so it needs the `spf` and `dkim` checks on: when either is off
or exempt for the recipient, or has a temporary error because of DNS trouble, the result is
`temperror`, which adds no score and never rejects. The same holds for `local_spoof`: a local
sender domain counts as forged only when DKIM was evaluated without a valid signature for it
and, for the envelope domain, SPF was evaluated and did not pass.

When ASSP-NG cannot check a message because of its own resources (no thread, DKIM or regex
worker in time, a full pool, a worker that failed, a job that did not finish within its
budget, a check it had to stop waiting for because the proxy itself was late), it neither
accepts the message as if it were checked nor rejects it: it answers `451 4.3.0 Message could not be
checked now, try again later`, and the sending server retries later (as Postfix does with
`milter_default_action = tempfail`). This happens only when a check that needs the missing
result is in `block` or `score` mode for the recipient (by default SPF, DKIM, DMARC,
`local_spoof` and the content checks are, `mime_limits` among them); `monitor`, `test`, `off`, `testmode`, trusted
networks and authenticated users never get it, and a tempfailed message adds no penalty-box
score. The maillog shows `spf=unevaluated`, `dkim=unevaluated` or `content=unevaluated`, the
log has one INFO line per check with the client network and the reason, and the health
endpoint counts `unevaluated_<check>`. Seeing these regularly means the server is short of
threads, workers or CPU for its load. The regex checks count `regex_timeout` (a rule file
reached its deadline, or a regex worker was stopped at its job's deadline; the hits found so
far count, and the log names the file and the rule line); many mean the server is short of
CPU, or a rule is slow on some mail. (`regex_overrun` is gone: a regex worker that overruns
is stopped at the deadline.) A DMARC temporary error is answered
451 too, whatever its cause (`dmarc=temperror(...)` in the maillog): a sender domain
whose `_dmarc` or DKIM key DNS is broken (SERVFAIL, name servers that do not answer) gets 451
until it is fixed, and its
mail bounces after the sender's queue lifetime. This is intended: the proxy cannot tell its
own lateness from the sender's DNS trouble reliably enough to let a possible spoof through.
The same holds for a message from a local domain that no signature or SPF authenticates and
whose evidence had a temporary error. The proxy also watches its own event loop: a stall of
250 ms or more logs `the event loop stalled for N ms` and counts as `loop_stall`; a DNS
answer or a wait that a stall made late shows in the maillog field `late` and the counter
`dns_late`. Before DATA (greylisting, the HELO and rate checks) a check that ran out of time
is only logged and counted. A slow or failing state store (Redis) never tempfails:
`same_subject` is then neutral and counts `same_subject_state`. An outgoing message that was
delivered but not remembered at all counts `sent_state`: Redis did not answer within a second, or
the state mode is TEMPFAIL. When Redis is down, the proxy remembers the message in its own memory
instead. That is not counted, although it is lost when Redis is back (see
[Operation](#operation)). A message whose `From:`
names no usable author (none, `From: root`, an address literal, a domain with invisible or
direction characters or written as an invalid `xn--` label, a domain too long for DMARC, an
underscore in a domain, more than ten domains) fails DMARC with the reject policy
(`dmarc_reason=malformed-author`); an unquoted comma in a display name (`Doe, John
<john@example.org>`) is read as the address. Mail from a relay network (a backup MX, a
forwarding host) has its originating address read from the relay's `Received` field only
when that field has the exact shape Postfix, Sendmail, Exim, Microsoft or qmail writes, with
plain names (letters, digits, `.`, `_`, `:`, `-`) for the client's HELO and reverse name; a field
with blanks, parentheses or brackets in those names, or a second `by`, gives no originating
address. Such mail has no SPF evidence: it passes DMARC only with an aligned DKIM signature.
Under the default `dmarc.action = "score"` a `p=reject` failure adds DMARC's score and does
not refuse the message by itself; set `dmarc.action = "policy"` to enforce `p=reject`.

DKIM verifies up to `checks.dkim.max_signatures` signatures of a message within one budget,
`checks.dkim.timeout_ms` (default 15 s, twice the slowest legitimate message measured on a CPU
shared with another busy process): first the signatures of your local domains, then those
aligned with an author domain, then the others. The proxy looks the keys up itself, all at
once, for at most a quarter of the budget; a key that does not arrive in time makes its
signature a temporary error. Then a worker process verifies the signatures with the keys it
was given. When the budget ends before a signature of your local domains or of an author
domain is verified, the message is tempfailed (451, above); another signature not verified
in time is a temporary error. Each
signature's `b=` is checked before its body hash, so a forged signature costs the worker a
header hash and one key operation, whatever the size of the message; only signatures that
verify get their body hashed. A signature field larger than 8 KiB, with more than 64
whitespace characters in a row or with more than 64 signed header names counts as invalid (a
permanent error) without being checked, and so does a key over 8192 bits or with a public
exponent over 64 bits. Signatures that hash the body the same way share one body hash; a
message gets at most `checks.dkim.max_body_variants` (default 2) different ones, and a
signature that needs another counts as invalid.

SPF runs in threads of its own: `checks.spf.threads` (default 32), with `checks.spf.queue`
(default 256) evaluations waiting, so senders whose name servers do not answer never take the
threads of the message parse (`pool.threads`, default 8). The DKIM and regex workers, the check
thread pool and the SPF threads are shared fairly between client networks: an IPv4 address by
`network.ipv4_prefix`, an IPv6 address by `checks.admission.ipv6_prefix` (default 48: a whole
/48 is one network here, since one allocation holds many /64s), for relayed mail the
originating address. One network may have `checks.dkim.per_network` (default 1) message in the
DKIM workers, `checks.regex.per_network` (default 1) job in the regex workers,
`checks.pool.per_network` (default a quarter of `pool.threads`) jobs in the check pool and
`checks.spf.per_network`
(default 4) SPF evaluations at a time; its further jobs wait behind its own, after other
networks' jobs, and its waiting DKIM jobs go smallest message first (a job that has waited
half of its time goes first), so a forwarder's small message is not held behind its large
ones. A session runs one SPF evaluation at a time: a new transaction waits for the previous
one's SPF (within its own SPF budget) and then evaluates. The measured cost of overloading the
server: eight networks (IPv4 addresses or IPv6 /48s) with four idle connections each, every
one with a `MAIL FROM` whose SPF lookups hang, repeated every 4.8 s, hold all 32 SPF threads;
another network's message then gets its SPF thread about 4.6 s late, with about 0.35 s left
for its evaluation, so a legitimate sender whose SPF takes longer (0.5 s for an uncached
include chain) is tempfailed (an instant one is delivered after 4.6 s; seven such networks
leave a thread free). Four networks whose connections keep their DKIM jobs busy with large
messages of their own, or four keeping the check pool busy, can make other networks' messages
miss their budget. Those messages are tempfailed and delivered when their senders retry; none
is let through unchecked. A network's share is a hard limit, also when the server is idle.
Hosting providers give their customers /64s out of shared /48s: one rented machine can keep
its /48's single DKIM job and its check-pool share busy, and its neighbours' mail is
tempfailed while that lasts; a provider whose outgoing servers all sit in one /48 gets one
share. If that is too little, raise `checks.admission.ipv6_prefix` (at most 64).

DKIM runs in separate worker processes, not in the proxy process: `checks.dkim.processes`
(default: the number of CPUs, at most 4). They start and stop with the service; a changed
count takes effect at the next restart. Plan the memory for them: each busy worker holds one
message of up to `max_message_size` (default 50 MiB) plus a few MiB, about 100 MiB at its
peak with the defaults (about 30 MiB idle).

The regular-expression checks (`regex_black`, `regex_bomb`, `regex_header`) search in worker
processes of their own too: `checks.regex.processes` (default: the number of CPUs, at most 4).
In the proxy's threads the proxy's other work slowed every rule down, so a busy server left
rules unsearched. They start and stop with the service, and each compiles the rule files of
`/etc/assp-ng/regex/` when it starts (about 0.13 s of CPU for the shipped files); a changed
count takes effect at the next restart. After a reload that changed a rule file, the idle
workers compile the new files at once and a busy one right after its job; a worker keeps the
rules of the last two reloads, for the sessions that began before. A worker that is
compiling is never stopped for a check's budget, but its checks are not evaluated meanwhile
(451 in block or score mode), so keep the files quick to compile: `time assp-ng config check`
compiles them too and shows about how long it takes. A worker that has not compiled them
within 10 s is replaced and the log says `did not compile the rules within 10 s`. A worker
still searching when its check's budget ends (a rule that is slow on some mail, on a host
short of CPU) is stopped and replaced; the rules it had found count. Each worker is about
47 MiB in `ps` when idle, most of it shared with the fork server, so the service is charged
about 20 MiB for it; its largest job (a 1 MiB header of 8-bit bytes) with the rules of two
reloads raises that to about 55 MiB, and the worker keeps that memory.

The packaged unit limits the whole service, workers included, with `MemoryHigh=1056M` and
`MemoryMax=1248M`. They are sized as

    proxy plateau + fork server (about 40 MiB)
        + checks.dkim.processes x about 100 MiB peak per worker
        + checks.regex.processes x about 55 MiB peak per worker

The proxy plateau is at most `memory.soft_limit_mb` (default 360 MiB): above it the proxy
refuses new connections, and its own message buffers (`buffer.memory_total`, 128 MiB) and the
lists (below) count in it. The fork server (multiprocessing's, which starts the workers) holds
about 40 MiB. With four workers of each kind that is 360 + 40 + 4 x 100 + 4 x 55 = 1020 MiB at
the full-load peak, below `MemoryHigh` (the kernel would slow the service down above it, and late
checks are tempfailed); `MemoryMax` leaves room above it before the kernel kills anything. A DKIM
worker's peak grows with `max_message_size` (about `max_message_size` + 50 MiB). If you raise
`max_message_size`, `memory.soft_limit_mb`, `checks.dkim.processes` or
`checks.regex.processes`, raise both limits by the same amount with
`systemctl edit assp-ng-proxy`; on a small host lower `checks.dkim.processes` and
`checks.regex.processes` instead.

The lists (see [Lists and trust](#8-lists-and-trust)) need about 40 MiB per 100 000 entries in the
proxy, and for a few seconds each day, while it reads them all again, about 30 MiB more. This was
measured with automatic entries, each for another address, loaded from MariaDB. The defaults have
room for about 100 000 entries. For each further 100 000 raise `memory.soft_limit_mb`,
`MemoryHigh` and `MemoryMax` by 70 MiB.

The relay networks that protect these checks from forwarding hosts are described above
([Trusted, exempt and relay networks](#trusted-exempt-and-relay-networks)).

## 6. Postfix

The assistant moves Postfix behind ASSP-NG: Postfix stops listening on 25, 587 and 465, and two
internal `smtpd` services accept mail from ASSP-NG on `127.0.0.1:10125` (inbound) and
`127.0.0.1:10587` (submission, with SASL). Review before you change anything. The first two
commands are read-only:

```
assp-ng postfix check
assp-ng postfix plan
```

`check` reports what ASSP-NG can take over, `plan` shows the `master.cf` and `main.cf` changes as
a diff. Besides the public listeners, the plan removes what ASSP-NG now does itself: the
`postgrey` policy service (a `check_policy_service` entry whose target contains `10023` or
`postgrey`) and the Postfix-level DNSBL (`reject_rbl_client`, `reject_rhsbl_*` and the
`postscreen_dnsbl_sites` parameter) from `main.cf`. A restrictions value that becomes empty stays
as an empty parameter, and comments and all other lines are kept. amavis and clamav-milter stay
until a later release.

The plan also takes the milter of a local **rspamd** out of `smtpd_milters` and
`non_smtpd_milters`, because ASSP-NG now does its spam checks. It does so only when rspamd does not
sign your outgoing mail with DKIM. rspamd stays, and a note in the plan says why, when

- it signs or may sign: there is an active setting for DKIM signing in its configuration, or a key
  in `/var/lib/rspamd/dkim`;
- it runs on another host;
- its configuration cannot be read or is not on this host, for example because it runs in a
  container.

One case is not detected: a local rspamd that only passes the mail on to a scanner on another host,
which signs it. So after `apply` send a test message to a mailbox outside, and check that it still
has a `DKIM-Signature` of your domain. If it is missing, run `assp-ng postfix rollback`.

When you agree, and the release-blocking items above are confirmed:

```
assp-ng postfix apply
```

`apply` backs up `/etc/postfix`, comments out (never deletes) the replaced `master.cf` entries,
writes the changed `main.cf`, runs `postfix check`, restarts Postfix, starts ASSP-NG and
verifies a test dialogue to each backend. It rolls back automatically if the verification
fails, and you can roll back by hand:

```
assp-ng postfix rollback
```

The backups are kept in `/var/backups/assp-ng/postfix-<timestamp>/` (root only, mode 0700).
Root restores files from there, so `apply` and `rollback` refuse a backup path in which any
directory from `/` down is a symlink, is not owned by root, or is writable by group or others.

On an ISPConfig host, ISPConfig can regenerate the Postfix configuration during updates; see the
release-blocking item about its template mechanism.

## 7. Start and verify

```
systemctl enable assp-ng-proxy
systemctl status assp-ng-proxy
assp-ng status
```

`assp-ng status` queries the health endpoint on `127.0.0.1:8025`. Logs are in
`/var/log/assp-ng/`: `maillog.log` (one line per message), `assp-ng.log` (application log) and
`debug.log` (output of temporary debug rules only). logrotate keeps 30 days of the first two and
7 days of `debug.log`, which contains personal data. To trace one client temporarily:

```
assp-ng debug on ip:203.0.113.5 --for 15m
assp-ng debug list
assp-ng debug off --all
```

Each `debug.log` line carries the time, the session id and a direction: the SMTP dialogue
(`C>P` client to ASSP-NG, `P>C`, `P>M` ASSP-NG to the MTA, `M>P`), `SES` for the session's
`connect ip=… ptr=… listener=…` and `TLS <version>` lines (and in a relay session one
`origin ip=…` line per message, `-` when no originating address was read), `CHK` for each
check decision (phase, check, outcome, scores and duration in ms), `DNS` for the PTR lookup
and the checks' DNS queries, and `STATE` for the state mode at connect and on each change.
AUTH payloads, thread tokens and message bodies are never written.

Warnings and errors of the libraries ASSP-NG uses (Redis, SQLAlchemy, asyncio) also go to
`assp-ng.log`, with the same redaction. If the disk stalls, at most 10 000 log records and
10 000 debug lines wait in memory. Further ones are dropped, and once the writer catches up a
line says how many: `… log records dropped` in `assp-ng.log`, or a `debug.log` line with
direction `!`.

The control socket `/run/assp-ng/control.sock` and the directories under `/var/lib/assp-ng` and
`/var/log/assp-ng` are not reachable by other users (mode 0750). Members of the `assp-ng` group
may use `assp-ng debug` and `assp-ng status`.

If a service failure should alert you, set `alerts.email` (and optionally `alerts.webhook`).
You can test the channel with:

```
assp-ng notify --event test --message "alert test" --force
```

`assp-ng notify` reads only `instance`, `hostname` and the `alerts.*` settings from
`assp-ng.toml`, and ignores what it cannot use there, so a broken configuration never stops a
failure alert. Each event is sent at most once per `alerts.min_interval` (default 30 minutes),
also across runs: the time of the last attempt is kept in `/run/assp-ng-notify/` (root only;
the `assp-ng-notify@.service` unit, or else the first run, creates it). Within the interval
the command prints `suppressed (rate limit)` and exits 0; `--force` sends anyway.
`assp-ng status` and
`assp-ng debug` likewise need only `paths.run` and keep working while another configuration
file is broken.

## 8. Lists and trust

Some senders must get through although their server is set up badly. Others must never get through.
ASSP-NG has eight lists for this. You fill them with the `assp-ng` command, and your users fill the
whitelist by writing mail. ASSP-NG also remembers what your users send. So it can trust the
[replies](#replies) and mark [bounces](#bounces-and-automatic-replies) of mail that they never sent.

**After an update from a version without lists**, create the new table before you restart the
service:

```
$ assp-ng db upgrade
schema at revision 0002
$ systemctl restart assp-ng-proxy
```

The installer also creates the key file for [bounces](#bounces-and-automatic-replies). If you
updated in another way, run `assp-ng token init` before the restart.

If you forget the upgrade of the database, mail still flows. The proxy then works with the snapshot
files of the domains and lists that it wrote earlier, stores nothing new and sends a
`schema-mismatch` alert (if `alerts.email` is set). Run the upgrade and restart the service to end
this.

**Several proxies on one database:** install the new version on all hosts first, run
`assp-ng db upgrade` once, then restart the service on every host. Do not restart a proxy of the old
version after the upgrade: it finds a schema that it does not know and works only with its domain
snapshot, so it misses changes of the domains until you update it.

The installer creates the key file on every host that has none, each with a different key. Proxies
that share mail need the same one. So copy the file of one host to all others before you restart the
services. The part on [the key](#the-key) says how.

### The eight lists

| You want to | List | Entries |
|---|---|---|
| get a partner's mail in spite of a blocklist or an unlucky word | `whitelist` | addresses, domains |
| cover a sender against more checks than `whitelist` does, such as your bank | `noprocessing` | addresses, domains |
| refuse a sender | `blacklist` | addresses, domains |
| keep an address out of the automatic whitelist | `redlist` | addresses, domains |
| the same as `whitelist`, for a partner's server | `whitelistip` | networks |
| get the mail of a machine that sends as your own domain, such as an invoicing service | `noprocessingip` | networks |
| refuse a network | `blacklistip` | networks |
| stop greylisting a network, and nothing else | `nodelayip` | networks |

No list covers every check. [What trust covers](#what-trust-covers) has the table.

One example for each:

```
$ assp-ng whitelist add partner@example.net --note supplier
partner@example.net added to whitelist (server)
$ assp-ng noprocessing add @bank.example
@bank.example added to noprocessing (server)
$ assp-ng blacklist add @spam.example user:jano@example.com --expires 90d
@spam.example added to blacklist (user:jano@example.com)
$ assp-ng redlist add info@example.com --note form
info@example.com added to redlist (server)
$ assp-ng whitelistip add 203.0.113.0/24
203.0.113.0/24 added to whitelistip (server)
$ assp-ng noprocessingip add 198.51.100.25 --note invoicing
198.51.100.25/32 added to noprocessingip (server)
$ assp-ng blacklistip add 192.0.2.128/25
192.0.2.128/25 added to blacklistip (server)
$ assp-ng nodelayip add 198.51.100.64/26
198.51.100.64/26 added to nodelayip (server)
```

The running proxy uses a new entry after about a second. You do not have to reload it. No list
allows a client to relay mail through your server.

An entry has three parts:

- **What it covers.** `partner@example.net` is one address, `@example.net` is the domain,
  `@.example.net` is the domain with all its subdomains. A network is one IP address or a range
  such as `203.0.113.0/24`.
- **For whom it counts.** Without a scope the entry counts for the whole server. Add
  `domain:example.com` for one of your domains or `user:jano@example.com` for one mailbox. The
  entries of a mailbox do not match its address extensions: write another entry for
  `jano+shop@example.com`.
- **How long it lasts.** An entry that you add stays until you delete it, or ends by itself with
  `--expires 90d`. `--note` keeps a remark of up to 255 characters.

Every list has the same four commands: `add`, `del`, `list` and `show`. `show` prints everything
that covers an address, also from the other address lists, with the strongest entry first. A `NOTE`
column appears when an entry has a note:

```
$ assp-ng whitelist show partner@example.net
LIST       ENTRY                SCOPE                  SOURCE  EXPIRES     HITS  LAST HIT    NOTE
whitelist  partner@example.net  server                 manual  never       1     2026-12-20  supplier
whitelist  partner@example.net  user:jano@example.com  auto    2027-12-20  0     -
```

`HITS` counts the messages that the entry decided about; it is a few seconds late. `del` removes
exactly one entry, so give it the entry and the scope that `show` prints:

```
$ assp-ng whitelistip del 203.0.113.0/24
203.0.113.0/24 removed from whitelistip (server)
```

**When several entries match**, one of them decides:

1. An entry that you added wins over an automatic one.
2. A mailbox entry wins over a domain entry, and that one over a server entry.
3. An address wins over `@domain`, and that one over `@.domain`. A smaller network wins over a
   larger one.
4. If that is equal too, `blacklist` wins over `noprocessing`, and that one over `whitelist`.

So `whitelist add partner@spam.example user:jano@example.com` is an exception for one mailbox from
a server-wide `blacklist add @spam.example`.

### Who is trusted

A sender address is only text: anybody can write any address into a message. An entry for an
address therefore helps only a sender who proves to be the owner of the address (with one small
exception, below). Three standards give the proof:

- **SPF** is a DNS record in which a domain names the servers that may send its mail. It proves the
  *envelope address*: the one in `MAIL FROM`, to which bounces go.
- **DKIM** is a signature that the sending domain puts on the message. It proves the *author*: the
  address in `From:`, which your users see.
- **DMARC** is a DNS record in which a domain says that one of the two must match the address in
  `From:`. If DMARC fails, an entry for the envelope address or the author gives nothing.

SPF proves the author only when the envelope address and the author are the same address. An entry
for a network needs no proof, because a client cannot forge its IP address. For mail that comes
through a host in `relay-networks.txt`, the address of the original client counts.

This is a partner on the whitelist. Their server is on a blocklist and the text has a word from
`black.txt`, but SPF and DKIM pass (a part of the line in `maillog.log`):

```
… from=<partner@example.net> rcpt=<jano@example.com> size=601 score=0 untrusted=130 trust=whitelist(author,server) covered=dnsbl:100,regex_black spf=pass dkim=pass(example.net) dmarc=pass(reject) dnsbl=bl.spamcop.net result=accepted …
```

And this is a stranger who uses the partner's address. The entry does not help:

```
… from=<partner@example.net> rcpt=<jano@example.com> size=196 score=60 untrusted=60 trust=none(author:fail) spf=fail dkim=none dmarc=fail(reject) result=rejected …
```

What to do when a listed sender is not trusted:

- **Forwarded mail** is trusted only through a DKIM signature of the original author, because SPF
  speaks for the forwarder. The signature must cover the subject, the reply address and the whole
  text.
- **The partner has no DKIM and uses another domain for bounces.** Add an entry for the domain of
  the bounce address, which is `from=` in `maillog.log`. If the partner's own domain has a DMARC
  record, that is not enough: add the partner's server to `noprocessingip`.
- **Mailing lists** often break the author's signature. Add the exact address of the list
  (`users@example.org`). It counts when the list sends from its usual bounce address, such as
  `users-bounces@example.org`, and SPF passes for it. An entry for the whole domain or an automatic
  entry does not work this way.
- **The sender's domain has neither SPF nor DMARC nor a signature.** This is the exception. Nobody
  can tell the owner from a forger, so the entry takes 30 points off for both, and gives nothing
  else (`trust=bonus(…)`).
- **A message to several recipients** gets the lowest trust that one of them gives.

A proof has limits. Anyone who can send as any user of a domain can also use its listed addresses,
and an old genuine message can be sent once more.

### What trust covers

Normally a message is refused when its score reaches 50 (`scoring.limit`) or when one check refuses
it. Trust changes what the checks count:

| Checks | not provable (`bonus`) | `whitelist`, `whitelistip` | `noprocessing` | `noprocessingip` |
|---|---|---|---|---|
| Blocklists and repeated subjects: `dnsbl`, `same_subject` | count | **taken back** | **taken back** | **taken back** |
| Words: `regex_black`, `regex_bomb`, `regex_header` | count | **points only** | **taken back** | **taken back** |
| A badly set up server: `ptr`, `helo_format`, `sender_domain`, `early_talker`, `droplist` | count | count | **taken back** | **taken back** |
| A forged sender: `spf`, `dkim`, `dmarc`, `local_spoof` | count | count | count | **taken back** |
| **Never covered:** `helo_forged`, `spamtrap`, `mail_loop`, `blacklist`, `blacklistip`, `backscatter`, `mime_limits`, connection and message limits, the penalty box | count | count | count | count |
| Points taken off at the end | 30 | 30 | 30 | 30 |

- "Taken back" means that the check adds no points and cannot refuse the message. "Points only"
  means that it adds its points but cannot refuse the message by itself.
- The 30 points (`trust.bonus`) never pay for a forged sender or for a check that is never covered.
  A failed DMARC check, for example, keeps its points.
- `noprocessingip` is the only list that covers a forged sender. Use it for a machine that sends as
  your own domain without being in its SPF record, and only for a machine that you trust
  completely.

**Before the message arrives** the author is not known yet, so less is possible:

- Greylisting is skipped for a network on `whitelistip`, `noprocessingip` or `nodelayip`. It is
  also skipped for an envelope address on `whitelist` or `noprocessing` when SPF passes. Other
  listed senders are greylisted once, like any new sender.
- A server-wide entry on `whitelistip` or `noprocessingip` lets the network connect although it is
  on the Spamhaus DROP list or in the penalty box, and it never collects penalty points. This works
  also with `trust.enabled = false`, because no recipient is known yet.
- No list lifts the connection limits. Use `exempt-networks.txt` for that.

Switch trust off for a domain or a mailbox with `trust.enabled`. Its blacklists still work:

```
assp-ng config set trust.enabled false user:jano@example.com
```

### Reading the log

Three fields of `maillog.log` tell what trust did. They never contain a listed address. Without
them neither an entry nor a reply could have helped the message. For the field `backscatter` see
[Bounces and automatic replies](#bounces-and-automatic-replies).

| Field | Meaning |
|---|---|
| `untrusted=130` | the score that the message would have had without the lists |
| `covered=dnsbl:100,regex_black` | `dnsbl` was taken back with 100 points; `regex_black` would have refused the message and only added its points |
| `trust=whitelist(author,server)` | trusted: the level, what was proved (`author`, `envelope`, `list` or `network`) and the scope of the entry |
| `trust=whitelist(reply,user)` | trusted as an answer to a message that the recipient sent, see [Replies](#replies) |
| `trust=bonus(author,user)` | the sender cannot be proved: 30 points off, nothing else |
| `trust=none(author:fail)` | the sender is on a list, but the proof failed |
| `trust=none(reply:fail)` | the message answers one that the recipient sent, but its sender is not proved |
| `trust=none(recipients)` | one of the recipients does not trust the sender |
| `trust=none(blacklist)` | one of the recipients has the sender on the blacklist |
| `trust=none(error)` | a fault in the trust code; please report it |

### The automatic whitelist

Whoever your users write to may answer. When a user sends a message, its outside recipients go to
the whitelist of that mailbox:

```
$ assp-ng whitelist list
LIST       ENTRY                SCOPE                  SOURCE  EXPIRES     HITS  LAST HIT    NOTE
whitelist  friend@example.org   user:jano@example.com  auto    2027-12-20  0     -
whitelist  other@example.org    user:jano@example.com  auto    2027-12-20  0     -
whitelist  partner@example.net  server                 manual  never       1     2026-12-20  supplier
whitelist  partner@example.net  user:jano@example.com  auto    2027-12-20  0     -
```

An automatic entry lasts 365 days after the last message to that address. Mail from that address
does not extend it. A message adds its recipients only when all of this is true:

- the user logged in with a password, and the envelope sender is in the domain of the login;
- it has at most 50 recipients, and your mail server accepted it;
- it is not automatic or bulk mail: no newsletter, no vacation reply, no receipt;
- ASSP-NG did not mark it as suspicious, and it did not pass only because of test mode;
- the sender is not on the redlist, and the recipient is neither on the redlist nor on the
  blacklist.

**Web forms.** A web site writes to whatever address a visitor types into a form. A spammer could
get onto your whitelist that way. Mail from `trusted-networks.txt` therefore adds nothing. If a web
application logs in with a password, put the address it sends from on the redlist: `assp-ng redlist
add info@example.com`.

**Webmail.** If your webmail sends from a trusted network without a login, its users fill no
whitelist. Better let it log in with the user's password (SMTP authentication). If it cannot, allow
the domain, and put the addresses of web forms of that domain on the redlist:

```
assp-ng config set whitelist.auto_trusted true domain:example.com
```

**Aliases.** A `user:` entry belongs to the address the user sends from. If `novak@example.com` is
an alias of `jano@example.com`, an answer to `novak@example.com` does not match the entry of
`jano@example.com`. Set `whitelist.auto_scope` to `domain` for such a domain, or add the partner by
hand with the scope `domain:example.com`.

**Stolen passwords.** Whoever has the password of one mailbox can fill the whitelists of all
mailboxes in its domain, 50 recipients per message. With `whitelist.auto_scope = "server"` the
entries would count for every customer. Leave it at `user` unless the server belongs to one
organisation. The thief is also trusted when he answers the messages that he sent this way, from
any address of the domain that he wrote to, for up to 90 days (see [Replies](#replies)). So after
you change the password, look at the automatic entries, put the domains that he wrote to on the
blacklist, and delete the entries. To blacklist only his address is not enough, because he can
answer from another one of the same domain. You cannot blacklist the domain of a public mail
provider. Set `trust.enabled = false` for the mailboxes instead until the 90 days are over: it ends
this trust at once. `whitelist.auto = false` does not end it.

**What you should tell your users.** A read receipt that the mail client signs or encrypts looks
like normal mail, and so does an unsubscribe request sent by mail. Both put the other side on the
whitelist. Read receipts should not be sent automatically.

Switch the automatic whitelist off with `whitelist.auto = false`, for the server, a domain or a
mailbox.

### Replies

Your user writes to `info@firma.example`, and `jan.novak@firma.example` answers. He is on no list,
but ASSP-NG trusts his answer like mail from a `whitelist` entry:

```
… from=<jan.novak@firma.example> rcpt=<jano@example.com> size=234 score=20 untrusted=50 trust=whitelist(reply,user) covered=regex_black spf=pass dkim=none dmarc=pass(reject) result=accepted …
```

All of this must be true:

- the answer names the message of your user, as mail programs do when somebody clicks "Reply";
- that message was sent in the last 90 days (`replies.days`), and it met the conditions of
  [the automatic whitelist](#the-automatic-whitelist): a person wrote it, not a web form;
- your user wrote it himself. When he only passes on the message of somebody else and his mail
  program adds `Resent-…` lines (the command is often called "Redirect" or "Resend"), answers to it
  get no trust: the author of that message may have chosen its `Message-ID`. A bounce of the
  redirected message is still recognised;
- the recipient of the answer is the user who wrote. If the answer also goes to somebody else here,
  it has only the trust that it has for both;
- SPF or DKIM proves the sender, as [above](#who-is-trusted), and the sender's domain is one that the
  message went to.

You have nothing to set up. An answer puts nobody on the whitelist and does not protect its network
from the penalty box.

- **Public mail providers.** At a provider such as a free webmail service, "the same domain" is
  everybody. There the only secret is the `Message-ID` of your user's message. Whoever gets that
  message, for example because it was forwarded, can write to your user with this trust.
- **Public mailing lists.** The archive of a list shows the `Message-ID` to everybody, and the
  message in its raw form also shows the token (see [below](#bounces-and-automatic-replies)).
  Whoever can send through the server of the list, for example by writing to a list there, gets the
  trust of an answer to your user's message for 90 days (`replies.days`). With the token anybody can
  make a forged bounce to that user that counts as `valid`, for 14 days.
- **Aliases.** The memory belongs to the envelope address that the user sends from. If that is
  `jano@example.com` and the answer goes to the alias `novak@example.com`, it gets no trust, and an
  automatic reply to the alias is marked (see below).
- **Switching it off.** There are two switches, for the server, a domain or a mailbox:
  - `whitelist.auto = false` counts for messages sent from then on: answers to them get no trust.
    Answers to earlier messages stay trusted for up to 90 days (`replies.days`). The same is true
    when you put the user's address on the redlist.
  - `trust.enabled = false` works at once and for all answers. But then the lists give the mailbox
    no trust either; only its blacklists still work.

### Bounces and automatic replies

Spammers put addresses of your users into their mail as the sender. Servers that cannot deliver it
send the error message, the *bounce*, to your user, who never wrote anything. ASSP-NG recognises
such bounces, and automatic replies such as vacation notices, with the check `backscatter`.

For this every message that a user or a trusted network sends to an outside address gets a signed
line, `X-ASSP-NG-Thread-Token`. A real bounce brings it back. ASSP-NG also remembers the
`Message-ID`, because a vacation notice names only that.

The field `backscatter` in `maillog.log` tells the result:

| Field | Meaning | What happens |
|---|---|---|
| `backscatter=valid` | it answers a message that the recipient sent | nothing |
| `backscatter=missing` | it answers a message that was not sent from here | marked and 20 points (`checks.backscatter.msg_score`) |
| `backscatter=unknown` | it does not say which message it answers | 10 points (`checks.backscatter.score_unknown`), no mark |
| `backscatter=neutral` | not judged: there is no key, only Redis could tell and it is down, or it answers mail that this server only forwarded (SRS) | nothing |
| `backscatter=unevaluated` | the check did not end in time | the sender gets 451 and tries again |

**The mark.** By default your users still get the forged bounces, with this line in the header:

```
X-ASSP-NG-Warning: backscatter: it answers a message that was not sent from here
```

Senders cannot write this line themselves: ASSP-NG removes it from incoming mail. A filter of the
mailbox can move such messages away, for example with Sieve:

```
require ["fileinto"];
if header :contains "X-ASSP-NG-Warning" "backscatter:" {
    fileinto "Junk";
}
```

**The first 14 days.** Messages that left before the key existed have no token. For 14 days the
check therefore refuses and marks nothing: a bounce or automatic reply without a proof gets only 10
points. `maillog.log` already shows `backscatter=missing`. The 14 days begin when the service first
starts or reloads with the key, not when the key is created.

**Mail that does not pass through ASSP-NG.** A web site that hands its mail directly to Postfix (PHP
`mail()`, a cron job) gets no token. When such a message comes back, ASSP-NG marks the real bounce
as well. It is not lost, but tell the people who wait for it.

**Refusing instead of marking.** Use `block` only for a domain whose mail all goes through ASSP-NG
and has done so for at least 14 days:

```
assp-ng config set checks.backscatter.mode block domain:example.com
```

A bounce can arrive many days after the message, and a message that did not pass through ASSP-NG has
no token. The first 14 days of the key do not protect you here, because they are not counted for
each domain. So wait 14 days before you set `block` when

- you have added the domain to the server;
- a web site has begun to send through ASSP-NG;
- the proxy ran for some time before you put it in front of Postfix.

If all your domains meet these conditions, leave `domain:example.com` out: the setting then goes
into `default.toml`. With a setting for one domain, a mail program shows an error to a user who
writes to that domain and to somebody else in one message, see
[Settings for one domain or mailbox](#settings-for-one-domain-or-mailbox).

In `block` mode a message that brings back the header of a foreign message gets
`550 5.7.1 This answers a message that was not sent from here`. The other cases are marked or get
points as before. `block` also refuses some genuine messages:

- the bounce of mail from a web site that does not send through ASSP-NG, as above;
- a bounce that a user's mailbox at another provider forwards here. The message was sent from there;
- the bounce of a message between your own users that an alias or a mailbox forwards to an outside
  address. A message to local recipients only gets no token;
- any other message with an empty sender (`MAIL FROM:<>`) and any automatic reply that has a foreign
  message attached: the notice of another server's quarantine, for example, or a report to your
  `postmaster` about mail that was forged with your domain.

`checks.backscatter.ip_score` (default 0) counts only for messages that `block` refuses or would
refuse.

**Senders and logins.** The token belongs to the envelope address, not to the login. If your mail
server lets a user send with the address of a colleague, the user also gets tokens for that address.
Postfix can allow only the user's own addresses. Set this for the submission service
(`127.0.0.1:10587`, see [Postfix](#6-postfix)), not for port 25:

1. `smtpd_sender_login_maps` names a table with **every** address that your users send from, aliases
   included, and the logins that may use it. With the restriction of step 2 Postfix refuses (`553`)
   a user who is logged in and sends from an address that is not in the table, so an incomplete
   table stops the mail of your users. Clients without a login are not affected.
2. `reject_authenticated_sender_login_mismatch` goes into `smtpd_sender_restrictions`, before
   `permit_mynetworks` and `permit_sasl_authenticated`. The first entry that matches decides, so it
   has no effect after them.
3. Try it first with `warn_if_reject` in front of it. Postfix then refuses nothing and only writes
   `reject_warning` to its log. Send a message from an alias, too. When no genuine sender has
   appeared there for some days, remove `warn_if_reject`.

Do not use the similar `reject_sender_login_mismatch`. It also refuses clients without a login that
send from an address in the table, such as a web site. `man 5 postconf` describes all of these.

**Long texts.** Some servers only quote the original message in the text. ASSP-NG looks for the
token in the part of the text that the word lists read (`regex.max_body_bytes`, by default 64 KiB),
and never beyond 64 KiB.

#### The key

The key is in `/etc/assp-ng/token-keys`. Whoever reads it can forge the proof, so only root and
the group `assp-ng` may. `assp-ng config check` tells whether there is one, and warns when its mode
is wider than 0640. If it is missing, create it:

```
$ assp-ng token init
wrote /etc/assp-ng/token-keys
$ systemctl reload assp-ng-proxy
```

Without a key mail flows as before, but bounces are not judged. `assp-ng token rotate` replaces the
key and reloads the service. The old key stays in the file for at least 30 days, so mail that is
under way keeps its proof. The command refuses to work while the clock is behind the date of the
newest key.

If somebody else has read the file, a rotation is not enough, because the old key stays valid.
Delete the file, run `assp-ng token init` and reload the service. The 14 days then begin again. With
several proxies, delete and create the file on one of them only, because every `token init` makes a
different key. Copy the new file to the others, then reload all of them.

**Several proxies** that share mail need the same key file. Create it on one and copy it to the
others, with the same owner and mode (`root:assp-ng`, 0640), then reload them. To change the key:

1. run `assp-ng token rotate --no-reload` on one proxy;
2. copy `/etc/assp-ng/token-keys` to all others;
3. run `systemctl reload assp-ng-proxy` on every proxy, also on the first, at most 15 days after
   step 1. Until the reload the old key goes on signing, and it must stay in the file until its last
   signature has expired.

To recognise replies and vacation notices they also need a common Redis.

### Blacklists

`blacklist` is checked at `RCPT TO` against the envelope address, for each recipient, without any
proof. The client gets `554 5.7.1 Sender rejected by policy`. After the message has arrived, the
author in `From:` is checked too. The message is refused when the author is blacklisted for every
recipient; otherwise it gets 20 points (`checks.blacklist.msg_score`), so that one user's blacklist
cannot refuse another user's mail.

`blacklistip` works on port 25 only, so your users can still log in from a listed network. A
server-wide entry refuses the client at once with `554 5.7.1 Access denied`. If a domain or a
mailbox has the address on `whitelistip` or `noprocessingip`, the decision waits for the recipient.

A new blacklist entry removes the whitelist and noprocessing entries that it covers, and deleting
it does not bring them back:

```
$ assp-ng blacklist add @example.net
removed from whitelist: news@example.net (server)
removed from whitelist: partner@example.net (server)
removed from whitelist: partner@example.net (user:jano@example.com)
@example.net added to blacklist (server)
```

- **Take care with mail providers.** Companies send newsletters and invoices through providers,
  whose domain is then in the envelope address. If you blacklist `@mailer.example`, all its
  customers are refused at `RCPT TO`, also those whose author address is on your whitelist. For one
  mailbox you can allow it again: `assp-ng whitelist add @mailer.example user:jano@example.com`.
  Such an exception also works when a mail system has rewritten the sender address (BATV, SRS).
- **Finding a refusal.** When a check refuses a recipient at `RCPT TO`, the field `refused` in
  `maillog.log` names it, for example `refused=blacklist`; several checks are separated by commas.
  If other recipients got the message, the field is in the line of the message. If all recipients
  were refused, it is in the line of the session (`from=- rcpt=-`), which has the client's address
  but neither the sender nor the recipient. That line shows the last attempt of the session, and it
  is missing when the same session sent a message to somebody else. The `HITS` of the entry count
  every refusal, and `assp-ng debug on ip:198.51.100.7 --for 15m` shows the next ones in
  `debug.log`.
- **Points instead of refusing.** Set the mode of the check to `score`. With
  `checks.blacklist.mode` each recipient with an entry adds 20 points, and a blacklisted author
  adds them once more. With `checks.blacklistip.mode` the client gets the points when it connects
  and again for each recipient.

### Trust and the penalty box

A blocked network cannot connect at all, whoever writes. So that a stranger's spam does not lock
out a partner on the same server, trusted mail protects its network from the penalty box for 30
days (`trust.protect_days`). This happens only when SPF proves that the server may send for the
sender. Spam from a protected network is still refused, one message at a time. Failed logins,
address guessing and your own blocks still count.

```
$ assp-ng pb show 203.0.113.10
network   203.0.113.10/32
blocked   no
score     0
hits      0
reason    
history   0
protected yes, 30d left
```

`assp-ng pb remove 203.0.113.10` ends the protection. Do this when a spammer to whom one of your
users has written protects an own server this way.

### Personal data

The lists say who writes to whom. Only root, the service and members of the `assp-ng` group can
read them. To erase a mailbox, delete its entries from the four address lists. `--all` works on one
list at a time:

```
$ assp-ng whitelist del --all user:jano@example.com
3 entries removed from whitelist (user:jano@example.com)
$ assp-ng noprocessing del --all user:jano@example.com
0 entries removed from noprocessing (user:jano@example.com)
$ assp-ng blacklist del --all user:jano@example.com
1 entry removed from blacklist (user:jano@example.com)
$ assp-ng redlist del --all user:jano@example.com
0 entries removed from redlist (user:jano@example.com)
```

- If the mailbox has entries on the IP lists, do the same with those lists.
- If the user still sends mail, first set `whitelist.auto` to `false` for the mailbox. Run the
  commands once more after ten seconds: an address learned in the last seconds is stored a moment
  later.
- To erase a correspondent, look them up with `assp-ng whitelist show partner@example.net` and
  delete each entry.
- Redis holds, for 90 days (`replies.days`), which message was sent by whom and to which domains,
  but only as hashes. They contain no address, domain or `Message-ID`. Only somebody who has the
  `Message-ID` of a message can test whether an address sent it. These records cannot be looked up
  or deleted for one person; they end by themselves.
- The line `X-ASSP-NG-Thread-Token` in sent mail has the number of the key, the day and a signature,
  but no address.
- A deleted entry leaves the memory and the snapshot file at once and the database after a week.
  The audit log (the table `audit_log`) keeps the record of every change, with the address or
  mailbox.

### Operation

- **Every proxy keeps all entries in memory** and reads the changes after each command and once a
  minute. The row `lists` of `assp-ng status` shows the number of entries and where they come from
  (`source db`). For the memory see the formula in [Configuration](#5-configuration).
- **When the database is down**, the lists stay in effect and new automatic entries wait. A restart
  then uses the snapshot `/var/lib/assp-ng/cache/lists.json` (`source snapshot`). Your own changes
  are in it at once, automatic entries up to 10 minutes later. Entries that still wait when the
  service stops are lost, and the log says how many. The list commands need the database.
- **When Redis is down**, mail flows and gets its token. Bounces with a token are judged as always. A
  bounce that brings back a foreign header with a `Message-ID` is marked but not refused, also with
  `block`; its 20 points still count towards the limit of 50 (`scoring.limit`). Vacation notices are
  not judged, and answers to earlier messages get no trust. What was sent during the outage is
  forgotten when Redis is back: a vacation notice for such a message is then marked, but never
  refused for that alone. Its bounce still has the token as a proof. But if the foreign server
  dropped the token line, `block` refuses the bounce.
- **Clocks.** The hosts of the proxies and of the database need synchronised clocks (NTP). With a
  difference of some seconds, a message sent just before you delete an entry can bring it back.

## DKIM signing

ASSP-NG is the only spam filter on the host, so it is responsible for SPF, DKIM and DMARC
**evaluation** of inbound mail. DKIM **signing** of outbound mail is a different job and must keep
working. If rspamd signs your mail today (the usual ISPConfig setup), the planned replacement is
OpenDKIM in sign-only mode as a Postfix milter, which also signs mail that never passes through
ASSP-NG (local `sendmail`, PHP `mail()`). The Postfix assistant migrates it with the existing
keys in a later release. Until then, **do not disable your current DKIM signer**: the assistant
leaves an rspamd that signs in place (see [Postfix](#6-postfix)). Hosts without ISPConfig are fully
supported.
