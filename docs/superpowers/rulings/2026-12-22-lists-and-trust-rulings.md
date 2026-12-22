# Subproject 2b, stage 1 (lists and trust): controller rulings

Decisions taken while the plan `docs/superpowers/plans/2026-12-12-lists-and-trust-stage1.md` was
carried out, in the order of the execution ledger: what was decided, why, and what it costs if
wrong. "Task N" is the plan task. Where a ruling changed a rule, the spec already has the new rule.

- Ruling P1: the Task 2 test uses a 320-character local part — a 300-character one gives a pattern
  under the 320-character limit, which is the only length rule — if wrong, longer manual entries are
  accepted than someone expected.
- Ruling P2: Evidence.list is True when ids.list is set and the envelope is PASS, whatever DMARC
  says — spec 4.1 and 4.3 — if wrong, mailing lists get no trust or too much.
- Ruling P3: a new envelope_identity(sender) serves the RCPT checks; identities() only runs with a
  header — message.authors caches its first answer, so reading it at RCPT would make DMARC see no
  author and fail every message — if wrong, one extra function.
- Ruling P4 (Task 2): the public-suffix refusal applies to `@domain` and `@.domain` patterns only,
  never to a full address — spec 3.2 refuses "a pattern that covers a whole public suffix", a full
  address covers one mailbox, and the list also holds private suffixes such as wordpress.com whose
  mail an admin may want to list by address — if wrong, an admin can list one odd address.
- Ruling P5 (Task 5): Lists.take() hands out at most 1000 changes per batch and flush() writes
  batches until the queue is empty or 5 s have passed; what does not fit at shutdown is lost and
  counted — a full queue of 20 000 takes 13 s on MySQL (Task 3 report) — if wrong, renewals wait
  longer.
- Ruling P6 (Task 6): `--note` over 255 characters is refused with exit 2 — the column holds 255 —
  if wrong, nothing.
- Ruling P7 (Task 3): the review's minor 1 (remove/erase date a change before a lock wait, measured
  6 s) is promoted to a fix round, with minor 3 (no test for READ COMMITTED) — a missed deletion
  leaves trust in place on other instances, the fix is small and the pattern exists in the file — if
  wrong, one unneeded round.
- Ruling P8 (Task 5): note_sent skips addresses and scopes that do not fit the table (pattern 320,
  scope 330), so the index and the table agree — Task 3 review minor 2 — if wrong, such an address
  gets no automatic entry.
- Ruling P9 (Task 5): flush() must retry a batch whose write failed (deadlock after the repository's
  one repeat rolls the whole batch back) — Task 3 fix report.
- Ruling P10 (Task 5): the loader skips and logs (count only) a stored row whose pattern the index
  cannot take; one bad row must not cost all lists — Task 4 report — if wrong, nothing.
- Ruling P11 (Task 5): asspng.lists.* joins the strict mypy modules in pyproject.toml — the plan
  asks for strict typing — if wrong, nothing. Task 14 corrects spec 3.4: 38.5 MB per 100 000 entries
  measured, not 15.
- Ruling P12 (Task 14): TimeoutStopSec in packaging/systemd/assp-ng-proxy.service goes from 45 to 55
  — the last list flush adds up to 5 s to the 40 s stop — if wrong, systemd waits 10 s longer for a
  stuck service.
- Ruling P12 amended: TimeoutStopSec becomes 65, not 55 — a hung database thread is joined at the
  end (pymysql read_timeout 10 s), so the worst case is 55 s (Task 5 review).
- Ruling P13 (Task 5): review minors 1 (deleted entry briefly back during a full load), 2 (docstring
  of take) and 3 (lock once per refresh round) join the fix round of Important 1 — same functions,
  the first touches the "must not come back" constraint — if wrong, a slightly longer round.
- Ruling P14 (Tasks 2, 3, 5): Changes.removed maps each key to its deletion time (None: expired)
  instead of being a list — Lists.change needs the time to tell an older deletion from a later
  message — if wrong, one mapping. The plan's interface block is superseded.
- Ruling P15 (Task 14): the documentation says that the proxy hosts and the database host need
  synchronised clocks (NTP); no tolerance in the code — with a 5 s offset a renewal could win over a
  deletion made within those seconds — if wrong, a rare deletion has to be repeated.
- Ruling P16 (Task 6): `list` and `show` print a last column NOTE when at least one shown row has a
  note — spec 3.2 gives entries a note, but no command showed it; without notes the output stays
  exactly the spec's sample — if wrong, one column.
- Ruling P17 (Task 6): redlist and nodelayip rows rank last within one scope and pattern (as
  implemented), not after the whole table — spec 3.3 puts specificity first — if wrong, a sort key.
- Ruling P18 (Task 14): the documentation says that `del --all` works on one list, and gives the
  commands that erase a mailbox from all of them.
- Ruling P19 (Task 7): an unevaluated result acts at once on `unevaluated`, `affected`, log and
  health, but its test-mode note is recorded and replayed in order, so that `would_reject` keeps
  today's order for level NONE — invariants 1 and 2 compare the list — if wrong, the order of a
  diagnostic list.
- Ruling P20 (Task 7, plan-mandated finding): while a recorded HEADER result would refuse the
  message as it stands today, the transaction says so and same_subject does not count it — today
  such a message never reaches same_subject, spec 5.2 promises today's behaviour for a candidate
  without trust, and counting it would let listed hosts that forge a whitelisted author poison a
  subject for 360 days — if wrong, one trusted message is not counted.
- Ruling P21 (Task 9): settle() and protected() keep their own deadlines (the engine sets none;
  protected is awaited before the reply to DATA), and TrustOutcome.label never holds an address.
- Ruling P22 (Task 8, changes the approved spec 4.1): the envelope is authenticated by SPF only,
  never by DKIM — DKIM does not sign MAIL FROM, so a user of a shared provider could replay an own
  signed message with MAIL FROM:<partner@gmail.com> and be trusted (found and reproduced by the Task
  8 implementer) — if wrong, forwarded mail whose author is not listed loses the envelope's trust.
- Ruling P23 (Task 8, touches code of subproject 2a): a DKIM signature whose h= does not name From
  is a permerror — RFC 6376 6.1.1; dkimpy does not check it, and DMARC, local_spoof and the author
  identity rely on it — if wrong, mail of a signer that breaks the RFC loses its DKIM pass.
- Ruling P24 (Task 8, spec 4.1): for trust, SPF counts for the author only with identity mailfrom
  and for exactly the envelope's (decoded) domain — a provider that forwards outside mail with SRS
  would otherwise prove a forged author at its domain — if wrong, forwarded or null-sender mail
  without DKIM loses trust.
- Ruling P25 (Tasks 8, 9; spec 4.1): the list identity matches only manual entries for the exact
  address — at a provider that allows hyphens anyone can register partner-bounces and claim an
  automatically learned address (Task 8 review) — if wrong, a list learned automatically gets no
  trust.
- Ruling P26 (Task 8; spec 4.1): SPF never proves anything for an SRS0/SRS1 address, decodable or
  not; SPF proves the author only when envelope == author — undecodable SRS and forwarders with own
  envelope addresses otherwise vouch for a forged author — if wrong, senders with a bounce address,
  only SPF and no DKIM lose the author's trust (an entry for their domain still works through the
  envelope).
- Ruling P27 (Task 8; spec 4.1): for trust a signature must name Subject and Reply-To in h= when the
  header has them, and an author needs a header without doubled single-instance fields — a replayed
  genuine message could otherwise carry the attacker's subject or reply address — if wrong,
  forwarded mail of signers that leave these out loses trust.
- Ruling P28 (Task 8; spec 4.1): an unsigned Content-Type stays a known limit, a signature without
  it is not partial — Gmail does not sign Content-Type, so forwarded Gmail mail would lose its
  trust, while the attack needs a genuine message that quotes the attacker's whole MIME text — if
  wrong, a targeted replay shows attacker text under a trusted name.
- Ruling P29 (Task 9): the blacklist part of grade() also looks at the envelope as sent
  (raw_envelope), like BlacklistCheck; at equal levels the label names author, then envelope, list,
  network — consistent output, a listed forwarder never helps — if wrong, a label.
- Ruling P30 (Task 9; spec 5.1): a message is a candidate when at least one recipient would trust
  it; its level stays the lowest of all recipients — spec 5.5 (user's decision on the penalty box)
  protects the network for one trusting recipient, and replay at NONE equals today's behaviour — if
  wrong, such mixed messages run all HEADER checks for nothing.
- Ruling P31 (Task 9; spec 5.5): an identity protects its network only with envelope PASS and, for
  the author, the same domain in envelope and author — a replayed signed message otherwise protected
  the attacker's own server for 30 days (reproduced by the review) — if wrong, a partner proved by
  DKIM only, or with another bounce domain, does not protect its server.
- Ruling P32 (Task 11): `pb show` prints the protection, `pb remove` ends it — a protection that
  nobody can see or lift is not acceptable (Task 9 review minors 1 and 2) — if wrong, two CLI lines.
- Ruling P33 (Tasks 10, 9): the envelope as sent counts for a blacklist only when the decoded
  address has no entry in effect for that recipient — a BATV or SRS form must not defeat a mailbox
  exception (whitelist partner@firma.sk user:jano against server blacklist @firma.sk) — if wrong, a
  listed forwarder can bring a mail through for a recipient who trusts its original sender.
- Ruling P34 (Task 10; spec 3.3): under P33 only a manual entry of the decoded address sets aside a
  blacklist entry of the address as sent; automatic entries never override manual ones (Task 10
  review minor 1) — if wrong, a user's outgoing mail cannot lift a forwarder blacklist.
- Ruling P35 (Task 10): the session flag set by a CONNECT hit is dropped; RCPT decides by itself (a
  refused CONNECT ends the session anyway, and in other modes the flag hid a recipient's block mode)
  — Task 10 review minor 2 — if wrong, a monitor-mode hit is counted twice.
- Ruling P36 (Task 11): the six minors of the review are fixed at once by the implementer instead of
  in the final wave — it has the context, and nodelayip entries that always show 0 hits would
  mislead an admin into deleting them — if wrong, one extra round.
- Ruling P37 (Task 12): a message that only test mode let through (txn.would_reject not empty) feeds
  nothing — without test mode it would not have been delivered, and spec 7.1 excludes what ASSP-NG
  marked — if wrong, a domain in test mode learns a few addresses less.
- Ruling P38 (Task 12; spec 7.1): multipart/report (read receipts, delivery reports), X-Autoreply,
  X-Autorespond and the spellings auto-reply/autoreply of Precedence feed nothing — an outsider
  could whitelist himself by asking for a read receipt (reproduced on the proxy side by the review)
  — if wrong, an odd mail client's normal mail teaches nothing.
- Ruling P39 (Task 12): the top-level types message/disposition-notification and
  application/pkcs7-mime with smime-type=signed-receipt feed nothing either; receipts inside
  multipart/signed or multipart/encrypted stay a documented limit (their inner type needs the body,
  and the client must sign or encrypt receipts) — if wrong, a spammer whitelists himself with users
  who sign their receipts. The change that values are read up to the first ";" outside a comment is
  accepted.
- Ruling P40 (Task 13): before the assistant may remove the rspamd milter, its check whether rspamd
  signs DKIM becomes conservative: besides local.d/override.d dkim_signing.conf also key files in
  <rspamd data dir>/dkim (the stock module signs with them without any local file) and a
  dkim_signing section in rspamd.conf.local or rspamd.conf.override; in doubt rspamd stays —
  removing a signer silently would break outgoing mail — if wrong, rspamd stays on a host where it
  could go.
- Ruling P41 (Task 13, sharpens P40): any active line in local.d/override.d dkim_signing.conf
  without `enabled = false` counts as "signs" (use_redis, signing_table and so on need neither path
  nor selector); an rspamd milter on another host cannot be inspected, so it stays with a note — in
  doubt rspamd stays — if wrong, rspamd stays on a host where it could go.
- Ruling P42 (Task 13): a local rspamd proxy whose scanner runs on another host stays a documented
  limit (worker-proxy.inc is active on every ordinary host, so it is no sign of doubt) — if wrong,
  such a split setup loses DKIM signing after apply. Task 14 docs: name it, and tell the admin to
  send a test mail and check its DKIM signature after `postfix apply`.
- Ruling P43 (Task 13): the two Critical defects of the restriction editing that predate this branch
  (warn_if_reject left behind and then weakening reject_unauth_destination; a policy service in
  braces cut in half) are fixed in this task — they sit in the function it edits and the assistant
  must not ship with them — if wrong, a larger diff.
- Ruling P44 (Task 13): a local rspamd milter without any rspamd configuration directory on this
  host (a container) counts as "signs"; the guard in apply.py compares what must stay, not only what
  must be gone — in doubt rspamd stays; the weak guard would pass a damaged list — if wrong, rspamd
  stays / apply refuses a correct plan.
- Ruling P45 (Task 13, clears up P44): a missing /etc/rspamd alone is enough for doubt, whatever the
  key directory holds — without it nothing on the host can show that rspamd does not sign — if
  wrong, rspamd stays.
- Ruling P46 (final wave): a recipient refused at RCPT by a check leaves the check's name in the
  maillog field `refused` of the transaction (a comma list, each name once), which the session
  record and the message record then show — an admin must see why mail was refused (Task 14 concern
  1) — if wrong, one log field.
- Ruling P47 (final wave): Address.key drops the quotes of a local part that is a plain dot-atom —
  `"jano"@x` and `jano@x` are one mailbox (RFC 5321 4.1.2), and the remote client chooses the
  spelling, so quoting defeated mailbox blacklists, per-mailbox settings and the redlist — if wrong,
  two mailboxes that a server really keeps apart share lists and settings.
- Ruling P48 (final wave): whitelist.auto_days and trust.protect_days have a maximum of 36500 — a
  larger value stopped all list writes of a proxy — if wrong, 100 years are too short for somebody.
