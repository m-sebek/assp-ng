# Subproject 2b, stage 2 (replies and bounces): controller rulings

Decisions taken while the plan
`docs/superpowers/plans/2026-12-22-replies-and-bounces-stage2.md` was carried out, in the order of
the execution ledger: what was decided, why, and what it costs if wrong. "Task N" is the plan task.
Where a ruling changed a rule, the spec already has the new rule. F2, F5 and F14 are left out: they
only say in which task something was done, or how a message is worded.

- Ruling F1 (Task 9): the backscatter check stops waiting for the state store a margin before its
  own budget ends (`ask_state` gets `wait_s`) — its timeout is as long as the store's wait, so with a
  hanging Redis the engine would end the check as "not evaluated" and tempfail the message — if
  wrong, a few milliseconds less waiting.
- Ruling F3 (Task 4): `assp-ng token rotate` gets `--no-reload` — with several proxies the rotating
  one would sign at once with a key that the others do not have yet, and they would call the bounces
  of that mail "missing" — if wrong, one small option too many.
- Ruling F4 (Task 4): the record of the grace period keeps its date only while the key that signed
  last, its first id, is still in the key file — a file copied from another host or restored from a
  backup can hold an old id and lack that key, and then the tokens under way are worthless — if
  wrong, a grace period too many, which is only softer.
- Ruling F6 (Task 5): a `sent:` hash holds at most 1000 marks — software that puts one constant
  `Message-ID` into all its mail would let it grow without end — if wrong, one message to more than
  1000 domains gets no reply trust for the rest. The token still proves its bounces.
- Ruling F7 (Task 5): `mark` never raises, whatever characters an id holds — the sender chooses it —
  if wrong, nothing.
- Ruling F8 (Task 10): token and memory go to the envelope sender that the MTA accepts, not to the
  login (spec 8.1), so the guide tells how the MTA restricts which sender a login may use — if wrong,
  a paragraph.
- Ruling F9 (Task 7): all waits of one transaction that go through `ask_state` share one second —
  the questions of trust, protection and backscatter would add up to three with a hanging store — if
  wrong, after a slow answer the later questions of the message get less time and count as
  "unknown". F25 has the limit of this rule.
- Ruling F10 (Task 7): an operation on Redis that its caller cancels after 0.5 s or more counts as a
  failure of Redis — every caller waits no longer than `redis.op_timeout_ms`, so a Redis that hangs
  was never counted, never led to DEGRADED, and would have cost every message a second for as long as
  it hung — if wrong, a slow Redis switches to memory a little earlier; the probe brings it back.
- Ruling F10a (Task 7): operations that hang at the same time count as one failure — otherwise one
  hiccup with three waiting operations switches to a memory that knows no greylisted sender — if
  wrong, on a busy server the switch comes about 3 s after the hang begins instead of 1 s.
- Ruling F11 (Task 8): the charset `punycode` is never used to decode mail — its decoder is not
  linear, the sender chooses the charset, and no mail uses it — if wrong, such text is shown as
  UTF-8.
- Ruling F12 (Task 8): an automatic reply with a foreign message attached is a "returned headers"
  hit, as spec 8.3 says — `block` is the administrator's choice, and a reply that attaches our own
  mail has our token — if wrong, `block` refuses such a reply; the guide names it.
- Ruling F13 (Task 9): a recipient in BATV form (`prvs=…`) is judged as the mailbox in it — an MTA
  behind the proxy may add the tag after the proxy signed for the plain sender, and all its real
  bounces would be "missing" — if wrong, nothing seen: the token must still be the mailbox's own.
- Ruling F15 (Task 9): the regex checks give a hit with a weight below 1 `score_only` in mode `test`
  too, so it is no longer noted as "would reject" — `block` would not reject it either — if wrong,
  nothing: `block` is unchanged.
- Ruling F16 (Task 9; spec 8.3): returned headers without a proof only score while the answer of the
  state store is incomplete and there is an id to ask for — trouble of the store must never refuse a
  message, and the remembered `Message-ID` may be the only proof when a server strips unknown fields
  — if wrong, during an outage a forged bounce is marked instead of refused in `block` mode.
- Ruling F17 (Task 9; spec 8.3): a backscatter hit that only scores adds no IP score — an IP score
  blocks the server, which is a refusal, and the store can have gaps — if wrong,
  `checks.backscatter.ip_score` counts less often than an administrator expects.
- F18, F23: hardening of the MIME parser is a separate task.
- Ruling F19 (Task 8): the parameters of a MIME header field are split by a linear splitter of our
  own, and its pieces go straight to `email.utils.decode_params` — with one reading instead of two
  there is no text that the two read differently — if wrong, an odd parameter is read in another way
  than Python reads it; the tests that compare both must show it.
- Ruling F20 (Task 10; spec 8.1): `whitelist.auto = false` stops remembering, and replies to earlier
  mail stay trusted for up to `replies.days`; `trust.enabled = false` works at once — the setting
  belongs to the sender, and reading it for each reply would need his policy for every recipient — if
  wrong, an administrator waits or uses the bigger switch.
- Ruling F21 (final wave; spec 8.1): a message with `Resent-*` fields is remembered for its sender,
  but for no domain — the user passed on a message whose author may have chosen the `Message-ID`, so
  a reply that names it must not be trusted; without the sender a genuine bounce that lost the token
  would be refused in `block` mode — if wrong, forged bounces to somebody who redirects mail go
  unmarked.
- Ruling F22 (final wave; spec 8.1): an old key stays for at least 30 days, not 15 — after
  `token rotate --no-reload` it signs until the reload, and a token is valid for 14 days; with 30
  days a reload up to 15 days after the rotation costs no proof — if wrong, the key file holds one
  key more.
- Ruling F24 (final wave): the guide warns that a setting for one domain splits a message to several
  recipients (`452 4.5.3`), also for logged-in users and for checks that do not apply to them; the
  code stays — not splitting their sessions changes the core design (4.11) and is a task of its own —
  if wrong, an administrator who sets a mode for one domain sees 452 for his users until then.
- Ruling F25 (final wave; spec 5.1 and 10): the waits for the memory of sent mail and for trust share
  one second (F9), `same_subject` has its own; the words say so now, and the code stays — if wrong, a
  reply or a bounce waits two seconds instead of one while Redis hangs.
