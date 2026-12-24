# Reading MIME messages: rulings

Decisions taken while the plan `docs/superpowers/plans/2026-12-24-message-reading.md` was carried
out: what was decided, why, and what it costs if wrong. The spec
(`docs/superpowers/specs/2026-12-24-message-reading-design.md`) already has them.

- Ruling M1 (user, 2026-12-24): a message above a limit is refused for good (`554`), also from
  listed senders; text attachments and the reports in bounces are searched after the text of the
  message — if wrong, `checks.mime_limits.mode` is one setting away, and a rule that hits in an
  attached file can be given less weight.
- Ruling M2 (Task 1): one limit more than planned, 100,000 lines that begin with `--` over all
  levels — each encoded message within another is searched for delimiters again — if wrong, a text
  part of 1 MB with more such lines is refused; none is known.
- Ruling M3 (Task 1): a structure that is not written correctly is not repaired; the message is
  *unclear* and its body is also read without a structure — one rule instead of one per kind of
  damage — if wrong, words outside ASCII can be unreadable in such a message (M6).
- Ruling M4 (Task 2): a line that is no field ends a header, as Python, Postfix and Dovecot read it,
  even when content fields follow — reading on would lose text in the other case, and M3 covers the
  reading of those that do — if wrong, nothing is lost.
- Ruling M5 (Task 2): base64 that is not clean gives its other readings in the charset of its part,
  and does not make the message unclear — a mailing list that appends a footer to an encoded body is
  common — if wrong, the footer comes with the encoded text around it.
- Ruling M6 (Task 2): without a structure, the body is read in UTF-8 and in the first other charset
  that the message names, not in all of them — each reading takes time and room — if wrong, words
  outside ASCII in a third charset of an unclear message are not found.
- Ruling M7 (Task 3): `mime_limits` adds an IP score (20) also for a server that sends genuine mail —
  no ordinary message passes a limit, so it is not the case of ruling F17 — if wrong, one setting.
- Ruling M8 (after the first CI run): a field is divided into its encoded words by a reader of our
  own, not by Python's `decode_header` — its time grew with the square of the number of words, and a
  subject of 64 KiB whose words have no end held the interpreter for seconds; a lower limit would
  have let empty words push the readable ones behind it — a property test compares the result with
  Python's; the one difference is that a control character in a word does not end it — if wrong, a
  subject is decoded in another way than before.
- Ruling M9 (user, 2026-12-24): every encoded word of a field is decoded as far as it goes, with the
  rules for the text of a message (unknown charset: UTF-8), where one unreadable word used to leave
  the whole field as written; raw letters beside a word are kept, and no blank is put between a word
  and text that touches it, as mail programs show it — the checks judge what a recipient reads — if
  wrong, a regex rule hits in a subject that it did not see before.
