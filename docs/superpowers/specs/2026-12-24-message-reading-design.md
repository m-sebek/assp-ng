# Reading MIME messages for the content checks: design

Approved by the user on 2026-12-24 (in chat). It replaces the use of Python's MIME parser in
`asspng/checks/message.py`; the v1 checks design (4.10, 5.2) and the lists design (5.3, 8.3) refer
to it.

## 1. Intent

The content checks (`regex_black`, `regex_bomb`, `regex_header`, `same_subject`, `backscatter`)
judge what a recipient would read. Two properties must hold for any message, whoever wrote it:

- **Bounded time.** The first 1 MB of a message is read well within `PARSE_TIMEOUT_S` (1 s),
  whatever its structure.
- **No hidden text.** Text that a mail program shows reaches the checks. Where mail programs read a
  message in different ways, the checks get every reading.

Goals: both properties, and the same `ParsedMessage` as before for ordinary mail. Non-goals: files
that a recipient must open (documents, archives, `winmail.dat`: subproject 3), HTML rendering, and
text behind the limits `raw_limit` (1 MB read) and `regex.max_body_bytes` (64 KiB of text). It would
be a failure if ordinary mail were refused, or if a message got a 451 because of its structure: the
sender would only send it again.

Constraints: the message itself is never changed, only read. Python 3.13 and Debian 13 packages
only. Message content never reaches a log line, a reason or an exception text.

## 2. Approaches

| | Approach | Trade-off |
|---|---|---|
| **1 (chosen)** | A reader of our own for the structure: one pass over the lines that begin with `--` | Time does not depend on the nesting. About 250 lines to maintain; a comparison with Python's parser over ordinary mail keeps it honest. |
| 2 | Limits checked in front of Python's parser | Python compares each line with every open boundary, so the time is lines × depth: 1 MB of empty lines takes 1.0 s at depth 20. The limit would have to be lower than some real mail needs, and each repair of a broken message would have to rewrite it. |
| 3 | Python's parser for tidy messages, ours for the rest | Two readers that can disagree, and more code than 1. |

Python's `email` package still splits address lists and RFC 2231 parameters; those get bounded input.
Encoded words have a reader of our own (`asspng/checks/words.py`, rulings M8 and M9).

## 3. The reader (`asspng/checks/mime.py`)

`read_structure(data)` returns a `Structure`: the parts in the order they are written, `unclear` (the
messages that can be read in another way: this one, or encoded ones in it), and `exceeded` (what
limit was passed, or "").

**Structure.** As RFC 2045 and 2046 say, and as Python's parser reads ordinary mail:

- A part begins with a header block up to the first empty line, the next delimiter line or a line
  that is no field, which already belongs to the body (as Python, Postfix and Dovecot read it). A
  field may have blanks before its colon.
- A delimiter line is `--boundary` or `--boundary--` with nothing but blanks after it. The innermost
  open boundary that fits wins; it ends everything opened inside it.
- `multipart/*` holds parts. `message/*` holds a message, except the machine-readable reports
  (`delivery-status`, `disposition-notification`, `feedback-report`, `tracking-status` and the
  `global-` variants), which are text. A `message/*` in base64 or quoted-printable is decoded and
  read like the others.
- A part of `multipart/digest` without a type is a message; any other is `text/plain`.
- Comments and blanks around a type or an encoding do not count.

**Limits.** Constants, not settings: a higher limit would break the time bound, and ordinary mail is
far below them.

| Limit | Value | Above it |
|---|---|---|
| levels of nesting | 100, as Postfix (`mime_nesting_limit`) | reading stops |
| parts | 1000 | reading stops |
| encoded messages within each other | 5 | that message is not read |
| parameters of one field | 1000 | only the first 1000 are read |
| lines that begin with `--`, looked at as delimiters | 100,000 | reading stops |

**Doubt.** A message is unclear when a limit was passed in it, and wherever mail programs may read
its structure differently: a multipart that has no usable boundary or in which no part begins; a
delimiter line with something after it, a repeated one, or one after the end of its multipart; a
boundary that is not cleanly written; a header that starts with a blank; a line that is no field in
front of content fields, of base64 or of an enclosed message; content fields that contradict each
other or name no known type or encoding; an encoded message that is not clean.

## 4. The text (`asspng/checks/message.py`)

`body_text` gets, up to `regex.max_body_bytes` characters, in this order:

1. the text parts of the message (`text/*` and `application/xhtml+xml`);
2. text sent as an attachment, the machine-readable reports, and other readings of base64 that is not
   cleanly written: without regard to padding, and as it is written;
3. of each unclear message also its body, read without any structure: every paragraph that decodes
   from base64 to text (what it holds in turn, too), the body decoded from quoted-printable, and the
   body as it is written. The first two only if the message names that encoding at all; the last only
   if it is not there already. Each is read in UTF-8 and in the first other charset that is named.

So nothing of steps 2 and 3 takes room from the text of the message.

Base64 is decoded as far as it goes: characters outside the alphabet are left out, padding in the
middle ends a group and not the text, and a single character left over is dropped. Text is decoded
with the first word of its `charset`, and in UTF-8 when that is unknown or ASCII; `punycode` and
`idna` are never used (they are for domain names). Of an unclear message, `charsets` holds every charset that is named anywhere.

Encoded words are decoded in the first 256 KiB of the subject, as much as the session reads of a
header; a language tag (RFC 2231) is allowed. Every word is decoded with the rules for text above, so
a broken one never hides the others; one without an end is text.

The returned header of a bounce (lists design 8.3) is the header of the enclosed message as the
reader found it.

What changes for ordinary mail: step 2 is new, so a rule can match in an attached text file or in
the technical part of a bounce. Everything else stays (empty lines apart).

## 5. The check `mime_limits`

A hit when `exceeded` is set. Phase BODY, before the regex checks; exempt: trusted networks and
authenticated sessions, as for the other content checks. In the table of trust (lists design 5.3) it
is never covered: the checks could not read such a message to the end, whoever sent it.

| Setting | Default |
|---|---|
| `checks.mime_limits.mode` | `block`: `554 5.6.0 Message structure is too complex` |
| `checks.mime_limits.msg_score` / `.ip_score` | 40 / 20, as `regex_black` and `regex_bomb` |
| `checks.mime_limits.timeout_ms` | 1000 |

The reason names the limit, never content. The reply is permanent: the same message would fail again.

## 6. Proof

- A regression test for every rule of sections 3 and 4.
- Ordinary messages (10,000 generated ones) give the `ParsedMessage` of the old code; a smaller
  comparison with Python's parser stays in the suite.
- Hostile messages of 1 MB, one per rule that could cost time, stay under 0.5 s on the development
  machine.
- The full gate: unit, session and integration tests, mypy, flake8.

## 7. Left to the builder

How the lines are found and matched, as long as it is linear; names inside the module; which
hostile shapes the time tests use.
