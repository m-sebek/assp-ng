# Reading MIME Messages Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Read any message for the content checks in bounded time and without losing text a recipient would see.

**Architecture:** A new module `asspng/checks/mime.py` reads the MIME structure in one pass over the delimiter lines and says what limit was passed and whether the message can be read in several ways. `message.py` builds `ParsedMessage` from it instead of from Python's parser. A new BODY check, `mime_limits`, refuses what passes a limit.

**Tech Stack:** Python 3.13 standard library (`re`, `binascii`, `email.utils`, `email.header`), pytest, hypothesis. No new package.

**Spec:** `docs/superpowers/specs/2026-12-24-message-reading-design.md` ("§3" below).

## Global Constraints

- Python 3.13, packages only from Debian 13; never run apt or sudo; checks run with `PYTHONNOUSERSITE=1`.
- Code, comments, docs, commit messages and test names in English; they state the rule, not the weakness it closes.
- `python3 -m mypy asspng` (strict) and `python3 -m flake8` (line length 100) pass after every task.
- Limits: 100 levels, 1000 parts, 5 encoded messages within each other, 1000 parameters in one field; 64 KiB of subject decoded.
- `checks.mime_limits`: `block`, msg_score 40, ip_score 20, timeout 1000; reply `554 5.6.0 Message structure is too complex`.
- Every step over message bytes is linear in them. Message content never reaches a log, a reason or an exception text.
- Database tests only through `flock /tmp/assp-ng-test-db.lock`. Commits carry no `Co-Authored-By` line, on branch `feat/message-limits`; never push or merge without the user's OK.

## Review Focus

1. **A bounce whose report part is long** pushes the returned header or the text out of the 64 KiB: reports come after the text, returned headers do not depend on it. Task 2 (`test_reports_and_attachments_take_no_room_from_the_text`).
2. **A mailing list appends a plain footer to a base64 body:** the body is decoded and the footer is readable. Task 2 (`test_a_footer_behind_base64_is_read`).
3. **A part without the empty line after its delimiter** ("--B" and text at once) from simple scripts: it reads as today, without doubt. Task 1 (`test_a_part_that_starts_with_text`).
4. **A forwarded message inside a digest or a forward of a forward** keeps its inner texts. Task 1 (`test_a_digest_holds_messages`).
5. **A message cut at the read limit** inside base64 or a delimiter line is read up to the cut and gives no hit. Task 2 (`test_a_message_cut_anywhere_is_read`).

---

### Task 1: The structure reader

**Files:**
- Create: `asspng/checks/mime.py`, `tests/unit/checks/test_mime.py`

**Interfaces:**
- Produces:
  - `MAX_LEVELS = 100`, `MAX_PARTS = 1000`, `MAX_ENCODED_LEVELS = 5`, `MAX_PARAMETERS = 1000`
  - `class Part` (dataclass): `content_type: str`, `charset: str`, `encoding: str` (one of `""`, `"base64"`, `"quoted-printable"`, `"uuencode"`), `attachment: bool`, `container: bool`, `body: bytes` (a leaf's, as written), `enclosed: bytes | None` (the header of the message in a `message/*` part); `content() -> bytes` decodes `body`
  - `class Structure` (frozen dataclass): `parts: tuple[Part, ...]`, `doubtful: bool`, `exceeded: str`
  - `read_structure(data: bytes) -> Structure`
  - `header_fields(header: bytes) -> Iterator[tuple[bytes, bytes]]`: name and raw value (folds kept)
  - `decode_base64(data: bytes) -> bytes`
  - `has_codec(charset: str) -> bool` and `ParameterMessage` (today `_has_codec`, `_Mail` of `message.py`, moved)

- [ ] **Step 1: Write failing tests** in `test_mime.py`, one per rule of §3: `test_a_multipart_is_split_at_its_delimiters`, `test_the_innermost_boundary_wins`, `test_an_outer_delimiter_ends_inner_parts`, `test_a_part_that_starts_with_text`, `test_a_digest_holds_messages`, `test_fields_may_have_blanks_before_the_colon`, `test_comments_around_type_and_encoding`, `test_an_encoded_message_is_read`, `test_reports_are_text`, `test_doubt` (parametrised over every case of §3 "Doubt", with a control that is not doubtful), `test_limits` (at the limit: `exceeded == ""`; one above: the text of the limit), `test_base64_is_decoded_as_far_as_it_goes` (`b"U3ViamVjdA==U3ViamVjdA"` gives `b"SubjectSubject"`; a 4n+1 tail is dropped)
- [ ] **Step 2: Run** `python3 -m pytest tests/unit/checks/test_mime.py -q`; expected: import error
- [ ] **Step 3: Implement.** Work on `b"\n" + data`, so that every line start follows a line end. One iterator over `[\r\n]--[^\r\n]*` and one cached search for the next empty line, both only moving forward; a dict from boundary to the stack of frames that opened it. Nested messages in place push a frame without a boundary; encoded ones recurse (at most 5 deep).
- [ ] **Step 4: Run** the tests, `python3 -m mypy asspng`, `python3 -m flake8`; expected: pass
- [ ] **Step 5: Add** `test_reading_is_linear`: 1 MB each of line ends, `--` lines, empty parts, `;`, `content-type:` lines, header lines without an end, 100 levels plus filler, encoded messages within each other, each under `scaled(0.5)`; run; fix what is slower
- [ ] **Step 6: Commit** `feat: a reader for the structure of MIME messages`

### Task 2: `ParsedMessage` from the reader

**Files:**
- Modify: `asspng/checks/message.py` (everything between `ParsedMessage` and `normalize_subject`), `tests/unit/checks/test_message.py`
- Create: `tests/support/python_mail.py` (what Python's parser makes of a message)

**Interfaces:**
- Consumes: Task 1
- Produces: `ParsedMessage.exceeded: str = ""` (last field); `parse_message(reader, max_body_bytes, raw_limit=1 << 20) -> ParsedMessage` unchanged; `tests.support.python_mail.python_reading(raw: bytes) -> ParsedMessage` and `ordinary_message(rng: random.Random) -> bytes`

- [ ] **Step 1: Write failing tests** in `test_message.py`, one per rule of §4: order and room of the three steps, attachments, reports, `application/xhtml+xml`, each doubtful shape with its text in plain, base64 and quoted-printable, charsets of a doubtful message, `idna`, language tag, a subject beyond 64 KiB, both cases of a returned header, plus the Review Focus tests 1, 2 and 5
- [ ] **Step 2: Run them**; expected: fail
- [ ] **Step 3: Implement**; delete `_Sealed`, `_decoded_message`, `_message_of`, `parser_copy`, `_without_open_boundary` and the use of `BytesParser`. An unexpected exception in the reader still leaves the body as written.
- [ ] **Step 4: Adapt old tests** whose rule changed (attachments are read, a missing base64 tail is decoded, `idna` is unknown, the text of a message above a limit). A test that fails for another reason is a defect of the new code.
- [ ] **Step 5: Add** `test_ordinary_mail_reads_as_python_reads_it` (1000 messages of `ordinary_message` with fixed seeds against `python_reading`)
- [ ] **Step 6: Run** `python3 -m pytest tests/unit/checks -q`, mypy, flake8; expected: pass. **Commit** `feat: the content checks read messages with the new reader`

### Task 3: The check `mime_limits`

**Files:**
- Modify: `asspng/checks/content.py`, `asspng/checks/registry.py`, `asspng/checks/coverage.py`, `asspng/config/settings.py`, `docs/configuration.md` (generated), `docs/installation.md`
- Test: `tests/unit/checks/test_content.py`, `tests/unit/checks/test_coverage.py`, `tests/unit/config/test_settings_pinned.py`, `tests/session/test_regex_session.py`

**Interfaces:**
- Consumes: `ParsedMessage.exceeded`
- Produces: `MimeLimitsCheck` (`name = "mime_limits"`), `R_TOO_COMPLEX`

- [ ] **Step 1: Write failing tests**: a hit with the reply and the limit as the reason; neutral below; exempt sets; order (`names[-5:] == ["same_subject", "mime_limits", "regex_black", "regex_bomb", "backscatter"]`); row PROTECTED; pinned settings; in a session: `554 5.6.0` for 101 levels, delivered in mode `score` with 40 points, delivered for an authenticated client
- [ ] **Step 2: Run them**; expected: fail
- [ ] **Step 3: Implement**, regenerate `docs/configuration.md`
- [ ] **Step 4: Run** the unit and session tests, mypy, flake8. **Commit** `feat: refuse messages whose structure passes the limits`

### Task 4: Proof and documents

**Files:**
- Modify: `docs/superpowers/specs/2026-11-18-v1-checks-design.md` (4.1, 4.10, 5.2), `docs/superpowers/specs/2026-12-12-lists-and-trust-design.md` (5.3), `docs/installation.md`

- [ ] **Step 1: Compare** 10,000 ordinary messages with `parse_message` of commit `d631b7a` (scratch script, not committed); expected: equal apart from §4 step 2 and empty lines
- [ ] **Step 2: Time** hostile messages of 1 MB through `parse_message`; expected: each under 0.5 s
- [ ] **Step 3: Update** the specs and the guide: what is read, the limits, what happens above one, how to change it
- [ ] **Step 4: Full gate:** unit, session, integration (under the lock), mypy, flake8, shellcheck as in CI. **Commit** `docs: how messages are read, and the limits of their structure`
