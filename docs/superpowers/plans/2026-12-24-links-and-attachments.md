# ASSP-NG Subproject 3a — Links, Attachments and Antivirus Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refuse programs, scripts, listed links and viruses in mail, mark files that are only sometimes dangerous, and let the admin allow one file type from one proven sender.

**Architecture:** A pool of worker processes reads each whole message once and answers with plain data: file types, findings and linked host names. Three new BODY checks use it: `attachments` decides on types and findings, `links` asks DNS lists about the names, and `antivirus` streams the message to `clamd` as the last check. Exceptions are a ninth list in the existing list tables, judged with the existing evidence of the sender's identity.

**Tech Stack:** Python 3.13 standard library (`zipfile`, `zlib`, `bz2`, `lzma`, `tarfile`, `struct`, `re`, `socket`), python3-idna, the `publicsuffix` data. ClamAV (`clamav-daemon`) as a service. `7zip` for tests only.

**Spec:** `docs/superpowers/specs/2026-12-24-links-and-attachments-design.md` ("§4.3" below). Where "Plan decisions" differ from it, the plan wins; Task 14 brings the spec up to date.

## Global Constraints

- Python 3.13. Dependencies only from section `main` of Debian 13: no pip, no venv, no Docker. Never run apt or sudo; ask the user for packages.
- Run every check command with `PYTHONNOUSERSITE=1`. Split long test runs into independent parts that run at the same time.
- Code, comments, docstrings, docs, log messages and commit messages in English. Every new source file starts with `# SPDX-License-Identifier: GPL-3.0-or-later`.
- `python3 -m mypy asspng` (strict) and `python3 -m flake8` (line length 100) pass after every task. Coverage of the packages in `ci.yml` and of the new `asspng.files` stays ≥ 85 %.
- No test uses the network, real DNS or a real ClamAV. Database tests run only through the masked runner; never print, cat or commit anything from `~/.config/assp-ng-test/`.
- Files from strangers are read only in the worker process, only by Python code. Nothing on the event loop grows faster than linearly with its input.
- Log lines, reasons, replies, maillog fields, alerts and exception texts never contain message content or a file name. Allowed: a file type (`[a-z0-9_-]{1,32}`), a listed domain in ASCII, a virus name cut to 64 characters of `A-Za-z0-9._-`, and in the alert `antivirus-outgoing` the login.
- Exact values: limits of §4.3 (3 levels, 10,000 members, 50 MB per member, 200 MB together), 200 host names per kind, 2 MB of text, PDF 5 MB per stream and 50 MB together; scores 30/20/20/20, 25, 40; settings and defaults of §8.
- Weaknesses that are found on the way and concern the published version stay out of commit messages, test names and public documents until their fix is pushed.
- Commits use conventional prefixes and carry **no** `Co-Authored-By` line. Work on branch `feat/links-attachments`; never push or merge without asking.

## Review Focus

1. **A host without ClamAV after an update.** The mode is `block` by default, so all mail gets a 451. The alert and `config check` must say so and name `checks.antivirus.mode`. Test in Task 12 (`test_the_alert_names_the_setting`) and Task 13 (`test_config_check_warns_without_clamd`).
2. **A signed container from a public office** (`.asice`, `.asics`, `.zep`: a ZIP with PDF, XML and signatures inside) passes without any finding. Test in Task 2 (`test_a_signed_container_is_an_ordinary_archive`).
3. **A program two messages deep**: somebody forwards a message, attached and in base64, that has a ZIP with an `.exe`. It is refused as if it came directly. Test in Task 3 (`test_a_program_in_a_forwarded_message`).
4. **A newsletter with 80 links to one shop** is one name for SURBL and does not crowd out the one link to another domain at the end. Test in Task 10 (`test_many_links_of_one_domain_are_one_query`).
5. **A hostile message of the full 50 MB** (delimiter lines, nested archives, a ZIP that unpacks without end) ends within its limits and does not hold the workers for other senders. Tests in Tasks 2 and 3 (`test_a_bomb_is_cut`, `test_a_hostile_message_of_full_size_ends_in_time`).

## Plan decisions (where the spec leaves a choice, or is changed)

- **A new package `asspng/files/`** holds every reader. It knows nothing of checks, settings or the event loop; it may use `asspng.checks.mime`.
- **`Part` of `mime.py` gets the field `header: bytes`**, its own header block as written, so names are decoded only where they are needed.
- **A score of 0 switches a finding off, with its mark.** The engine reads a result with 0 points as "use the setting", so "mark only" does not exist; a value of 1 gives it.
- **"The worker had its full time"** (§4.1) means: the job began within the first quarter of its time, and then ran out of it or the worker died.
- **The inspection has no setting of its own for its time**: the first check that needs it gives its own (`checks.attachments.timeout_ms`, 20 s; when that check is off, `checks.links.timeout_ms`).
- **S/MIME**: `application/pkcs7-mime` is not opened. An encrypted message cannot be; one that is only signed in this form is rare. Task 14 writes it into the guide and the backlog.
- **The tests' configuration switches `checks.antivirus.mode` off** (session fixture, `tests/support/e2e.py`, `tests/load/run_load.sh`), because no `clamd` runs there. Tests of the check use `tests/support/fake_clamd.py`.

## File Structure

```
asspng/files/__init__.py
asspng/files/names.py       extensions, every reading of a part's file names, uuencoded names (pure)
asspng/files/kinds.py       type and container by content (pure)
asspng/files/found.py       Found (what was found, the shared budget), Inspection
asspng/files/archives.py    ZIP, gzip, bzip2, xz, tar
asspng/files/rar.py, sevenzip.py   names only
asspng/files/tnef.py        winmail.dat
asspng/files/office.py      macros, passwords, links of Office, OpenDocument, OLE and RTF files
asspng/files/pdf.py         links of PDF files
asspng/files/html.py        scripts and password fields, links in HTML
asspng/files/hosts.py       the host of an address, hosts in text, HostList
asspng/files/content.py     look_at: one file, whatever it is
asspng/files/message.py     inspect_message: the whole message
asspng/files/worker.py, pool.py    the worker process and InspectionPool
asspng/checks/inspection.py inspected(ctx, budget_s)
asspng/checks/attachments.py, exceptions.py, links.py, antivirus.py
asspng/net/clamd.py         the client of clamd (blocking)
asspng/cli/attachments_cmd.py, antivirus_cmd.py
asspng/data/link_skip.txt   big names that are never looked up
asspng/db/migrations/versions/0003_attachment_types.py
asspng/checks/workers.py, mime.py, base.py, engine.py, coverage.py, registry.py, services.py (modified)
asspng/auth/dkim_pool.py; lists/model.py, index.py, refresher.py; db/schema.py, lists.py      (modified)
asspng/config/settings.py; proxy/session_data.py; service/app.py, app_build.py, app_tasks.py  (modified)
asspng/cli/main.py, config_cmd.py, probes.py, lists_cmd.py, postfix_cmd.py; postfix/inspect.py (modified)
packaging/install.sh, packaging/systemd/assp-ng-proxy.service, ci.yml, docs/                  (modified)
```

**Every task ends with the same two steps**, not repeated below: run
`PYTHONNOUSERSITE=1 python3 -m pytest <the task's test files> -q`, `python3 -m mypy asspng` and
`python3 -m flake8` (all pass), then commit the task's files with the given message. A task that adds a
setting also writes `docs/configuration.md` new with `assp-ng config doc` (a test compares it).

---

### Task 1: The type of a file by its name and its first bytes

**Files:**
- Create: `asspng/files/__init__.py`, `names.py`, `kinds.py`
- Modify: `asspng/checks/mime.py` (`Part.header`), `.github/workflows/ci.yml` (`--cov=asspng.files`)
- Test: `tests/unit/files/test_names.py`, `test_kinds.py`; `tests/unit/checks/test_mime.py`

**Interfaces:**
- Consumes: `asspng.checks.words.decode_words(value: str) -> str`, `asspng.checks.mime.ParameterMessage`.
- Produces:

```python
# names.py
def extension(name: str) -> str                      # "" or [a-z0-9_-]{1,32}
def file_names(header: bytes) -> tuple[str, ...]     # of Content-Disposition and Content-Type, every reading, distinct
def uuencoded_names(text: bytes) -> Iterator[str]    # of the lines "begin <3 or 4 octal digits> <name>"
def declared_type(content_type: str) -> str          # §4.2 item 3 and "partial"; "" for any other
# kinds.py
class Container(Enum): ZIP, GZIP, BZIP2, XZ, TAR, RAR, SEVENZIP, OLE, TNEF, PDF, RTF, CLOSED
def type_of(data: bytes) -> str                      # §4.2 item 2; "" for any other
def container_of(data: bytes) -> Container | None    # CLOSED: CAB, ACE, ARJ, LZH, ZOO, Z, Zstandard
```

- [ ] **Step 1: Failing tests**

```python
@pytest.mark.parametrize(("name", "expected"), [
    ("faktura.pdf.exe", "exe"), ("FAKTURA.EXE", "exe"), ("a.exe.", "exe"), ("a.exe  ", "exe"),
    ("a.exe\x00.pdf", "pdf"), ("a.ex\u200be", "exe"), ("faktura\u202efdp.exe", "exe"),
    ("C:\\x\\a.Js", "js"), ("dir/b.vbs", "vbs"), (".hta", "hta"), ("a.tar.gz", "gz"),
    ("README", ""), ("a.", ""), ("dr. Novák", ""), ("a.\u0435\u0445\u0435", ""), ("a." + "x" * 33, "")])
def test_extension(name, expected): assert extension(name) == expected

@pytest.mark.parametrize("field", [
    b'Content-Disposition: attachment; filename="a.exe"', b"Content-Type: image/png; name=a.exe",
    b"Content-Disposition: attachment; filename*=utf-8''a%2Eexe",
    b"Content-Disposition: attachment; filename*0=a.e; filename*1=xe",
    b'Content-Type: x/y; name="=?utf-8?b?YS5leGU=?="',
    b"Content-Disposition: attachment; filename=a.pdf; filename*=utf-8''a.exe",
    b"Content-Disposition: attachment; filename=a.pdf\r\nContent-Type: x/y; name=a.exe"])
def test_every_way_to_write_a_name(field): assert "a.exe" in file_names(field)
```

  `test_kinds.py`: `type_of` gives `exe` for `MZ` with `PE\0\0`, `NE` or `LE` at the offset in bytes 60–63, `""` for the text `MZDA 2025`, `elf`, `macho` (`FE ED FA CE/CF`, `CF/CE FA ED FE`), `lnk` (`4C 00 00 00 01 14 02 00`), `chm` (`ITSF`), `msi` (OLE header and the CLSID `000C1084-0000-0000-C000-000000000046` in little-endian form), `iso` (`CD001` at 32769, `NSR0` in the sectors 16 to 24), `vhd` (`conectix` at 0 or in the last 512 bytes), `vhdx` (`vhdxfile`). `container_of` finds a ZIP by its end record in the last 65,557 bytes, also behind a program, and each other kind by its published signature. `test_uuencoded_names`: `begin 644 a.exe` is found, `begin the day` is not.
- [ ] **Step 2: Run** `python3 -m pytest tests/unit/files -q`. Expected: `ModuleNotFoundError: asspng.files`.
- [ ] **Step 3: Implement.** `extension` drops characters of the Unicode categories `Cc` and `Cf` first, takes what follows the last `/` or `\`, strips what is not a letter or digit from the end, then takes the last extension. `file_names` reads each field with `ParameterMessage` and with a tolerant pattern for `(file)?name\*?(\d+\*?)?=`, and decodes words with `decode_words`; a name with a NUL byte also gives the part in front of it, because some programs stop there (test: `a.exe\0.pdf` gives both).
- [ ] **Step 4: Property test** `test_no_header_makes_the_reader_raise` (hypothesis, `st.binary()` and pieces of parameters) and `test_names_are_read_in_linear_time` (500 KB, `scaled(0.5)`).
- [ ] **Commit** `feat: the type of an attached file by its name and content`

---

### Task 2: Archives, macros and passwords

**Files:**
- Create: `asspng/files/found.py`, `archives.py`, `office.py`, `content.py`
- Test: `tests/unit/files/test_archives.py`, `test_office.py`, `test_content.py`, `tests/support/files.py` (builders for test files)

**Interfaces:**
- Consumes: Task 1.
- Produces:

```python
# found.py
MACRO, ENCRYPTED, HTML, UNREADABLE = "macro", "encrypted", "html", "unreadable"
class Found:                                    # one per message; the budget is shared by all its files
    types: set[str]; findings: set[str]         # at most 1000 types, then UNREADABLE
    members: int; unpacked: int                 # what is left: 10_000 and 200_000_000
    def note_name(self, name: str) -> None      # adds extension(name)
    def note_type(self, kind: str) -> None      # "" is ignored
    def note(self, finding: str) -> None
# archives.py
MAX_LEVELS = 3; MAX_MEMBER = 50_000_000
def read_archive(kind: Container, data: bytes, found: Found, inside: Callable[[str, bytes], None]) -> None
# office.py
def note_office(names: Collection[str], found: Found) -> None      # of the members of a ZIP
def note_ole(data: bytes, found: Found) -> None
# content.py
def look_at(name: str, data: bytes, found: Found, level: int = 0) -> None    # one file and what it holds
```

- [ ] **Step 1: Failing tests** for `look_at` on files built by `tests/support/files.py`:

```python
def look(name, data): found = Found(); look_at(name, data, found); return found.types, found.findings

def test_a_program_in_an_archive(): assert "exe" in look("a.zip", zip_of({"x/faktura.pdf.exe": b"x"}))[0]
def test_a_renamed_program(): assert "exe" in look("a.zip", zip_of({"faktura.pdf": PROGRAM}))[0]
def test_an_archive_in_an_archive(): assert "js" in look("a.zip", zip_of({"b.zip": zip_of({"c.js": b""})}))[0]
def test_a_self_extracting_archive(): assert look("a.pdf", PROGRAM + zip_of({"b.vbs": b""}))[0] >= {"exe", "vbs"}
def test_a_signed_container_is_an_ordinary_archive():
    data = zip_of({"mimetype": b"application/vnd.etsi.asic-e+zip", "zmluva.pdf": b"%PDF-1.7",
                   "META-INF/signatures001.xml": b"<x/>"})
    assert look("podanie.asice", data) == ({"asice", "pdf", "xml"}, set())
def test_a_name_that_differs_in_the_local_header():
    types, findings = look("a.zip", renamed_locally(zip_of({"a.txt": b""}), "a.txt", "a.exe"))
    assert "exe" in types and UNREADABLE in findings
def test_a_member_with_a_password(): assert look("a.zip", encrypted_zip({"a.exe": b""})) == ({"zip", "exe"}, {ENCRYPTED})
```

  Further tests, one assertion each: `.tar.gz`, `.tgz`, `.bz2`, `.xz` with an `.exe` in them; `faktura.exe.gz` gives `exe`; 4 levels, 10,001 members, a member of 50,000,001 bytes, 200,000,001 bytes together and a cut archive each give `unreadable`, and the value just below each gives nothing; every kind of `CLOSED` gives `unreadable`. `test_a_bomb_is_cut`: 1 GB of zeros in a ZIP ends within `scaled(3.0)` with `unreadable`.
  `test_office.py`: `word/vbaProject.bin`, `xl/macrosheets/sheet1.xml`, `Basic/Standard/x.xml` and `Scripts/python/x.py` in the matching package give `macro`; a `docx` without them nothing; an OLE file whose directory has `_VBA_PROJECT` gives `macro`, `EncryptedPackage` gives `encrypted`.
- [ ] **Step 2: Run** the two files. Expected: import errors.
- [ ] **Step 3: Implement.** Members are read with `ZipFile.open` in pieces of 64 KiB against `MAX_MEMBER` and `found.unpacked`; the size that the archive names is never trusted. Directory entries of an OLE file are 128 bytes on a 128-byte boundary with UTF-16 names, so a search for the two names at such places is enough. `look_at` never raises: any exception of a reader becomes `UNREADABLE`.
- [ ] **Step 4: Property tests** `test_no_file_makes_look_at_raise` (random bytes, and valid archives with 1 to 20 changed bytes) and `test_a_refused_file_is_found_wherever_it_is_put` (a random chain of up to 3 containers around `a.exe`).
- [ ] **Commit** `feat: look into archives, macros and files with a password`

---

### Task 3: The inspection of a whole message in a worker process

**Files:**
- Create: `asspng/files/html.py`, `message.py`, `worker.py`, `pool.py`; `tests/support/inspection_workers.py`
- Modify: `asspng/checks/workers.py`, `asspng/auth/dkim_pool.py`, `dkim_worker.py`
- Test: `tests/unit/files/test_html.py`, `test_inspect_message.py`, `test_inspection_pool.py`; the DKIM pool's tests unchanged

**Interfaces:**
- Consumes: `read_structure(data) -> Structure`, `Part.content()`, `Part.header`, `look_at`, `Found`.
- Produces:

```python
# found.py
@dataclass(frozen=True)
class Inspection:
    types: frozenset[str] = frozenset(); findings: frozenset[str] = frozenset()
    hosts: tuple[str, ...] = (); file_hosts: tuple[str, ...] = ()       # Tasks 9 and 11
    files: bool = False                                                  # whether the message has a file at all
# html.py
def is_active(page: bytes, charset: str = "") -> bool                    # a script or a password field
# message.py
def inspect_message(data: bytes) -> Inspection                           # never raises
# pool.py
class MessageAtFault(Exception): ...                                     # the worker had its full time
class InspectionPool(WorkerPool):
    label = "inspection"
    async def inspect(self, reader: BinaryIO, *, timeout_s: float, net: str = "") -> Inspection | None  # None: not evaluated
# workers.py (moved out of dkim_pool.py and shared)
CHUNK_BYTES = 1024 * 1024
def message_size(reader: BinaryIO) -> int
def send_message(conn: Connection, reader: BinaryIO, size: int) -> None
def receive_message(conn: Connection, size: int) -> bytearray
@contextmanager
def job_deadline(slot: Slot, worker: Worker, end: float) -> Iterator[threading.Event]   # the kill timer and its clean-up
WORKER_MODULES  # with "asspng.files.worker"
```

- [ ] **Step 1: Move** the shared parts out of `dkim_pool.py`. Run `tests/unit/auth tests/unit/checks/test_dkim_check.py tests/integration/test_dkim_lifecycle.py`: the same number passes as before.
- [ ] **Step 2: Failing tests**

```python
@pytest.mark.parametrize("page", [b"<script>x</script>", b"<ScRiPt src=//e>", b"<body onload = 'x()'>",
    b"<a href=\"javascript:x()\">", b"<a href='java&#115;cript:x()'>", b"<input type=password>",
    b"<INPUT name=p TYPE = 'PassWord'>", "<svg onload=x()>".encode("utf-16")])
def test_active_pages(page): assert is_active(page)

@pytest.mark.parametrize("page", [b"<p>password: ask us</p>", b"<p>onload=now</p>", b"<a href=https://a.b>x</a>", b""])
def test_plain_pages(page): assert not is_active(page)

def test_a_program_in_a_forwarded_message():
    inner = mail([part("a.zip", zip_of({"b.exe": b""}))])
    for encoding in ("8bit", "base64"):
        assert "exe" in inspect_message(mail([part("fwd.eml", inner, "message/rfc822", encoding)])).types
```

  Further tests: an HTML part is judged when it is an attachment or has a name, and not when it is the text of the message; an active page in a ZIP counts; a text part named `a.js`, `application/hta` without a name, a uuencoded `a.exe` in the text and `message/partial` give their types; a message without files has `files == False`, no types and no findings; the unclear messages of `Structure` are searched, too (their bodies through `other_readings` and the base64 paragraphs, as `message._body_text` does). `test_a_hostile_message_of_full_size_ends_in_time`: each shape of `tests/unit/checks/test_mime.py::HOSTILE`, repeated to 50 MB, within `scaled(10.0)`; split the shapes over parameters.
  `test_inspection_pool.py`: with thread workers the pool gives the `Inspection` of `inspect_message`; a full pool gives `None`; a job that begins after a quarter of its time and runs out gives `None`; one that began at once and runs out, or whose worker is killed, raises `MessageAtFault`; one process worker is started, used and stopped.
- [ ] **Step 3: Run** them. Expected: import errors.
- [ ] **Step 4: Implement.** The protocol of the worker: `("job", size, timeout_s)`, the message in chunks, then one answer `("found", types, findings, hosts, file_hosts, files)`; tuples of strings only, so the proxy unpickles nothing else. The worker ends silently on an error, as the DKIM worker does.
- [ ] **Commit** `feat: inspect whole messages in a worker process`

---

### Task 4: The `attachments` check

**Files:**
- Create: `asspng/checks/inspection.py`, `asspng/checks/attachments.py`
- Modify: `asspng/config/settings.py`, `asspng/checks/base.py`, `engine.py`, `coverage.py`, `registry.py`, `services.py`, `asspng/proxy/session_data.py`, `asspng/service/app.py`, `app_build.py`, `app_tasks.py`; `tests/session/conftest.py`
- Test: `tests/unit/checks/test_attachments.py`, `test_inspection.py`, `test_concerns.py`, `tests/session/test_attachments_session.py`

**Interfaces:**
- Consumes: `InspectionPool`, `Inspection`, `MessageAtFault`.
- Produces:

```python
# inspection.py
FAILURES = 3; FAILURE_TTL_S = 86400
async def inspected(ctx: CheckContext, budget_s: float) -> Inspection     # once per transaction; raises Unevaluated
# base.py
CheckResult.subject_tag: str = ""        # used with ``mark``; TransactionInfo.subject_tag: str = "", TransactionInfo.inspection: Inspection | None = None
# services.py
CheckServices.inspection: InspectionPool
# attachments.py
class AttachmentsCheck:  name = "attachments"; phases = {BODY}; exempt = frozenset(); maillog_field = "attachments"
```

- [ ] **Step 1: Settings** of §8 for `attachments` with the default list of §5.2 (`minimum`, levels and texts as there); every type must match `[a-z0-9_-]{1,32}`, else the configuration is refused. `checks.attachments.processes` and `.per_network` join `RESTART_KEYS`. `score_*` and `attachments.subject_tag` join a new set `_INCOMING_ONLY` in `engine.py`, for which `concerns` is False for logged-in users and trusted networks.
- [ ] **Step 2: Failing tests** with a fake `inspected` result per row of §5.1:

```python
async def test_a_refused_type(env):
    result = await run(env, types={"pdf", "exe"})
    assert result.reply.text == "5.7.1 File type not accepted: exe" and env.log["attachments"] == "exe"

@pytest.mark.parametrize(("findings", "points"), [({"html"}, 30), ({"macro"}, 20), ({"encrypted"}, 20),
    ({"unreadable"}, 20), ({"html", "macro", "encrypted"}, 30)])
async def test_findings_score_and_mark(env, findings, points):
    result = await run(env, findings=findings)
    assert (result.msg_score, result.score_only) == (points, True) and result.mark.startswith("attachments: ")
    assert result.subject_tag == "[Suspicious attachment]"
```

  Further: findings of a logged-in user and of a trusted network give `NEUTRAL`, a refused type refuses them; a score of 0 switches a finding off; `attachments=ok` for a harmless file and no field without files; two refused types are both in the log, sorted, and the reply names the first; whitelist and noprocessing take nothing back (`coverage.CHECK_ROWS`: `PROTECTED`).
  `test_inspection.py`: computed once for two checks; `None` raises `Unevaluated`; `MessageAtFault` raises it twice for the same header and the third time gives `Inspection(findings={"unreadable"}, files=True)`; the key is `inspect-fail:` and the first 32 hexadecimal digits of the SHA-256 of `txn.header`; a failing state store keeps raising `Unevaluated`.
- [ ] **Step 3: Implement.** Order in `default_checks`: after `MimeLimitsCheck`, before `RegexBlackCheck`. The engine copies `subject_tag` to the transaction where it adds the mark, the first one wins; `_outgoing_head` uses it instead of `scoring.warn_subject_tag`.
- [ ] **Step 4: Session tests**: a ZIP with an `.exe` gets `554 5.7.1 File type not accepted: exe`, from outside and from a logged-in user; an HTML page with a password field is delivered with one tag in the subject, `X-ASSP-NG-Warning` and `attachments=html`; `mode = "score"` and `testmode` behave as for the other checks; two recipients whose domains differ in `score_html` get no 452 from a logged-in user, and one in `attachments.refused` does.
- [ ] **Commit** `feat: the attachments check`

---

### Task 5: Where exceptions are kept, and `assp-ng attachments`

**Files:**
- Create: `asspng/db/migrations/versions/0003_attachment_types.py`, `asspng/cli/attachments_cmd.py`
- Modify: `asspng/db/schema.py`, `asspng/db/lists.py`, `asspng/lists/model.py`, `index.py`, `refresher.py`, `asspng/cli/lists_cmd.py`, `main.py`
- Test: `tests/unit/lists/test_model.py`, `test_index.py`, `test_refresher.py`, `tests/integration/db/` (the list repository and the migrations), `tests/unit/cli/test_attachments_cmd.py`

**Interfaces:**
- Produces:

```python
# model.py
ListName.ATTACHMENTS = "attachments"
ListEntry.types: tuple[str, ...] = ()                       # sorted, distinct
def parse_types(text: str) -> tuple[str, ...]               # raises ListError; "exe, MSI,.js" -> ("exe", "js", "msi")
# index.py
def exceptions(self, address: str, mailbox: str, now: float) -> list[ListEntry]   # every live one that covers both
# db/lists.py
ListRepository.add(..., types: Sequence[str] = ())          # AddResult.before: tuple[str, ...] = (): the types it replaced
```

- [ ] **Step 1: Failing tests.** `parse_types` refuses an empty text, `*`, more than 255 characters together and a type outside `[a-z0-9_-]{1,32}`. An exception for `@dodavatel.sk` in the scopes `user:` and server: `exceptions` gives both for that mailbox and one for another; `effective` never gives one. The snapshot and the change feed keep `types`; a snapshot written before this version is read. Migration: `0002` → `0003` → `0002` keeps the rows of the other lists. The audit entry `list.add` has the types.
- [ ] **Step 2: CLI tests**, exact output:

```
$ assp-ng attachments allow @dodavatel.sk exe,msi user:uctaren@firma.sk
@dodavatel.sk may send exe, msi to user:uctaren@firma.sk
$ assp-ng attachments allow @dodavatel.sk exe user:uctaren@firma.sk
@dodavatel.sk may send exe to user:uctaren@firma.sk (before: exe, msi)
$ assp-ng attachments del @dodavatel.sk user:uctaren@firma.sk
@dodavatel.sk removed from attachments (user:uctaren@firma.sk)
```

  `list` and `show SENDER [RECIPIENT]` print the table of the other lists with a column `TYPES`; `allow` for a type that `attachments.refused` does not have, and that is no finding, warns that it changes nothing. A scope that is not local warns as `whitelist add` does.
- [ ] **Step 3: Implement**; the generic parser and `_lists_like` of `lists_cmd.py` leave `ATTACHMENTS` out, so `whitelist show` stays as it is (test). `types` is `VARCHAR(255) NULL`.
- [ ] **Commit** `feat: exceptions for attachments and the command for them`

---

### Task 6: Exceptions for a proven sender

**Files:**
- Create: `asspng/checks/exceptions.py`
- Modify: `asspng/checks/attachments.py`
- Test: `tests/unit/checks/test_exceptions.py`, `tests/session/test_attachments_session.py`

**Interfaces:**
- Consumes: `ListIndex.exceptions`, `identities(txn)`, `start_lookups`, `gather(ctx, ids, deadline) -> Evidence`, `Lists.note_hit(entry)`.
- Produces: `async def allowed(ctx: CheckContext, wanted: Collection[str]) -> frozenset[str]` — the types and findings of `wanted` that every recipient of the message has an exception for.

- [ ] **Step 1: Failing tests**, each with an entry `@dodavatel.sk exe user:uctaren@firma.sk`: envelope proved by SPF → allowed; author proved by DKIM → allowed; a domain without SPF and DMARC records (`Status.NONE`) → not; a forged author with DMARC `fail` and a proved foreign envelope → not; a second recipient without an entry → not, with one of the server scope → allowed; `js` in the same message → still refused; an expired entry → not; the sender on the whitelist, on the automatic one, a reply → not. A logged-in `jano@firma.sk` with an entry for his login → allowed, with an entry for another envelope sender that he uses → not; a login that is no address counts by its envelope sender; a trusted network counts by its envelope sender. No DNS query and no `gather` when no entry covers the sender.
- [ ] **Step 2: Implement.** The evidence is awaited for at most 2 s within the check's budget. A hit is counted for each entry that was needed.
- [ ] **Step 3: Session tests**: the `.exe` of a proven sender is delivered with `attachments=ok`, its virus scan and link check still run (Tasks 10 and 12 add their assertions here).
- [ ] **Commit** `feat: a proven sender may send an allowed type`

---

### Task 7: RAR and 7z

**Files:**
- Create: `asspng/files/rar.py`, `sevenzip.py`
- Modify: `asspng/files/content.py`, `.github/workflows/ci.yml` (package `7zip` in both jobs)
- Test: `tests/unit/files/test_rar.py`, `test_sevenzip.py`

**Interfaces:**
- Produces: `def rar_names(data: bytes, found: Found) -> Iterator[str]` and `def sevenzip_names(data: bytes, found: Found) -> Iterator[str]`; they note `ENCRYPTED` and `UNREADABLE` themselves.

- [ ] **Step 1: Failing tests** with archives of RAR 4 and RAR 5 written by `tests/support/files.py` from the published header formats (stored members, no compression): names in ASCII and with Unicode, a member with the encryption flag, encrypted headers (RAR 4 main flag `0x0080`, RAR 5 header type 4), a volume, a cut archive, a header size of 0 and one beyond the end. 7z archives made by `7z a` (skipped with a reason where the program is missing): plain, `-mhc=off`, `-p1 -mhe=off` → `encrypted` with the names, `-p1 -mhe=on` → `encrypted` without names, 5000 members.
- [ ] **Step 2: Implement.** RAR: walk the headers, never decompress. 7z: read the start header, unpack an encoded header with `lzma` (`FORMAT_RAW`, LZMA1 or LZMA2) up to 10 MB, read the names; another coder → `UNREADABLE`.
- [ ] **Step 3: Property test**: no input makes them raise or run longer than linearly (`scaled(1.0)` for 10 MB).
- [ ] **Commit** `feat: the names in RAR and 7z archives`

---

### Task 8: `winmail.dat`

**Files:**
- Create: `asspng/files/tnef.py`
- Modify: `asspng/files/content.py`, `message.py`
- Test: `tests/unit/files/test_tnef.py`

**Interfaces:**
- Produces:

```python
@dataclass(frozen=True)
class Winmail:
    files: tuple[tuple[str, bytes], ...]    # the long name when there is one, else the title
    messages: tuple[bytes, ...]             # embedded TNEF messages, read on by the caller
    texts: tuple[tuple[str, bytes], ...]    # ("text" | "html", decoded to UTF-8)
    complete: bool
def read_tnef(data: bytes) -> Winmail       # never raises
```

- [ ] **Step 1: Failing tests** with a writer in `tests/support/files.py` for the attributes `attAttachRendData`, `attAttachTitle`, `attAttachData`, `attAttachment` (`PR_ATTACH_LONG_FILENAME` as Unicode and as 8-bit text, `PR_ATTACH_DATA_OBJ` with an embedded message) and `attMsgProps` (`PR_BODY`, `PR_BODY_HTML`): two files, a long name that differs from the title (both types count), a ZIP inside, an embedded message with a file, a wrong checksum (read, `complete == False`), a length beyond the end, 10,001 attributes.
- [ ] **Step 2: Implement** after [MS-OXTNEF]; every length is checked against what is left.
- [ ] **Step 3:** `look_at` recognises it by content and by `application/ms-tnef`; an incomplete one notes `UNREADABLE`. Test through `inspect_message`: `setup.exe` in `winmail.dat` gives `exe`.
- [ ] **Step 4: Property test** as in Task 7.
- [ ] **Commit** `feat: look into winmail.dat`

---

### Task 9: The names of linked hosts

**Files:**
- Create: `asspng/files/hosts.py`
- Modify: `asspng/files/html.py`, `message.py`
- Test: `tests/unit/files/test_hosts.py`, `test_inspect_message.py`

**Interfaces:**
- Produces:

```python
# hosts.py
MAX_HOSTS = 200; MAX_TEXT = 2_000_000
def host_of(address: str) -> str             # ASCII name or dotted IPv4 address; "" for anything else
def addresses_in_text(text: str) -> Iterator[str]
class HostList:                              # distinct, the first 100 and the last 100
    def add(self, address: str) -> None
    def result(self) -> tuple[str, ...]
# html.py
def addresses_in_html(page: str) -> Iterator[str]   # href, src, action, background, meta refresh; entities decoded
```

- [ ] **Step 1: Failing tests**

```python
@pytest.mark.parametrize(("address", "host"), [
    ("http://example.com/x", "example.com"), ("HTTPS://EXAMPLE.COM.", "example.com"),
    ("http://bank.sk@evil.example/", "evil.example"), ("http://a:b@evil.example:8080", "evil.example"),
    ("http://%65vil.example/", "evil.example"), ("http:\\\\evil.example\\x", "evil.example"),
    ("http:///evil.example", "evil.example"), ("//evil.example/x", "evil.example"),
    ("ht\ntp://ev\til.example/", "evil.example"), ("http://evil。example/", "evil.example"),
    ("http://bücher.example/", "xn--bcher-kva.example"), ("www.example.com/x", "www.example.com"),
    ("http://3405803783/", "203.0.113.7"), ("http://0xcb.0.0x71.7/", "203.0.113.7"),
    ("http://0313.0.0161.7/", "203.0.113.7"), ("mailto:a@example.com", ""), ("javascript:x()", ""),
    ("http://localhost/", ""), ("http://[2001:db8::1]/", ""), ("http://" + "a" * 300 + ".example/", ""),
    ("/relative", ""), ("cid:x", "")])
def test_host_of(address, host): assert host_of(address) == host
```

  Text: `(see https://a.example/x).` and `<http://a.example>` and `www.a.example` give one address each without the punctuation, `readme.md` and `a.example` give none. HTML: single, double and no quotes, `&#104;ttp:`, line ends inside the tag, `<meta http-equiv=refresh content="0; url=http://a.example">`. `HostList`: 1000 different names give the first 100 and the last 100 in order; a repeated name counts once. A message whose last link is behind 5000 harmless ones still gives its host.
- [ ] **Step 2: Implement** with linear patterns; IDNA with `idna.encode(..., uts46=True)` after the length check, and not at all for ASCII names.
- [ ] **Step 3:** `inspect_message` fills `hosts` from the shown text and HTML, attached HTML pages (also in archives), the texts of `winmail.dat`, and unclear messages. Speed test: 2 MB of `http://a.b `, `href=` and `&#` within `scaled(2.0)`.
- [ ] **Commit** `feat: find the hosts that a message links to`

---

### Task 10: The `links` check

**Files:**
- Create: `asspng/checks/links.py`, `asspng/data/link_skip.txt`
- Modify: `asspng/config/settings.py`, `asspng/checks/coverage.py`, `registry.py`, `asspng/service/app_build.py`
- Test: `tests/unit/checks/test_links.py`, `tests/session/test_links_session.py`

**Interfaces:**
- Consumes: `inspected`, `Inspection.hosts`, `.file_hosts`, `Lookups.start_dns`, `collect_answers`, `PublicSuffixList.org_domain`, `CheckServices.dnsbl_alerts.error(zone, code)`.
- Produces:

```python
Verdict = Literal["listed", "abused", "error", "clean"]
def verdict(zone: str, answers: Sequence[str]) -> Verdict           # the table of §6.2
def queries(hosts: Sequence[str], zones: Sequence[LinkZone], psl: PublicSuffixList, skip: Collection[str]) -> list[tuple[str, str, str]]   # (zone, name asked, domain shown)
class LinksCheck:  name = "links"; phases = {BODY}; exempt = {"trusted", "authenticated"}; maillog_field = "links"
```

- [ ] **Step 1: Failing tests** for `verdict`: SURBL `127.0.0.8`, `.16`, `.64`, `.80`, `.192` → listed; `.128` → abused; `.4`, `.32`, `.36` → clean; `127.0.0.1` → error; DBL `127.0.1.2`, `.4`, `.5`, `.6` → listed, `.102` to `.106` → abused, `.255` and `127.255.255.254` → error; another zone `127.0.0.2` → listed; `10.0.0.1` → clean everywhere.
  `test_many_links_of_one_domain_are_one_query`: 80 hosts `n<i>.shop.example` and `evil.example` last give one SURBL query for `shop.example`, one for `evil.example`, and at most `links.max_names` DBL queries, `evil.example` among them. The address `8.8.4.4` is asked as `4.4.8.8.multi.surbl.org` and never at the DBL (Python counts the documentation networks as private, so the test cannot use one). Local domains, addresses for which `is_private` holds, `links.skip` and the shipped file cost no query. The envelope's and the author's domain are asked, too.
- [ ] **Step 2: Session tests** with `FakeDns`: listed → `554 5.7.1 Domain evil.example is listed by multi.surbl.org`, `links=evil.example@multi.surbl.org`, also from a whitelisted sender; abused → delivered, 25 points; no answer → delivered without points; an error → delivered, one alert, whose text says what the codes of the two zones mean (`_MEANINGS`); a logged-in user → no query.
- [ ] **Step 3: Implement.** The names are taken in turn from both ends of `hosts`, then up to `links.max_file_names` of `file_hosts`. Order in `default_checks`: after `AttachmentsCheck`. `link_skip.txt`: from v1's `uriblwhite.txt`, only names whose operator still runs a service that everybody links to, one a line, with a head that says where it comes from. Never a host where anybody can publish a page (no `blogspot.com`, `github.io`, `sharepoint.com`, `google.com`).
- [ ] **Commit** `feat: the links check`

---

### Task 11: Links inside documents

**Files:**
- Create: `asspng/files/pdf.py`
- Modify: `asspng/files/office.py`, `content.py`
- Test: `tests/unit/files/test_pdf.py`, `test_office.py`, `tests/session/test_links_session.py`

**Interfaces:**
- Produces: `def pdf_addresses(data: bytes) -> Iterator[str]`, `def package_addresses(name: str, xml: bytes) -> Iterator[str]` (one member of an Office or OpenDocument package), `def flat_addresses(data: bytes) -> Iterator[str]` (OLE and RTF).

- [ ] **Step 1: Failing tests** with documents written by the test: PDF with `/URI (http://a.example/x\(1\))`, `/URI <687474…>`, the entry in an object stream (`/ObjStm`, zlib), octal escapes, a stream that is cut, 60 MB of zeros in one stream; a PDF with `/Encrypt` gives nothing and is not `unreadable`. `docx`: external target in `word/_rels/document.xml.rels`, and `HYPERLINK "http://a.example"` in a field; `xlsx`: `HYPERLINK("http://a.example","x")` in a formula; `odt`: `xlink:href`; an OLE file with the address in 8-bit and in UTF-16 text; RTF.
- [ ] **Step 2: Implement** as in §4.6; addresses go to a second `HostList` whose result is `Inspection.file_hosts`. Speed: a PDF of 31 MB within `scaled(1.0)`.
- [ ] **Step 3: Session test**: a PDF with one button to a listed domain is refused like a link in the text; a PDF with 500 links does not keep the link of the text from being asked.
- [ ] **Commit** `feat: check the links inside documents`

---

### Task 12: The `antivirus` check

**Files:**
- Create: `asspng/net/clamd.py`, `asspng/checks/antivirus.py`, `tests/support/fake_clamd.py`
- Modify: `asspng/config/settings.py`, `asspng/checks/coverage.py`, `registry.py`, `services.py`, `asspng/service/app.py`, `app_build.py`, `app_tasks.py`; `tests/session/conftest.py`, `tests/support/e2e.py`, `tests/load/run_load.sh`
- Test: `tests/unit/net/test_clamd.py`, `tests/unit/checks/test_antivirus.py`, `tests/session/test_antivirus_session.py`

**Interfaces:**
- Produces:

```python
# clamd.py (blocking, for a thread)
class ClamdError(Exception): ...             # the text is one of: "cannot connect", "no answer in time", "unexpected answer"
@dataclass(frozen=True)
class Scan: result: Literal["clean", "found", "partial"]; name: str = ""    # name: at most 64 of [A-Za-z0-9._-]
def scan(path: str, chunks: Iterable[bytes], deadline: float) -> Scan
def version(path: str, timeout_s: float) -> str
# services.py
CheckServices.clamd: CheckPool               # antivirus.threads threads, "asspng-clamd"
# antivirus.py
class AntivirusCheck:  name = "antivirus"; phases = {BODY}; exempt = frozenset(); maillog_field = "antivirus"
```

- [ ] **Step 1: Failing tests** against `fake_clamd.py`, a thread on a UNIX socket that speaks `zINSTREAM\0`: the bytes arrive unchanged in chunks with a 4-byte length; `stream: OK`, `stream: Win.Test.EICAR_HDB-1 FOUND`, `INSTREAM size limit exceeded. ERROR` (sent while we still write), `stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND` → `clean`, `found`, `partial`, `partial`; a closed socket, silence and `stream: Can't allocate memory ERROR` → `ClamdError`; the first connection refused and the second a second later accepted → the scan's answer.
- [ ] **Step 2: Failing tests** for every row of §7.2: reply `554 5.7.1 Message contains a virus: Win.Test.EICAR_HDB-1`; each default pattern of `antivirus.uncertain` gives 40 points, the mark and `attachments.subject_tag` for incoming mail and nothing for a user; `partial` gives the mark (1 point, plan decision) and the alert `antivirus-partial`; no answer raises `Unevaluated`, and the alert `antivirus-down` is sent; a virus from a user sends `antivirus-outgoing` with the login. `test_the_alert_names_the_setting`: the text of `antivirus-down` has `checks.antivirus.mode`.
- [ ] **Step 3: Implement.** The last check of `default_checks`. `RESTART_KEYS` get `antivirus.threads`.
- [ ] **Step 4: Session tests**: the message that `attachments` refused never reaches `clamd`; an allowed `.exe` does; `mode = "off"` opens no connection.
- [ ] **Commit** `feat: the antivirus check with ClamAV`

---

### Task 13: Installer, commands and limits

**Files:**
- Create: `asspng/cli/antivirus_cmd.py`
- Modify: `packaging/install.sh`, `packaging/systemd/assp-ng-proxy.service`, `asspng/cli/main.py`, `config_cmd.py`, `probes.py`, `postfix_cmd.py`, `asspng/postfix/inspect.py`
- Test: `tests/unit/cli/test_antivirus_cmd.py`, `test_config_cmd.py`, `tests/unit/postfix/test_postfix.py`, `tests/unit/packaging/`

**Interfaces:**
- Consumes: `scan`, `version`.
- Produces: `assp-ng antivirus test`; `def features(config: ConfigSnapshot) -> frozenset[str]` in `asspng/postfix/inspect.py` (`FEATURES` and, while the server-wide mode is `block` or `score`, `antivirus`).

- [ ] **Step 1: Failing tests.** `antivirus test` sends one message of `max_message_size` bytes, the EICAR file as its last part (written in the source in two halves, so that no scanner finds it there). Output and exit code: `OK   antivirus: ClamAV 1.4.6 found the test file in a message of 50 MB` (0); `FAIL antivirus: a message of 50 MB is not scanned: raise StreamMaxLength and MaxFileSize in /etc/clamav/clamd.conf to 60M` (1); `FAIL antivirus: cannot connect to /run/clamav/clamd.ctl` (1). `test_config_check_warns_without_clamd`: `WARN antivirus: nothing answers on /run/clamav/clamd.ctl, so all mail gets a 451: start clamav-daemon or set checks.antivirus.mode to "off"`, exit code unchanged; nothing when the mode is `off`.
- [ ] **Step 2: Failing tests** for the assistant: with the feature `clamav-milter` and amavis are removed, without it they stay; the DKIM note for amavis stays as it is.
- [ ] **Step 3: `install.sh`**: installs `clamav-daemon clamav-freshclam` unless `--without-clamav`, which writes `checks.antivirus.mode = "off"` into a `default.toml` that this run created; an unknown option ends with exit code 2 before anything is changed. The packaging tests run the script with stubbed commands, as they do today.
- [ ] **Step 4: Measure** two busy inspection workers with a 50 MB message (`tests/load/`, resident memory of the workers) and raise `MemoryHigh` and `MemoryMax` by it; write the numbers into `docs/performance.md`.
- [ ] **Commit** `feat: install and test ClamAV, and replace its milter`

---

### Task 14: End to end, load and documents

**Files:**
- Test: `tests/integration/test_attachments_lifecycle.py`, `tests/session/test_attachments_e2e.py`
- Modify: `docs/installation.md`, `docs/acceptance-checklist.md`, `docs/performance.md`, `docs/configuration.md`, the design document
- Create: `docs/superpowers/rulings/<date>-links-and-attachments-rulings.md`, `docs/superpowers/backlog/<date>-links-and-attachments-backlog.md`

- [ ] **Step 1: End-to-end tests** with real worker processes and `fake_clamd.py`: each row of the tables §5.1, §6.3 and §7.2 with its reply, maillog fields and delivered header; an exception that the command adds applies without a restart; the service starts and stops with its workers; a reload keeps them; the database is away and the exception comes from the snapshot.
- [ ] **Step 2: Load.** Run `tests/load/run_load.sh` on the branch and on `main`, twice each, on the idle machine; write messages per second and memory into `docs/performance.md`. When the branch is slower than 80 % of `main`, find out why before going on.
- [ ] **Step 3: The guide** gets a section "Links, attachments and antivirus" (numbered after "Lists and trust"): what happens to which file (the tables), the tag and how to translate it, exceptions with an example, the lists and their conditions, ClamAV (memory, the four settings of §7.4, `antivirus test`, `--without-clamav`), what is not seen (§1.3, RAR content, S/MIME), what to look at in the first days in `testmode`. The settings that split a message for logged-in users are named with the others.
- [ ] **Step 4: The acceptance checklist** gets the items of §9; the spec gets the plan decisions; rulings and backlog are written from the ledger.
- [ ] **Step 5: The whole suite** through the masked runner, in independent parts: all pass, coverage ≥ 85 %, mypy, flake8 and shellcheck clean.
- [ ] **Commit** `docs: links, attachments and antivirus`
