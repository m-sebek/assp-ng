# ASSP-NG — Subproject 3a: Links, Attachments and Antivirus — Design

| | |
|---|---|
| Status | Approved by the user on 2026-12-24 |
| Date | 2026-12-24 |
| Related | [Decisions for later subprojects](2026-11-14-later-subprojects-decisions.md) (sections 6 to 8), [v1 checks](2026-11-18-v1-checks-design.md), [Lists and trust](2026-12-12-lists-and-trust-design.md), [Reading MIME messages](2026-12-24-message-reading-design.md) |

Subproject 3 is built in three parts, each with its own design and plan (user, 2026-12-24):

- **3a (this document):** links, attachments, `winmail.dat`, ClamAV;
- **3b:** Bayes with its collections, learning and measurement;
- **3c:** marketing mail and `bulkblock`.

3a comes first because it works from the first day and because Bayes later learns from the messages
that these checks refuse. "(my call)" marks a choice the user has not discussed; everything else is
the user's decision.

---

## 1. Context

### 1.1 Why

The checks of subproject 2 judge the sender and the words of a message. Nothing looks at what does
the most harm: a file that the recipient opens, and a link that he clicks. ASSP v1 had these checks,
but it read only the first 10 kB for attachments and links and gave ClamAV the first 50 kB, looked
at the name of a file only, and let a message through when ClamAV did not answer.

### 1.2 Goals

1. A program, a script or a virus does not reach a mailbox, however it is packed or named.
2. A message that links to a domain listed for spam, phishing or malware is refused.
3. Files that are only sometimes dangerous (macros, encrypted archives, HTML pages with a script or a
   password field) arrive, visibly marked.
4. The admin can let one proven sender send one type of file to one mailbox.
5. The same files are refused when a user of ours sends them.
6. Without ClamAV everything but the virus scan works.

### 1.3 Non-goals

- A quarantine with release (with the web interface, subproject 5).
- Removing an attachment and delivering the rest, or rewriting links.
- Turning `winmail.dat` into ordinary attachments in the delivered message. The reader built here is
  meant to be used for it later; whether signed messages are converted is decided then.
- Opening links: no HTTP request is ever made, so shortened links are not resolved.
- Scripts inside PDF files, addresses that a PDF only shows as text, the links of a PDF that is
  protected against changes (it opens without a password, but its links are encrypted), and links or
  QR codes in pictures. ClamAV may find some of them.
- Behaviour of accounts, and link checks of outgoing mail (subproject 4).

### 1.4 Anti-goals

- A refused message without a reason that the sender understands.
- A message that is answered 451 for ever because of its own content.
- A second place that decides whom to trust: the evidence of the lists design (4.2) is used as it is.

### 1.5 Constraints

As before: Debian 13 packages only (section `main`), English code and docs, no work on the event loop
that grows faster than its input, every setting in the registry with its level. In addition: a file
from a stranger is only read by Python code, in a process of its own. No content of a message,
nor the name of a file, reaches a log line, a reply or an exception text; the exceptions are the type
of a file, a listed domain and the name of a virus (sections 5.4, 6.4 and 7.3).

---

## 2. Approaches

| | Approach | Trade-off |
|---|---|---|
| **1 (chosen by the user)** | ASSP-NG reads the files itself in a worker process, ClamAV only looks for viruses | Works without ClamAV, exact exceptions by sender and type, clear reasons. More code of our own that reads hostile files, so it has strict limits and runs outside the proxy. |
| 2 | Everything through ClamAV, with signatures of our own for file types | The least code, and ClamAV opens many formats. Nothing works without its 1 GB of memory, an exception for one sender is hardly possible, and its configuration on the host has to be changed. |
| 3 | An external program (7-Zip) opens the files | The most formats. A mistake in a C++ program that reads files from strangers can hand over the server. |

Measured for approach 1 (2026-12-24, development machine): our MIME reader takes 0.21 s for the
structure of a 50 MB message and 0.13 s to decode its files; the list of a ZIP archive with 500
files takes 4 ms.

---

## 3. Overview

```
DATA complete ─ HEADER checks ─ BODY checks
                                 ├ inspection (worker process, once per message)
                                 │    files, archives, winmail.dat  → types and findings
                                 │    text, HTML                    → names of linked hosts
                                 ├ attachments   decides on the types and findings
                                 ├ links         looks the names up in DNS lists
                                 ├ regex_black, regex_bomb, backscatter   (as today)
                                 └ antivirus     sends the message to ClamAV, last
```

| Check | Phase | Default mode | Applies to |
|---|---|---|---|
| `attachments` | BODY | block | all mail; findings that only score: incoming mail only |
| `links` | BODY | block | incoming mail |
| `antivirus` | BODY | block | all mail |

- "Incoming" is mail whose client is neither logged in nor in a trusted network.
- All three are in the row *protected* of the trust table (lists design 5.3): no level of trust
  takes them back. A stolen account of a known partner is the usual source of such mail.
- `antivirus` runs last because it costs the most: it never sees what another check refused.
- Modes, `testmode`, scores and the 451 for a check that could not run (rulings R34 to R36) work as
  for every other check. A refused message of a logged-in user adds no IP score.

---

## 4. The inspection

### 4.1 The job

`inspected(ctx)` gives the `Inspection` of the transaction, computed once, as `parsed(ctx)` does. The
job runs in a pool of worker processes on the shared base `asspng/checks/workers.py`, as the DKIM
pool does: the message goes to the worker in chunks, a worker that overruns is killed and replaced,
one client network has at most `checks.attachments.per_network` jobs at a time.

The worker answers with plain data only:

| Field | Content |
|---|---|
| `types` | the distinct types of all files found (4.2), at most 1000 |
| `findings` | any of `macro`, `encrypted`, `html`, `unreadable` |
| `hosts` | the names of hosts linked in the message (6.1): the first 100 and the last 100 different ones |
| `file_hosts` | the same for links inside documents (4.6) |

A message for which the pool has no room or no time left is not evaluated and gets a 451, as with
every check. When the worker had its full time and did not finish, or died, the fault is in the
message: a 451 would bring it back for ever. So the third time within a day it counts as
`unreadable` instead (my call). The counter is in the state store under a hash of the header block,
which stays the same when a server sends a message again; without the state store the 451 stays.

### 4.2 Files and their types

Every part of the message that holds no other parts is looked at, also a text part and the parts of
an attached message, and every member of an archive. Its types are:

1. **By name:** the last extension, in lower case, of every name the part has: `filename` and `name`,
   each plain, as RFC 2231 and as encoded words. Mail programs choose differently, so all count.
   Blanks, dots and control and direction characters are taken out first, at the end and in the
   middle: `faktura.pdf.exe.` and a name turned round with U+202E both have the type `exe`.
2. **By content:** the first bytes, whatever the name says:

   | Content | Type |
   |---|---|
   | Windows program (`MZ` with a PE, NE or LE header) | `exe` |
   | Linux and macOS programs (ELF, Mach-O) | `elf`, `macho` |
   | Windows shortcut, compiled help, installer (OLE file with the MSI class) | `lnk`, `chm`, `msi` |
   | ISO 9660 or UDF image, VHD, VHDX | `iso`, `vhd`, `vhdx` |

3. **By declared type:** `application/x-msdownload`, `application/x-msdos-program` → `exe`;
   `application/hta` → `hta`; `application/javascript`, `text/javascript` → `js`;
   `application/x-ms-shortcut` → `lnk`.
4. **`uuencode` in the text:** a line `begin 644 name` in a text part gives the type of that name.
5. **`message/partial`** gives the type `partial`: a message in pieces hides its files from every
   check.

### 4.3 Archives

| Format | What is read |
|---|---|
| ZIP, also with something in front of it (self-extracting) | names and content of every member, also archives within it; names from the central directory and from the local headers |
| Office documents, OpenDocument, JAR, APK (ZIP inside) | as ZIP, and macros (4.4) |
| gzip, bzip2, xz, tar | names and content |
| RAR 4 and 5, 7z | names only, with readers of our own; no Debian package in `main` that is pure Python reads them without a long list of dependencies |
| `winmail.dat` (TNEF) | names and content of its attachments, and its text for links (4.5) |
| CAB, ACE, ARJ, LZH, ZOO, Z, Zstandard | nothing: `unreadable` |

An archive that cannot be read, that hides its names, that passes a limit below, or that names one
member differently in two places gives `unreadable`. A member that is encrypted gives `encrypted`;
its name still counts. Limits, as constants (my call):

| Limit | Value |
|---|---|
| archives within archives | 3 levels |
| members of all archives together | 10,000 |
| unpacked bytes of one member | 50 MB |
| unpacked bytes together | 200 MB |

RAR matters most here: ClamAV in Debian's section `main` cannot open it (`libclamunrar` is in
`non-free`), so for RAR the names are all that is checked. The installation guide says so.

### 4.4 Findings

- **`macro`:** a member `vbaProject.bin` or a sheet in `xl/macrosheets/` of an Office document, a
  directory `Basic/` or `Scripts/` of an OpenDocument, or an old Office file (OLE) with a directory
  entry `_VBA_PROJECT`. ClamAV's own macro alert is off by default and is not needed.
- **`encrypted`:** an archive with an encrypted member or encrypted names, or an Office document that
  needs a password (an OLE file with the entry `EncryptedPackage`). A PDF with a password is not one:
  banks and payroll offices send them every month (my call).
- **`html`:** an attached HTML page or SVG picture, also in an archive, with a script (a `script`
  element, an event attribute such as `onload`, a `javascript:` address) or a password field. An HTML
  part is attached when it says so or has a file name. Any other is the message itself, and no mail
  program runs scripts there.
- **`unreadable`:** see 4.3.

### 4.5 `winmail.dat`

A pure Python reader of [MS-OXTNEF], found by its first bytes (`78 9F 3E 22`) or by the type
`application/ms-tnef`. It gives the attachments with their long names, the attached messages (read
on) and the text (`PR_BODY`, `PR_BODY_HTML`). Compressed RTF is not read. A file that is not written
correctly is read as far as it goes and gives `unreadable`. It is fuzz-tested (section 9).

### 4.6 Links inside documents

Links that can be clicked in an attached document, also in an archive or in `winmail.dat` (user,
2026-12-24):

| Document | Where its links are |
|---|---|
| Office (`docx`, `xlsx`, `pptx`, …) | external targets in the `.rels` files, and `HYPERLINK` fields and formulas in the XML |
| OpenDocument | `xlink:href` in the XML |
| old Office files, RTF | addresses with `http` or `https` in the bytes of the file, also as UTF-16 |
| PDF | `/URI` entries in the file itself and in its compressed streams, as text or in hexadecimal form |

The reader of PDF files is no PDF parser: it unpacks every stream that is compressed with zlib, at most
5 MB of each and 50 MB of all, and looks for the entries. A PDF that it cannot read has no links; it
is not `unreadable`. A trial on 2026-12-24 found the links of files made by LibreOffice and
Ghostscript, also in object streams, and took 0.24 s for a file of 31 MB.

### 4.7 Memory

A busy worker holds the message, its decoded files and one unpacked member. With the default of two
workers the limits of the systemd unit (`MemoryHigh`, `MemoryMax`) grow by the measured need of both;
the measurement is part of the plan.

---

## 5. The `attachments` check

### 5.1 What happens

| Found | Incoming mail | Mail of our users and trusted networks |
|---|---|---|
| a type in `attachments.refused` | refused with 554 | refused with 554 |
| `html` | 30 points and the mark | nothing |
| `macro`, `encrypted`, `unreadable` | 20 points and the mark | nothing |

The points of several findings do not add up: the highest counts (my call). The check alone therefore
never refuses a message for a finding; together with other hits the score limit of 50 can.

### 5.2 The refused types

Default of `attachments.refused` (level recipient, so a domain or a mailbox can have its own list):

- **Programs and installers:** `exe com scr pif cpl dll ocx sys msi msp mst msu msix msixbundle appx
  appxbundle appinstaller application appref-ms gadget xll jar jnlp apk elf macho pkg xbap`
- **Scripts and shortcuts:** `bat cmd ps1 ps1xml ps2 ps2xml psc1 psc2 psd1 psm1 vb vbe vbs js jse ws
  wsf wsc wsh wsb sct hta lnk url website scf reg inf ins isp msc chm hlp shb shs rdp
  settingcontent-ms library-ms search-ms diagcab theme msh msh1 msh2 mshxml pyz pyzw ade adp mde`
- **Disk images:** `iso img vhd vhdx dmg wim`
- **Pieces of a message:** `partial`

It is chosen from the list that Outlook blocks, without types that people do exchange (`asp`, `crt`,
`cer`, `htc`, `mht`, `mdb`, `ksh`, `py`, `pst`, `tmp`, `cab`) and with those that came later (`rdp`,
`dmg`, `apk`). (my call)

### 5.3 The mark

- `X-ASSP-NG-Warning: attachments: HTML page with a script or a password field` (or the text of the
  other findings), as other checks do.
- **The subject gets a tag.** A header field alone is not seen by anybody. `attachments.subject_tag`
  (level recipient) is `[Suspicious attachment]` by default and can be translated for a domain or
  switched off with an empty value (my call). The marks of `antivirus` (7.2) use it, too. It takes the
  place of `scoring.warn_subject_tag`, so a subject never has two tags. A changed subject breaks the sender's DKIM signature; that matters only
  when the mailbox forwards the message to another provider.

### 5.4 Reply and log

- `554 5.7.1 File type not accepted: exe`: the first refused type, never the name of the file. The
  sender sees at once what to change.
- The maillog field `attachments=` has the refused types and the findings, for example
  `attachments=exe,encrypted`, or `ok`. It is missing when the message has no file.

### 5.5 Exceptions

```
assp-ng attachments allow @dodavatel.sk exe,msi user:uctaren@firma.sk [--note TEXT] [--expires 90d]
assp-ng attachments del   @dodavatel.sk user:uctaren@firma.sk
assp-ng attachments list
assp-ng attachments show  obchod@dodavatel.sk uctaren@firma.sk
```

- **Pattern** (`user@domain`, `@domain`, `@.domain`), **scope** (`user:`, `domain:`, server when it is
  left out), note, expiry, hit counts and the audit log are those of the other lists (lists design 3).
- **Types** are any types of 4.2 and the findings `macro`, `encrypted`, `html`, `unreadable`. `allow`
  on an existing entry replaces its types and says what they were.
- **The sender must be proven.** The entry applies when the envelope address or the author matches the
  pattern and the evidence for that identity is `PASS` (lists design 4.2) and DMARC did not fail. A
  domain that publishes nothing to check against gives no exception.
- **Our users** are identified by their login when it is an address, else by the envelope sender; for
  a trusted network the envelope sender counts, because the admin vouches for the machine.
- **Every recipient** of the message must have the exception, for each type and finding on its own.
  One message gets one answer.
- **Nothing else grants it:** neither the whitelists, nor the automatic whitelist, nor a reply.
- An exception lifts the refusal, or the points and the mark, of the listed types. The links and
  the virus scan stay.

Stored in `list_entry` with the list name `attachments` and a new column `types` (`VARCHAR(255)`,
null for the other lists; migration `0003`). The entry takes no part in `ListIndex.effective`; it has a
lookup of its own. The snapshot on disk and the change feed carry the column.

---

## 6. The `links` check

### 6.1 Which names

From the plain and HTML text of the message, attached HTML pages and the text of `winmail.dat`, up to
2 MB of text, and from documents (4.6):

- addresses with `http`, `https` or `ftp`, and words that begin with `www.`, in text;
- `href`, `src`, `action`, `background` and the address of a `meta refresh`, in HTML;
- the domains of the envelope sender and of the author, as in v1.

A plain word such as `example.com` does not count: `readme.md` and `faktura.zip` would, too. The host
is read as a browser reads it: HTML entities and percent signs decoded, everything before an `@` left
out, IDNA to its ASCII form, IPv4 addresses in decimal, octal and hexadecimal form to four numbers.

Left out: local domains, private addresses, and the domains in `links.skip`. The default of that
setting is empty; a shipped file has the big names that are never listed (from v1's
`uriblwhite.txt`, checked by hand), so that they cost no query.

At most `links.max_names` (40) different names are looked up. When a message has more, they are taken
in turn from the start and the end of the message, so that a row of harmless links cannot hide the
last one. Links inside documents have a limit of their own, `links.max_file_names` (20), so that a
long document does not crowd out the links of the message.

### 6.2 The lists

`links.zones`, each written `zone=>host` (the whole host name is asked) or `zone=>domain` (the
registered domain, by the public suffix list). Default: `multi.surbl.org=>domain`,
`dbl.spamhaus.org=>host`. The two are read as their operators document it:

| Zone | Answer | Meaning |
|---|---|---|
| `multi.surbl.org` (bits of the last number) | 8 phishing, 16 malware, 64 spam | listed |
| | 128 cracked site | abused |
| | 32 click tracker, 4 disposable mail | nothing: genuine newsletters use such trackers |
| | `127.0.0.1` | error: access blocked |
| `dbl.spamhaus.org` | `127.0.1.2`, `.4`, `.5`, `.6` | listed |
| | `127.0.1.102` to `.106` | abused |
| | `127.0.1.255`, `127.255.255.x` | error |
| another zone | `127.0.0.2` to `127.0.0.254` | listed |

An IPv4 address is asked in reversed form, and never at `dbl.spamhaus.org`, which answers every such
query with an error. An error is no evidence; it sends the rate-limited alert of the DNSBL check.

### 6.3 What happens

- **listed:** refused with 554, also from trusted senders. In `score` mode 50 points, as in v1.
- **abused:** a genuine site that somebody broke into. 25 points (`checks.links.score_abused`), v1's
  value for its uncertain hits; never a refusal by itself (my call).
- **no answer in time:** nothing, as with the DNSBL check.

Both operators allow free use only for small volumes and only through the server's own resolver, not
through a public one; the guide already asks for a local resolver and gets their conditions.

### 6.4 Reply and log

`554 5.7.1 Domain example.com is listed by multi.surbl.org`, and `links=example.com@multi.surbl.org`
in the maillog. The listed domain is named, in ASCII, because without it neither the sender nor the
admin could tell a mistake of the list from a genuine hit (my call). Other names are not logged.

---

## 7. The `antivirus` check

### 7.1 The connection

The message goes to `clamd` as it was received, whole, with `INSTREAM` over the socket
`antivirus.socket` (default `/run/clamav/clamd.ctl`). Only a UNIX socket is possible: a remote
`clamd` would get the mail unencrypted. `antivirus.threads` (4) scans run at a time, in a thread pool
with the per-network admission of the others; the threads only copy the message and wait.

### 7.2 What happens

| Answer | Incoming mail | Mail of our users and trusted networks |
|---|---|---|
| no virus | nothing | nothing |
| a virus | refused with 554 | refused with 554, and an alert to the admin with the login: this computer needs help |
| an uncertain find | 40 points and the mark | nothing |
| not scanned completely | the mark | nothing |
| no answer, an error, too late | 451 and an alert | 451 and an alert |

- **Uncertain** are the names that `antivirus.uncertain` matches, a list of patterns with `*`. Default:
  `Heuristics.*`, `PUA.*`, `*.Phishing.*`, `Sanesecurity.*`, `*.UNOFFICIAL`. v1 did the same with
  `suspiciousvirus.txt`, with points for each of 25 patterns; one value replaces them (my call).
- **Not scanned completely** is `Heuristics.Limits.Exceeded.*`, or the answer that the stream is too
  long. A 451 would come back for ever, so the message is delivered with the mark, and the admin gets
  an alert because it is a matter of configuration (my call).
- `clamd` closes its socket for a moment when it restarts: one more try after a second, within the
  time of the check.

### 7.3 Reply and log

`554 5.7.1 Message contains a virus: Win.Test.EICAR_HDB-1`; `antivirus=` in the maillog has the name,
`ok`, `partial` or `unevaluated`. The name is cut to 64 characters of `A-Za-z0-9._-`.

### 7.4 ClamAV on the host

- `install.sh` installs `clamav-daemon` and `clamav-freshclam`; with `--without-clamav` it does not, and
  writes `checks.antivirus.mode = "off"` into a new `default.toml`. ClamAV needs more than 1 GB of
  memory; the guide says when to leave it out.
- **Debian's configuration does not scan large messages:** `StreamMaxLength` and `MaxFileSize` are
  25 MB there and `max_message_size` is 50 MB, and `clamd` says nothing about files above `MaxFileSize`.
  The guide sets `StreamMaxLength 60M`, `MaxFileSize 60M`, `MaxScanSize 200M` and `AlertExceedsMax yes`.
- **`assp-ng antivirus test`** proves it: it sends a message of `max_message_size` bytes with the
  harmless EICAR test file in its last part. Any answer but "found" fails with a sentence that names
  the setting to change. `assp-ng config check` only warns when the mode is not `off` and nothing
  answers on the socket.
- The Postfix assistant has the feature `antivirus` while the mode in `default.toml` is `block` or
  `score` (today the features are a constant). It then removes `clamav-milter` and amavis, as the
  decisions document says (section 10); a DKIM signer in amavis is still moved first.

---

## 8. Settings

R is the level recipient, S system.

| Setting | Default | Level |
|---|---|---|
| `checks.attachments.mode`, `.msg_score`, `.ip_score`, `.timeout_ms` | `block`, 40, 0, 20000 | R |
| `checks.attachments.score_html`, `.score_macro`, `.score_encrypted`, `.score_unreadable` | 30, 20, 20, 20 | R |
| `checks.attachments.processes`, `.per_network` | `min(2, CPU count)`, 1 | S |
| `attachments.refused` | 5.2 | R |
| `attachments.subject_tag` | `[Suspicious attachment]` | R |
| `checks.links.mode`, `.msg_score`, `.ip_score`, `.timeout_ms` | `block`, 50, 20, 5000 | R |
| `checks.links.score_abused` | 25 | R |
| `links.zones`, `links.skip` | 6.2, empty | S |
| `links.max_names`, `links.max_file_names` | 40, 20 | S |
| `checks.antivirus.mode`, `.msg_score`, `.ip_score`, `.timeout_ms` | `block`, 50, 20, 60000 | R |
| `checks.antivirus.score_uncertain` | 40 | R |
| `antivirus.socket`, `antivirus.uncertain`, `antivirus.threads` | 7.1, 7.2, 4 | S |

- The IP score of `attachments` is 0: big providers send such files, too, and their networks would be
  locked out for everybody (as ruling F17). (my call)
- `attachments` and `antivirus` concern logged-in users, so a domain with other values splits a message
  to it and to somebody else with a 452 (core spec 4.11). The guide names them with the others. The
  settings that only matter for incoming mail (every `score_*` above and `attachments.subject_tag`) do
  not split.
- In mode `score` a refused type, a listed link and a virus add `msg_score` and the mark. For a virus
  the guide advises against it.

---

## 9. Errors and tests

**When something fails**

| Situation | Result |
|---|---|
| the worker pool is full, or the job is late because of our own load | 451, as every check (R34) |
| the worker fails on the same message a third time | `unreadable` (4.1) |
| DNS does not answer | no link evidence |
| ClamAV does not answer | 451 and an alert |
| the database is down | the exceptions come from the snapshot, as the lists do |
| the state store is down | the counter of 4.1 is missing: 451 stays |

**Tests** (all without network and without ClamAV; `tests/support/fake_clamd.py` answers as `clamd`)

1. Every reader: genuine files made by the test, and for each limit one file just below and one above.
   RAR archives are written byte by byte after the published format, because nothing in `main` writes
   them; 7z archives by the package `7zip`, which only the tests need.
2. Property tests: no input makes a reader raise, take longer than its bound or give more than its
   limits; a refused type is found wherever it is put (name forms × encodings × archive × nesting).
3. The names of hosts: the ways to write an address that browsers accept, against a table; and links
   in each kind of document of 4.6, made by the test.
4. The answers of the two zones, from section 6.2.
5. The exceptions: proven, not proven, forged, two recipients, a user of ours, automatic whitelist.
6. End to end: each row of 5.1, 6.3 and 7.2 with the reply, the maillog and the delivered header.
7. Speed: the largest message within the time of the check, and the event loop never held.

**On the test server** (new items of the acceptance checklist): the EICAR file is refused, from outside
and from a user; an `.exe` in a ZIP, in a RAR made by WinRAR and in a `winmail.dat` from a real Outlook is refused; an
exception works for a real sender with DKIM and not for a forgery; ClamAV is stopped and mail waits; an
HTML page with a password field arrives with the tag; the memory of ClamAV and of the workers is
written down.

---

## 10. Left to the builder

- Names and layout of the modules, within these: the readers know nothing of checks, settings or the
  event loop, and `asspng/checks/message.py` does not grow (backlog: it is too large already).
- How the readers of `winmail.dat`, RAR and 7z are split into files.
- The exact patterns that find a script, a password field and addresses, as long as they are linear.
- The order of the work; a useful one is: files and ZIP with the check, exceptions, the other formats,
  links, links in documents, ClamAV, installer and documents.

---

## 11. Decision log

| Decision | Reason |
|---|---|
| Subproject 3 in three parts, 3a first (user) | Works from the first day; Bayes learns from what these checks refuse |
| A listed link refuses, also from trusted senders (user) | v1's default; stolen accounts of partners |
| Programs, scripts and disk images refused, also in archives and renamed (user) | They have no place in ordinary mail |
| Macros and encrypted archives score and are marked (user) | Accountants and offices send them |
| HTML with a script or a password field scores and is marked, not refused (user, against the recommendation) | No genuine message is lost; one setting makes it stricter |
| Exception only for a proven sender, by type and mailbox (user) | A type allowed for a whole mailbox would be open to everybody |
| No quarantine now (user) | Needs the web interface |
| A virus refuses, an uncertain find scores (user) | v1 did the same; uncertain finds are sometimes wrong |
| 451 while ClamAV does not answer (user) | A virus must not pass because the scanner is down |
| Outgoing mail: viruses and refused types, no links and no points (user) | An infected computer; forwarded spam must reach the admin |
| Own readers in a worker process (user) | Section 2 |
| Links inside PDF and Office documents are checked, too (user) | A PDF with one big button is common phishing; the files are opened anyway |
| Click trackers of SURBL do not count (my call) | Genuine newsletters use them |
| Abused genuine sites score only (my call) | Their owners write genuine mail |
| Subject tag on by default (my call) | A mark that nobody sees is none |
| ClamAV on by default, `--without-clamav` (my call) | The user wants all three on; small servers can do without |
