# Conversion of the ASSP v1 regex files

The files in `asspng/data/regex/` are the default regular-expression lists of ASSP v1.10.1
(build 16065), converted on 2026-11-18 from Perl to the syntax of python3-regex. `assp-ng
config init` and `packaging/install.sh` copy them to `/etc/assp-ng/regex/` when a file is
missing; an existing file is never overwritten, so admins can edit them freely.

## Format

One rule per line: `regex` or `regex=>weight`. Lines starting with `#` and empty lines are
ignored. v1 weights and the v1 rule order are kept. Where v1 allowed several alternatives in
one option (`a|b|c`, as in the defaults taken from `assp.pl`), the alternatives are one rule
per line.

## How v1 compiles these options

- `ConfigCompileRe` reads the `file:` option, strips comments (`#` and ` ; ` to the end of the
  line), joins all lines with `|` and compiles the result as a single alternation with
  `SetRE`: `qr/(?is)(alt1|alt2|...)/`. The flags are therefore **`i` (case-insensitive) and
  `s` (dot matches a newline)**. The HELO format checks additionally match with `/i`.
- Weights (`regex=>weight`) are split off per alternative; a rule without one gets the valence
  of the check (`bombValencePB`, `blackValencePB`, ...).
- v1 also accepts per-rule options after the weight (`:>N+W-L+I`), a `!!!n!!!` default
  directive, `~regex~` delimiters and `<<<...>>>`; none of the shipped files uses them.

## Differences from v1 matching

- ASSP-NG compiles with `IGNORECASE | VERSION0` and without `DOTALL`: a `.` does not match a
  newline. This affects only patterns where a `.` can sit at a line break (for example
  `..\% off`); prefix a rule with `(?s)` to restore the v1 behaviour for it.
- v1 joins every rule into one alternation, so an inline flag leaks into all later rules.
  `blackre.txt` contains `(?-i)subject\: GOOD DAY`: in v1 this switched case-insensitive
  matching off for **all following black rules** (a v1 defect). The shipped rule is
  `(?-i:subject\: GOOD DAY)`, case-sensitive for this rule only; every other rule stays
  case-insensitive.
- v1 reports each distinct match of the combined alternation; ASSP-NG counts each rule at most
  once per text (`RegexFile.search`).
- Rules with an alternation at the top level (`a|b|c`) are split into one rule per alternative
  so each gets its own hit.
- The search time limit is an ASSP-NG setting; v1 used `maxBombSearchTime`.

## Changes made during the conversion

| File | Change |
| --- | --- |
| `black.txt` | `X-xss\l.net-MailScanner: Not scanned`: Perl reads the unknown escape `\l` as the letter `l`, Python rejects it; converted to `X-xssl.net-MailScanner: Not scanned`. |
| `black.txt` | `(?-i)subject\: GOOD DAY` became `(?-i:subject\: GOOD DAY)` (see above). |
| `black.txt` | `BIG5\|CHINESEBIG\|GB2312\|KS_C_5601\|KOI8\|EUC-KR\|ISO-2022\|CP1251` split into 8 rules. |
| `bomb.txt` | `subject\:.{1,40}(penny )?st[o0]cks?\|cribsheet` split into 2 rules. |
| `invalid-helo.txt` | The v1 default lists `^[^\.]+\.?$` twice; it is kept once. |
| `bomb.txt`, `black.txt` | Lines ending in `!!!` (for example `Virus infection detected!!!`) are literal text and are kept as written. v1's `!!!...!!!` directive parser could strip such text; ASSP-NG has no such directive. |

## Dropped patterns

| File | Pattern | Reason |
| --- | --- | --- |
| `black.txt` | `\baverage penis\` | Trailing backslash. v1 joins the lines with `\|`, so the backslash escaped the separator and glued this line to the next one (a literal pipe); Python rejects a pattern ending in a backslash. The intended rule `\baverage penis\b` can be added by the admin. The next line, `\benlargement\b`, is shipped unchanged. |

## Counts

"v1 rules" are the non-empty, non-comment lines of the v1 source (for the three defaults from
`assp.pl`, the number of alternatives of the default value). "Shipped" is the number of rules
in the converted file.

| Shipped file | v1 source | v1 rules | Shipped | Dropped |
| --- | --- | ---: | ---: | ---: |
| `black.txt` | `blackre.txt` | 397 | 403 | 1 |
| `bomb.txt` | `bombre.txt` | 730 | 731 | 0 |
| `suspicious.txt` | `suspiciousre.txt` | 322 | 322 | 0 |
| `charsets.txt` | `charsets.txt` | 8 | 8 | 0 |
| `header.txt` | `bombheaderre.txt` (empty in v1) | 0 | 0 | 0 |
| `subject.txt` | `bombsubjectre.txt` | 107 | 107 | 0 |
| `sender.txt` | `bombsenderre.txt` | 7 | 7 | 0 |
| `invalid-helo.txt` | `invalidHeloRe` default | 4 | 3 | 0 (1 duplicate) |
| `valid-helo.txt` | `validHeloRe` default | 1 | 1 | 0 |
| `invalid-ptr.txt` | `invalidptr.txt` | 100 | 100 | 0 |
| `valid-ptr.txt` | `validptr.txt` | 13 | 13 | 0 |
| `same-subject-skip.txt` | `SameSubjectSkipRe` default | 6 | 6 | 0 |

Shipped = v1 rules - dropped - duplicates + extra rules from splitting top-level alternatives
(`black.txt` +7, `bomb.txt` +1).

## Provenance and licence

`invalid-ptr.txt` keeps the header of the v1 file: it is a sample list by LinuxMagic Inc.
("licenced for Non-Commercial use, or servers with less than 500 Email Addresses"). Check that
licence before redistributing it in a commercial setting.
