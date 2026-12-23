# SPDX-License-Identifier: GPL-3.0-or-later
"""What a header block says about mail that a program sent: not a person (``is_automatic``,
for the automatic whitelist) or in answer to a message (``is_auto_reply``)."""
from __future__ import annotations

import re

from asspng.smtp.headers import field_values, fields_named

# The Precedence: of automatic replies, and of all mail that no person sends
_AUTO_PRECEDENCE = frozenset({"auto_reply", "auto-reply", "autoreply"})
_BULK = _AUTO_PRECEDENCE | {"bulk", "junk", "list"}
# Fields that only such mail has, whatever they say
_AUTOMATIC_FIELDS = ("List-Unsubscribe", "X-Autoreply", "X-Autorespond")
# The Content-Type: of receipts and delivery reports. An S/MIME receipt shares its type with
# signed and encrypted mail: there a parameter tells (RFC 2634), outside any quoted string
_REPORTS = frozenset({"multipart/report", "message/disposition-notification"})
_SMIME = frozenset({"application/pkcs7-mime", "application/x-pkcs7-mime"})
_SIGNED_RECEIPT = re.compile(
    r'''(?:"(?:[^"\\]|\\.)*+"|[^"])*?;[ \t]*smime-type[ \t]*=[ \t]*'''
    r'''("?)signed-receipt\1[ \t]*(?:[;(]|\Z)''', re.IGNORECASE | re.ASCII | re.DOTALL)
_WORD = re.compile(r"[a-z0-9!#$%&'*+.^_`{|}~-]+")  # a token of RFC 2045, in lower case
_MAX_VALUE = 998  # so much of a field value is read (RFC 5322 line length)
_PART = re.compile(r"\\.?|[();]|[^\\();]+", re.DOTALL)


def is_automatic(header: bytes) -> bool:
    """Whether a program or a mailing list sent the message (RFC 3834), or may have: an
    unreadable ``Auto-Submitted`` or ``Precedence`` counts. Every occurrence of a field is read.

    A receipt or a delivery report counts, too (rulings P38 and P39): anybody gets one by
    asking for it, and some mail clients send it over the user's login without asking him. One
    that the client signs or encrypts is not seen: only its body says what it is."""
    return (any(bare_value(value) != "no" for value in field_values(header, "Auto-Submitted"))
            or any(_is_bulk(bare_value(value)) for value in field_values(header, "Precedence"))
            or any(fields_named(header, _AUTOMATIC_FIELDS))
            or any(map(_is_report, field_values(header, "Content-Type"))))


def is_auto_reply(header: bytes) -> bool:
    """Whether the header says that a program answered a message by itself (spec 8.3): a
    vacation notice and the like, not every automatic message. Every occurrence of a field is
    read, and one is enough."""
    return (any(bare_value(value) == "auto-replied"
                for value in field_values(header, "Auto-Submitted"))
            or any(bare_value(value) != "no" for name in ("X-Autoreply", "X-Autorespond")
                   for value in field_values(header, name))
            or any(bare_value(value) in _AUTO_PRECEDENCE
                   for value in field_values(header, "Precedence")))


def _is_bulk(precedence: str) -> bool:
    return precedence in _BULK or _WORD.fullmatch(precedence) is None


def _is_report(content_type: str) -> bool:
    kind = "/".join(part.strip(" \t") for part in bare_value(content_type).split("/"))
    return kind in _REPORTS or (kind in _SMIME
                                and _SIGNED_RECEIPT.match(content_type) is not None)


def bare_value(value: str) -> str:
    """A field value in lower case, up to its parameters and without comments (they may be
    nested, and a blank takes their place). "" when that cannot be told: a comment does not
    begin or end, or neither the value nor the part before its parameters ends within
    ``_MAX_VALUE`` characters."""
    kept: list[str] = []
    depth = 0
    for part in _PART.findall(value, 0, _MAX_VALUE):
        if part == "(":
            depth += 1
            kept.append(" ")
        elif part == ")":
            depth -= 1
            if depth < 0:
                return ""
        elif not depth:
            if part == ";":  # a boundary may hold anything, also a bracket
                break
            kept.append(part)
    else:
        if depth or len(value) > _MAX_VALUE:
            return ""
    return "".join(kept).strip(" \t").lower()
