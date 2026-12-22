# SPDX-License-Identifier: GPL-3.0-or-later
"""Message-IDs in header fields (pure).

A stranger chooses the text and it is read on the event loop: every step is linear in it.
"""

import re

from asspng.smtp.headers import field_values

MAX_IDS = 10
# Of the joined values of one field name, only this much of the end is read.
_MAX_REFERENCES = 16 * 1024

# Neither bracket occurs inside, so a run of "<" cannot make the search quadratic.
_ID = re.compile(r"<([^<>]*)>")
_BLANKS = str.maketrans("", "", " \t\r\n")


def message_ids(value: str) -> list[str]:
    """The last ``MAX_IDS`` distinct ids of one field value, without ``<>`` and blanks."""
    found: dict[str, None] = {}
    for match in _ID.finditer(value):
        message_id = match.group(1).translate(_BLANKS)
        if message_id:
            found.pop(message_id, None)
            found[message_id] = None
    return list(found)[-MAX_IDS:]


def own_id(header: bytes) -> str | None:
    """The id of the message: ``None`` without a Message-ID field, ``""`` when the first one
    names no id."""
    values = field_values(header, "Message-ID")
    if not values:
        return None
    ids = message_ids(values[0])
    return ids[0] if ids else ""


def references(header: bytes) -> tuple[str, ...]:
    """The distinct ids the message refers to: those of In-Reply-To, then those of References,
    the last ``MAX_IDS`` of each."""
    found: dict[str, None] = {}
    for name in ("In-Reply-To", "References"):
        value = " ".join(field_values(header, name))[-_MAX_REFERENCES:]
        found.update(dict.fromkeys(message_ids(value)))
    return tuple(found)
