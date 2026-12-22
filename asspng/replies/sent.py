# SPDX-License-Identifier: GPL-3.0-or-later
"""What the state store remembers of sent messages (spec 8.1).

One hash for each Message-ID, ``sent:<mark(id)>``. Its field names are the marks of the
senders, and of the senders with the domains they wrote to; the values say nothing. Fields
only add up, so another transaction or another sender of the same id takes nothing away.

``remember`` and ``find`` raise what the store raises and log nothing.
"""

import base64
import hashlib
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field

from asspng.state.base import StateStore

_MARK_BYTES = 16
# Software that gives all its messages one Message-ID must not grow a hash without end.
_MAX_MARKS = 1000
_DAY_S = 86400


def mark(*parts: str) -> str:
    """The 22 characters under which ``parts`` are stored; mailboxes are ``Address.key``,
    domains normalised.

    Every mark of an address starts with a Message-ID, which the store does not hold in any
    other form than its own mark. So the marks cannot be tried against a list of addresses:
    whoever reads the store lacks the other part of the hashed text.

    Never raises, whatever characters an id holds.
    """
    # An id may hold "\0", but the key fixes the id of a hash, and mailboxes and domains hold
    # none: the parts of its marks cannot be read in two ways.
    text = "\0".join(parts)
    try:
        data = text.encode("utf-8", "surrogateescape")  # the bytes of an id that is not UTF-8
    except UnicodeEncodeError:  # surrogates that stand for no byte, as utf-7 decodes them
        data = text.encode("utf-8", "surrogatepass")
    digest = hashlib.sha256(data).digest()[:_MARK_BYTES]
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _key(message_id: str) -> str:
    return f"sent:{mark(message_id)}"


async def remember(state: StateStore, message_id: str, sender: str, domains: Collection[str],
                   days: int) -> None:
    """Remember for ``days`` from now that ``sender`` sent ``message_id``, and to which
    ``domains`` a person wrote it. One id holds ``_MAX_MARKS`` marks; further ones are not
    stored."""
    marks = [mark(message_id, sender), *(mark(message_id, sender, domain) for domain in domains)]
    await state.update_hash(_key(message_id), add={}, values=dict.fromkeys(marks, "1"),
                            defaults={}, ttl_s=days * _DAY_S, max_fields=_MAX_MARKS)


@dataclass(frozen=True)
class Sent:
    """What is remembered of some Message-IDs."""

    found: Mapping[str, Collection[str]] = field(default_factory=dict)  # Message-ID -> its marks
    complete: bool = True  # False: an id that is not found may have been sent all the same

    def by(self, mailbox: str) -> bool:
        """Whether this mailbox sent one of them."""
        return any(mark(message_id, mailbox) in marks for message_id, marks in self.found.items())

    def to(self, mailbox: str, domain: str) -> bool:
        """Whether this mailbox sent one of them to this domain, and a person wrote it."""
        return any(mark(message_id, mailbox, domain) in marks
                   for message_id, marks in self.found.items())


UNKNOWN = Sent(complete=False)  # nothing could be asked


async def find(state: StateStore, ids: Sequence[str]) -> Sent:
    """What is remembered of ``ids``."""
    if not ids:
        return Sent()
    hashes, complete = await state.find_hashes([_key(message_id) for message_id in ids])
    return Sent({message_id: frozenset(marks) for message_id, marks in zip(ids, hashes) if marks},
                complete)
