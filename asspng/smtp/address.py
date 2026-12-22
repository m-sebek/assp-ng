# SPDX-License-Identifier: GPL-3.0-or-later
"""SMTP path and address parsing (RFC 5321 with Postfix-level leniency)."""

from __future__ import annotations

import functools
import itertools
import re
import unicodedata
from dataclasses import dataclass

import idna
import regex  # type: ignore[import-untyped]

_BAD_DOMAIN_CHARS = frozenset(' \t\r\n\0<>@",:;()\\')
_MAX_DOMAIN = 253


class AddressError(ValueError):
    """Raised when a path or address cannot be parsed."""


class AtSignInLocalPart(AddressError):
    """An unquoted ``@`` in the local part (``a@b@c``): routing syntax, never accepted."""


# An RFC 5322 dot-atom, with the non-ASCII characters of RFC 6531
_ATOM = r"""[^\s\x00-\x1f\x7f"(),.:;<>@\[\\\]]+"""
_DOT_ATOM = re.compile(rf"{_ATOM}(?:\.{_ATOM})*")
_QUOTED_PAIR = re.compile(r"\\(.)", re.DOTALL)


def _unquoted(local: str) -> str:
    """``local`` without its quotes and backslashes when they change nothing: ``"jano"`` and
    ``"j\\ano"`` are the mailbox ``jano`` (RFC 5321 4.1.2, ruling P47). The remote client
    chooses the spelling, so it must not decide which list entries and settings apply."""
    if len(local) < 3 or local[0] != '"' or local[-1] != '"':
        return local
    content = _QUOTED_PAIR.sub(r"\1", local[1:-1])
    return content if _DOT_ATOM.fullmatch(content) else local


@dataclass(frozen=True)
class Address:
    """A mailbox. ``local`` keeps its original case and quoting.

    ``str(addr)`` is ``local@domain``, or just ``postmaster`` when the domain is
    empty. ``key`` is the lowercase local part of ``plain``, ``@`` and the normalized
    domain; for the bare postmaster address it is ``postmaster@``. ``plain`` is the same
    mailbox without quotes that it does not need.
    """

    local: str
    domain: str

    def __str__(self) -> str:
        return f"{self.local}@{self.domain}" if self.domain else self.local

    @property
    def plain(self) -> Address:
        local = _unquoted(self.local)
        return self if local == self.local else Address(local, self.domain)

    @property
    def key(self) -> str:
        return f"{_unquoted(self.local).lower()}@{normalize_domain(self.domain)}"


# A name that is already normalised: lower-case ASCII letters, digits and hyphens in labels
# of 1-63 characters, no trailing dot. normalize_domain returns it unchanged (ASCII labels
# are only lowercased), at once: the checks normalise up to tens of thousands of author
# domains of one message on the event loop (ruling R35).
_NORMALISED = re.compile(r"(?:[a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}")
_MAX_LABEL = 63


def normalize_domain(domain: str) -> str:
    """Lowercase, convert labels to IDNA A-labels and drop a trailing dot.

    A name with non-ASCII characters is mapped and converted with IDNA 2008 and UTS 46
    non-transitional processing (python3-idna), as registries and MUAs do (review N2:
    ``gro\u00dfbank`` is ``xn--grobank-2va``, not IDNA 2003's ``grossbank``); ASCII labels
    are only lowercased (an underscore or an ``xn--`` label as written is kept). Address
    literals such as ``[192.0.2.1]`` are only lowercased.
    """
    if len(domain) <= _MAX_DOMAIN and _NORMALISED.fullmatch(domain):
        return domain
    if domain.isascii():
        domain = domain.lower()
        if domain.startswith("["):
            if not domain.endswith("]") or len(domain) < 3:
                raise AddressError("malformed address literal")
            return domain
    elif domain.startswith("["):
        raise AddressError("malformed address literal")
    if domain.endswith("."):
        domain = domain[:-1]
    if not domain:
        return ""
    labels = domain.split(".") if domain.isascii() else _idna_labels(domain)
    if any(len(label) > _MAX_LABEL for label in labels):
        raise AddressError("invalid domain label")
    result = ".".join(labels)
    if any(not label for label in labels) or len(result) > _MAX_DOMAIN:
        raise AddressError("invalid domain")
    return result


def _idna_labels(domain: str) -> list[str]:
    """The labels of a non-ASCII name as A-labels: the UTS 46 mapping (non-transitional,
    with the STD3 rules: a code point mapped to a blank or another non-LDH character is no
    domain, ruling R37b; R36 mapped NBSP to a space) of the whole name, then IDNA 2008 for
    each non-ASCII label."""
    try:
        mapped = idna.uts46_remap(domain, std3_rules=True, transitional=False)
        if mapped.endswith("."):
            mapped = mapped[:-1]
        return [label if label.isascii() else idna.alabel(label).decode("ascii")
                for label in mapped.split(".")]
    except UnicodeError as exc:  # idna.IDNAError is one
        raise AddressError("invalid domain label") from exc


def is_ldh_domain(name: str) -> bool:
    """Whether a normalised name is an LDH domain (RFC 5321 ``Domain``; A-labels are LDH):
    labels of 1-63 letters, digits and hyphens, none starting or ending with a hyphen, at
    most 253 characters."""
    return (len(name) <= _MAX_DOMAIN and _NORMALISED.fullmatch(name) is not None
            and name[0] != "-" and name[-1] != "-" and ".-" not in name and "-." not in name)


# Default_Ignorable_Code_Point (Unicode DerivedCoreProperties): never visible.
_DEFAULT_IGNORABLE = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
                      (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
                      (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
                      (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
                      (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
# The dot look-alikes a skeleton reads as dots: the ideographic, fullwidth and halfwidth full
# stops, the one-dot leader (R37b), the middle dot, the hyphenation point, the Syriac
# supralinear and the stenographic full stop (ruling R38, review R37 N3).
_DOT_FORMS = str.maketrans({cp: "." for cp in (0x3002, 0xFF0E, 0xFF61, 0x2024, 0x00B7, 0x2027,
                                               0x0701, 0x2E3C)})
# A skeleton keeps letters, decimal digits, combining marks, "-" and "." only.
_NOT_KEPT = regex.compile(r"[^\p{L}\p{Nd}\p{M}.\-]+")
# An xn-- label of at most 63 characters, between dots or the ends of the text.
_A_LABEL = re.compile(r"(?<![^.])xn--[a-z0-9-]{1,59}(?![^.])")


@functools.cache
def _invisible() -> dict[int, None]:
    """The code points a skeleton removes: Default_Ignorable and the format characters
    (general category Cf, which Unicode assigns in the first two planes and plane 14)."""
    table: dict[int, None] = {cp: None for low, high in _DEFAULT_IGNORABLE
                              for cp in range(low, high + 1)}
    for cp in itertools.chain(range(0x20000), range(0xE0000, 0xE1000)):
        if unicodedata.category(chr(cp)) == "Cf":
            table[cp] = None
    return table


def has_valid_a_labels(name: str) -> bool:
    """Whether every ``xn--`` label of a normalised name is a valid A-label: it decodes under
    IDNA 2008 with the CONTEXTJ and CONTEXTO rules and encodes back to itself (review R37
    C2: ``xn--bank-676a`` is ``ba`` ZWJ ``nk``, which a webmail may show as ``bank``)."""
    for label in name.split("."):
        if label[:4] != "xn--":
            continue
        try:
            if idna.alabel(idna.ulabel(label)).decode("ascii") != label:
                return False
        except UnicodeError:  # idna.IDNAError is one
            return False
    return True


def _visible(text: str) -> str:
    """NFKC, case folded, the dot look-alikes as dots, and only letters, decimal digits,
    combining marks, ``-`` and ``.`` kept (Default_Ignorable and format code points, blanks,
    blank glyphs such as U+2800 and every other symbol dropped), in NFC. The invisible code
    points go first, so that one between a letter and its combining mark cannot keep NFKC
    from composing them (review R38 F2)."""
    text = text.translate(_DOT_FORMS).translate(_invisible())
    text = unicodedata.normalize("NFKC", text).casefold().translate(_DOT_FORMS)
    kept: str = _NOT_KEPT.sub("", text.translate(_invisible()))
    return unicodedata.normalize("NFC", kept)


def _decoded_label(match: re.Match[str]) -> str:
    """An ``xn--`` label read as its (permissive) punycode decoding, made visible."""
    try:
        return _visible(match.group()[4:].encode("ascii").decode("punycode"))
    except UnicodeError:
        return match.group()


def domain_skeleton(name: str) -> str:
    """What a domain name looks like (rulings R37b, R38, for ``local_spoof``): NFKC
    (fullwidth and other compatibility forms), case folded, the dot look-alikes as dots,
    only letters, decimal digits, combining marks, ``-`` and ``.`` kept (every blank,
    Default_Ignorable, format or other code point dropped, wherever it is), each ``xn--``
    label of at most 63 characters read decoded (an invalid A-label of a joiner form, review
    R37 C2), no final dot. Linear (C code and regexes without backtracking)."""
    text = _A_LABEL.sub(_decoded_label, _visible(name))
    return text[:-1] if text.endswith(".") else text


def split_path(text: str) -> tuple[str, str]:
    """Split ``<path>rest`` into ``("<path>", "rest")``.

    The closing ``>`` is the first one outside a quoted string.
    Raises AddressError if ``text`` does not start with ``<`` or has no closing ``>``.
    """
    if not text.startswith("<"):
        raise AddressError("path must start with '<'")
    quoted = False
    i = 1
    while i < len(text):
        ch = text[i]
        if quoted and ch == "\\":
            i += 1
        elif ch == '"':
            quoted = not quoted
        elif ch == ">" and not quoted:
            return text[: i + 1], text[i + 1:]
        i += 1
    raise AddressError("unbalanced angle brackets")


def _split_at_sign(inner: str) -> tuple[str, str] | None:
    """Split at the ``@`` outside quotes; None if there is none.

    A second unquoted ``@`` raises ``AtSignInLocalPart``: ``a@remote@local`` is routing
    syntax, and splitting at either sign would let one side decide the relay check and the
    other side the delivery.
    """
    quoted = False
    at = -1
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quoted and ch == "\\":
            i += 1
        elif ch == '"':
            quoted = not quoted
        elif ch == "@" and not quoted:
            if at >= 0:
                raise AtSignInLocalPart("unquoted '@' in the local part")
            at = i
        i += 1
    if quoted:
        raise AddressError("unterminated quoted string")
    return None if at < 0 else (inner[:at], inner[at + 1:])


def _check_local(local: str) -> None:
    if not local:
        raise AddressError("empty local part")
    if local.startswith('"'):
        i = 1
        while i < len(local):
            if local[i] == "\\":
                i += 1
            elif local[i] == '"':
                break
            i += 1
        if i != len(local) - 1:
            raise AddressError("malformed quoted local part")
        body = local[1:-1]
        if any(ord(c) < 32 and c != "\t" or c in "\r\n\0" for c in body):
            raise AddressError("control character in local part")
        return
    if any(c.isspace() or ord(c) < 32 or c in '<>"' for c in local):
        raise AddressError("invalid character in local part")


def _strip_source_route(inner: str) -> str:
    if not inner.startswith("@"):
        return inner
    colon = inner.find(":")
    if colon < 0:
        raise AddressError("source route without ':'")
    return inner[colon + 1:]


def parse_path(text: str) -> Address | None:
    """Parse ``<…>``. Returns None for the null path ``<>``.

    A source route is dropped, quoted local parts and UTF-8 are accepted, and
    ``<postmaster>`` without a domain is allowed (stored as ``postmaster``).
    """
    text = text.strip()
    if len(text) < 2 or text[0] != "<" or text[-1] != ">":
        raise AddressError("path must be enclosed in angle brackets")
    path, rest = split_path(text)
    if rest:
        raise AddressError("unbalanced angle brackets")
    inner = path[1:-1]
    if not inner:
        return None
    inner = _strip_source_route(inner)
    parts = _split_at_sign(inner)
    if parts is None:
        if inner.lower() == "postmaster":
            return Address("postmaster", "")
        raise AddressError("missing domain")
    local, domain = parts
    _check_local(local)
    if not domain:
        raise AddressError("missing domain")
    if domain.startswith("["):
        bad = any(c.isspace() or ord(c) < 32 or c in '<>@"' for c in domain)
    else:
        bad = any(c in _BAD_DOMAIN_CHARS or ord(c) < 32 for c in domain)
    if bad:
        raise AddressError("invalid domain")
    if not normalize_domain(domain):
        raise AddressError("empty domain")
    return Address(local, domain)
