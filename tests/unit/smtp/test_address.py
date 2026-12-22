# SPDX-License-Identifier: GPL-3.0-or-later
import time

import pytest

from asspng.smtp.address import (
    Address,
    AddressError,
    AtSignInLocalPart,
    normalize_domain,
    parse_path,
)


def test_idn_and_case():
    assert parse_path("<Jano@BÜCHER.Example>").key == "jano@xn--bcher-kva.example"


def test_null_path():
    assert parse_path("<>") is None


def test_source_route():
    assert str(parse_path("<@a.example,@b.example:x@c.example>")) == "x@c.example"


def test_quoted_local():
    assert parse_path('<"john doe"@example.com>').local == '"john doe"'


def test_quoted_local_with_at_and_angle():
    a = parse_path('<"a@b>c"@example.com>')
    assert a.local == '"a@b>c"'
    assert a.domain == "example.com"


def test_postmaster():
    assert parse_path("<postmaster>") == Address("postmaster", "")
    assert parse_path("<PostMaster>") == Address("postmaster", "")


def test_postmaster_str_and_key():
    a = Address("postmaster", "")
    assert str(a) == "postmaster"
    assert a.key == "postmaster@"


def test_str_and_key():
    a = parse_path("<Joe@Example.COM>")
    assert str(a) == "Joe@Example.COM"
    assert a.key == "joe@example.com"


@pytest.mark.parametrize("local, plain", [
    ('"Jano"', "jano"), (r'"J\ano"', "jano"), ('"jano.novak+x=1"', "jano.novak+x=1"),
    ('"j\u00e4no"', "j\u00e4no"), ('"prvs=12=jano"', "prvs=12=jano"),
])
def test_needless_quotes_are_not_in_the_key(local, plain):
    """Ruling P47: one mailbox (RFC 5321 4.1.2), and the client chooses the spelling."""
    address = parse_path(f"<{local}@Example.com>")
    assert address.key == f"{plain}@example.com"
    assert str(address) == f"{local}@Example.com"  # what the MTA gets
    assert parse_path(f"<{plain}@example.com>").key == address.key


@pytest.mark.parametrize("local", [
    '"john doe"', '"a@b"', '"a..b"', '".a"', '"a."', '""', r'"a\"b"', r'"a\\b"', '"a,b"',
    '"a\u00a0b"'])
def test_needed_quotes_stay_in_the_key(local):
    assert parse_path(f"<{local}@example.com>").key == f"{local}@example.com"


def test_unquoting_a_long_local_part_is_linear():
    started = time.perf_counter()
    for body in ("a" * 100_000, "a." * 50_000, "\\a" * 50_000, "\\" * 100_000):
        assert Address(f'"{body}"', "example.com").key
    assert time.perf_counter() - started < 1


def test_utf8_local_part():
    assert parse_path("<jänö@example.com>").local == "jänö"


def test_trailing_dot_and_literal():
    assert parse_path("<a@example.com.>").key == "a@example.com"
    assert parse_path("<a@[IPv6:2001:DB8::1]>").key == "a@[ipv6:2001:db8::1]"
    assert parse_path("<a@[192.0.2.1]>").domain == "[192.0.2.1]"


def test_whitespace_around_path_tolerated():
    assert str(parse_path("  <a@b.example> ")) == "a@b.example"


@pytest.mark.parametrize("text", [
    "", "a@b.example", "<a@b.example", "a@b.example>", "<<a@b.example>",
    "<a@b.example>>", "<a@b<c>", "<@b.example>", "<@x.example:>",
    "<@a.example,@b.example>", "<a@>", "<@>", "<nobody>", "<a b@c.example>",
    '<"unterminated@b.example>', "<a@b..example>", "<a@.example>",
    "<a@b.example\x00>", "<a@" + "x" * 64 + ".example>", "<a@[1.2.3.4>",
])
def test_invalid_paths(text):
    with pytest.raises(AddressError):
        parse_path(text)


def test_normalize_domain():
    assert normalize_domain("BÜCHER.Example.") == "xn--bcher-kva.example"
    assert normalize_domain("[IPv6:2001:DB8::1]") == "[ipv6:2001:db8::1]"
    assert normalize_domain("Example.COM") == "example.com"
    assert normalize_domain("") == ""


def test_normalize_domain_rejects_bad_label():
    with pytest.raises(AddressError):
        normalize_domain("a..b")


@pytest.mark.parametrize("text", ["<a@b@local.example>", "<a@b@c@local.example>",
                                  "<@x.example:a@b@local.example>"])
def test_unquoted_at_sign_in_local_part_is_refused(text):
    """R61: last-'@'-wins parsing must not accept routing syntax such as a@remote@local."""
    with pytest.raises(AtSignInLocalPart):
        parse_path(text)


def test_quoted_at_sign_in_local_part_still_parses():
    assert parse_path('<"a@b"@local.example>').local == '"a@b"'


@pytest.mark.parametrize("name,alabel", [
    ("großbank.example", "xn--grobank-2va.example"),  # IDNA 2003: grossbank.example
    ("σοφίας.example", "xn--kxae4bobt.example"),  # final sigma
    ("GROßBANK.Example.", "xn--grobank-2va.example"),
    ("xn--grobank-2va.example", "xn--grobank-2va.example"),
    ("bänk.example.net", "xn--bnk-qla.example.net"),
    ("ba\u0308nk.example.net", "xn--bnk-qla.example.net"),  # NFD: UTS 46 maps it to NFC
    ("一.丁.example", "xn--4gq.xn--5gq.example"),
])
def test_non_ascii_domains_normalise_with_idna_2008(name: str, alabel: str) -> None:
    """Review N2: IDNA 2008 with UTS 46 non-transitional processing (python3-idna), as
    registries and MUAs use, not Python's IDNA 2003 codec (ß to ss, a final sigma to a
    different A-label, joiners dropped)."""
    assert normalize_domain(name) == alabel


def test_a_joiner_outside_its_context_is_no_domain() -> None:
    """IDNA 2003 dropped a zero width joiner (a\u200db became ab); IDNA 2008 allows it only
    after a virama (CONTEXTJ)."""
    with pytest.raises(AddressError):
        normalize_domain("a\u200db.example")


def test_ascii_names_keep_their_reading() -> None:
    """ASCII labels never go through the IDNA module: an underscore, a long name and an
    A-label as written stay as the core read them."""
    assert normalize_domain("_dmarc.Example.COM") == "_dmarc.example.com"
    assert normalize_domain("XN--ZZZ.example") == "xn--zzz.example"
    with pytest.raises(AddressError):
        normalize_domain("x" * 64 + ".example")


@pytest.mark.parametrize("raw,skeleton", [
    ("ba\u200dnk.example.net", "bank.example.net"),  # ZWJ
    ("ba\u200cnk.example.net", "bank.example.net"),  # ZWNJ
    ("bank.example.net\u200e", "bank.example.net"),  # LRM
    ("bank.example.net\u200f", "bank.example.net"),  # RLM
    ("bank.example.net\u202c", "bank.example.net"),  # PDF
    ("\u2066bank.example.net", "bank.example.net"),  # LRI
    ("ba\u2060nk.example.net", "bank.example.net"),  # word joiner
    ("ba\u115fnk.example.net", "bank.example.net"),  # Hangul filler (Default_Ignorable)
    ("bank\u2024example.net", "bank.example.net"),  # one-dot leader
    ("bank\u00a0.example.net", "bank.example.net"),  # NBSP before the dot
    ("bank\u2000 .example.net", "bank.example.net"),
    ("bank\u3002example\uff0enet\uff61", "bank.example.net"),
    ("\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.COM", "example.com"),  # fullwidth
    ("B\u00c4NK.Example.", "b\u00e4nk.example"),
    ("ex\u0430mple.com", "ex\u0430mple.com"),  # Cyrillic a: a different domain
])
def test_a_domain_skeleton(raw: str, skeleton: str) -> None:
    """Ruling R37b: the skeleton by which ``local_spoof`` recognises a local domain written in
    a form that does not normalise: Default_Ignorable and format (Cf) code points removed,
    NFKC, case folded, the dot look-alikes and blanks before a dot as a dot, no final dot."""
    from asspng.smtp.address import domain_skeleton
    assert domain_skeleton(raw) == skeleton


def test_the_skeleton_is_linear() -> None:
    import time

    from asspng.smtp.address import domain_skeleton
    # About 5-50 ms each on a developer machine; a quadratic skeleton needs minutes at this size.
    # The bound leaves room for a slow, shared CI runner (52 ms there broke a 50 ms bound).
    for raw in ("\u00a0" * 250_000 + "x", "\u200d" * 250_000, " " * 250_000 + ".",
                "a\u00a0" * 120_000):
        started = time.perf_counter()
        domain_skeleton(raw)
        assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize("name", ["bank\u00a0.example.net", "bank\u2024example.net",
                                  "a_b.b\u00e4nk.example"])
def test_a_non_ascii_name_must_map_to_ldh_labels(name: str) -> None:
    """Ruling R37b: UTS 46 with the STD3 rules: a mapping to a blank or another non-LDH
    character is no domain (R36 mapped NBSP to a space: ``bank .example.net``)."""
    with pytest.raises(AddressError):
        normalize_domain(name)


def test_ldh_domains() -> None:
    from asspng.smtp.address import is_ldh_domain
    assert is_ldh_domain("bank.example.net") and is_ldh_domain("xn--bnk-qla.example")
    assert is_ldh_domain("localhost") and is_ldh_domain("a-b.c0.example")
    for bad in ("_dmarc.example.com", "-a.example", "a-.example", "a..b", "", "a b.example",
                "[192.0.2.1]", "x" * 64 + ".example", ("a" * 60 + ".") * 5 + "example"):
        assert not is_ldh_domain(bad), bad


@pytest.mark.parametrize("name,valid", [
    ("xn--bank-676a.example.net", False),  # ba ZWJ nk: CONTEXTJ
    ("xn--bank-176a.example.net", False),  # ba ZWNJ nk
    ("mail.xn--example-j06c.com", False),  # exa ZWJ mple
    ("xn--bnk-qla.example.net", True),
    ("xn--grobank-2va.example", True),
    ("bank.example.net", True),
    ("xn--.example", False),
])
def test_a_labels_are_validated(name: str, valid: bool) -> None:
    """Review R37 C2: an ``xn--`` label must be a valid A-label (IDNA 2008 with CONTEXTJ and
    CONTEXTO, and the round trip to the same A-label)."""
    from asspng.smtp.address import has_valid_a_labels
    assert has_valid_a_labels(name) is valid


@pytest.mark.parametrize("raw,skeleton", [
    ("xn--example-j06c.com", "example.com"),  # the A-label of exa ZWJ mple
    ("mail.XN--EXAMPLE-J06C.com", "mail.example.com"),
    ("exa\u2800mple.com", "example.com"),  # braille blank
    ("example.com\u2800", "example.com"),
    ("example.com\u00a0", "example.com"),  # trailing NBSP
    ("example.com\u3000", "example.com"),  # trailing ideographic space
    ("\u00a0example.com", "example.com"),  # NBSP right after the "@"
    ("example\u00b7com", "example.com"),  # middle dot
    ("example\u2027com", "example.com"),  # hyphenation point
    ("example\u0701com", "example.com"),  # Syriac supralinear full stop
    ("example\u2e3ccom", "example.com"),  # stenographic full stop
    ("example.com\ufe0f", "example.com"),  # a variation selector (a mark, but ignorable)
    ("exa\u034fmple.com", "example.com"),  # combining grapheme joiner
    ("ex-ample.com", "ex-ample.com"),
    ("b\u00e4nk.example", "b\u00e4nk.example"),
    ("ba\u0308nk.example", "b\u00e4nk.example"),  # NFKC composes the mark
])
def test_the_skeleton_keeps_only_letters_digits_marks_hyphens_and_dots(
        raw: str, skeleton: str) -> None:
    """Ruling R38 (review R37 I2, N3, C2): every blank, symbol, format or ignorable code point
    is dropped, the eight dot look-alikes are dots, and ``xn--`` labels are read decoded."""
    from asspng.smtp.address import domain_skeleton
    assert domain_skeleton(raw) == skeleton


@pytest.mark.parametrize("raw", ["ba\u034f\u0308nk.example", "ba\u200d\u0308nk.example",
                                 "ba\u200e\u0308nk.example", "ba\u0308\u200dnk.example"])
def test_an_invisible_character_does_not_split_a_letter_from_its_mark(raw: str) -> None:
    """Review R38 F2: the invisible code points go before NFKC, so a letter and its
    combining mark compose (and the kept text is NFC)."""
    from asspng.smtp.address import domain_skeleton
    assert domain_skeleton(raw) == "b\u00e4nk.example"
