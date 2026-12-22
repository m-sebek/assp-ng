# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R34, section 4: one author reader. DMARC, local_spoof and the DKIM ranking read the
authors (RFC 5322 ``From:``) from the buffered header block on the event loop, never from the
pooled parse, with one extraction function over the raw ``From:`` values (the parse uses it
too). Up to ``FALLBACK_FROM_BYTES`` it parses the address list (``getaddresses``); above that
bound, or when the list cannot be parsed, every ``local@domain`` candidate counts as an
author (review M8: a long From: padded with comments, or an address with a quoted local
part, no longer hides the author)."""
from __future__ import annotations

import base64
import io
import time
import unicodedata
from types import SimpleNamespace
from typing import Any, cast

import pytest

from asspng.checks.message import (
    FALLBACK_FROM_BYTES,
    author_addresses,
    author_domains,
    authors,
    from_addresses,
    MAX_AUTHOR_DOMAINS,
    parse_message,
    read_author_domains,
    usable_domain,
)
from asspng.checks.sender import malformed_local_author
from asspng.domains.index import DomainEntry, DomainIndex

ORDINARY = (b"Received: from a (a [1.2.3.4]) by mx.example.com; Thu, 19 Nov 2026\r\n"
            b"From: Service <Service@Bank.Example.NET>\r\nTo: bob@example.com\r\n",
            b"From: a@b.example,\r\n c@d.example\r\nSubject: x\r\n",
            b"FROM: \"x@evil.example\" <ceo@bank.example>\r\n",
            b"From: a@b.example\r\nfrom: c@d.example\r\n",
            b"From: (comment @x.example) a@b.example\r\n",
            b"Subject: no author\r\n")


def test_the_reader_reads_ordinary_authors_as_the_parse_does() -> None:
    for header in ORDINARY:
        full = parse_message(io.BytesIO(header + b"\r\nbody\r\n"), 100)
        assert author_addresses(header) == full.from_addresses, header


def test_several_authors_are_all_read() -> None:
    assert author_addresses(b"From: service@bank.example, x@y.example\r\n") == (
        "service@bank.example", "x@y.example")
    assert author_addresses(b"From: x@y.example\r\nFrom: service@bank.example\r\n") == (
        "x@y.example", "service@bank.example")


def test_above_the_bound_every_candidate_is_an_author() -> None:
    """A From: over the bound padded with comments around the bank's address: the comment
    addresses count too, so the bank is an author (review M8: the scan must not let the
    padding choose the author)."""
    pad = b"(" + b"x" * FALLBACK_FROM_BYTES + b")"
    header = b"From: " + pad + b" (evil@attacker.example) service@bank.example " + pad + b"\r\n"
    assert author_addresses(header) == ("evil@attacker.example", "service@bank.example")


def test_a_quoted_local_part_above_the_bound_still_names_its_domain() -> None:
    header = b"From: \"" + b"x" * FALLBACK_FROM_BYTES + b"\"@bank.example\r\n"
    assert author_domains(author_addresses(header)) == ("bank.example",)


def test_an_address_list_that_does_not_parse_is_scanned() -> None:
    """Python's strict getaddresses gives nothing for a malformed list: its candidates then
    count, so a malformed From: is not "no author"."""
    for value, domains in ((b"x@evil.example, <broken@@bank.example>",
                            ("evil.example", "bank.example")),
                           (b"service@bank.example <>", ("bank.example",)),
                           (b"<service@bank.example> x@evil.example",
                            ("bank.example", "evil.example"))):
        assert author_domains(author_addresses(b"From: " + value + b"\r\n")) == domains


def test_no_author_at_all() -> None:
    assert author_addresses(b"Subject: x\r\n") == ()
    assert author_addresses(b"From: undisclosed-recipients:;\r\n") == ()
    assert author_domains(("a@[192.0.2.1]", "nodomain", "b@")) == ()


def test_author_domains_are_normalised_and_distinct() -> None:
    assert author_domains(("a@Bank.Example.", "b@bank.example", "c@other.example")) == (
        "bank.example", "other.example")


def test_one_function_for_the_parse_and_the_reader() -> None:
    long = "(" + "x" * FALLBACK_FROM_BYTES + ") a@b.example"
    full = parse_message(io.BytesIO(f"From: {long}\r\n\r\nbody\r\n".encode()), 100)
    assert full.from_addresses == from_addresses([long]) == ("a@b.example",)


def test_the_reader_is_cached_on_the_transaction() -> None:
    txn = SimpleNamespace(header=b"From: a@b.example\r\n", message=None, authors=None)
    assert authors(cast(Any, txn)) == ("a@b.example",)
    txn.header = b"From: c@d.example\r\n"
    assert authors(cast(Any, txn)) == ("a@b.example",)


@pytest.mark.parametrize("name", [b"From :", b"From\t:", b"from  \t :"])
def test_obsolete_from_syntax_is_read(name: bytes) -> None:
    """Review C2, RFC 5322 4.5.3 obs-from (``"From" *WSP ":"``): Postfix and MUAs take the
    field as From:, so the reader does, alone and next to an ordinary second From:."""
    alone = name + b" service@bank.example\r\nTo: b@c.example\r\n"
    assert author_domains(author_addresses(alone)) == ("bank.example",)
    both = alone + b"From: <x@sender.example>\r\n"
    assert author_domains(author_addresses(both)) == ("bank.example", "sender.example")
    full = parse_message(io.BytesIO(both + b"\r\nbody\r\n"), 100)
    assert full.from_addresses == ("service@bank.example", "x@sender.example")
    assert full.from_fields == 2
    assert author_addresses(b"Fromage: x@y.example\r\nResent-From: z@w.example\r\n") == ()


@pytest.mark.parametrize("shape", ["listed", "scanned"])
def test_a_raw_utf8_author_normalises_through_idna(shape: str) -> None:
    """Review I1 (RFC 6532): a raw UTF-8 author domain is read as UTF-8 and normalised to
    its A-label, the same author as its ``xn--`` form; above the bound too."""
    pad = b"" if shape == "listed" else b"(" + b"x" * FALLBACK_FROM_BYTES + b") "
    header = b"From: " + pad + "<service@bänk.example.net>".encode() + b"\r\n"
    assert author_domains(author_addresses(header)) == ("xn--bnk-qla.example.net",)


def test_an_encoded_word_author_counts_only_when_no_raw_author_exists() -> None:
    """Review N8: an address hidden in an RFC 2047 encoded word has no "@" before decoding;
    the decoded text is scanned only when the raw From: text names no author at all, so a
    third party named in a display name never becomes an author."""
    hidden = base64.b64encode(b"service@bank.example")
    alone = b"From: =?utf-8?b?" + hidden + b"?=\r\n"
    assert author_domains(author_addresses(alone)) == ("bank.example",)
    display = b"From: =?utf-8?b?" + hidden + b"?= <x@sender.example>\r\n"
    assert author_domains(author_addresses(display)) == ("sender.example",)


def test_an_address_glued_to_another_still_names_its_domain() -> None:
    """``x@evil.example@bank.example`` does not parse; the scan reads both domains."""
    assert author_domains(author_addresses(b"From: x@evil.example@bank.example\r\n")) == (
        "evil.example", "bank.example")


LIMIT = 256 * 1024  # the session's header limit
LOOP_SHAPES = {
    "fields": b"a:\r\n" * 60000 + b"From: " + b"(" * 3000 + b"x@y.example\r\n",
    "one domain": b"From: " + b"a@b.example, " * 20000 + b"\r\n",
    "fields of one address": b"From: x@y.example\r\n" * 13000,
    "a run without @": b"From: (" + b"x" * (LIMIT - 30) + b") a@b.example\r\n",
    "runs without @": b"From: " + (b"y" * 4000 + b" ") * 60 + b"\r\n",
    "glued": b"From: a" + b"@b" * (LIMIT // 3) + b"\r\n",
    "distinct domains": b"From: " + b"".join(b"a@d%d.ex," % n for n in range(22000)) + b"\r\n",
}


@pytest.mark.parametrize("shape", list(LOOP_SHAPES))
def test_the_reader_is_linear_on_the_event_loop(shape: str) -> None:
    """The scan above the bound runs on the event loop over up to 256 KiB: every shape is
    linear (a run of local-part characters without an "@" was quadratic: 40 KiB took 7 s),
    and each domain is normalised once."""
    header = LOOP_SHAPES[shape][:LIMIT]
    best = min(_timed(header) for _ in range(3))
    # Up to about 90 ms under the gate's coverage tracing on a developer machine and 117 ms on a
    # CI runner; a quadratic scan needs seconds (7 s for 40 KiB), so 0.5 s still tells them apart.
    assert best < 0.5, (shape, best)


def test_the_fast_path_normalises_as_the_idna_codec() -> None:
    """normalize_domain returns an already normalised ASCII name as it is (ruling R35: no
    IDNA codec for tens of thousands of authors on the event loop). A trailing dot takes
    the codec path, so both paths are compared."""
    from asspng.smtp.address import AddressError, normalize_domain
    for raw in ("bank.example", "a-b.c-d.example", "x" * 63 + ".example", "x" * 64 + ".example",
                "a..b", "-a.example", "1.2.3.4", "xn--bnk-qla.example.net",
                ("a" * 60 + ".") * 5 + "example", ("a" * 60 + ".") * 4 + "e" * 9,
                "b\u00fccher.example", "Bank.Example", "a_b.example"):
        try:
            fast: str | None = normalize_domain(raw)
        except AddressError:
            fast = None
        try:
            codec: str | None = normalize_domain(raw + ".")
        except AddressError:
            codec = None
        assert fast == codec, raw


def _timed(header: bytes) -> float:
    started = time.perf_counter()
    author_domains(author_addresses(header))
    return time.perf_counter() - started


class CodecCalls:
    """Counts the normalisations of non-ASCII names (the IDNA work on the event loop)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from asspng.checks import message
        self.names: list[str] = []
        real = message.normalize_domain

        def counting(name: str) -> str:
            if not name.isascii():
                self.names.append(name)
            return real(name)
        monkeypatch.setattr(message, "normalize_domain", counting)


def test_raw_author_domains_are_deduplicated_before_any_idna_work(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling R36 (review C1(a)): 15 000 copies of one raw UTF-8 author domain, in mixed
    ASCII case, cost one normalisation."""
    calls = CodecCalls(monkeypatch)
    addresses = [f"a{n}@Bänk.{'EXAMPLE' if n % 2 else 'example'}" for n in range(15000)]
    found = read_author_domains(addresses)
    assert found.domains == ("xn--bnk-qla.example",) and found.count == 1
    assert not found.too_many and found.raw == ("bänk.example",)
    assert len(calls.names) == 1


def test_more_than_ten_raw_author_domains_normalise_no_non_ascii_one(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The ">10 author domains" rule counts the distinct raw domains, before IDNA: such a
    message fails DMARC with the reject policy without queries, so its non-ASCII domains
    are never normalised (at most ten per message are); the ASCII ones still are (no
    codec)."""
    calls = CodecCalls(monkeypatch)
    addresses = ["x@bank.example"] + [f"a@ä{n}.ö.ü.é" for n in range(15000)]
    found = read_author_domains(addresses)
    assert found.count == 15001 and found.too_many
    assert found.malformed == f"more than {MAX_AUTHOR_DOMAINS} author domains"
    assert found.domains == ("bank.example",)
    assert len(found.raw) == 15001 and found.raw[1] == "ä0.ö.ü.é"
    assert calls.names == []
    ten = [f"a@ä{n}.example" for n in range(10)]
    found = read_author_domains(ten)
    assert found.count == 10 and not found.too_many and len(found.domains) == 10
    assert len(calls.names) == 10
    assert author_domains(ten) == found.domains


def test_literals_and_invalid_names_make_the_set_malformed() -> None:
    """Ruling R37b: an author the reader cannot use is no longer left out silently."""
    found = read_author_domains(["a@[192.0.2.1]", "b@x..example", "e@ok.example"])
    assert found.domains == ("ok.example",) and found.count == 3
    assert found.raw == ("[192.0.2.1]", "x..example", "ok.example")
    assert found.malformed == "an address literal"
    assert read_author_domains(["b@x..example", "e@ok.example"]).malformed == (
        "a domain that does not normalise")
    assert read_author_domains(["c@", "e@ok.example"]).malformed == (
        "an address without a domain")
    assert read_author_domains(["d", "e@ok.example"]).malformed == (
        "an address without a domain")
    assert read_author_domains([]).malformed == "no author"
    assert read_author_domains(["a@_x.example"]).malformed == (
        "a domain that does not normalise")


@pytest.mark.parametrize("domain", [
    "ba\u200dnk.example.net", "ba\u200cnk.example.net", "bank.example.net\u200e",
    "bank.example.net\u200f", "bank.example.net\u202c", "\u2066bank.example.net",
    "bank\u2024example.net", "bank\u00a0.example.net", "bank\u2000.example.net"])
def test_an_author_domain_that_does_not_normalise_makes_the_set_malformed(
        domain: str) -> None:
    """Review R36 C2: the reader dropped these authors (``count`` 1, ``domains`` empty) and
    DMARC was permerror without a policy."""
    found = read_author_domains([f"service@{domain}"])
    assert found.malformed == "a domain that does not normalise", domain
    assert found.domains == () and found.raw == (domain.lower().rstrip("."),)


@pytest.mark.parametrize("header,domains", [
    (b"From: Service <service@Bank.Example.NET>\r\n", ("bank.example.net",)),
    (b"From: \"boss@bank.example\" <x@sender.example>\r\n", ("sender.example",)),
    ("From: <service@b\u00e4nk.example.net>\r\n".encode(), ("xn--bnk-qla.example.net",)),
    (b"From: <service@xn--bnk-qla.example.net>\r\n", ("xn--bnk-qla.example.net",)),
    ("From: <a@\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com>\r\n".encode(),
     ("example.com",)),
    ("From: <a@ba\u2060nk.example.net>\r\n".encode(), ("bank.example.net",)),
])
def test_usable_authors(header: bytes, domains: tuple[str, ...]) -> None:
    found = read_author_domains(author_addresses(header))
    assert found.malformed == "" and found.domains == domains


@pytest.mark.parametrize("header", [b"To: x@example.net\r\n", b"From:\r\n",
                                    b"From: undisclosed-recipients:;\r\n",
                                    b"From: user@[192.0.2.1]\r\n", b"From: nobody\r\n"])
def test_no_usable_author(header: bytes) -> None:
    assert read_author_domains(author_addresses(header)).malformed


def test_an_author_whose_dmarc_name_cannot_exist_makes_the_set_malformed() -> None:
    """Ruling R38a: ``_dmarc.`` and a domain of more than 246 characters is longer than 253:
    no record can exist there (dnspython refuses the query, a temperror that a co-author's
    failure used to beat). Such an author is malformed."""
    base = ".".join(["a" * 63, "b" * 63, "c" * 63]) + ".bank.example.net"
    ok = "d" * (246 - len(base) - 1) + "." + base
    long = "d" * (247 - len(base) - 1) + "." + base
    assert len(ok) == 246 and len(long) == 247
    assert read_author_domains([f"a@{ok}"]).malformed == ""
    assert read_author_domains([f"a@{long}"]).malformed == "a domain too long for DMARC"


def test_a_name_far_longer_than_a_domain_is_unusable() -> None:
    """Final review I3. ``local_spoof`` reads the raw name and still finds the local domain."""
    longest = ".".join(["\u00e4" * 20] * 9) + ".example"  # 9 x "xn--" and 24 characters: 250
    assert usable_domain(longest)
    assert usable_domain(unicodedata.normalize("NFD", longest)) == usable_domain(longest)
    padded = "\u00ad" * 60_000 + "example.com"
    assert usable_domain(padded) == ""
    found = read_author_domains([f"a@{padded}"])
    assert (found.domains, found.raw) == ((), (padded,))
    assert found.malformed == "a domain that does not normalise"
    index = DomainIndex([DomainEntry("example.com", False)])
    assert malformed_local_author(index, found) == "example.com"


@pytest.mark.parametrize("domain", ["xn--bank-676a.example.net", "xn--bank-176a.example.net",
                                    "xn--example-j06c.com"])
def test_an_invalid_a_label_makes_the_set_malformed(domain: str) -> None:
    """Review R37 C2: the R36 C2 shapes spelled as A-labels were usable authors."""
    assert read_author_domains([f"a@{domain}"]).malformed == "a domain that does not normalise"
    assert read_author_domains(["a@xn--bnk-qla.example.net"]).malformed == ""


def test_a_bare_word_next_to_an_address_is_no_author() -> None:
    """Review R37 N1: ``getaddresses`` splits an unquoted comma in a display name into a
    bare word and the address; the bare word names no domain, so nothing can hide behind
    it: the address is the author. A ``From:`` without any address stays malformed."""
    found = read_author_domains(author_addresses(b"From: Doe, John <john@example.org>\r\n"))
    assert (found.domains, found.malformed) == (("example.org",), "")
    assert read_author_domains(author_addresses(b"From: root\r\n")).malformed == "no author"
    assert read_author_domains(["a@example.org", "b@"]).malformed == (
        "an address without a domain")
