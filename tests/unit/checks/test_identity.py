# SPDX-License-Identifier: GPL-3.0-or-later
"""Who a message comes from (spec 4.1) and what proves it (spec 4.2)."""
from __future__ import annotations

import asyncio
import dataclasses
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple, cast

import pytest
from hypothesis import assume, example, given
from hypothesis import strategies as st

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, SpfResult
from asspng.checks.authchecks import DmarcCheck
from asspng.checks.base import Phase, TransactionInfo
from asspng.checks.identity import (
    Evidence,
    Identities,
    Status,
    decode_sender,
    envelope_identity,
    gather,
    identities,
    is_forwarded,
    owns_list,
    start_lookups,
)
from asspng.checks.lookups import Lookups
from asspng.checks.message import usable_domain
from asspng.net.lookup import Answer
from asspng.smtp.address import Address, AddressError, parse_path
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_dnsbl import DnsblEnv, Records, make

PSL = PublicSuffixList.parse("sk\nexample\ncom\n")
PASS, NONE, FAIL = Status.PASS, Status.NONE, Status.FAIL
LIMIT = 255 * 1024  # a header just under the session's limit
SPF_ALL = "v=spf1 -all"
REJECT = "v=DMARC1; p=reject"

MakeMail = Callable[..., DnsblEnv]


@pytest.fixture
async def mail(etc_dir: Path, fake_clock: FakeClock) -> AsyncIterator[MakeMail]:
    """A transaction after its SPF and DKIM checks: ``mail(sender, header, records, spf=…,
    dkim=…)``. By default SPF found no record and the message has no signature."""
    started: list[Lookups] = []

    def factory(sender: str, header: str | bytes, records: Records | None = None, *,
                spf: SpfResult | None = SpfResult("none", "", "mailfrom"),
                dkim: list[DkimSignature] | None = []) -> DnsblEnv:
        env = make(etc_dir, fake_clock, records)
        assert env.ctx.services is not None
        env.ctx.services = dataclasses.replace(env.ctx.services, psl=PSL)
        env.txn.mail_from = parse_path(f"<{sender}>")
        env.txn.header = header if isinstance(header, bytes) else header.encode()
        env.txn.auth.spf = spf
        env.txn.auth.dkim = dkim
        assert env.ctx.lookups is not None
        started.append(env.ctx.lookups)
        return env
    yield factory
    for lookups in started:
        lookups.cancel_all()
    await asyncio.sleep(0)  # the cancelled queries end


def sig(domain: str, result: str = "pass", partial: bool = False) -> DkimSignature:
    return DkimSignature(domain, "s", result, partial=partial)


def author_of(value: str) -> str:
    """The author of a message whose header is one From: field."""
    return identities(cast(TransactionInfo, SimpleNamespace(
        mail_from=None, header=f"From:{value}\r\n".encode(), message=None,
        authors=None))).author


def spf_for(domain: str, result: str = "pass", identity: str = "mailfrom") -> SpfResult:
    return SpfResult(result, domain, identity)


async def evidence(env: DnsblEnv, wait_s: float = 5.0) -> Evidence:
    ids = identities(env.txn)
    start_lookups(env.ctx, ids)
    return await gather(env.ctx, ids, asyncio.get_running_loop().time() + wait_s)


# --- the envelope address ---------------------------------------------------------------------


@pytest.mark.parametrize("address, decoded", [
    ("prvs=1234abcdef=jano@firma.sk", "jano@firma.sk"),
    ("PRVS=1234ABCDEF=jano@firma.sk", "jano@firma.sk"),
    ("SRS0=hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
    ("srs0=hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
    ("SRS0+hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
    ("SRS0-hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
    ("SRS1=hash=first.example==hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
    ("srs1-hash=first.example=+hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
    ("SRS0=hash=tt=firma.sk=list+jano=x.sk@fwd.example", "list+jano=x.sk@firma.sk"),
    # both, in either order: a BATV sender behind a forwarder, a forwarder that uses BATV
    ("SRS0=hash=tt=firma.sk=prvs=1234abcdef=jano@fwd.example", "jano@firma.sk"),
    ("prvs=1234abcdef=SRS0=hash=tt=firma.sk=jano@fwd.example", "jano@firma.sk"),
])
def test_decode_sender(address: str, decoded: str) -> None:
    assert decode_sender(address) == decoded


@pytest.mark.parametrize("address", [
    "jano@firma.sk",
    "srs0=x@y.sk",
    "SRS0=hash=tt=[192.0.2.1]=jano@fwd.example",
    "SRS0=hash=tt=-firma-.sk=jano@fwd.example",
    "SRS0=hash=tt=xn--bank-676a.sk=jano@fwd.example",  # "ba" ZWJ "nk": no valid A-label
    "SRS0=hash=tt=firma.sk=@fwd.example",
    "SRS0=hash=tt==jano@fwd.example",
    "SRS1=hash=first.example=hash=tt=firma.sk=jano@fwd.example",  # no second separator
    "prvs=jano@firma.sk",
    "prvs=1234abcdef=@firma.sk",
    "xprvs=1234abcdef=jano@firma.sk",
    "ſrs0=hash=tt=firma.sk=jano@fwd.example",  # a long s is no "s"
    '"SRS0=hash=tt=firma.sk=jano"@fwd.example',
    "postmaster", "postmaster@", "@firma.sk", "",
])
def test_decode_sender_leaves_the_rest_alone(address: str) -> None:
    assert decode_sender(address) == address


@given(st.text(alphabet="prvsSRS01=+-@.[]x ü", max_size=40))
def test_decoding_is_total(address: str) -> None:
    decoded = decode_sender(address)
    assert decoded == address or (len(decoded) < len(address) and "@" in decoded)


@pytest.mark.parametrize("address, forwarded", [
    ("srs0=h=t=firma.sk=jan@fwd.sk", True), ("SRS0+h=t=firma.sk=jan@fwd.sk", True),
    ("srs1-hash=first.sk=+h=t=firma.sk=jan@fwd.sk", True), ("srs0=x@fwd.sk", True),
    ("prvs=1234abcdef=srs0=h=t=firma.sk=jan@fwd.sk", True),
    ('"srs0=h=t=firma.sk=jan novak"@fwd.sk', True),
    (r'"prvs=12=\srs0=h=t=firma.sk=jan novak"@fwd.sk', True),
    # the backslashes are part of the BATV tag, which is empty without them
    (r"prvs=\=srs0=h=t=firma.sk=jan@evil.sk", True),
    (r"prvs=\\=srs1=h=f.sk==h=t=firma.sk=jan@evil.sk", True),
    ("jan@firma.sk", False), ("prvs=1234abcdef=jan@firma.sk", False),
    ("xsrs0=h=t=firma.sk=jan@fwd.sk", False), ("srs2=h=t=firma.sk=jan@fwd.sk", False),
    ("jan+srs0=h=t=firma.sk=x@fwd.sk", False), ("prvs=srs0@fwd.sk", False),
    ("prvs=", False), ("\\", False), ('"', False), ("", False),
])
def test_is_forwarded(address: str, forwarded: bool) -> None:
    assert is_forwarded(address) is forwarded


@st.composite
def envelopes(draw: st.DrawFn) -> str:
    """The local part of an envelope address with BATV and SRS parts, plain or quoted, with
    a backslash in front of some characters."""
    batv = st.sampled_from(["", "prvs=12=", "PRVS=a\\=", "prvs=\\=", "prvs=\\\\=", "prvs=="])
    srs = st.sampled_from(["SRS0=h=t=firma.sk=", "srs0+h=t=firma.sk=", "Srs0-h=t=firma.sk=",
                           "SRS1=h=f.sk==h=t=firma.sk=", "srs0=", "srs1=h=", ""])
    text = "".join(draw(part) for part in (
        batv, srs, batv, st.sampled_from(["jan", "jan novak"])))
    for at in sorted(draw(st.sets(st.integers(0, len(text) - 1), max_size=2)), reverse=True):
        text = f"{text[:at]}\\{text[at:]}"
    return f'"{text}"' if draw(st.booleans()) else text


@given(envelopes())
@example(r"prvs=\=srs0=h=t=firma.sk=jan")
def test_whatever_decodes_to_another_domain_is_forwarded(local: str) -> None:
    """Otherwise SPF of the attacker's domain would speak for the domain that he wrote."""
    try:
        sender = parse_path(f"<{local}@evil.sk>")
    except AddressError:
        assume(False)
    assert sender is not None
    raw, _ = envelope_identity(sender)
    decoded = decode_sender(f"{sender.plain.local}@{sender.plain.domain}")
    if not decoded.endswith("@evil.sk"):
        assert decoded.endswith("@firma.sk") and is_forwarded(raw)


@given(st.text(alphabet="prvsSRS01=+-@.\\\" \n\u017f\u212a", max_size=40))
def test_is_forwarded_is_total_and_follows_the_decoding(address: str) -> None:
    forwarded = is_forwarded(address)  # never raises
    same_domain = decode_sender(address).rpartition("@")[2] == address.rpartition("@")[2]
    assert forwarded or same_domain


@pytest.mark.parametrize("part", ["\\", "=", "prvs=", "prvs=\\=", "a", '"', "srs0"])
def test_is_forwarded_is_linear(part: str) -> None:
    address = "prvs=" + part * (400_000 // len(part))
    started = time.perf_counter()
    assert not is_forwarded(address)
    assert time.perf_counter() - started < scaled(0.05)


def test_envelope_identity() -> None:
    assert envelope_identity(None) == ("", "")
    assert envelope_identity(Address("Jano", "BÜCHER.example")) == (
        "jano@xn--bcher-kva.example",) * 2
    assert envelope_identity(Address("SRS0=H=T=Firma.SK=Jano", "Fwd.Example")) == (
        "srs0=h=t=firma.sk=jano@fwd.example", "jano@firma.sk")
    assert envelope_identity(Address("SRS0=H=T=bücher.sk=Jano", "fwd.example"))[1] == (
        "jano@xn--bcher-kva.sk")


@pytest.mark.parametrize("domain", ["[192.0.2.1]", "a_b.sk", "-x.sk", "xn--bank-676a.sk", ""])
def test_an_unusable_envelope_domain_is_no_identity(domain: str) -> None:
    """The address as sent stays known (the blacklist matches it, too)."""
    assert envelope_identity(Address("jano", domain)) == (f"jano@{domain}", "")


@pytest.mark.parametrize("local, domain", [
    ("\u212aarel", "p.sk"), ("karel", "p.sk."), ("karel", "p\u3002sk"),
    ("SRS0=h=t=p\uff0esk=karel", "fwd.example")])
def test_an_envelope_that_reads_two_ways_is_no_identity(local: str, domain: str) -> None:
    raw, decoded = envelope_identity(Address(local, domain))
    assert raw and decoded == ""


def test_envelope_identity_does_not_read_the_authors(mail: MakeMail) -> None:
    """At RCPT there is no header yet, and ``message.authors`` keeps its first answer."""
    env = mail("jano@firma.sk", b"")
    assert envelope_identity(env.txn.mail_from) == ("jano@firma.sk", "jano@firma.sk")
    assert env.txn.authors is None and env.txn.author_domains is None


def test_identities_are_refused_before_the_header_is_known(mail: MakeMail) -> None:
    """Asked at RCPT, they would leave "no author" behind, and every message fail DMARC."""
    env = mail("jano@firma.sk", b"")
    with pytest.raises(AssertionError):
        identities(env.txn)
    assert env.txn.authors is None


# --- the author -------------------------------------------------------------------------------


@pytest.mark.parametrize("header, author", [
    ("From: Partner <Partner@Firma.SK>\r\n", "partner@firma.sk"),
    ("FROM: partner@firma.sk\r\n", "partner@firma.sk"),
    ("From: partner@firma.sk <Partner@Firma.sk>\r\n", "partner@firma.sk"),
    ("From: 'partner@firma.sk' <partner@firma.sk>\r\n", "partner@firma.sk"),
    ("From: 'partner@firma.sk'\r\n\t<partner@firma.sk>\r\n", "partner@firma.sk"),
    ("From: Firma\u00a0SK\u00a0<partner@firma.sk>\r\n", "partner@firma.sk"),
    ("From: partner@B\u00dcCHER.sk\r\n", "partner@xn--bcher-kva.sk"),
    ("From: partner@bu\u0308cher.sk\r\n", "partner@xn--bcher-kva.sk"),
    ("From: partner@ab--c.b\u00fccher.sk\r\n", "partner@ab--c.xn--bcher-kva.sk"),
    ("From: partner@xn--bcher-kva.\u00fc.sk\r\n", "partner@xn--bcher-kva.xn--tda.sk"),
    ("From:partner@firma.sk (Partner, Firma)\r\n", "partner@firma.sk"),
    ('From: "partner@firma.sk" <partner@firma.sk>\r\n', "partner@firma.sk"),
    ('From: "Partner \\"P\\" @ Firma" (sales) < partner@firma.sk >\r\n', "partner@firma.sk"),
    ("From: =?utf-8?q?Partner=40x?= <partner@firma.sk>\r\n", "partner@firma.sk"),
    ("From: Firma,\r\n Partner <partner@bücher.sk>\r\n", "partner@xn--bcher-kva.sk"),
    ('From: "ceo@bank.sk" <partner@firma.sk>\r\n', "partner@firma.sk"),
    ("From: José@firma.sk\r\n", "josé@firma.sk"),
    # not one usable address
    ("From: partner@firma.sk, ceo@firma.sk\r\n", ""),
    ("From: partner@firma.sk, partner@firma.sk\r\n", ""),
    ("From: partner@firma.sk\r\nFrom: partner@firma.sk\r\n", ""),
    ("Subject: x\r\n", ""),
    ("From: undisclosed-recipients:;\r\n", ""),
    ("From: partner@[192.0.2.1]\r\n", ""),
    ("From: partner@a_b.sk\r\n", ""),
    ("From: partner@xn--bank-676a.sk\r\n", ""),
    ("From: @firma.sk\r\n", ""),
    ("From: " + "x" * 400 + "@firma.sk\r\n", ""),  # longer than any list entry
])
def test_author_needs_exactly_one_address(mail: MakeMail, header: str, author: str) -> None:
    assert identities(mail("jano@firma.sk", header).txn).author == author


@pytest.mark.parametrize("value", [
    '"partner@firma.sk" <evil@ firma.sk>',
    '"partner@firma.sk" <evil@ firma.sk>' + "\r\n " * 1400 + "(x)",
    '"partner@firma.sk" <evil@(x)firma.sk> <>',
    "evil@firma.sk <partner@firma.sk>",
    "evil@ firma.sk <partner@firma.sk>",
    "(x\\) <partner@firma.sk>",  # a comment that does not end
    "=?utf-8?q?partner=40firma.sk?=",
    '"partner@firma.sk"',
    "par(x)tner@firma.sk",
    "partner@firma.sk <",
    "'evil@firma.sk' <partner@firma.sk>",
    "partner@firma.sk' <partner@firma.sk>",
    "''partner@firma.sk'' <partner@firma.sk>",
    "partner@firma.sk partner@firma.sk <partner@firma.sk>",
    "partner@firma.sk, <partner@firma.sk>",
    "\u00a0partner@firma.sk", "partner@firma.sk\u00a0", "<partner@firma.sk\u00a0>",
    "partner@firma.sk\x0b",
    "\u212aarel@firma.sk", "Karel <\u212aarel@firma.sk>", "\u0130van@firma.sk",
    "partner@firma.sk.", "Partner <partner@firma.sk.>",
    "partner@firma\u3002sk", "partner@\uff46irma.sk", "partner@\u212aarel.sk",
    "partner@\uff41b--c.sk",
    "x" * 70 + "@firma.sk (" + "y" * 4096 + ")",  # message.authors cuts this local part
], ids=ascii)
def test_a_field_that_reads_two_ways_names_no_author(mail: MakeMail, value: str) -> None:
    """The attacker writes From: so that his provider, which checks it, reads his own address
    or none, and we read the partner's."""
    assert identities(mail("", f"From: {value}\r\n").txn).author == ""


@given(st.text(alphabet="ab-.1xn\u00fc\u00df\u0308\u200d\u3002\uff41\u0130\u212a\u05d0_",
               max_size=12))
def test_reading_a_domain_never_fails(domain: str) -> None:
    """Whatever stands there: no identity, or one whose domain is normalised."""
    address = author_of(f"jano@{domain}")
    assert address == "" or address == f"jano@{usable_domain(domain)}"


def test_only_two_letters_become_ascii_in_lower_case() -> None:
    """The two that the rule above refuses are all there are."""
    assert [char for char in map(chr, range(0x80, 0x110000))
            if any(low.isascii() for low in char.lower())] == ["\u0130", "\u212a"]


@pytest.mark.parametrize("name", ["Subject", "Reply-To", "To", "Cc", "Date", "Sender",
                                  "Content-Type", "Content-Transfer-Encoding"])
def test_a_doubled_field_leaves_no_author(mail: MakeMail, name: str) -> None:
    """Ruling P27. The attacker puts a field of his own on top of a genuine message: the
    signature covers the lower one, mail programs show the upper one."""
    genuine = f"From: partner@firma.sk\r\n{name}: x\r\n"
    assert identities(mail("", genuine).txn).author == "partner@firma.sk"
    for own in (f"{name}: y", f"{name.upper()} \t: y", f"{name.lower()}:"):
        assert identities(mail("", f"{own}\r\n{genuine}").txn).author == ""
        assert identities(mail("", f"{genuine}{own}\r\n").txn).author == ""


def test_other_fields_may_repeat(mail: MakeMail) -> None:
    header = ("Received: a\r\nReceived: b\r\nX-Subject: a\r\nSubject: b\r\n To: c\r\nTo: d\r\n"
              "From: partner@firma.sk\r\nSubjects: e\r\nComments: f\r\nComments: g\r\n")
    assert identities(mail("", header).txn).author == "partner@firma.sk"


def test_a_line_that_dkim_skips_leaves_no_author(mail: MakeMail) -> None:
    """dkimpy skips lines that start with "From ": the attacker cuts his own signed From: in
    two with one, or adds a ``From :`` field that no signature covers."""
    for header in ('From: "partner@firma.sk"\r\nFrom x\r\n <evil@firma.sk>\r\n',
                   "From: partner@firma.sk\r\nFrom x\r\n <evil@firma.sk>\r\n",
                   "From : partner@firma.sk\r\n"):
        assert identities(mail("", header).txn).author == ""


BLANKS = st.sampled_from([" ", "  ", "\t", "\r\n ", " \r\n\t", "\r\nFrom x\r\n ",
                          " \r\nFrom : a@b.sk\r\n\t"])
WORDS = st.sampled_from(["partner@p.sk", '"partner@p.sk"', "<partner@p.sk>", "<evil@p.sk>",
                         "evil@p.sk", "(partner@p.sk)", '"x', 'y"', "(", ")", ",", "<", ">",
                         "x", "@p.sk", "evil@"])


@given(st.lists(st.tuples(BLANKS, WORDS), min_size=1, max_size=6))
def test_other_blanks_name_no_other_author(words: list[tuple[str, str]]) -> None:
    """A relaxed signature allows any change of blanks and folds, and dkimpy skips lines that
    start with "From ": no such change of a signed From: leads to another author."""
    signed = author_of("".join(f" {word}" for _, word in words))
    changed = author_of("".join(blank + word for blank, word in words))
    assert changed in ("", signed)


def test_a_second_from_field_without_an_address_leaves_no_author(mail: MakeMail) -> None:
    """The attacker adds a second From: that the recipient's mail program shows instead of
    the partner's address."""
    for header in ("From: partner@firma.sk\r\nFrom: Your Bank\r\n",
                   "From: Your Bank\r\nfrom\t: partner@firma.sk\r\n"):
        env = mail("jano@firma.sk", header)
        assert identities(env.txn).author == ""


# --- the list address -------------------------------------------------------------------------


@pytest.mark.parametrize("envelope, owned", [
    ("list-bounces@l.sk", True), ("list-bounce@l.sk", True), ("list-owner@l.sk", True),
    ("owner-list@l.sk", True), ("list-bounces+jano=example.sk@l.sk", True),
    ("list-bounces=jano@l.sk", True), ("owner-list+x@l.sk", True),
    ("evil@l.sk", False), ("list@l.sk", False), ("list-bounces@x.l.sk", False),
    ("list-bounces@xl.sk", False), ("otherlist-bounces@l.sk", False),
    ("list-bouncesx@l.sk", False), ("list-bounces-x@l.sk", False), ("owner-listx@l.sk", False),
    ("list+x-bounces@l.sk", False), ("-bounces@l.sk", False), ("", False), ("@l.sk", False),
])
def test_owns_list(envelope: str, owned: bool) -> None:
    assert owns_list(envelope, "list@l.sk") is owned


def test_owns_list_needs_a_list() -> None:
    assert not owns_list("", "")
    assert not owns_list("-bounces@l.sk", "@l.sk")
    assert not owns_list("list-bounces@l.sk", "")


@pytest.mark.parametrize("header, name", [
    ("List-Post: <mailto:list@l.sk>\r\n", "list@l.sk"),
    ("list-post : <MAILTO:List@L.SK?subject=x> (moderated)\r\n", "list@l.sk"),
    ("List-Post: <https://l.sk/post>,\r\n\t<mailto:list@l.sk>\r\n", "list@l.sk"),
    ("List-Post: <mailto:\r\n list@l.sk>\r\n", "list@l.sk"),
    ("List-Post: <mailto:list%40l.sk>\r\n", "list@l.sk"),
    ("List-Post: <mailto:list@l.sk>\r\nList-Post: <mailto:list@l.sk>\r\n", ""),
    ("List-Post: <mailto:list@l.sk>\r\nList-Post: NO\r\n", ""),
    ("List-Post: NO\r\n", ""),
    ("List-Post: list@l.sk\r\n", ""),
    ("List-Post: <mailto:list@l.sk>, <mailto:list@l.sk>\r\n", ""),
    ("List-Post: <mailto:list@l.sk,x@l.sk>\r\n", ""),
    ("List-Post: <mailto:>\r\n", ""),
    ("X-List-Post: <mailto:list@l.sk>\r\n", ""),
    ("Subject: x\r\n List-Post: <mailto:list@l.sk>\r\n", ""),
])
def test_list_post(mail: MakeMail, header: str, name: str) -> None:
    env = mail("list-bounces@l.sk", "From: jano@firma.sk\r\n" + header)
    assert identities(env.txn).list == name


@pytest.mark.parametrize("sender, claimed", [
    ("evil@gmail.com", "partner@gmail.com"),
    ("evil-bounces@gmail.com", "partner@gmail.com"),
    ("partner-bounces@evil.example", "partner@gmail.com"),
    ("bounces+partner@esp.example", "partner@esp.example"),
])
async def test_a_claimed_list_is_no_identity(mail: MakeMail, sender: str, claimed: str) -> None:
    """The attacker writes a whitelisted address into List-Post: of a message whose own
    envelope passes SPF."""
    env = mail(sender, f"From: {sender}\r\nList-Post: <mailto:{claimed}>\r\n",
               spf=spf_for(sender.partition("@")[2]))
    assert identities(env.txn).list == ""
    found = await evidence(env)
    assert found.envelope is PASS and not found.list


def test_identities(mail: MakeMail) -> None:
    env = mail("SRS0=H=T=L.sk=list-bounces@fwd.example",
               "From: Jano <jano@firma.sk>\r\nList-Post: <mailto:list@l.sk>\r\n")
    assert identities(env.txn) == Identities(
        envelope="list-bounces@l.sk", raw_envelope="srs0=h=t=l.sk=list-bounces@fwd.example",
        author="jano@firma.sk", list="list@l.sk")
    env = mail("", "From: jano@firma.sk\r\nList-Post: <mailto:list@l.sk>\r\n")
    assert identities(env.txn) == Identities(author="jano@firma.sk")


# --- the evidence -----------------------------------------------------------------------------


class Row(NamedTuple):
    name: str
    envelope: Status
    author: Status
    spf: SpfResult | None = SpfResult("none", "", "mailfrom")
    dkim: list[DkimSignature] | None = []
    records: Records = {}
    sender: str = "jano@firma.sk"
    author_address: str = "jano@firma.sk"


def txt(**texts: str) -> Records:
    """A TXT record of firma.sk (``spf``) or of ``_dmarc.firma.sk`` (``dmarc``)."""
    names = {"spf": "firma.sk", "dmarc": "_dmarc.firma.sk"}
    return {(names[kind], "TXT"): [text] for kind, text in texts.items()}


OWN_SPF = txt(spf=SPF_ALL)
PARENT = {**OWN_SPF, ("news.firma.sk", "TXT"): [SPF_ALL]}
ROWS = [
    Row("SPF pass for the exact domain", PASS, PASS, spf_for("firma.sk")),
    Row("SPF pass for an envelope in a subdomain", PASS, FAIL, spf_for("news.firma.sk"),
        records=OWN_SPF, sender="jano@news.firma.sk"),
    Row("SPF pass for an envelope in the parent domain", PASS, FAIL, spf_for("firma.sk"),
        records=PARENT, author_address="jano@news.firma.sk"),
    Row("SPF pass for another mailbox", PASS, FAIL, spf_for("firma.sk"), records=OWN_SPF,
        sender="bounce@firma.sk"),
    Row("SPF pass for another mailbox, strong signature", PASS, PASS, spf_for("firma.sk"),
        records=OWN_SPF, sender="bounce@firma.sk", dkim=[sig("firma.sk")]),
    Row("SPF pass for another mailbox, l= signature", PASS, FAIL, spf_for("firma.sk"),
        records=txt(dmarc=REJECT), sender="bounce@firma.sk", dkim=[sig("firma.sk", partial=True)]),
    # through a forwarder in the parent domain: its SPF pass is not the decoded domain's
    Row("SPF pass for a forwarder", FAIL, FAIL, spf_for("firma.sk"), records=PARENT,
        sender="SRS0=h=t=news.firma.sk=jano@firma.sk", author_address="jano@news.firma.sk"),
    Row("SPF pass for a forwarder in a subdomain", FAIL, FAIL, spf_for("news.firma.sk"),
        records=OWN_SPF, sender="SRS0=h=t=firma.sk=jano@news.firma.sk"),
    Row("SPF pass for the HELO name", FAIL, FAIL, spf_for("firma.sk", identity="helo"),
        records=OWN_SPF, sender=""),
    Row("SPF pass for the HELO name only", FAIL, FAIL, spf_for("firma.sk", identity="helo"),
        records=OWN_SPF),
    Row("SPF pass for another domain", FAIL, FAIL, spf_for("evil.example"), records=OWN_SPF),
    Row("strong aligned signature", FAIL, PASS, dkim=[sig("mail.firma.sk")], records=OWN_SPF),
    Row("strong signature among others", FAIL, PASS, records=OWN_SPF,
        dkim=[sig("esp.example"), sig("firma.sk", "fail"), sig("firma.sk")]),
    Row("strong signature of another domain", FAIL, FAIL, dkim=[sig("esp.example")],
        records=OWN_SPF),
    Row("only an l= signature", FAIL, FAIL, dkim=[sig("firma.sk", partial=True)]),
    Row("an l= signature and a strong one", FAIL, PASS,
        dkim=[sig("firma.sk", partial=True), sig("firma.sk")]),
    Row("SPF softfail", FAIL, FAIL, spf_for("firma.sk", "softfail"),
        records=txt(spf="v=spf1 ~all")),
    Row("nothing to check against", NONE, NONE),
    Row("TXT records without SPF", NONE, NONE,
        records={("firma.sk", "TXT"): ["google-site-verification=x", "v=spf10 -all"]}),
    Row("no TXT records", NONE, NONE, records={("firma.sk", "TXT"): Answer("nodata")}),
    Row("a signature of another domain only", NONE, NONE, dkim=[sig("esp.example")]),
    Row("an aligned signature that failed", FAIL, FAIL, dkim=[sig("news.firma.sk", "fail")]),
    Row("an aligned signature with a DNS error", FAIL, FAIL,
        dkim=[sig("firma.sk", "temperror")]),
    Row("no SPF but a DMARC record", FAIL, FAIL, records=txt(dmarc=REJECT)),
    Row("no SPF but a DMARC record of the parent", FAIL, FAIL,
        records=txt(dmarc=REJECT),
        sender="jano@news.firma.sk", author_address="jano@news.firma.sk"),
    Row("an SPF record in capitals", FAIL, FAIL, records=txt(spf="V=SPF1")),
    Row("TXT answer error", FAIL, FAIL, records={("firma.sk", "TXT"): Answer("error")}),
    Row("TXT answer late", FAIL, FAIL, records={("firma.sk", "TXT"): Answer("late")}),
    Row("DKIM not evaluated", FAIL, FAIL, dkim=None),
    Row("DKIM not evaluated, SPF pass", PASS, PASS, spf_for("firma.sk"), dkim=None),
    Row("SPF off, the domain publishes SPF", FAIL, FAIL, spf=None, records=OWN_SPF),
    Row("SPF off, nothing published", NONE, NONE, spf=None),
    Row("DMARC pass by SPF", PASS, PASS, spf_for("firma.sk"),
        records=txt(dmarc=REJECT)),
    Row("DMARC answer error, SPF pass", PASS, FAIL, spf_for("firma.sk"),
        records={("_dmarc.firma.sk", "TXT"): Answer("error")}),
    Row("DMARC pass by DKIM", FAIL, PASS, dkim=[sig("firma.sk")],
        records=txt(dmarc=REJECT)),
    Row("strict DMARC, relaxed SPF", PASS, FAIL, spf_for("news.firma.sk"),
        records=txt(dmarc=REJECT + "; aspf=s"), sender="jano@news.firma.sk"),
    Row("strict DMARC, SPF for another mailbox, relaxed DKIM", PASS, FAIL, spf_for("firma.sk"),
        records=txt(dmarc=REJECT + "; adkim=s"), sender="bounce@firma.sk",
        dkim=[sig("news.firma.sk")]),
    Row("BATV, DMARC pass by SPF", PASS, PASS, spf_for("firma.sk"),
        records=txt(dmarc=REJECT), sender="prvs=1234abcdef=jano@firma.sk"),
    Row("null sender", FAIL, NONE, sender=""),
    Row("no usable author", NONE, FAIL, author_address="jano@[192.0.2.1]"),
]


@pytest.mark.parametrize("row", ROWS, ids=lambda row: row.name)
async def test_evidence(mail: MakeMail, row: Row) -> None:
    env = mail(row.sender, f"From: {row.author_address}\r\n", row.records, spf=row.spf,
               dkim=row.dkim)
    found = await evidence(env)
    assert (found.envelope, found.author) == (row.envelope, row.author)


async def test_spf_of_another_domain_says_nothing(mail: MakeMail) -> None:
    """The attacker sends from a domain of his that publishes no SPF, so SPF says ``none``,
    and names a partner whose domain forbids it as the author."""
    env = mail("x@nospf.example", "From: partner@firma.sk\r\n", OWN_SPF,
               spf=spf_for("nospf.example", "none"))
    assert (await evidence(env)).author is FAIL


async def test_a_forged_srs_address_says_nothing(mail: MakeMail) -> None:
    """The attacker writes the partner's address into an SRS address of his own domain,
    which passes SPF or publishes none. Forwarded mail is trusted through its author only."""
    for result in ("none", "pass"):
        env = mail("SRS0=h=t=firma.sk=partner@nospf.example", "From: x@nospf.example\r\n",
                   OWN_SPF, spf=spf_for("nospf.example", result))
        assert identities(env.txn).envelope == "partner@firma.sk"
        assert (await evidence(env)).envelope is FAIL


@pytest.mark.parametrize("policy", [None, "none", "reject"])
@pytest.mark.parametrize("sender, spf", [
    ("SRS0=h=t=evil.example=x@p.sk", spf_for("p.sk")), ("", spf_for("mail.p.sk", identity="helo")),
], ids=["forwarder", "helo"])
async def test_spf_of_another_sender_proves_no_author(
        mail: MakeMail, sender: str, spf: SpfResult, policy: str | None) -> None:
    """Ruling P24. The attacker writes as the partner to his own mailbox at the partner's
    provider, which forwards the mail with its own SPF pass; or he sends a bounce from a host
    whose HELO name at the provider passes SPF. The DMARC check passes such a message, as the
    standard says; for trust it has failed."""
    records: dict[tuple[str, str], list[str]] = {("p.sk", "TXT"): [SPF_ALL]}
    if policy is not None:
        records["_dmarc.p.sk", "TXT"] = [f"v=DMARC1; p={policy}"]
    env = mail(sender, "From: partner@p.sk\r\n", records, spf=spf)
    await DmarcCheck().run(env.ctx, Phase.HEADER)
    assert env.txn.auth.dmarc is not None
    assert env.txn.auth.dmarc.result == ("none" if policy is None else "pass")
    found = await evidence(env)
    assert (found.author, found.dmarc_failed) == (FAIL, policy is not None)
    assert found.envelope is not PASS and env.txn.auth.spf == spf


@pytest.mark.parametrize("policy", [None, "reject"])
@pytest.mark.parametrize("sender", [
    "SRS0=h=t=a_b.evil.example=x@p.sk", "SRS0=h=t=[192.0.2.1]=x@p.sk",
    "SRS1=hh=evil.example==garbage@p.sk", "SRS0=h=t=p.sk=partner@p.sk", "srs0+x@p.sk",
    "Srs1-x@p.sk", "prvs=1234abcdef=SRS0=h=t=a_b.evil.example=x@p.sk",
    "prvs=1234abcdef=SRS0=h=t=p.sk=partner@p.sk",
    '"prvs=12=SRS0=h=t=p.sk=jan"@p.sk', '"prvs=12=SRS0=h=t=partner.sk=jan novak"@p.sk',
    r'"prvs=12=\SRS0=h=t=partner.sk=jan novak"@p.sk', r'"\srs0=h=t=partner.sk=x y"@p.sk',
    '"SRS0=h=t=evil.example=x y"@p.sk', r"prvs=\=SRS0=h=t=p.sk=partner@p.sk",
])
async def test_an_srs_address_proves_nothing_even_undecoded(
        mail: MakeMail, sender: str, policy: str | None) -> None:
    """Ruling P26. The attacker chooses his own sender address so that the partner's provider,
    which forwards his forged message, writes an SRS address that we cannot decode, or one
    that decodes to the partner."""
    records: dict[tuple[str, str], list[str]] = {("p.sk", "TXT"): [SPF_ALL]}
    if policy is not None:
        records["_dmarc.p.sk", "TXT"] = [f"v=DMARC1; p={policy}"]
    env = mail(sender, "From: partner@p.sk\r\n", records, spf=spf_for("p.sk"))
    assert await evidence(env) == Evidence(FAIL, FAIL, list=False,
                                           dmarc_failed=policy is not None)


@pytest.mark.parametrize("sender", ["srs0x@p.sk", "srs2=h=t=x@p.sk", "xsrs0=h@p.sk", "srs@p.sk"])
async def test_other_addresses_are_no_srs(mail: MakeMail, sender: str) -> None:
    env = mail(sender, f"From: {sender}\r\n", {("p.sk", "TXT"): [SPF_ALL]}, spf=spf_for("p.sk"))
    assert await evidence(env) == Evidence(PASS, PASS, list=False, dmarc_failed=False)


@pytest.mark.parametrize("policy", [None, "reject"])
@pytest.mark.parametrize("sender", [
    "evil@p.sk", "evil+SRS=h=t=evil.example=x@p.sk", "evil+caf_=victim=example.sk@p.sk"])
async def test_spf_of_another_mailbox_proves_no_author(
        mail: MakeMail, sender: str, policy: str | None) -> None:
    """Ruling P26. The attacker writes as the partner to his own mailbox at the partner's
    provider, which forwards the mail with that mailbox as the envelope sender. A genuine
    sender with a bounce address and without DKIM looks the same: DMARC has not failed, so
    both keep what the envelope address itself deserves."""
    records: dict[tuple[str, str], list[str]] = {("p.sk", "TXT"): [SPF_ALL]}
    if policy is not None:
        records["_dmarc.p.sk", "TXT"] = [f"v=DMARC1; p={policy}"]
    env = mail(sender, "From: partner@p.sk\r\n", records, spf=spf_for("p.sk"))
    assert await evidence(env) == Evidence(PASS, FAIL, list=False, dmarc_failed=False)


async def test_forwarded_mail_is_proved_by_its_authors_signature(mail: MakeMail) -> None:
    """What ruling P24 leaves to genuine forwarded mail: DKIM."""
    env = mail("SRS0=h=t=firma.sk=jano@p.sk", "From: jano@firma.sk\r\n",
               {**OWN_SPF, **txt(dmarc=REJECT)}, spf=spf_for("p.sk"), dkim=[sig("firma.sk")])
    assert await evidence(env) == Evidence(FAIL, PASS, list=False, dmarc_failed=False)


@pytest.mark.parametrize("result", ["fail", "softfail", "none", "temperror"])
async def test_a_replayed_signature_does_not_prove_the_envelope(
        mail: MakeMail, result: str) -> None:
    """The attacker, a user of the partner's provider, sends himself a message, which the
    provider signs, and replays it from his own server with the partner's address in MAIL
    FROM. The signature covers From:, so it proves the attacker as the author."""
    records: Records = {("gmail.com", "TXT"): ["v=spf1 ~all"],
                        ("_dmarc.gmail.com", "TXT"): ["v=DMARC1; p=none"]}
    env = mail("partner@gmail.com", "From: evil@gmail.com\r\n", records,
               spf=spf_for("gmail.com", result), dkim=[sig("gmail.com")])
    ids = identities(env.txn)
    assert (ids.envelope, ids.author) == ("partner@gmail.com", "evil@gmail.com")
    assert await evidence(env) == Evidence(FAIL, PASS, list=False, dmarc_failed=False)


@pytest.mark.parametrize("published", [True, False])
async def test_a_replayed_signature_does_not_prove_the_list(
        mail: MakeMail, published: bool) -> None:
    """The attacker has a mailing list of his own at the provider of the whitelisted one. He
    replays one of its signed messages with the other list's bounce address in MAIL FROM and
    its List-Post:, which the provider's signature does not cover."""
    header = "From: evil@l.sk\r\nList-Post: <mailto:list@l.sk>\r\n"
    records: Records = {("l.sk", "TXT"): [SPF_ALL]} if published else {}
    env = mail("list-bounces@l.sk", header, records,
               spf=spf_for("l.sk", "fail" if published else "none"), dkim=[sig("l.sk")])
    assert identities(env.txn).list == "list@l.sk"
    assert await evidence(env) == Evidence(FAIL, PASS, list=False, dmarc_failed=False)


async def test_a_failed_signature_counts_against_the_author(mail: MakeMail) -> None:
    """The attacker changes a genuine signed message of a domain that publishes neither SPF
    nor DMARC: its broken signature shows that the domain does sign."""
    env = mail("partner@firma.sk", "From: partner@firma.sk\r\n",
               dkim=[sig("firma.sk", "fail"), sig("evil.example")])
    found = await evidence(env)
    assert (found.envelope, found.author) == (FAIL, FAIL)


async def test_a_customer_of_a_trusted_provider_is_not_the_bank(mail: MakeMail) -> None:
    """The attacker sends through a whitelisted bulk-mail provider, whose envelope and
    signature pass, with the bank as the author."""
    env = mail("bounce@esp.example", "From: info@bank.sk\r\n",
               {("_dmarc.bank.sk", "TXT"): [REJECT]}, spf=spf_for("esp.example"),
               dkim=[sig("esp.example")])
    assert await evidence(env) == Evidence(PASS, FAIL, list=False, dmarc_failed=True)


async def test_an_empty_signature_domain_aligns_with_nothing(mail: MakeMail) -> None:
    """The attacker's own passing signature has so many tags that its d= is not read."""
    env = mail("partner@firma.sk", "From: partner@firma.sk\r\n", OWN_SPF, dkim=[sig("")])
    found = await evidence(env)
    assert (found.envelope, found.author) == (FAIL, FAIL)
    env = mail("", "From: partner@[192.0.2.1]\r\n", spf=spf_for("", identity="helo"),
               dkim=[sig("")])
    found = await evidence(env)
    assert (found.envelope, found.author) == (FAIL, FAIL)


async def test_the_list_counts_with_an_authenticated_envelope(mail: MakeMail) -> None:
    """Mailing lists break the author's DMARC routinely: the list counts all the same."""
    header = "From: jano@firma.sk\r\nList-Post: <mailto:list@l.sk>\r\n"
    records = {("_dmarc.firma.sk", "TXT"): [REJECT], ("l.sk", "TXT"): [SPF_ALL]}
    env = mail("list-bounces@l.sk", header, records, spf=spf_for("l.sk"))
    assert await evidence(env) == Evidence(PASS, FAIL, list=True, dmarc_failed=True)


async def test_a_forged_list_envelope_gives_no_list(mail: MakeMail) -> None:
    """The attacker uses the list's own bounce address, which SPF refuses or which cannot
    be checked because the list's domain publishes nothing."""
    header = "From: evil@evil.example\r\nList-Post: <mailto:list@l.sk>\r\n"
    for records, status in (({("l.sk", "TXT"): [SPF_ALL]}, FAIL), ({}, NONE)):
        env = mail("list-bounces@l.sk", header, records, spf=spf_for("l.sk", "softfail"))
        assert identities(env.txn).list == "list@l.sk"
        found = await evidence(env)
        assert found.envelope is status and not found.list


# --- DMARC of every author --------------------------------------------------------------------


async def dmarc_failed(mail: MakeMail, author: str, records: Records | None = None,
                       dkim: list[DkimSignature] | None = []) -> bool:
    env = mail("jano@firma.sk", f"From: {author}\r\n", records, spf=spf_for("firma.sk"),
               dkim=dkim)
    return (await evidence(env)).dmarc_failed


async def test_dmarc_failed(mail: MakeMail) -> None:
    bank = "info@bank.sk"
    reject: Records = {("_dmarc.bank.sk", "TXT"): [REJECT]}
    assert await dmarc_failed(mail, f"jano@firma.sk, {bank}", reject)
    assert await dmarc_failed(mail, bank, {("_dmarc.bank.sk", "TXT"): ["v=DMARC1; p=none"]})
    assert await dmarc_failed(mail, bank, {("_dmarc.bank.sk", "TXT"): Answer("error")})
    assert await dmarc_failed(mail, bank, {("_dmarc.bank.sk", "TXT"): Answer("late")})
    assert await dmarc_failed(mail, bank, reject, dkim=None)
    assert await dmarc_failed(mail, bank, reject, dkim=[sig("bank.sk", partial=True)])
    assert await dmarc_failed(mail, "jano@[192.0.2.1]")
    assert await dmarc_failed(mail, "jano")
    assert not await dmarc_failed(mail, bank)  # no record
    assert not await dmarc_failed(mail, bank, reject, dkim=[sig("bank.sk")])
    assert not await dmarc_failed(mail, "jano@firma.sk", {("_dmarc.firma.sk", "TXT"): [REJECT]})


async def test_a_co_author_spoils_the_envelope_too(mail: MakeMail) -> None:
    """The attacker names his own domain, which passes, next to the bank as authors."""
    env = mail("x@evil.example", "From: x@evil.example, info@bank.sk\r\n",
               {("_dmarc.bank.sk", "TXT"): [REJECT]}, spf=spf_for("evil.example"))
    assert await evidence(env) == Evidence(PASS, FAIL, list=False, dmarc_failed=True)


async def test_an_author_domain_too_long_for_dmarc_fails(mail: MakeMail) -> None:
    """The attacker's author domain is so long that no DMARC record can exist for it."""
    domain = ".".join(["a" * 61] * 4) + ".sk"
    assert len(domain) == 250
    env = mail(f"x@{domain}", f"From: x@{domain}\r\n", spf=spf_for(domain))
    found = await evidence(env)
    assert found.dmarc_failed and found.author is FAIL


# --- lookups ----------------------------------------------------------------------------------


async def test_each_name_is_asked_once(mail: MakeMail) -> None:
    env = mail("SRS0=h=t=news.firma.sk=x@fwd.example", "From: info@mail.bank.sk\r\n")
    ids = identities(env.txn)
    DmarcCheck().prefetch(env.ctx, Phase.HEADER)
    start_lookups(env.ctx, ids)
    start_lookups(env.ctx, ids)
    await asyncio.sleep(0)
    started = set(env.dns.calls)
    await gather(env.ctx, ids, asyncio.get_running_loop().time() + 5)
    assert started == {(name, "TXT") for name in (
        "news.firma.sk", "mail.bank.sk", "_dmarc.news.firma.sk", "_dmarc.firma.sk",
        "_dmarc.mail.bank.sk", "_dmarc.bank.sk")}
    assert Counter(env.dns.calls) == dict.fromkeys(started, 1)


async def test_ten_thousand_authors_cost_no_queries_and_no_time(mail: MakeMail) -> None:
    """The attacker names as many authors as the header holds."""
    many = ", ".join(f"a@d{n}.sk" for n in range(10000))
    env = mail("jano@firma.sk", f"From: {many}\r\n", spf=spf_for("firma.sk"))
    started = time.perf_counter()
    found = await evidence(env)
    took = time.perf_counter() - started
    assert found == Evidence(PASS, FAIL, list=False, dmarc_failed=True)
    await asyncio.sleep(0)  # the queries started for the envelope run
    assert {name for name, _ in env.dns.calls} == {"firma.sk", "_dmarc.firma.sk"}
    assert took < scaled(0.25)


@pytest.mark.parametrize("header", [
    b"From: a@b.sk\r\nList-Post: " + b"<mailto:" * (LIMIT // 8) + b"\r\n",
    b"From: a@b.sk\r\nList-Post: " + b"<mailto:a@b.sk>" * (LIMIT // 15) + b"\r\n",
    b"From: a@b.sk\r\nList-Post: " + b"< " * (LIMIT // 2) + b"\r\n",
    b"From: a@b.sk\r\nList-Post: <" + b" " * LIMIT + b"\r\n",
    b"From: a@b.sk\r\nList-Post: <mailto:a@" + "é.".encode() * (LIMIT // 3) + b">\r\n",
    b"From: a@b.sk\r\nList-Post: <mailto:" + b"%40" * (LIMIT // 3) + b">\r\n",
    b"From: a@b.sk\r\nList-Post:" + b"\r\n x" * (LIMIT // 4) + b"\r\n",
    b"From: a@b.sk\r\n" + b"List-Post: <mailto:a@b.sk>\r\n" * (LIMIT // 28),
    b"List-Post" * 1000 + b"\r\nList-Post" + b" " * LIMIT + b"\r\nFrom: a@b.sk\r\n",
    b"From: " + b"n " * (LIMIT // 2) + b"<a@b.sk\r\n",
    b'From: "' + b"\\x" * (LIMIT // 2) + b" <a@b.sk>\r\n",
    b"From: " + b"()" * (LIMIT // 2) + b"a@b.sk\r\n",
    b"From: a@" + b"b" * LIMIT + b"\r\n",
    b'From: "' + b"a@b.sk," * (LIMIT // 7) + b'" <a@b.sk>\r\n',
    b"From: a@b.sk\r\n" + b"x:\r\n" * (LIMIT // 4),
], ids=range(15))
def test_a_crafted_header_costs_little(mail: MakeMail, header: bytes) -> None:
    """The attacker fills the header limit with a field made to be slow to read."""
    best = float("inf")
    for _ in range(3):
        env = mail("a-bounces@b.sk", header)
        started = time.perf_counter()
        assert identities(env.txn).list == ""
        best = min(best, time.perf_counter() - started)
    assert best < scaled(0.05)


async def test_slow_dns_ends_at_the_deadline(mail: MakeMail) -> None:
    """The attacker's name servers never answer."""
    env = mail("jano@firma.sk", "From: jano@firma.sk, info@bank.sk\r\n")
    env.dns.delay_s = 5.0
    started = time.perf_counter()
    found = await evidence(env, wait_s=0.2)
    assert time.perf_counter() - started < 1.0
    assert found == Evidence(FAIL, FAIL, list=False, dmarc_failed=True)


@pytest.mark.parametrize("slow", ["firma.sk", "_dmarc.firma.sk"])
async def test_one_missing_answer_is_a_failure(mail: MakeMail, slow: str) -> None:
    """The attacker's name server holds back just the answer that would show a record."""
    env = mail("jano@firma.sk", "From: jano@firma.sk\r\n")
    env.dns.delays[slow] = 5.0
    started = time.perf_counter()
    found = await evidence(env, wait_s=0.1)
    assert time.perf_counter() - started < 1.0
    assert (found.envelope, found.author) == (FAIL, FAIL)


async def test_answers_already_in_count_after_the_deadline(mail: MakeMail) -> None:
    env = mail("jano@firma.sk", "From: info@bank.sk\r\n",
               {("_dmarc.bank.sk", "TXT"): [REJECT]}, dkim=[sig("bank.sk")])
    ids = identities(env.txn)
    start_lookups(env.ctx, ids)
    await asyncio.sleep(0.01)
    asked = len(env.dns.calls)
    found = await gather(env.ctx, ids, asyncio.get_running_loop().time() - 1)
    assert found == Evidence(NONE, PASS, list=False, dmarc_failed=False)
    assert len(env.dns.calls) == asked


async def test_after_the_deadline_only_the_missing_answers_fail(mail: MakeMail) -> None:
    env = mail("jano@firma.sk", "From: info@bank.sk\r\n", dkim=[sig("bank.sk")])
    env.dns.delays["_dmarc.bank.sk"] = 5.0
    ids = identities(env.txn)
    start_lookups(env.ctx, ids)
    await asyncio.sleep(0.01)
    found = await gather(env.ctx, ids, asyncio.get_running_loop().time() - 1)
    assert found == Evidence(NONE, FAIL, list=False, dmarc_failed=True)


@pytest.mark.parametrize("broken, dmarc_failed", [("firma.sk", False), ("_dmarc.firma.sk", True)])
async def test_a_lookup_that_raises_is_a_failure(
        mail: MakeMail, monkeypatch: pytest.MonkeyPatch, broken: str, dmarc_failed: bool) -> None:
    env = mail("jano@firma.sk", "From: jano@firma.sk\r\n")
    real = env.dns.query

    async def query(name: str, rdtype: str) -> Answer:
        if name == broken:
            raise OSError("no resolver")
        return await real(name, rdtype)
    monkeypatch.setattr(env.dns, "query", query)
    assert await evidence(env) == Evidence(FAIL, FAIL, list=False, dmarc_failed=dmarc_failed)


async def test_cancelled_lookups_are_a_failure(mail: MakeMail) -> None:
    env = mail("jano@firma.sk", "From: jano@firma.sk\r\n")
    env.dns.delay_s = 5.0
    running = asyncio.create_task(evidence(env, wait_s=0.3))
    await asyncio.sleep(0.05)
    assert env.ctx.lookups is not None
    env.ctx.lookups.cancel("t1:")
    assert await running == Evidence(FAIL, FAIL, list=False, dmarc_failed=True)


async def test_the_session_can_still_cancel_the_wait(mail: MakeMail) -> None:
    env = mail("jano@firma.sk", "From: jano@firma.sk\r\n")
    env.dns.delay_s = 5.0
    running = asyncio.create_task(evidence(env))
    await asyncio.sleep(0.05)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running


async def test_without_services_there_is_no_evidence(mail: MakeMail) -> None:
    for missing in ("services", "lookups"):
        env = mail("jano@firma.sk", "From: jano@firma.sk\r\n", spf=spf_for("firma.sk"))
        setattr(env.ctx, missing, None)
        assert await evidence(env) == Evidence(FAIL, FAIL, list=False, dmarc_failed=True)


async def test_gather_changes_nothing_on_the_transaction(mail: MakeMail) -> None:
    env = mail("jano@firma.sk", "From: info@bank.sk\r\n",
               {("_dmarc.bank.sk", "TXT"): Answer("late"), ("firma.sk", "TXT"): Answer("late")},
               dkim=[sig("bank.sk", partial=True), sig("bank.sk", "temperror")])
    ids = identities(env.txn)
    start_lookups(env.ctx, ids)
    before = repr(vars(env.txn))
    await gather(env.ctx, ids, asyncio.get_running_loop().time() + 5)
    assert repr(vars(env.txn)) == before
    assert env.health == [] and env.alerts == []
