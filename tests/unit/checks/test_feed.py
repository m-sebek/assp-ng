# SPDX-License-Identifier: GPL-3.0-or-later
"""Which sent messages fill the whitelist (lists design, spec 7). Every test changes one thing
in a message that feeds: jano, logged in as himself, writes to a partner."""
from __future__ import annotations

import dataclasses
import logging
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from asspng.checks.base import CheckContext
from asspng.checks.feed import feed_whitelist
from asspng.config.policy import PolicyResolver
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.smtp.address import Address, parse_path
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_dnsbl import make

NOW = 1_000_000.0
DAY = 86400.0
JANO, EVA = "jano@example.sk", "eva@example.sk"
PARTNER = "partner@firma.sk"
BOOKS = "xn--bcher-kva.sk"  # bücher.sk
LITERAL = "[192.0.2.1]"
LOCAL = [DomainEntry("example.sk", True), DomainEntry("other.sk", False),
         DomainEntry(BOOKS, False), DomainEntry(LITERAL, False)]
FED = [(f"user:{JANO}", [PARTNER], 365)]
Call = tuple[str, list[str], int]
Layer = Mapping[str, object]


class RecordedLists(Lists):
    """The real lists, with the calls of ``note_sent``."""

    def __init__(self, clock: FakeClock) -> None:
        super().__init__(clock=clock.now)
        self.calls: list[Call] = []

    def note_sent(self, scope: str, addresses: Sequence[str], days: int) -> None:
        self.calls.append((scope, list(addresses), days))
        super().note_sent(scope, addresses, days)


def entry(text: str, expires_at: float | None = None) -> ListEntry:
    """``"<list> <pattern> <scope>"``."""
    name, pattern, scope = text.split()
    return ListEntry(ListName(name), pattern, scope, expires_at=expires_at)


def path(text: str) -> Address | None:
    return parse_path(f"<{text}>")


class Sent:
    """A message that the MTA accepted, and what it did to the whitelist. ``layers`` holds the
    settings of mailboxes and domains by their name."""

    def __init__(self, etc_dir: Path, *rcpts: str | Address, login: str | None = JANO,
                 sender: str | Address = JANO, header: str | bytes = "",
                 entries: Sequence[str | ListEntry] = (), default: Layer | None = None,
                 layers: Mapping[str, Layer] | None = None, trusted: bool = False,
                 warn: bool = False, would_reject: Sequence[str] = (),
                 available: bool = True) -> None:
        clock = FakeClock(NOW)
        env = make(etc_dir, clock)
        layers = layers or {}
        config = dataclasses.replace(
            env.ctx.config, default_layer=default or {},
            user_layers={name: layer for name, layer in layers.items() if "@" in name},
            domain_layers={name: layer for name, layer in layers.items() if "@" not in name})
        self.policies = PolicyResolver(config)
        self.lists = RecordedLists(clock)
        for item in entries:
            self.lists.index.put(entry(item) if isinstance(item, str) else item)
        self.health = env.health
        self.ctx: CheckContext = env.ctx
        assert env.ctx.services is not None
        domains = DomainIndex(LOCAL, available=available)
        self.ctx.services = dataclasses.replace(
            env.ctx.services, lists=self.lists, domains=lambda: domains)
        env.session.auth_user, env.session.trusted = login, trusted
        txn = env.txn
        txn.mail_from = path(sender) if isinstance(sender, str) else sender
        for rcpt in rcpts or (PARTNER,):
            address = path(rcpt) if isinstance(rcpt, str) else rcpt
            assert address is not None
            txn.recipients.append(address)
        txn.header = header.encode() if isinstance(header, str) else header
        txn.warn = warn
        txn.would_reject.extend(would_reject)

    def feed(self) -> list[Call]:
        handed_on = feed_whitelist(self.ctx, self.policies)
        assert handed_on == tuple(
            address for _, addresses, _ in self.lists.calls for address in addresses)
        assert self.health == []
        return self.lists.calls


def test_the_recipient_is_trusted_by_the_sender(
        etc_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    sent = Sent(etc_dir)
    tapped: list[str] = []
    sent.ctx.tap = lambda direction, text: tapped.append(text)
    assert sent.feed() == FED
    assert caplog.records == [] and tapped == []  # nothing shows whom he wrote to
    assert sent.lists.index.entries() == [
        ListEntry(ListName.WHITELIST, PARTNER, f"user:{JANO}", auto=True,
                  expires_at=NOW + 365 * DAY)]


def test_without_a_transaction_or_services_nothing_is_fed(etc_dir: Path) -> None:
    sent = Sent(etc_dir)
    services, txn = sent.ctx.services, sent.ctx.txn
    sent.ctx.services = None
    assert feed_whitelist(sent.ctx, sent.policies) == ()
    sent.ctx.services, sent.ctx.txn = services, None
    assert feed_whitelist(sent.ctx, sent.policies) == ()
    sent.ctx.txn = txn
    assert sent.feed() == FED


# --- who sends --------------------------------------------------------------------------------


@pytest.mark.parametrize("login, sender", [
    ("JANO@Example.SK", JANO),
    (JANO, "Jano@EXAMPLE.sk"),
    (EVA, JANO),  # another mailbox of the same domain
    ("jano@bücher.sk", f"jano@{BOOKS}"),
    (f"jano@{BOOKS}", "jano@Bücher.sk"),
    ("jano@sub.example.sk", "jano@sub.example.sk"),
])
def test_a_login_in_the_senders_domain_feeds(etc_dir: Path, login: str, sender: str) -> None:
    address = path(sender)
    assert address is not None
    assert Sent(etc_dir, login=login, sender=sender).feed() == [
        (f"user:{address.key}", [PARTNER], 365)]


@pytest.mark.parametrize("login", [
    "jano", "", "@", "jano@", "@example.sk", "example.sk",
    "jano@other.sk",  # a customer, or a stolen password, of another local domain
    "jano@sub.example.sk", "jano@sk", "jano@firma.sk",
    "jano@example.sk@other.sk", "jano@other.sk@example.sk", "jano@example.sk@example.sk",
    "jano@example.sk ", "jano@example.sk*admin", "jano@a..b", "jano@[example.sk",
    "jano@exämple.sk",
])
def test_any_other_login_does_not(etc_dir: Path, login: str) -> None:
    for trusted in (False, True):  # a trusted network does not make up for the login
        assert Sent(etc_dir, login=login, trusted=trusted,
                    default={"whitelist.auto_trusted": True}).feed() == []


@pytest.mark.parametrize("sender, login", [
    ("", JANO),  # a bounce
    ("postmaster", "postmaster@"),
    ("jano@firma.sk", "jano@firma.sk"),  # not local
    ("jano@sub.other.sk", "jano@sub.other.sk"),  # served without its subdomains
    (f"jano@{LITERAL}", f"jano@{LITERAL}"),
    (Address("jano", "example..sk"), "jano@example..sk"),
])
def test_the_sender_must_be_a_mailbox_in_a_local_domain(
        etc_dir: Path, sender: str | Address, login: str) -> None:
    assert Sent(etc_dir, sender=sender, login=login).feed() == []
    assert Sent(etc_dir, sender=sender, login=None, trusted=True,
                default={"whitelist.auto_trusted": True}).feed() == []


def test_without_the_local_domains_nothing_is_fed(etc_dir: Path) -> None:
    assert Sent(etc_dir, available=False).feed() == []


def test_a_trusted_network_feeds_only_when_its_sender_allows_it(etc_dir: Path) -> None:
    """A web form sends to whatever address a visitor typed into it."""
    allowed: Layer = {"whitelist.auto_trusted": True}
    assert Sent(etc_dir, login=None, trusted=True).feed() == []
    for name in (JANO, "example.sk"):
        assert Sent(etc_dir, login=None, trusted=True, layers={name: allowed}).feed() == FED
    for name in (EVA, "other.sk", PARTNER, "firma.sk"):  # somebody else's setting
        assert Sent(etc_dir, login=None, trusted=True, layers={name: allowed}).feed() == []
    assert Sent(etc_dir, login=None, default=allowed).feed() == []  # nobody vouches for it


def test_an_exempt_or_relaying_client_is_not_a_trusted_one(etc_dir: Path) -> None:
    for name in ("exempt", "relay", "vouched"):
        sent = Sent(etc_dir, login=None, default={"whitelist.auto_trusted": True})
        setattr(sent.ctx.session, name, True)
        assert sent.feed() == []


# --- the sender's settings --------------------------------------------------------------------


def test_the_feed_can_be_switched_off_for_the_sender(etc_dir: Path) -> None:
    off: Layer = {"whitelist.auto": False}
    assert Sent(etc_dir, default=off).feed() == []
    for name in (JANO, "example.sk"):
        assert Sent(etc_dir, layers={name: off}).feed() == []
    for name in (EVA, "other.sk", PARTNER, "firma.sk"):
        assert Sent(etc_dir, layers={name: off}).feed() == FED


def test_the_policy_of_the_recipients_does_not_matter(etc_dir: Path) -> None:
    sent = Sent(etc_dir)
    sent.ctx.txn.policy = PolicyResolver(dataclasses.replace(  # type: ignore[union-attr]
        sent.ctx.config, default_layer={"whitelist.auto": False})).default_policy()
    assert sent.feed() == FED


@pytest.mark.parametrize("scope, stored", [
    ("user", f"user:{JANO}"), ("domain", "domain:example.sk"), ("server", "server")])
def test_the_sender_chooses_scope_and_lifetime(etc_dir: Path, scope: str, stored: str) -> None:
    sent = Sent(etc_dir, sender="Jano@Example.SK", layers={
        JANO: {"whitelist.auto_scope": scope}, "example.sk": {"whitelist.auto_days": 7}})
    assert sent.feed() == [(stored, [PARTNER], 7)]


def test_a_message_to_many_recipients_feeds_nothing(etc_dir: Path) -> None:
    many = [f"p{number}@firma.sk" for number in range(51)]
    assert Sent(etc_dir, *many[:50]).feed() == [(f"user:{JANO}", many[:50], 365)]
    assert Sent(etc_dir, *many).feed() == []
    assert Sent(etc_dir, *many[:50], EVA).feed() == []  # the local ones count, too
    limit: Layer = {"whitelist.auto_max_recipients": 2}
    assert Sent(etc_dir, *many[:2], layers={JANO: limit}).feed() != []
    assert Sent(etc_dir, *many[:3], layers={JANO: limit}).feed() == []


# --- the message ------------------------------------------------------------------------------


def test_a_suspicious_message_feeds_nothing(etc_dir: Path) -> None:
    assert Sent(etc_dir, warn=True).feed() == []


def test_a_message_that_only_test_mode_let_through_feeds_nothing(etc_dir: Path) -> None:
    """Ruling P37: without test mode it would not have been delivered."""
    assert Sent(etc_dir, would_reject=["regex_black: spam pattern"]).feed() == []


@pytest.mark.parametrize("header", [
    "Auto-Submitted: no", "Auto-Submitted: no (really)", "auto-submitted :NO",
    "Auto-Submitted: (a (nested \\) ) comment) no", "Auto-Submitted: no; owner=jano",
    "Auto-Submitted:\r\n\tno", "Auto-Submitted: no\r\nAuto-Submitted: No",
    "Precedence: first-class", "Precedence: normal (bulk)", "Precedence: special-delivery; list",
    "X-Precedence: bulk", "X-Auto-Submitted: auto-generated", "Auto-Submitted: no; x=(",
    "List-Unsubscribe-Post: List-Unsubscribe=One-Click", "List-Id: <list.example.sk>",
    "Subject: Precedence: bulk", "Subject: x\r\n List-Unsubscribe: <mailto:x@example.sk>",
    "X-Autoreply-To: x@example.sk", f"Disposition-Notification-To: {JANO}",
    "Content-Type: text/plain; charset=utf-8", "Content-Type: multipart/mixed; boundary=b",
    "Content-Type: multipart/alternative; boundary=b",
    "Content-Type: multipart/signed; micalg=pgp-sha256; boundary=b",
    'Content-Type: multipart/mixed (multipart/report); x="multipart/report"; boundary=b',
    "Content-Type: multipart/reports", "Content-Type: multipart/x-report",
    "X-Content-Type: multipart/report",
    # signed or encrypted by a person
    "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m",
    'Content-Type: application/pkcs7-mime; name="smime.p7m"; smime-type="signed-data"',
    "Content-Type: application/x-pkcs7-mime; name=smime.p7m",
    "Content-Type: application/pkcs7-mime",
    'Content-Type: application/pkcs7-mime; name="a\\"; smime-type=signed-receipt"',
    "Content-Type: application/pkcs7-mime; x-smime-type=signed-receipt",
    "Content-Type: application/pkcs7-mime; smime-type=signed-receipts",
    "Content-Type: application/pkcs7-signature; smime-type=signed-receipt",
    "Content-Type: message/rfc822", "Content-Type: message/disposition-notification-x",
    # broken, which is no sign of automatic mail
    'Content-Type: application/pkcs7-mime; name="a; smime-type=signed-receipt',
    "Content-Type:", "Content-Type: multipart", "Content-Type: multipart/report (",
    "Content-Type: multipart/report)", "Content-Type: multipart/report/x",
    "Content-Type: multi part/report", "Content-Type: ; multipart/report",
    'Content-Type: "multipart/report"', "Content-Type: multipart/report\xa0",
    pytest.param(f"Content-Type: multipart/report{' ' * 1000}x", id="long type"),
])
def test_a_personal_message_feeds(etc_dir: Path, header: str) -> None:
    assert Sent(etc_dir, header=f"From: {JANO}\r\n{header}\r\n").feed() == FED


@pytest.mark.parametrize("header", [
    "Auto-Submitted: auto-generated", "Auto-Submitted: auto-replied; owner=jano",
    "AUTO-SUBMITTED : Auto-Notified", "Auto-Submitted: (no) auto-generated",
    "Auto-Submitted: no\r\nAuto-Submitted: auto-replied",
    "Auto-Submitted: auto-replied\r\nAuto-Submitted: no",
    # unreadable
    "Auto-Submitted:", "Auto-Submitted: (no)", "Auto-Submitted: ; no", "Auto-Submitted: no (",
    "Auto-Submitted: no)", "Auto-Submitted: no)(", "Auto-Submitted: no (\\)",
    "Auto-Submitted: no, auto-replied", "Auto-Submitted: no no", "Auto-Submitted: n(x)o",
    'Auto-Submitted: "no"', "Auto-Submitted: no\\", "Auto-Submitted: no\xa0",
    "Auto-Submitted: \uff4eo",
    pytest.param(f"Auto-Submitted: no ({'x' * 1000})", id="long comment"),
    pytest.param(f"Auto-Submitted: no ({'x' * 1000}); x=y", id="late parameter"),
    pytest.param(f"Auto-Submitted: no{' ' * 1000}, auto-replied", id="long value"),
    "Precedence: bulk", "Precedence: Junk", "precedence : LIST", "Precedence: auto_reply",
    "Precedence: bulk (really)", "Precedence: (first-class) bulk", "Precedence: bulk; x=y",
    "Precedence: first-class\r\nPrecedence: bulk", "Precedence: bulk\r\nPrecedence: first-class",
    "Precedence:", "Precedence: bulk, list", "Precedence: first-class (",
    "List-Unsubscribe: <https://example.sk/out>", "list-unsubscribe :",
    # ruling P38: a spammer gets a read receipt by asking for it
    "Precedence: auto-reply", "Precedence: AutoReply (x)",
    "X-Autoreply: yes", "X-Autoreply: no", "x-autoreply :", "X-Autorespond: yes",
    "X-Autorespond: no", "X-AutoRespond:",
    "Content-Type: multipart/report; report-type=disposition-notification; boundary=b",
    "Content-Type: multipart/report", "content-type : Multipart/REPORT;boundary=b",
    "Content-Type:\r\n\tmultipart/report;\r\n\tboundary=b",
    "Content-Type: (a (b)) multipart (c) / (d) report (e); boundary=b",
    'Content-Type: multipart/report; boundary="=_(1"', "Content-Type: multipart/report; x=)",
    pytest.param(f"Content-Type: multipart/report; x={'x' * 1000}", id="long parameter"),
    "Content-Type: text/plain\r\nContent-Type: multipart/report",
    "Content-Type: multipart/report\r\nContent-Type: text/plain",
    # ruling P39
    "Content-Type: message/disposition-notification",
    "Content-Type: Message (x) / Disposition-Notification; name=MDNPart2.txt",
    "Content-Type: application/pkcs7-mime; smime-type=signed-receipt",
    "Content-Type: application/pkcs7-mime;\r\n\tSMIME-Type = Signed-Receipt; name=smime.p7m",
    'content-type: Application/PKCS7-MIME;name="a;b(\\"";smime-type="signed-receipt"',
    "Content-Type: application/pkcs7-mime (x); name=a; smime-type=signed-receipt (y)",
    "Content-Type: application/x-pkcs7-mime; smime-type=signed-receipt",
    "Content-Type: text/plain\r\nContent-Type: application/pkcs7-mime; smime-type=signed-receipt",
])
def test_an_automatic_or_bulk_message_feeds_nothing(etc_dir: Path, header: str) -> None:
    assert Sent(etc_dir, header=f"From: {JANO}\r\n{header}\r\n").feed() == []


def test_undecodable_bytes_are_unreadable(etc_dir: Path) -> None:
    for name in (b"Auto-Submitted: no", b"Precedence: first-class"):
        assert Sent(etc_dir, header=name + b"\xff\r\n").feed() == []
        assert Sent(etc_dir, header=name + b" (\xff)\r\n").feed() == FED


# --- the lists --------------------------------------------------------------------------------


@pytest.mark.parametrize("redlisted", [
    f"redlist {JANO} user:{JANO}", "redlist @example.sk domain:example.sk",
    "redlist @example.sk server", "redlist @.example.sk server"])
@pytest.mark.parametrize("scope", ["user", "domain", "server"])
def test_a_redlisted_sender_feeds_nothing(etc_dir: Path, redlisted: str, scope: str) -> None:
    """An application that logs in with the password of a mailbox. Its own mailbox decides,
    whoever would trust the recipient."""
    assert Sent(etc_dir, entries=[redlisted], default={"whitelist.auto_scope": scope}
                ).feed() == []


def test_quotes_do_not_pass_the_redlist(etc_dir: Path) -> None:
    """Ruling P47, for the sender and for the recipient."""
    assert Sent(etc_dir, sender='"jano"@example.sk', entries=[f"redlist {JANO} server"]
                ).feed() == []
    assert Sent(etc_dir, '"partner"@firma.sk', entries=[f"redlist {PARTNER} server"]
                ).feed() == []
    assert Sent(etc_dir, '"partner"@firma.sk').feed() == FED


@pytest.mark.parametrize("other", [
    f"redlist {EVA} server", f"redlist {JANO} user:{EVA}", "redlist @example.sk domain:other.sk",
    "redlist @other.sk server", f"whitelist {JANO} server", f"blacklist {JANO} server"])
def test_other_entries_do_not_stop_the_sender(etc_dir: Path, other: str) -> None:
    assert Sent(etc_dir, entries=[other]).feed() == FED


@pytest.mark.parametrize("name", ["redlist", "blacklist"])
@pytest.mark.parametrize("pattern", [PARTNER, "@firma.sk", "@.firma.sk"])
@pytest.mark.parametrize("listed_for, stopped", [
    ("server", {"user", "domain", "server"}), ("domain:example.sk", {"user", "domain"}),
    (f"user:{JANO}", {"user"}), (f"user:{EVA}", set()), ("domain:other.sk", set())])
def test_a_recipient_on_the_redlist_or_blacklist_is_left_out(
        etc_dir: Path, name: str, pattern: str, listed_for: str, stopped: set[str]) -> None:
    """An entry counts when it holds for everybody who would trust the recipient."""
    for scope in ("user", "domain", "server"):
        calls = Sent(etc_dir, PARTNER, "x@good.example",
                     entries=[f"{name} {pattern} {listed_for}"],
                     default={"whitelist.auto_scope": scope}).feed()
        [(_, addresses, _)] = calls
        assert addresses == (["x@good.example"] if scope in stopped
                             else [PARTNER, "x@good.example"])


def test_only_a_blacklist_entry_in_effect_counts(etc_dir: Path) -> None:
    listed = f"blacklist {PARTNER} server"
    for exception in (f"whitelist {PARTNER} server", f"whitelist @firma.sk user:{JANO}",
                      f"noprocessing {PARTNER} user:{JANO}"):
        expected = [] if exception.endswith("server") else FED
        assert Sent(etc_dir, entries=[listed, exception]).feed() == expected
    expired = [entry(listed, NOW - 1), entry(f"redlist {PARTNER} server", NOW - 1)]
    assert Sent(etc_dir, entries=expired).feed() == FED


def test_a_manual_entry_is_left_alone(etc_dir: Path) -> None:
    manual = f"whitelist {PARTNER} user:{JANO}"
    sent = Sent(etc_dir, entries=[manual])
    sent.feed()
    assert sent.lists.index.entries() == [entry(manual)]
    assert sent.lists.take() is None


# --- the recipients ---------------------------------------------------------------------------


def test_only_external_recipients_are_added(etc_dir: Path) -> None:
    assert Sent(etc_dir, EVA, PARTNER, "x@Sub.Example.SK", "x@other.sk").feed() == FED
    assert Sent(etc_dir, EVA, "X@EXAMPLE.SK", "x@bücher.sk", f"x@{BOOKS}").feed() == []
    assert Sent(etc_dir, "x@sub.other.sk").feed() == [(f"user:{JANO}", ["x@sub.other.sk"], 365)]


def test_what_names_no_mailbox_is_skipped(etc_dir: Path) -> None:
    assert Sent(etc_dir, "postmaster", "x@[203.0.113.7]", "x@[IPv6:2001:db8::1]",
                Address("x", "a..b"), PARTNER).feed() == FED
    assert Sent(etc_dir, "postmaster").feed() == []


def test_the_recipients_are_stored_normalised_and_once(etc_dir: Path) -> None:
    assert Sent(etc_dir, "Partner@Firma.SK", "x@GROß.example", "partner@firma.sk.", PARTNER,
                '"a@b"@firma.sk').feed() == [
        (f"user:{JANO}", [PARTNER, "x@xn--gro-7ka.example", '"a@b"@firma.sk'], 365)]


# --- errors and cost --------------------------------------------------------------------------


@pytest.mark.parametrize("broken", ["lists", "policies", "domains"])
def test_an_error_feeds_nothing_and_names_no_address(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
        broken: str) -> None:
    caplog.set_level(logging.DEBUG)
    sent = Sent(etc_dir)

    def fail(*args: object) -> object:
        raise RuntimeError(PARTNER)
    assert sent.ctx.services is not None
    if broken == "lists":
        monkeypatch.setattr(sent.lists, "note_sent", fail)
    elif broken == "policies":
        monkeypatch.setattr(sent.policies, "for_recipient", fail)
    else:
        monkeypatch.setattr(sent.ctx.services, "domains", fail)
    assert feed_whitelist(sent.ctx, sent.policies) == ()
    assert sent.health == ["check_error"]
    [record] = caplog.records
    assert record.levelno == logging.WARNING
    assert record.getMessage() == "s=s1 auto-whitelist failed: RuntimeError"
    assert PARTNER not in caplog.text

    monkeypatch.setattr(sent.ctx.services, "health", fail)  # not even then
    assert feed_whitelist(sent.ctx, sent.policies) == ()


def feed_time(etc_dir: Path, *rcpts: str, header: str = "") -> float:
    """The best of three, in seconds."""
    times = []
    for _ in range(3):
        sent = Sent(etc_dir, *rcpts, header=header)
        started = time.perf_counter()
        feed_whitelist(sent.ctx, sent.policies)
        times.append(time.perf_counter() - started)
    return min(times)


def test_fifty_recipients_cost_little(etc_dir: Path) -> None:
    assert feed_time(etc_dir, *(f"p{n}@firma{n}.example" for n in range(50))) < scaled(0.005)


@pytest.mark.parametrize("header", [
    "Precedence: " + "(" * 250_000, "Auto-Submitted: " + "\\" * 250_000,
    "Auto-Submitted: no (" + "x\r\n " * 60_000 + ")", "Precedence:a\r\n" * 18_000,
    "Auto-Submitted: no\r\n" * 12_000, f"Precedence: a({'()' * 490})\r\n" * 255,
    f"Content-Type: a({'()' * 489})\r\n" * 255,
    "Content-Type: application/pkcs7-mime" + "; smime-type=" * 18_000],
    ids=lambda header: header[:24])
def test_a_full_header_costs_little(etc_dir: Path, header: str) -> None:
    """A header holds at most 256 KiB, and it is read on the event loop."""
    assert len(header) < 256 * 1024
    assert feed_time(etc_dir, header=header) < scaled(0.05)
