# SPDX-License-Identifier: GPL-3.0-or-later
"""How far a message is trusted (spec 4.3) and the gate that tells the engine (5.1, 5.5)."""
from __future__ import annotations

import asyncio
import dataclasses
import io
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple, cast

import pytest
from hypothesis import event, example, given, settings
from hypothesis import strategies as st

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, SpfResult
from asspng.checks import statewait as statewait_module
from asspng.checks import trust as trust_module
from asspng.checks.backscatter import BackscatterCheck
from asspng.checks.base import CheckContext, CheckResult, Phase, TrustOutcome, wait_budget
from asspng.checks.coverage import Level
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.identity import Evidence, Identities, Status
from asspng.checks.message import parse_message
from asspng.checks.trust import Trust, grade, outlook
from asspng.lists.index import ListIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.net.ipnet import parse_ip
from asspng.replies.sent import UNKNOWN, Sent, mark, remember
from asspng.replies.tokens import GRACE_S, TOKEN_FIELD, TokenKey, TokenKeys, Tokens, day_of
from asspng.smtp.address import Address, parse_path
from asspng.smtp.headers import split_header
from asspng.state.base import StateError, StateStore
from asspng.state.memory_store import MemoryStore
from tests.conftest import MINIMAL_SYSTEM_TOML, FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_dnsbl import IP, DnsblEnv, Records, make
from tests.unit.checks.test_engine import Stub

PASS, NONE, FAIL = Status.PASS, Status.NONE, Status.FAIL
NOW = 1_000_000.0
JANO, EVA, OUT = "jano@example.com", "eva@example.com", "x@other.example"
SERVER = "server"
USER = f"user:{JANO}"
DOMAIN = "domain:example.com"
PARTNER, LIST = "partner@firma.sk", "list@l.sk"
IDS = Identities(envelope="bounce@firma.sk", raw_envelope="bounce@firma.sk", author=PARTNER)
LISTED = Identities("list-bounces@l.sk", "list-bounces@l.sk", PARTNER, LIST)
NET = "8.8.4.4/32"
KEY = f"trust:net:{NET}"
MESSAGE_ID = "1@example.com"
REPLY = f"In-Reply-To: <{MESSAGE_ID}>\r\n"


def entry(text: str, *, auto: bool = False, expires_at: float | None = None) -> ListEntry:
    """``"<list> <pattern> <scope>"``."""
    name, pattern, scope = text.split()
    return ListEntry(ListName(name), pattern, scope, auto=auto, expires_at=expires_at)


def proof(envelope: Status = FAIL, author: Status = FAIL, posted: bool = False,
          dmarc_failed: bool = False) -> Evidence:
    return Evidence(envelope, author, posted, dmarc_failed)


def graded(entries: Iterable[str | ListEntry], evidence: Evidence, *, ids: Identities = IDS,
           mailboxes: Sequence[str] = (JANO,), ip: str | None = IP, sent: Sent = Sent()
           ) -> TrustOutcome:
    index = ListIndex(entry(item) if isinstance(item, str) else item for item in entries)
    return grade(index, ids, None if ip is None else parse_ip(ip), mailboxes, evidence, NOW, sent)


def wrote(*messages: tuple[str, str]) -> Sent:
    """The memory of ``(mailbox, domain)`` messages under one Message-ID; the domain "" stands
    for one that no person wrote."""
    return Sent({MESSAGE_ID: frozenset(
        found for mailbox, domain in messages
        for found in (mark(MESSAGE_ID, mailbox),
                      *([mark(MESSAGE_ID, mailbox, domain)] if domain else [])))})


# --- the rule ---------------------------------------------------------------------------------


class Row(NamedTuple):
    entries: Sequence[str | ListEntry]
    evidence: Evidence
    level: Level
    label: str
    protects: bool = False
    ids: Identities = IDS
    mailboxes: Sequence[str] = (JANO,)
    ip: str | None = IP


WHITE, NOPROC = f"whitelist {PARTNER} {USER}", f"noprocessing {PARTNER} {USER}"
SRS = Identities("partner@firma.sk", "srs0=h=t=firma.sk=partner@fwd.sk", "x@y.sk")
BY_ESP = Identities("bounce@esp.sk", "bounce@esp.sk", PARTNER)

ROWS = {
    # one address identity, each status
    "author pass": Row([WHITE], proof(PASS, PASS), Level.WHITELIST, "whitelist(author,user)",
                       True),
    "author none": Row([WHITE], proof(author=NONE), Level.BONUS, "bonus(author,user)"),
    "author fail": Row([WHITE], proof(envelope=PASS), Level.NONE, "none(author:fail)"),
    "noprocessing pass": Row([NOPROC], proof(PASS, PASS), Level.NOPROCESSING,
                             "noprocessing(author,user)", True),
    "noprocessing none": Row([NOPROC], proof(author=NONE), Level.BONUS, "bonus(author,user)"),
    "envelope pass": Row([f"whitelist bounce@firma.sk {DOMAIN}"], proof(envelope=PASS),
                         Level.WHITELIST, "whitelist(envelope,domain)", True),
    "envelope none": Row([f"whitelist bounce@firma.sk {SERVER}"], proof(envelope=NONE),
                         Level.BONUS, "bonus(envelope,server)"),
    "envelope fail": Row([f"whitelist bounce@firma.sk {SERVER}"], proof(author=PASS),
                         Level.NONE, "none(envelope:fail)"),
    "an automatic entry": Row([entry(WHITE, auto=True, expires_at=NOW + 1)], proof(PASS, PASS),
                              Level.WHITELIST, "whitelist(author,user)", True),
    "an expired entry": Row([entry(WHITE, expires_at=NOW)], proof(PASS, PASS), Level.NONE,
                            "none"),
    "no entry": Row([], proof(PASS, PASS), Level.NONE, "none"),
    "another list": Row([f"redlist {PARTNER} {USER}", f"nodelayip {NET} server"],
                        proof(PASS, PASS), Level.NONE, "none"),
    # only SPF ties a sender to the network that delivers the message (ruling P31)
    "author proved by DKIM alone": Row([WHITE], proof(author=PASS), Level.WHITELIST,
                                       "whitelist(author,user)"),
    "author, envelope without SPF": Row([WHITE], proof(NONE, PASS), Level.WHITELIST,
                                        "whitelist(author,user)"),
    "author, proved envelope of another domain": Row(
        [WHITE], proof(PASS, PASS), Level.WHITELIST, "whitelist(author,user)", ids=BY_ESP),
    "author, proved envelope of a subdomain": Row(
        [WHITE], proof(PASS, PASS), Level.WHITELIST, "whitelist(author,user)",
        ids=Identities("b@mail.firma.sk", "b@mail.firma.sk", PARTNER)),
    "author, sent on by a forwarder in his domain": Row(
        [WHITE], proof(PASS, PASS), Level.WHITELIST, "whitelist(author,user)",
        ids=Identities("x@y.sk", "srs0=h=t=y.sk=x@firma.sk", PARTNER)),
    "author none, envelope pass": Row([WHITE], proof(PASS, NONE), Level.BONUS,
                                      "bonus(author,user)"),
    "author and the listed envelope of another domain": Row(
        [WHITE, f"whitelist @esp.sk {USER}"], proof(PASS, PASS), Level.WHITELIST,
        "whitelist(author,user)", True, ids=BY_ESP),
    "author and envelope of another domain in two mailboxes": Row(
        [WHITE, f"whitelist @esp.sk user:{EVA}"], proof(PASS, FAIL), Level.NONE,
        "none(author:fail)", True, ids=BY_ESP, mailboxes=(JANO, EVA)),
    "list, envelope not proved": Row(  # ``gather`` never says so
        [f"whitelist {LIST} {USER}"], proof(posted=True), Level.WHITELIST,
        "whitelist(list,user)", ids=LISTED),
    # the order of the identities in the label
    "author before envelope": Row(["whitelist @firma.sk server"], proof(PASS, PASS),
                                  Level.WHITELIST, "whitelist(author,server)", True),
    "envelope when only it passes": Row(["whitelist @firma.sk server"], proof(PASS, FAIL),
                                        Level.WHITELIST, "whitelist(envelope,server)", True),
    "the best level, not the first": Row(
        [WHITE, "noprocessing bounce@firma.sk server"], proof(PASS, PASS),
        Level.NOPROCESSING, "noprocessing(envelope,server)", True),
    "envelope before list": Row([f"whitelist @l.sk {DOMAIN}", f"whitelist {LIST} {DOMAIN}"],
                                proof(PASS, FAIL, True), Level.WHITELIST,
                                "whitelist(envelope,domain)", True, ids=LISTED),
    "list before network": Row([f"whitelist {LIST} {USER}", f"whitelistip {NET} server"],
                               proof(PASS, FAIL, True), Level.WHITELIST, "whitelist(list,user)",
                               True, ids=LISTED),
    "none names the author first": Row([WHITE, "whitelist bounce@firma.sk server"], proof(),
                                       Level.NONE, "none(author:fail)"),
    "none names the first with an entry": Row(
        [f"whitelist {LIST} {USER}", "whitelist list-bounces@l.sk server"], proof(),
        Level.NONE, "none(envelope:fail)", ids=LISTED),
    # the blacklist
    "blacklisted author": Row(
        [f"blacklist {PARTNER} server", "noprocessing bounce@firma.sk server",
         f"noprocessingip {NET} server"], proof(PASS, PASS), Level.NONE, "none(blacklist)"),
    "blacklisted envelope": Row([WHITE, "blacklist bounce@firma.sk server"], proof(PASS, PASS),
                                Level.NONE, "none(blacklist)"),
    "blacklisted forwarder": Row(  # ruling P29: the envelope as sent
        ["whitelist x@y.sk server", "blacklist @fwd.sk server"], proof(PASS, PASS),
        Level.NONE, "none(blacklist)", ids=SRS),
    # ruling P33: an entry for the decoded address wins over the envelope as sent
    "an exception for the original sender beats a listed forwarder": Row(
        [f"whitelist partner@firma.sk {USER}", "blacklist @fwd.sk server"], proof(author=PASS),
        Level.WHITELIST, "whitelist(author,user)",
        ids=dataclasses.replace(SRS, author=PARTNER)),
    "an automatic entry of the original sender does not beat a listed forwarder": Row(  # P34
        [entry(f"whitelist partner@firma.sk {USER}", auto=True, expires_at=NOW + 1),
         "blacklist @fwd.sk server"], proof(author=PASS), Level.NONE, "none(blacklist)",
        ids=dataclasses.replace(SRS, author=PARTNER)),
    "an exception for the original sender beats its BATV form": Row(
        ["blacklist @firma.sk server", f"whitelist partner@firma.sk {USER}"], proof(PASS),
        Level.WHITELIST, "whitelist(envelope,user)", True,
        ids=Identities("partner@firma.sk", "prvs=1234=partner@firma.sk", "x@y.sk")),
    "a narrower entry beats the blacklist": Row(
        ["blacklist @firma.sk server", WHITE, f"whitelist bounce@firma.sk {USER}"],
        proof(PASS, PASS), Level.WHITELIST, "whitelist(author,user)", True),
    "a listed forwarder gives nothing": Row(
        ["whitelist @fwd.sk server"], proof(PASS, PASS), Level.NONE, "none", ids=SRS),
    # networks
    "noprocessingip": Row([f"noprocessingip {NET} server"], proof(dmarc_failed=True),
                          Level.NETWORK, "noprocessing(network,server)"),
    "whitelistip": Row([f"whitelistip 8.8.0.0/16 {USER}"], proof(), Level.WHITELIST,
                       "whitelist(network,user)"),
    "blacklistip": Row([WHITE, f"blacklistip {NET} server"], proof(PASS, PASS),
                       Level.WHITELIST, "whitelist(author,user)", True),
    "only blacklistip": Row([f"blacklistip {NET} server"], proof(PASS, PASS), Level.NONE,
                            "none"),
    "an unknown origin": Row([f"noprocessingip {NET} server"], proof(), Level.NONE, "none",
                             ip=None),
    "the network is best, the author protects": Row(
        [WHITE, f"noprocessingip {NET} server"], proof(PASS, PASS), Level.NETWORK,
        "noprocessing(network,server)", True),
    "only proof protects": Row([WHITE, f"noprocessingip {NET} server"], proof(author=NONE),
                               Level.NETWORK, "noprocessing(network,server)"),
    # DMARC
    "noprocessing author, DMARC failed": Row(
        [NOPROC], proof(PASS, PASS, dmarc_failed=True), Level.NONE, "none(author:fail)"),
    "noprocessingip, DMARC failed": Row(
        [NOPROC, f"noprocessingip {NET} server"], proof(PASS, PASS, dmarc_failed=True),
        Level.NETWORK, "noprocessing(network,server)"),
    "status none, DMARC failed": Row([WHITE], proof(NONE, NONE, dmarc_failed=True), Level.NONE,
                                     "none(author:fail)"),
    "envelope, DMARC failed": Row(
        ["whitelist @firma.sk server"], proof(PASS, FAIL, dmarc_failed=True), Level.NONE,
        "none(author:fail)"),
    # the mailing list
    "list, DMARC failed": Row([f"whitelist {LIST} {USER}"], proof(PASS, FAIL, True, True),
                              Level.WHITELIST, "whitelist(list,user)", True, ids=LISTED),
    "noprocessing list": Row([f"noprocessing {LIST} server"], proof(PASS, FAIL, True),
                             Level.NOPROCESSING, "noprocessing(list,server)", True, ids=LISTED),
    "list not proved": Row([f"whitelist {LIST} {USER}"], proof(PASS, PASS), Level.NONE,
                           "none(list:fail)", ids=LISTED),
    "list, automatic entry": Row(  # ruling P25
        [entry(f"whitelist {LIST} {USER}", auto=True, expires_at=NOW + 1)],
        proof(PASS, FAIL, True, True), Level.NONE, "none", ids=LISTED),
    "list, entry for the domain": Row(
        ["whitelist @l.sk server"], proof(PASS, FAIL, True, True), Level.NONE,
        "none(envelope:fail)", ids=LISTED),
    "list, entry for the parent domain": Row(
        ["noprocessing @.l.sk server"], proof(PASS, FAIL, True, True), Level.NONE,
        "none(envelope:fail)", ids=LISTED),
    "blacklisted list": Row([f"blacklist {LIST} server"], proof(PASS, FAIL, True), Level.NONE,
                            "none", ids=LISTED),
    # several recipients: the lowest level
    "one of two has no entry": Row([WHITE], proof(PASS, PASS), Level.NONE, "none(recipients)",
                                   True, mailboxes=(JANO, EVA)),
    "the first of two has no entry": Row(
        [WHITE], proof(PASS, PASS), Level.NONE, "none(recipients)", True, mailboxes=(EVA, JANO)),
    "one of two has no entry, trust through the network": Row(
        [f"whitelistip {NET} {USER}"], proof(PASS, PASS), Level.NONE, "none(recipients)",
        mailboxes=(JANO, EVA)),
    "neither of two has an entry": Row([f"whitelist {PARTNER} user:{OUT}"], proof(PASS, PASS),
                                       Level.NONE, "none", mailboxes=(JANO, EVA)),
    # what no evidence could change is named before a failure
    "no entry and a failure": Row([WHITE], proof(), Level.NONE, "none(recipients)",
                                  mailboxes=(JANO, EVA)),
    "a blacklist and a failure": Row(
        [WHITE, f"blacklist {PARTNER} user:{EVA}"], proof(), Level.NONE, "none(blacklist)",
        mailboxes=(JANO, EVA)),
    "no entry and a blacklist": Row(
        [WHITE, f"blacklist {PARTNER} user:{EVA}"], proof(PASS, PASS), Level.NONE,
        "none(blacklist)", True, mailboxes=(JANO, OUT, EVA)),
    "one of two fails": Row(
        [WHITE, f"whitelist bounce@firma.sk user:{EVA}"], proof(PASS, FAIL), Level.NONE,
        "none(author:fail)", True, mailboxes=(EVA, JANO)),
    "both fail": Row(
        [WHITE, f"whitelist bounce@firma.sk user:{EVA}"], proof(), Level.NONE,
        "none(envelope:fail)", mailboxes=(EVA, JANO)),
    "whitelist and noprocessing": Row(
        [WHITE, f"noprocessing {PARTNER} user:{EVA}"], proof(PASS, PASS), Level.WHITELIST,
        "whitelist(author,user)", True, mailboxes=(EVA, JANO)),
    "bonus and network": Row(
        [f"whitelist bounce@firma.sk {USER}", f"noprocessingip {NET} domain:other.example"],
        proof(NONE, FAIL), Level.BONUS, "bonus(envelope,user)", mailboxes=(OUT, JANO)),
    "one of two blacklists": Row(
        [f"whitelist {PARTNER} server", f"blacklist @firma.sk user:{EVA}"], proof(PASS, PASS),
        Level.NONE, "none(blacklist)", True, mailboxes=(JANO, EVA)),
    "one of two protects": Row(
        [WHITE, f"whitelist bounce@firma.sk user:{EVA}"], proof(PASS, NONE), Level.BONUS,
        "bonus(author,user)", True, mailboxes=(EVA, JANO)),
    "no recipient": Row([WHITE], proof(PASS, PASS), Level.NONE, "none", mailboxes=()),
    # no identity
    "no identity": Row(["whitelist @firma.sk server", "blacklist @x.sk server"],
                       proof(PASS, PASS, True), Level.NONE, "none", ids=Identities()),
}


@pytest.mark.parametrize("row", ROWS.values(), ids=list(ROWS))
def test_grade(row: Row) -> None:
    found = graded(row.entries, row.evidence, ids=row.ids, mailboxes=row.mailboxes, ip=row.ip)
    assert (found.level, found.label, found.protects) == (row.level, row.label, row.protects)
    assert bool(found.entries) is (row.level is not Level.NONE)


@pytest.mark.parametrize("entries, evidence, mailboxes, used", [
    # only the entry that the label names, not another identity's
    ([WHITE, "whitelist bounce@firma.sk server"], proof(PASS, PASS), (JANO,), [WHITE]),
    ([WHITE, "noprocessing bounce@firma.sk server"], proof(PASS, PASS), (JANO,),
     ["noprocessing bounce@firma.sk server"]),
    # once, however many mailboxes it decided for
    ([f"whitelist {PARTNER} server"], proof(PASS, PASS), (JANO, EVA, OUT),
     [f"whitelist {PARTNER} server"]),
    # each mailbox its own, also one that is above the message's level
    ([WHITE, f"noprocessing {PARTNER} user:{EVA}"], proof(PASS, PASS), (JANO, EVA),
     [WHITE, f"noprocessing {PARTNER} user:{EVA}"]),
    ([f"noprocessingip {NET} server"], proof(), (JANO,), [f"noprocessingip {NET} server"]),
    ([WHITE], proof(author=NONE), (JANO,), [WHITE]),
    # none when the message is not trusted
    ([WHITE], proof(PASS, PASS), (JANO, EVA), []),
    ([WHITE], proof(), (JANO,), []),
])
def test_entries_used(entries: list[str], evidence: Evidence, mailboxes: tuple[str, ...],
                      used: list[str]) -> None:
    assert graded(entries, evidence, mailboxes=mailboxes).entries == tuple(map(entry, used))


# --- replies (spec 4.3 and 8.2) ---------------------------------------------------------------

COLLEAGUE = "jan.novak@firma.sk"
FROM_COLLEAGUE = Identities(COLLEAGUE, COLLEAGUE, COLLEAGUE)
BOUNCES = Identities("bounce@firma.sk", "bounce@firma.sk", COLLEAGUE)
BY_ENVELOPE = Identities(COLLEAGUE, COLLEAGUE, "x@y.sk")
BY_AUTHOR = Identities("bounce@esp.sk", "bounce@esp.sk", COLLEAGUE)
BACKSLASHES = Identities(  # from MAIL FROM:<prvs=\=srs0=h=t=firma.sk=jan@evil.sk>
    "jan@firma.sk", r"prvs=\=srs0=h=t=firma.sk=jan@evil.sk", "x@y.sk")
WROTE = wrote((JANO, "firma.sk"))
ANSWERED = TrustOutcome(Level.WHITELIST, "whitelist(reply,user)")
UNPROVED = TrustOutcome(Level.NONE, "none(reply:fail)")
NOTHING = TrustOutcome(Level.NONE, "none")


def test_a_colleague_may_answer() -> None:
    """jano wrote to info@firma.sk. No hit is counted and no network is protected: the secret is
    only a Message-ID."""
    assert graded([], proof(PASS, PASS), ids=FROM_COLLEAGUE, sent=WROTE) == ANSWERED
    assert graded([], proof(PASS, PASS), ids=FROM_COLLEAGUE) == NOTHING


class Answer(NamedTuple):
    ids: Identities
    evidence: Evidence
    outcome: TrustOutcome
    sent: Sent = WROTE
    mailboxes: Sequence[str] = (JANO,)
    entries: Sequence[str] = ()


def by_entry(level: Level, label: str, used: str, protects: bool = False) -> TrustOutcome:
    return TrustOutcome(level, label, protects, (entry(used),))


ANSWERS = {
    # either identity, and only when it is proved: status none is no bonus
    "the author is proved": Answer(BY_AUTHOR, proof(NONE, PASS), ANSWERED),
    "the envelope is proved": Answer(BY_ENVELOPE, proof(PASS, FAIL), ANSWERED),
    "one of the two is proved": Answer(FROM_COLLEAGUE, proof(PASS, FAIL), ANSWERED),
    "the author has status none": Answer(BY_AUTHOR, proof(PASS, NONE), UNPROVED),
    "the author fails": Answer(BY_AUTHOR, proof(PASS, FAIL), UNPROVED),
    "the envelope has status none": Answer(BY_ENVELOPE, proof(NONE, PASS), UNPROVED),
    "the envelope fails": Answer(BY_ENVELOPE, proof(FAIL, PASS), UNPROVED),
    "DMARC failed": Answer(FROM_COLLEAGUE, proof(PASS, PASS, dmarc_failed=True), UNPROVED),
    "no identity": Answer(Identities(), proof(PASS, PASS, True), NOTHING),
    # exactly the domain that the message went to
    "a subdomain": Answer(Identities("x@sub.firma.sk", "x@sub.firma.sk", "x@sub.firma.sk"),
                          proof(PASS, PASS), NOTHING),
    "the parent domain": Answer(FROM_COLLEAGUE, proof(PASS, PASS), NOTHING,
                                wrote((JANO, "sub.firma.sk"))),
    "another domain": Answer(Identities("x@firma.com", "x@firma.com", "x@firma.com"),
                             proof(PASS, PASS), NOTHING),
    # only the mailbox that wrote, and only what a person wrote
    "another user wrote": Answer(FROM_COLLEAGUE, proof(PASS, PASS), NOTHING,
                                 wrote((EVA, "firma.sk"))),
    "a web form wrote": Answer(FROM_COLLEAGUE, proof(PASS, PASS), NOTHING, wrote((JANO, ""))),
    "the store did not answer": Answer(FROM_COLLEAGUE, proof(PASS, PASS), NOTHING, UNKNOWN),
    "two recipients, one wrote": Answer(
        FROM_COLLEAGUE, proof(PASS, PASS), TrustOutcome(Level.NONE, "none(recipients)"),
        mailboxes=(JANO, EVA)),
    "two recipients, the second wrote": Answer(
        FROM_COLLEAGUE, proof(PASS, PASS), TrustOutcome(Level.NONE, "none(recipients)"),
        mailboxes=(EVA, JANO)),
    "two recipients, both wrote": Answer(
        FROM_COLLEAGUE, proof(PASS, PASS), ANSWERED, wrote((JANO, "firma.sk"), (EVA, "firma.sk")),
        (JANO, EVA)),
    # the envelope counts as the address that SPF proved: in an SRS address that is a forwarder
    "BATV": Answer(Identities(COLLEAGUE, f"prvs=1234={COLLEAGUE}", "x@y.sk"), proof(PASS, FAIL),
                   ANSWERED),
    "SRS, decoded to the domain": Answer(SRS, proof(PASS, FAIL), NOTHING),
    "SRS, decoded, with a forged author": Answer(
        dataclasses.replace(SRS, author=COLLEAGUE), proof(PASS, FAIL), UNPROVED),
    "SRS, decoded, with a proved author": Answer(
        dataclasses.replace(SRS, author=COLLEAGUE), proof(FAIL, PASS), ANSWERED),
    "SRS behind a BATV tag of backslashes": Answer(
        BACKSLASHES, proof(PASS, FAIL), NOTHING),
    "the same, with a forged author": Answer(
        dataclasses.replace(BACKSLASHES, author=COLLEAGUE), proof(PASS, FAIL), UNPROVED),
    "SRS, sent on by the domain": Answer(SRS, proof(PASS, FAIL), NOTHING,
                                         wrote((JANO, "fwd.sk"))),
    "SRS that cannot be decoded": Answer(
        Identities("srs0=h=t@firma.sk", "srs0=h=t@firma.sk", "x@y.sk"), proof(PASS, FAIL),
        NOTHING),
    # next to the lists
    "a blacklisted author": Answer(FROM_COLLEAGUE, proof(PASS, PASS),
                                   TrustOutcome(Level.NONE, "none(blacklist)"),
                                   entries=[f"blacklist {COLLEAGUE} {USER}"]),
    "a blacklisted envelope": Answer(BY_ENVELOPE, proof(PASS, PASS),
                                     TrustOutcome(Level.NONE, "none(blacklist)"),
                                     entries=["blacklist @firma.sk server"]),
    "a whitelisted author": Answer(
        FROM_COLLEAGUE, proof(PASS, PASS),
        by_entry(Level.WHITELIST, "whitelist(author,user)", f"whitelist {COLLEAGUE} {USER}", True),
        entries=[f"whitelist {COLLEAGUE} {USER}"]),
    "an entry for noprocessing": Answer(
        FROM_COLLEAGUE, proof(PASS, PASS),
        by_entry(Level.NOPROCESSING, "noprocessing(author,server)",
                 "noprocessing @firma.sk server", True),
        entries=["noprocessing @firma.sk server"]),
    "a whitelisted network": Answer(
        FROM_COLLEAGUE, proof(PASS, PASS),
        by_entry(Level.WHITELIST, "whitelist(network,server)", f"whitelistip {NET} server"),
        entries=[f"whitelistip {NET} server"]),
    "a whitelisted author who is not proved": Answer(
        BOUNCES, proof(PASS, FAIL), ANSWERED, entries=[f"whitelist {COLLEAGUE} {USER}"]),
    "a reply is better than a bonus": Answer(
        BY_ENVELOPE, proof(PASS, NONE), ANSWERED, entries=[f"noprocessing x@y.sk {USER}"]),
    "nothing is proved, the entry is named first": Answer(
        BOUNCES, proof(), TrustOutcome(Level.NONE, "none(author:fail)"),
        entries=[f"whitelist {COLLEAGUE} {USER}"]),
}


@pytest.mark.parametrize("answer", ANSWERS.values(), ids=list(ANSWERS))
def test_an_answer(answer: Answer) -> None:
    assert graded(answer.entries, answer.evidence, ids=answer.ids, mailboxes=answer.mailboxes,
                  sent=answer.sent) == answer.outcome


@pytest.mark.parametrize("ids, sent, mailboxes, expected", [
    (FROM_COLLEAGUE, WROTE, (JANO,), (True, True)),
    (FROM_COLLEAGUE, WROTE, (JANO, EVA), (True, False)),  # eva gives nothing, so no level
    (FROM_COLLEAGUE, UNKNOWN, (JANO,), (False, False)),
    (FROM_COLLEAGUE, wrote((JANO, "")), (JANO,), (False, False)),
    (SRS, WROTE, (JANO,), (False, False)),
], ids=["a reply", "to another one, too", "unknown", "a web form", "SRS"])
def test_the_outlook_of_a_reply(ids: Identities, sent: Sent, mailboxes: tuple[str, ...],
                                expected: tuple[bool, bool]) -> None:
    """Without any entry only the proof of the reply can change the level."""
    assert outlook(ListIndex(), ids, parse_ip(IP), mailboxes, NOW, sent) == expected


ADDRESS_LISTS = ["whitelist", "noprocessing", "blacklist", "redlist"]
ADDRESSES = [PARTNER, "bounce@firma.sk", LIST, "list-bounces@l.sk", "x@y.sk"]
PATTERNS = [*ADDRESSES, "@firma.sk", "@.firma.sk", "@l.sk", "@.sk", "@y.sk"]
ENTRIES = st.builds(
    lambda name, pattern, scope, auto: ListEntry(ListName(name), pattern, scope, auto=auto),
    st.sampled_from(ADDRESS_LISTS), st.sampled_from(PATTERNS),
    st.sampled_from([SERVER, DOMAIN, USER, f"user:{EVA}"]), st.booleans())
IP_ENTRIES = st.builds(
    lambda name, pattern, scope: ListEntry(ListName(name), pattern, scope),
    st.sampled_from(["whitelistip", "noprocessingip", "blacklistip", "nodelayip"]),
    st.sampled_from([NET, "8.8.0.0/16", "10.0.0.0/8"]), st.sampled_from([SERVER, DOMAIN, USER]))
IDENTITIES = st.builds(Identities, st.sampled_from(["", *ADDRESSES]),
                       st.sampled_from(["", *ADDRESSES, SRS.raw_envelope]),
                       *[st.sampled_from(["", *ADDRESSES])] * 2)
MAILBOXES = st.lists(st.sampled_from([JANO, EVA, OUT]), min_size=1, max_size=3)
STATUS = st.sampled_from(Status)
SENT = st.lists(st.tuples(st.sampled_from([JANO, EVA, OUT]),
                          st.sampled_from(["firma.sk", "l.sk", "y.sk", "fwd.sk", ""])),
                max_size=4).map(lambda messages: wrote(*messages))


@given(st.lists(ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.sampled_from([NONE, FAIL]), st.sampled_from([NONE, FAIL]), st.booleans(), SENT)
def test_nothing_forged_reaches_whitelist(
        entries: list[ListEntry], ids: Identities, mailboxes: list[str], envelope: Status,
        author: Status, dmarc_failed: bool, sent: Sent) -> None:
    """Invariant 4 of spec 11."""
    evidence = Evidence(envelope, author, False, dmarc_failed)
    found = graded(entries, evidence, ids=ids, mailboxes=mailboxes, sent=sent)
    assert found.level <= Level.BONUS and not found.protects
    if dmarc_failed:
        assert found.level is Level.NONE
    # an answer without a proof gives nothing at all
    assert found.level is graded(entries, evidence, ids=ids, mailboxes=mailboxes).level


@given(st.lists(ENTRIES | IP_ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.builds(Evidence, STATUS, STATUS, st.booleans(), st.booleans()), SENT)
def test_an_answer_only_adds_the_level_whitelist(
        entries: list[ListEntry], ids: Identities, mailboxes: list[str], evidence: Evidence,
        sent: Sent) -> None:
    for mailbox in mailboxes:
        without = graded(entries, evidence, ids=ids, mailboxes=[mailbox])
        found = graded(entries, evidence, ids=ids, mailboxes=[mailbox], sent=sent)
        if found.level is Level.NONE:
            assert without.level is Level.NONE
        elif found != without:
            assert without.level < Level.WHITELIST
            assert found == dataclasses.replace(ANSWERED, protects=without.protects)
        assert found.protects is without.protects  # it never protects a network


LABEL = re.compile(r"(bonus|whitelist|noprocessing)\((author|envelope|list|network),"
                   r"(user|domain|server)\)|whitelist\(reply,user\)"
                   r"|none(\((author|envelope|list|reply):fail\)|\((blacklist|recipients)\))?")


@given(st.lists(ENTRIES | IP_ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.builds(Evidence, STATUS, STATUS, st.booleans(), st.booleans()), SENT)
def test_a_label_never_holds_an_address(entries: list[ListEntry], ids: Identities,
                                        mailboxes: list[str], evidence: Evidence, sent: Sent
                                        ) -> None:
    found = graded(entries, evidence, ids=ids, mailboxes=mailboxes, sent=sent)
    assert LABEL.fullmatch(found.label), found.label
    assert found.label.startswith("none") is (found.level is Level.NONE)
    assert all(graded(entries, evidence, ids=ids, mailboxes=[mailbox], sent=sent).level
               >= found.level for mailbox in mailboxes)


@settings(max_examples=500)
@given(st.lists(ENTRIES | IP_ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.builds(Evidence, STATUS, STATUS, st.booleans(), st.booleans()), SENT)
@example([entry(WHITE)], BY_ESP, [JANO], proof(author=PASS), Sent())  # it protects nothing
@example([entry(f"whitelistip {NET} {USER}"), entry(WHITE)], BY_ESP, [JANO], proof(PASS, PASS),
         Sent())
@example([], BY_AUTHOR, [JANO], proof(author=PASS), WROTE)
@example([entry(f"whitelistip {NET} {USER}")], BY_AUTHOR, [JANO], proof(author=PASS), WROTE)
def test_the_outlook_knows_what_evidence_can_change(
        entries: list[ListEntry], ids: Identities, mailboxes: list[str],
        evidence: Evidence, sent: Sent) -> None:
    """The gate asks before the evidence is known. What it says must hold whatever the evidence
    turns out to be: nobody trusts the message, or its level and protection are certain."""
    def result(given: Evidence, *to: str) -> tuple[Level, bool]:
        found = graded(entries, given, ids=ids, mailboxes=to or mailboxes, sent=sent)
        return found.level, found.protects

    possible, undecided = outlook(ListIndex(entries), ids, parse_ip(IP), mailboxes, NOW, sent)
    best, worst = proof(PASS, PASS, bool(ids.list)), proof(dmarc_failed=True)
    assert possible is any(result(best, one)[0] > Level.NONE for one in mailboxes)
    assert undecided is (result(best) != result(worst))
    if not possible:
        assert result(evidence) == (Level.NONE, False)
    if not undecided:
        assert result(evidence) == result(worst)


# --- the gate ---------------------------------------------------------------------------------


class CountingClock(FakeClock):
    """``calls`` counts the readings."""

    calls = 0

    def now(self) -> float:
        self.calls += 1
        return super().now()


class GateEnv:
    """A message of ``partner@firma.sk`` to jano with its SPF and DKIM results."""

    def __init__(self, etc_dir: Path, *entries: str | ListEntry, header: str | None = None,
                 records: Records | None = None, spf: str = "pass",
                 policy: dict[str, object] | None = None, **system: object) -> None:
        self.clock = CountingClock(NOW)
        self.env: DnsblEnv = make(etc_dir, self.clock, records, policy, **system)
        self.ctx, self.txn, self.dns = self.env.ctx, self.env.txn, self.env.dns
        self.env.session.net_key = NET
        assert self.ctx.services is not None
        self.lists = Lists(clock=self.clock.now)
        for item in entries:
            self.lists.index.put(entry(item) if isinstance(item, str) else item)
        self.ctx.services = dataclasses.replace(
            self.ctx.services, psl=PublicSuffixList.parse("sk\nexample\ncom\n"), lists=self.lists)
        self.txn.mail_from = parse_path(f"<{PARTNER}>")
        self.txn.recipients = [Address("Jano", "Example.com")]
        self.txn.header = (f"From: {PARTNER}\r\n" if header is None else header).encode()
        self.txn.auth.spf = SpfResult(spf, "firma.sk", "mailfrom")
        self.txn.auth.dkim = []
        self.gate = Trust()

    def hits(self) -> dict[str, int]:
        batch = self.lists.take()
        return {} if batch is None else {
            " ".join(key): count for key, (count, _) in batch.hits.items()}

    async def settled(self) -> TrustOutcome:
        assert await self.gate.candidate(self.ctx)
        return await self.gate.settle(self.ctx)

    async def marked(self) -> dict[str, str]:
        return await self.ctx.state.get_hash(KEY)


SPF = {("firma.sk", "TXT"): ["v=spf1 ip4:8.8.4.4 -all"]}


async def test_a_message_with_an_entry_is_a_candidate(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE)
    assert await env.gate.candidate(env.ctx) is True
    assert env.hits() == {}  # nothing is decided yet


@pytest.mark.parametrize("change", [
    lambda env: setattr(env.ctx.session, "trusted", True),
    lambda env: setattr(env.ctx.session, "auth_user", "jano"),
    lambda env: setattr(env.ctx, "services", None),
    lambda env: setattr(env.ctx, "txn", None),
    lambda env: env.lists.index.drop(entry(WHITE).key),
    lambda env: env.lists.index.put(entry(f"blacklist {PARTNER} {USER}")),
    lambda env: setattr(env.txn, "recipients", [Address("eva", "example.com")] * 2),
    lambda env: env.clock.advance(200),
], ids=["trusted", "authenticated", "no services", "no transaction", "no entries", "blacklisted",
        "only recipients without an entry", "expired"])
async def test_no_candidate(etc_dir: Path, change: Callable[[GateEnv], None]) -> None:
    env = GateEnv(etc_dir, entry(WHITE, expires_at=NOW + 100))
    change(env)
    assert await env.gate.candidate(env.ctx) is False
    await asyncio.sleep(0)
    assert env.dns.calls == []  # and it costs no query


@pytest.mark.parametrize("enabled", [True, False])
async def test_trust_can_be_switched_off(etc_dir: Path, enabled: bool) -> None:
    env = GateEnv(etc_dir, WHITE, f"noprocessingip {NET} server",
                  policy={"trust.enabled": enabled})
    assert await env.gate.candidate(env.ctx) is enabled


async def test_without_entries_and_references_nothing_is_read(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It runs for every message, so an unused feature costs next to nothing."""
    env = GateEnv(etc_dir)
    store = NotingStore()
    env.ctx.state = store
    for name in ("identities", "grade", "start_lookups"):
        monkeypatch.setattr(trust_module, name, lambda *args: pytest.fail("was called"))
    assert await env.gate.candidate(env.ctx) is False
    await asyncio.sleep(0)
    assert env.clock.calls == 0 and env.txn.authors is None
    assert store.asked == [] and env.dns.calls == []


async def test_candidates_start_their_lookups_at_once(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE, records=SPF)
    assert await env.gate.candidate(env.ctx)
    await asyncio.sleep(0)
    assert set(env.dns.calls) == {("firma.sk", "TXT"), ("_dmarc.firma.sk", "TXT")}


async def test_settle_grades_with_the_evidence(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE, records=SPF)
    found = await env.settled()
    assert found == TrustOutcome(Level.WHITELIST, "whitelist(author,user)", True,
                                 (entry(WHITE),))
    assert env.hits() == {WHITE: 1}


async def test_a_forgery_is_settled_without_trust(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE, records=SPF, spf="fail")
    assert await env.settled() == TrustOutcome(Level.NONE, "none(author:fail)")
    assert env.hits() == {} and await env.marked() == {}


async def test_a_message_counts_each_entry_once(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, f"whitelist {PARTNER} server", records=SPF)
    env.txn.recipients = [Address("jano", "example.com"), Address("eva", "example.com")]
    assert (await env.settled()).level is Level.WHITELIST
    assert env.hits() == {f"whitelist {PARTNER} server": 1}


@pytest.mark.parametrize("entries", [(WHITE,), (WHITE, f"blacklist {PARTNER} user:{EVA}")])
@pytest.mark.parametrize("spf", ["pass", "fail"])
async def test_one_trusting_recipient_protects_the_network(
        etc_dir: Path, entries: tuple[str, ...], spf: str) -> None:
    """Ruling P30. The level stays the lowest of all recipients, and no hit is counted."""
    for recipients in (("jano", "eva"), ("eva", "jano")):
        env = GateEnv(etc_dir, *entries, records=SPF, spf=spf)
        env.txn.recipients = [Address(name, "example.com") for name in recipients]
        label = "none(recipients)" if len(entries) == 1 else "none(blacklist)"
        assert await env.settled() == TrustOutcome(Level.NONE, label, spf == "pass")
        assert await env.gate.protected(env.ctx, NET) is (spf == "pass")
        assert env.hits() == {}


async def test_settle_uses_the_lists_as_they_are_then(etc_dir: Path) -> None:
    """An entry removed while the checks ran gives nothing any more."""
    env = GateEnv(etc_dir, WHITE, records=SPF)
    assert await env.gate.candidate(env.ctx)
    env.lists.replace(ListIndex([entry("redlist x@y.sk server")]), "db")
    assert await env.gate.settle(env.ctx) == TrustOutcome(Level.NONE, "none")


@pytest.mark.parametrize("seconds, label", [(99, "whitelist(author,user)"), (100, "none")])
async def test_an_entry_can_expire_before_the_settlement(etc_dir: Path, seconds: int,
                                                         label: str) -> None:
    env = GateEnv(etc_dir, entry(WHITE, expires_at=NOW + 100), records=SPF)
    assert await env.gate.candidate(env.ctx)
    env.clock.advance(seconds)
    assert (await env.gate.settle(env.ctx)).label == label


async def test_evidence_that_nobody_asked_for_is_no_proof(etc_dir: Path) -> None:
    """Only the network was listed at first, so nothing was looked up. An entry for the sender
    that appears then finds no evidence, although SPF passed."""
    env = GateEnv(etc_dir, f"noprocessingip {NET} server", records=SPF)
    assert await env.gate.candidate(env.ctx)
    env.lists.index.put(entry(WHITE))
    found = await env.gate.settle(env.ctx)
    assert (found.level, found.protects) == (Level.NETWORK, False)
    env.lists.replace(ListIndex([entry(WHITE)]), "db")
    assert await env.gate.settle(env.ctx) == TrustOutcome(Level.NONE, "none(author:fail)")
    assert await env.marked() == {}


async def test_one_message_is_graded_at_one_time(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, f"whitelist {PARTNER} server", f"noprocessingip {NET} server")
    env.txn.recipients = [Address(f"u{n}", "example.com") for n in range(20)]
    env.clock.calls = 0
    assert await env.gate.candidate(env.ctx)
    assert env.clock.calls == 1


async def test_a_relayed_message_is_graded_by_its_origin(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, "noprocessingip 9.9.9.0/24 server", f"blacklistip {NET} server",
                  header="Subject: x\r\n")
    env.env.session.relay = True
    assert await env.gate.candidate(env.ctx) is False  # the origin is unknown
    env.txn.origin_ip, env.txn.origin_net = parse_ip("9.9.9.9"), "9.9.9.9/32"
    assert (await env.settled()).label == "noprocessing(network,server)"


# --- replies (spec 8.2) -----------------------------------------------------------------------


class NotingStore(MemoryStore):
    """``asked`` holds the operations that the gate uses, in their order."""

    def __init__(self) -> None:
        super().__init__(100, lambda: NOW)
        self.asked: list[str] = []

    async def find_hashes(self, keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
        self.asked.append("find_hashes")
        return await super().find_hashes(keys)

    async def set_hash(self, key: str, values: Mapping[str, str], ttl_s: int | None) -> None:
        self.asked.append("set_hash")
        await super().set_hash(key, values, ttl_s)


async def a_reply(etc_dir: Path, *entries: str, wrote_to: Sequence[str] = ("firma.sk",),
                  spf: str = "pass", policy: dict[str, object] | None = None
                  ) -> tuple[GateEnv, NotingStore]:
    """The partner's message refers to one that jano wrote to somebody at ``wrote_to``; without
    a domain nothing is remembered."""
    env = GateEnv(etc_dir, *entries, header=f"From: {PARTNER}\r\n{REPLY}", records=SPF, spf=spf,
                  policy=policy)
    env.ctx.state = store = NotingStore()
    if wrote_to:
        await remember(store, MESSAGE_ID, JANO, wrote_to, 90)
    return env, store


async def test_a_reply_is_a_candidate_with_empty_lists(etc_dir: Path) -> None:
    env, store = await a_reply(etc_dir)
    assert await env.gate.candidate(env.ctx) is True
    await store.delete(*await store.keys("sent:*"))
    # The store is not asked again, no hit is counted and no network protected.
    assert await env.gate.settle(env.ctx) == ANSWERED
    assert store.asked == ["find_hashes"] and env.hits() == {}


@pytest.mark.parametrize("field", ["In-Reply-To", "References"])
async def test_either_field_makes_a_reply(etc_dir: Path, field: str) -> None:
    env, _ = await a_reply(etc_dir)
    env.txn.header = (f"From: {PARTNER}\r\n{field}: <0@x.example>\r\n <{MESSAGE_ID}>\r\n"
                      ).encode()
    assert await env.settled() == ANSWERED


async def test_a_forged_reply_is_settled_without_trust(etc_dir: Path) -> None:
    env, store = await a_reply(etc_dir, spf="fail")
    assert await env.settled() == UNPROVED
    assert store.asked == ["find_hashes"]


async def test_an_entry_and_a_reply(etc_dir: Path) -> None:
    """The entry is named, its hit counts, and it protects the network."""
    env, store = await a_reply(etc_dir, WHITE)
    found = await env.settled()
    assert (found.label, found.protects) == ("whitelist(author,user)", True)
    assert env.hits() == {WHITE: 1} and store.asked == ["find_hashes", "set_hash"]


@pytest.mark.parametrize("entries", [(), (f"whitelist other@firma.sk {USER}",)],
                         ids=["empty lists", "another entry"])
async def test_references_without_a_memory_cost_one_question(
        etc_dir: Path, entries: tuple[str, ...]) -> None:
    env, store = await a_reply(etc_dir, *entries, wrote_to=())
    env.txn.header += b"References:" + b"".join(b" <%d@x.example>" % n for n in range(50))
    assert await env.gate.candidate(env.ctx) is False
    await asyncio.sleep(0)
    assert store.asked == ["find_hashes"] and env.dns.calls == []


async def test_a_reply_from_another_domain_is_no_candidate(etc_dir: Path) -> None:
    env, _ = await a_reply(etc_dir, wrote_to=("sub.firma.sk", "sk", "firma.com"))
    assert await env.gate.candidate(env.ctx) is False
    await asyncio.sleep(0)
    assert env.dns.calls == []


@pytest.mark.parametrize("change", [
    lambda env: setattr(env.ctx.session, "trusted", True),
    lambda env: setattr(env.ctx.session, "auth_user", "jano"),
    None,
], ids=["trusted", "authenticated", "switched off"])
@pytest.mark.parametrize("entries", [(), (WHITE,)], ids=["empty lists", "with an entry"])
async def test_the_store_is_not_asked(etc_dir: Path, change: Callable[[GateEnv], None] | None,
                                      entries: tuple[str, ...]) -> None:
    env, store = await a_reply(etc_dir, *entries, policy={"trust.enabled": change is not None})
    if change is not None:
        change(env)
    assert await env.gate.candidate(env.ctx) is False
    assert store.asked == []


# --- time limits ------------------------------------------------------------------------------


async def test_settle_ends_at_its_own_deadline(etc_dir: Path) -> None:
    """Ruling P21: the engine sets no limit. The wait counts from the candidate on."""
    env = GateEnv(etc_dir, WHITE, records=SPF, policy={"checks.dmarc.timeout_ms": 250})
    env.dns.delay_s = 30.0
    started = time.monotonic()
    assert await env.gate.candidate(env.ctx)
    assert (await env.gate.settle(env.ctx)).label == "none(author:fail)"
    assert 0.15 <= time.monotonic() - started < scaled(0.6)
    started = time.monotonic()
    await env.gate.settle(env.ctx)  # the same deadline, not a new one
    assert time.monotonic() - started < scaled(0.1)


async def test_the_wait_for_the_store_is_part_of_the_budget(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The deadline counts from the call, not from the store's answer."""
    env, store = await a_reply(etc_dir, policy={"checks.dmarc.timeout_ms": 5000})
    loop, asked_at = asyncio.get_running_loop(), []
    real = store.find_hashes

    async def find_hashes(keys: Sequence[str]) -> tuple[list[dict[str, str]], bool]:
        asked_at.append(loop.time())
        await asyncio.sleep(0.1)
        return await real(keys)
    monkeypatch.setattr(store, "find_hashes", find_hashes)
    called_at = loop.time()
    assert await env.gate.candidate(env.ctx)
    assert env.txn.trust_waits is not None
    deadline = env.txn.trust_waits[1]
    assert deadline is not None
    assert called_at <= deadline - wait_budget(5.0) <= asked_at[0] < loop.time() - 0.09


@pytest.mark.parametrize("dns_delay, label", [(0.0, "whitelist(author,user)"),
                                              (30.0, "none(author:fail)")])
async def test_a_store_that_takes_the_whole_budget(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch, dns_delay: float, label: str) -> None:
    """The lookups start all the same: an answer that is in when the level is settled counts,
    and nobody waits for a later one."""
    monkeypatch.setattr(statewait_module, "STATE_WAIT_S", 0.2)
    env, _ = await a_reply(etc_dir, WHITE, policy={"checks.dmarc.timeout_ms": 100})
    env.ctx.state = cast(StateStore, BrokenStore(hangs))
    env.dns.delay_s = dns_delay
    assert await env.gate.candidate(env.ctx)
    await asyncio.sleep(0.05)  # the HEADER checks run
    started = time.monotonic()
    env.ctx.state = NotingStore()
    assert (await env.gate.settle(env.ctx)).label == label
    assert time.monotonic() - started < scaled(0.1)


@pytest.mark.parametrize("entries, found", [
    ((f"noprocessingip {NET} server",),
     TrustOutcome(Level.NETWORK, "noprocessing(network,server)", False,
                  (entry(f"noprocessingip {NET} server"),))),
    ((f"whitelistip {NET} {USER}", "noprocessing x@y.sk server"),
     TrustOutcome(Level.WHITELIST, "whitelist(network,user)", False,
                  (entry(f"whitelistip {NET} {USER}"),)))])
async def test_evidence_that_changes_nothing_is_not_waited_for(
        etc_dir: Path, entries: tuple[str, ...], found: TrustOutcome) -> None:
    env = GateEnv(etc_dir, *entries)
    env.dns.delay_s = 30.0
    started = time.monotonic()
    assert await env.settled() == found
    assert time.monotonic() - started < scaled(0.1)
    await asyncio.sleep(0)
    assert env.dns.calls == []


async def test_an_author_who_protects_nothing_still_needs_the_evidence(etc_dir: Path) -> None:
    """His envelope is in another domain (ruling P31), but his trust depends on the proof."""
    env = GateEnv(etc_dir, WHITE, records=SPF)
    env.txn.mail_from = parse_path("<bounce@esp.sk>")
    env.txn.auth.spf = SpfResult("pass", "esp.sk", "mailfrom")
    for signatures, label in (([DkimSignature("firma.sk", "s", "pass")],
                               "whitelist(author,user)"), ([], "none(author:fail)")):
        env.txn.auth.dkim = signatures
        assert await env.settled() == TrustOutcome(
            Level.WHITELIST if signatures else Level.NONE, label, False,
            (entry(WHITE),) if signatures else ())
    assert ("_dmarc.firma.sk", "TXT") in env.dns.calls
    assert await env.marked() == {}


async def test_a_network_entry_next_to_an_address_entry_needs_the_evidence(
        etc_dir: Path) -> None:
    """The level is the network's whatever the evidence says, but a proved author protects."""
    for spf, protects in (("pass", True), ("fail", False)):
        env = GateEnv(etc_dir, WHITE, f"noprocessingip {NET} server", records=SPF, spf=spf)
        found = await env.settled()
        assert (found.level, found.protects) == (Level.NETWORK, protects)
        assert ("_dmarc.firma.sk", "TXT") in env.dns.calls


class BrokenStore:
    """A state store whose operations do what ``act`` does."""

    def __init__(self, act: Callable[[], Awaitable[Any]]) -> None:
        self.calls: list[str] = []
        self._act = act

    async def get_hash(self, key: str) -> Any:
        self.calls.append(f"get {key}")
        return await self._act()

    async def set_hash(self, key: str, values: object, ttl_s: int | None) -> Any:
        self.calls.append(f"set {key}")
        return await self._act()

    async def find_hashes(self, keys: Sequence[str]) -> Any:
        self.calls.append(f"find {len(keys)}")
        return await self._act()


async def hangs() -> None:
    await asyncio.sleep(10)


async def fails() -> None:
    raise StateError(f"{KEY}: {PARTNER}")


def test_the_state_store_has_one_second() -> None:
    assert statewait_module.STATE_WAIT_S == 1.0


@pytest.mark.parametrize("act, error", [(hangs, "TimeoutError"), (fails, "StateError")])
async def test_a_failing_state_store_costs_no_message(
        etc_dir: Path, act: Callable[[], Awaitable[Any]], error: str,
        monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(statewait_module, "STATE_WAIT_S", 0.05)
    caplog.set_level(logging.DEBUG)
    env = GateEnv(etc_dir, WHITE, records=SPF)
    store = BrokenStore(act)
    env.ctx.state = cast(StateStore, store)
    started = time.monotonic()
    found = await env.settled()
    assert (found.label, found.protects) == ("whitelist(author,user)", True)
    assert await env.gate.protected(env.ctx, NET) is False
    assert time.monotonic() - started < scaled(1.0)
    assert store.calls == [f"set {KEY}", f"get {KEY}"]
    assert [r.getMessage() for r in caplog.records if r.name == trust_module.__name__] == [
        f"s=s1 trust: the state store failed: {error}"] * 2
    assert PARTNER not in caplog.text and JANO not in caplog.text


@pytest.mark.parametrize("act, error", [(hangs, "TimeoutError"), (fails, "StateError")])
@pytest.mark.parametrize("entries", [(), (WHITE,)], ids=["empty lists", "with an entry"])
async def test_a_reply_gets_no_trust_while_the_store_fails(
        etc_dir: Path, act: Callable[[], Awaitable[Any]], error: str, entries: tuple[str, ...],
        monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(statewait_module, "STATE_WAIT_S", 0.05)
    caplog.set_level(logging.DEBUG)
    env, _ = await a_reply(etc_dir, *entries)
    store = BrokenStore(act)
    env.ctx.state = cast(StateStore, store)
    started = time.monotonic()
    assert await env.gate.candidate(env.ctx) is bool(entries)
    assert time.monotonic() - started < scaled(0.5)
    assert store.calls == ["find 1"]
    assert [r.getMessage() for r in caplog.records if r.name == trust_module.__name__] == [
        f"s=s1 trust: the state store failed: {error}"]
    for clear in (PARTNER, JANO, "firma.sk", MESSAGE_ID):
        assert clear not in caplog.text
    if entries:
        env.ctx.state = NotingStore()
        assert (await env.gate.settle(env.ctx)).label == "whitelist(author,user)"


async def test_a_hanging_store_delays_a_message_by_one_second_in_all(etc_dir: Path) -> None:
    """Ruling F9: the gate asks what the message answers, notes the protected network and looks
    for the protection of another one, but it waits only once."""
    env, _ = await a_reply(etc_dir, WHITE)
    store = BrokenStore(hangs)
    env.ctx.state = cast(StateStore, store)
    started = time.monotonic()
    found = await env.settled()
    assert await env.gate.protected(env.ctx, "8.8.4.5/32") is False
    assert 0.95 <= time.monotonic() - started < 1.9
    assert (found.label, found.protects) == ("whitelist(author,user)", True)
    assert store.calls == ["find 1", f"set {KEY}", "get trust:net:8.8.4.5/32"]


@pytest.mark.parametrize("ask", ["candidate", "protected"])
async def test_the_session_can_still_cancel_the_wait(etc_dir: Path, ask: str) -> None:
    env, _ = await a_reply(etc_dir, WHITE)
    env.ctx.state = cast(StateStore, BrokenStore(hangs))
    asked: Awaitable[bool] = (env.gate.candidate(env.ctx) if ask == "candidate"
                              else env.gate.protected(env.ctx, NET))
    task = asyncio.ensure_future(asked)
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# --- the network (spec 5.5) -------------------------------------------------------------------


async def test_trusted_mail_protects_its_network(etc_dir: Path,
                                                 caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    env = GateEnv(etc_dir, WHITE, records=SPF)
    assert await env.gate.protected(env.ctx, NET) is False
    assert (await env.settled()).protects
    assert await env.marked() == {"last": repr(NOW)}
    assert await env.ctx.state.ttl(KEY) == 30 * 86400
    assert await env.gate.protected(env.ctx, NET) is True
    assert await env.gate.protected(env.ctx, "8.8.4.5/32") is False
    assert [(r.levelname, r.getMessage()) for r in caplog.records
            if r.name == trust_module.__name__] == [
        ("INFO", f"s=s1 trust: network {NET} is protected for 30 days")]
    env.clock.advance(30 * 86400 + 1)
    assert await env.gate.protected(env.ctx, NET) is False


@pytest.mark.parametrize("entries, spf", [
    ((WHITE,), "fail"), ((f"noprocessingip {NET} server",), "pass"),
    ((f"whitelistip {NET} server", "redlist x@y.sk server"), "pass")])
async def test_only_a_proved_sender_protects(etc_dir: Path, entries: tuple[str, ...],
                                             spf: str) -> None:
    env = GateEnv(etc_dir, *entries, records=SPF, spf=spf)
    assert (await env.settled()).protects is False
    assert await env.marked() == {}


async def test_the_days_are_a_setting_and_0_turns_protection_off(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE, records=SPF, **{"trust.protect_days": 2})
    assert (await env.settled()).protects
    assert await env.ctx.state.ttl(KEY) == 2 * 86400
    off = GateEnv(etc_dir, WHITE, records=SPF, **{"trust.protect_days": 0})
    off.ctx.state = env.ctx.state  # with the mark of the time before
    assert await off.gate.protected(off.ctx, NET) is False
    await env.ctx.state.delete(KEY)
    found = await off.settled()
    # not even for the message itself, which the engine spares when the outcome protects
    assert (found.label, found.protects) == ("whitelist(author,user)", False)
    assert await off.marked() == {}


async def test_a_relayed_message_protects_its_origin(etc_dir: Path) -> None:
    for origin, marked in (("9.9.9.9", {"last": repr(NOW)}), (None, {})):
        env = GateEnv(etc_dir, WHITE, records=SPF)
        env.env.session.relay = True
        if origin:
            env.txn.origin_ip, env.txn.origin_net = parse_ip(origin), f"{origin}/32"
        assert (await env.settled()).protects
        assert await env.ctx.state.get_hash("trust:net:9.9.9.9/32") == marked
        assert await env.marked() == {}  # never the relay
        assert await env.ctx.state.keys("trust:net:*") == (
            ["trust:net:9.9.9.9/32"] if origin else [])


# --- what a stranger writes into his message (spec 11) ----------------------------------------

OURS = TokenKeys((TokenKey("k1", 0, bytes(32)),))
THEIRS = TokenKeys((TokenKey("k1", 0, b"\1" * 32),))  # the same id with another secret
EVAS, FORMS = "2@example.com", "3@example.com"  # what eva and a web form sent to firma.sk
EVIL = "x@evil.sk"
TOKENS = st.sampled_from([
    THEIRS.sign(JANO, day_of(NOW)), OURS.sign(EVA, day_of(NOW)), OURS.sign(JANO, day_of(NOW) + 2),
    OURS.sign(JANO, day_of(NOW))[:-1], "v1.k1.11.", ""])


def written(ids: Sequence[str]) -> st.SearchStrategy[str]:
    """Header fields that refer to ``ids`` or carry tokens that prove nothing for jano."""
    text = st.lists(st.sampled_from([*(f"<{found}>" for found in ids), "<", ">", "<>", "\r\n "]),
                    max_size=6).map(" ".join)
    return st.lists(st.one_of(
        st.tuples(st.sampled_from(["In-Reply-To", "REFERENCES", "Message-ID",
                                   "Original-Message-ID"]), text),
        st.tuples(st.just(TOKEN_FIELD), TOKENS),
        st.sampled_from([("Auto-Submitted", "auto-replied"), ("Precedence", "auto_reply")])),
        max_size=5).map(lambda fields: "".join(f"{name}: {value}\r\n" for name, value in fields))


def crafted(ids: Sequence[str]) -> st.SearchStrategy[tuple[str, str]]:
    """The fields of a message and its body, which may bring back the header of another one."""
    part = st.tuples(st.sampled_from(["text/plain", "message/rfc822-headers", "message/rfc822"]),
                     written(ids)).map(lambda found: "--B\r\nContent-Type: {}\r\n\r\n{}\r\n".format(
                         *found))
    return st.tuples(written(ids), st.lists(part, max_size=3).map("".join))


@pytest.fixture(scope="module")
def etc(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("etc")
    (path / "assp-ng.toml").write_text(MINIMAL_SYSTEM_TOML, encoding="utf-8")
    (path / "default.toml").write_text("", encoding="utf-8")
    return path


async def received(etc: Path, sender: str, author: str, fields: str = "", body: str = "",
                   **kwargs: Any) -> GateEnv:
    """A message to jano, who wrote ``MESSAGE_ID`` to somebody at firma.sk. SPF passes for
    ``EVIL``; for the partner it is what ``spf`` in ``kwargs`` says."""
    raw = (f"From: {author}\r\n{fields}Content-Type: multipart/report; boundary=B\r\n\r\n"
           f"{body}--B--\r\n").encode()
    env = GateEnv(etc, header="", records={**SPF, ("evil.sk", "TXT"): ["v=spf1 +all"]}, **kwargs)
    env.txn.header = split_header(raw)[0]
    env.txn.mail_from = parse_path(f"<{sender}>")
    if sender != PARTNER:
        env.txn.auth.spf = SpfResult("pass", "evil.sk", "mailfrom" if sender else "helo")
    env.txn.message = cast(Any, object())  # ``parsed`` only needs it to be set
    env.txn.parsed = parse_message(io.BytesIO(raw), 65536)
    assert env.ctx.services is not None
    env.ctx.services = dataclasses.replace(env.ctx.services, tokens=Tokens(OURS, -GRACE_S))
    for message_id, mailbox, domains in ((MESSAGE_ID, JANO, ["firma.sk"]),
                                         (EVAS, EVA, ["firma.sk"]), (FORMS, JANO, [])):
        await remember(env.ctx.state, message_id, mailbox, domains, 90)
    return env


Seen = tuple[list[tuple[Outcome, object]], list[tuple[str, int]], int, list[str], dict[str, str],
             list[tuple[int, str]]]


async def checked(env: GateEnv, *checks: Any, gate: Trust | None = None) -> Seen:
    """The end of data: the decisions, and what the message and its network got."""
    scored: list[tuple[int, str]] = []

    async def sink(ctx: CheckContext, score: int, reason: str, net: str) -> None:
        scored.append((score, reason))

    def fail(name: str, exc: BaseException) -> None:
        raise AssertionError(f"{name} failed") from exc
    engine, decisions = CheckEngine(checks, sink, fail, fail, trust=gate), []
    for phase in (Phase.HEADER, Phase.BODY):
        decision = await engine.run_phase(phase, env.ctx)
        decisions.append((decision.outcome, decision.reply))
        if decision.outcome is not Outcome.CONTINUE:
            break
    txn = env.txn
    return decisions, txn.reasons, txn.score, txn.marks, txn.log, scored


@settings(deadline=None)
@given(crafted([EVAS, FORMS, "0@x.example"]), st.sampled_from(["", PARTNER, EVIL]),
       st.sampled_from([PARTNER, EVIL]), st.sampled_from(["pass", "fail"]),
       st.sampled_from(["score", "block"]), st.sampled_from([0, 10, 45]))
async def test_mail_that_answers_nothing_of_ours_is_treated_as_before(
        etc: Path, message: tuple[str, str], sender: str, author: str, spf: str, mode: str,
        points: int) -> None:
    """Invariant 1 of spec 11: such a message is no candidate, and gets the replies, points and
    marks of the time before the lists. Only ``backscatter`` adds its own."""
    policy: dict[str, object] = {"checks.dnsbl.mode": mode, "checks.regex_black.mode": "score"}
    others = (Stub("dnsbl", CheckResult(bool(points), reason="hit", msg_score=points, ip_score=3),
                   phases=frozenset({Phase.HEADER})),
              Stub("regex_black", CheckResult(True, reason="hit", msg_score=5),
                   phases=frozenset({Phase.BODY})))
    before = await checked(await received(etc, sender, author, *message, spf=spf, policy=policy),
                           *others)
    env = await received(etc, sender, author, *message, spf=spf, policy=policy)
    assert await checked(env, *others, gate=Trust()) == before
    assert env.txn.trust is None

    env = await received(etc, sender, author, *message, spf=spf, policy=policy)
    decisions, reasons, score, marks, log, scored = await checked(
        env, *others, BackscatterCheck(), gate=Trust())
    verdict = log.pop("backscatter", None)
    event(f"backscatter: {verdict}")
    added = [points for note, points in reasons if note.startswith("backscatter: ")]
    assert (bool(added), bool(marks)) == (verdict in ("missing", "unknown"), verdict == "missing")
    assert verdict != "valid" or FORMS in "".join(message)  # jano's own, but no person wrote it
    assert ([reason for reason in reasons if not reason[0].startswith("backscatter: ")],
            score - sum(added), log, scored) == (before[1], before[2], before[4], before[5])
    if score < 50:
        assert decisions == before[0]


@settings(max_examples=300, deadline=None)
@given(crafted([MESSAGE_ID, EVAS, FORMS, "0@x.example"]), st.sampled_from([
    ("", PARTNER, "pass"), (EVIL, PARTNER, "pass"), (EVIL, EVIL, "pass"),
    (PARTNER, PARTNER, "fail"), (PARTNER, PARTNER, "none"), (PARTNER, EVIL, "softfail")]),
    st.sampled_from([(), (WHITE,), (NOPROC,)]))
@example((REPLY, ""), (EVIL, PARTNER, "pass"), ())
async def test_no_header_makes_a_forger_trusted(
        etc: Path, message: tuple[str, str], who: tuple[str, str, str],
        entries: tuple[str, ...]) -> None:
    """Invariant 4 of spec 11, for a stranger who even knows the Message-ID that jano sent to the
    partner: whatever he writes into his message, his level is what it is without that."""
    sender, author, spf = who
    levels = []
    for fields, body in (("", ""), message):
        env = await received(etc, sender, author, fields, body, spf=spf)
        for text in entries:
            env.lists.index.put(entry(text))
        candidate = await env.gate.candidate(env.ctx)
        found = await env.gate.settle(env.ctx) if candidate else NOTHING
        event(f"{found.label}")
        levels.append(found.level)
        assert not found.protects
    assert levels[0] is levels[1] and levels[0] < Level.WHITELIST
