# SPDX-License-Identifier: GPL-3.0-or-later
"""How far a message is trusted (spec 4.3) and the gate that tells the engine (5.1, 5.5)."""
from __future__ import annotations

import asyncio
import dataclasses
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, NamedTuple, cast

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, SpfResult
from asspng.checks import statewait as statewait_module
from asspng.checks import trust as trust_module
from asspng.checks.base import TrustOutcome
from asspng.checks.coverage import Level
from asspng.checks.identity import Evidence, Identities, Status
from asspng.checks.trust import Trust, grade, outlook
from asspng.lists.index import ListIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.net.ipnet import parse_ip
from asspng.smtp.address import Address, parse_path
from asspng.state.base import StateError, StateStore
from tests.conftest import FakeClock
from tests.support.timing import scaled
from tests.unit.checks.test_dnsbl import IP, DnsblEnv, Records, make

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


def entry(text: str, *, auto: bool = False, expires_at: float | None = None) -> ListEntry:
    """``"<list> <pattern> <scope>"``."""
    name, pattern, scope = text.split()
    return ListEntry(ListName(name), pattern, scope, auto=auto, expires_at=expires_at)


def proof(envelope: Status = FAIL, author: Status = FAIL, posted: bool = False,
          dmarc_failed: bool = False) -> Evidence:
    return Evidence(envelope, author, posted, dmarc_failed)


def graded(entries: Iterable[str | ListEntry], evidence: Evidence, *, ids: Identities = IDS,
           mailboxes: Sequence[str] = (JANO,), ip: str | None = IP) -> TrustOutcome:
    index = ListIndex(entry(item) if isinstance(item, str) else item for item in entries)
    return grade(index, ids, None if ip is None else parse_ip(ip), mailboxes, evidence, NOW)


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
IDENTITIES = st.builds(Identities, *[st.sampled_from(["", *ADDRESSES])] * 4)
MAILBOXES = st.lists(st.sampled_from([JANO, EVA, OUT]), min_size=1, max_size=3)
STATUS = st.sampled_from(Status)


@given(st.lists(ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.sampled_from([NONE, FAIL]), st.sampled_from([NONE, FAIL]), st.booleans())
def test_nothing_forged_reaches_whitelist(
        entries: list[ListEntry], ids: Identities, mailboxes: list[str], envelope: Status,
        author: Status, dmarc_failed: bool) -> None:
    """Invariant 4 of spec 11."""
    found = graded(entries, Evidence(envelope, author, False, dmarc_failed), ids=ids,
                   mailboxes=mailboxes)
    assert found.level <= Level.BONUS and not found.protects
    if dmarc_failed:
        assert found.level is Level.NONE


LABEL = re.compile(r"(bonus|whitelist|noprocessing)\((author|envelope|list|network),"
                   r"(user|domain|server)\)|none(\((author|envelope|list):fail\)"
                   r"|\((blacklist|recipients)\))?")


@given(st.lists(ENTRIES | IP_ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.builds(Evidence, STATUS, STATUS, st.booleans(), st.booleans()))
def test_a_label_never_holds_an_address(entries: list[ListEntry], ids: Identities,
                                        mailboxes: list[str], evidence: Evidence) -> None:
    found = graded(entries, evidence, ids=ids, mailboxes=mailboxes)
    assert LABEL.fullmatch(found.label), found.label
    assert found.label.startswith("none") is (found.level is Level.NONE)
    assert all(graded(entries, evidence, ids=ids, mailboxes=[mailbox]).level >= found.level
               for mailbox in mailboxes)


@settings(max_examples=500)
@given(st.lists(ENTRIES | IP_ENTRIES, max_size=8), IDENTITIES, MAILBOXES,
       st.builds(Evidence, STATUS, STATUS, st.booleans(), st.booleans()))
@example([entry(WHITE)], BY_ESP, [JANO], proof(author=PASS))  # trusted, protects nothing
@example([entry(f"whitelistip {NET} {USER}"), entry(WHITE)], BY_ESP, [JANO], proof(PASS, PASS))
def test_the_outlook_knows_what_evidence_can_change(
        entries: list[ListEntry], ids: Identities, mailboxes: list[str],
        evidence: Evidence) -> None:
    """The gate asks before the evidence is known. What it says must hold whatever the evidence
    turns out to be: nobody trusts the message, or its level and protection are certain."""
    def result(given: Evidence, *to: str) -> tuple[Level, bool]:
        found = graded(entries, given, ids=ids, mailboxes=to or mailboxes)
        return found.level, found.protects

    possible, undecided = outlook(ListIndex(entries), ids, parse_ip(IP), mailboxes, NOW)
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
        assert self.gate.candidate(self.ctx)
        return await self.gate.settle(self.ctx)

    async def marked(self) -> dict[str, str]:
        return await self.ctx.state.get_hash(KEY)


SPF = {("firma.sk", "TXT"): ["v=spf1 ip4:8.8.4.4 -all"]}


async def test_a_message_with_an_entry_is_a_candidate(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE)
    assert env.gate.candidate(env.ctx) is True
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
    assert env.gate.candidate(env.ctx) is False
    await asyncio.sleep(0)
    assert env.dns.calls == []  # and it costs no query


@pytest.mark.parametrize("enabled", [True, False])
async def test_trust_can_be_switched_off(etc_dir: Path, enabled: bool) -> None:
    env = GateEnv(etc_dir, WHITE, f"noprocessingip {NET} server",
                  policy={"trust.enabled": enabled})
    assert env.gate.candidate(env.ctx) is enabled


async def test_without_entries_the_message_is_not_even_read(
        etc_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It runs for every message, so an unused feature costs nothing."""
    env = GateEnv(etc_dir)
    for name in ("identities", "grade", "start_lookups"):
        monkeypatch.setattr(trust_module, name, lambda *args: pytest.fail("was called"))
    assert env.gate.candidate(env.ctx) is False
    assert env.clock.calls == 0 and env.txn.authors is None


async def test_candidates_start_their_lookups_at_once(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE, records=SPF)
    assert env.gate.candidate(env.ctx)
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
    assert env.gate.candidate(env.ctx)
    env.lists.replace(ListIndex([entry("redlist x@y.sk server")]), "db")
    assert await env.gate.settle(env.ctx) == TrustOutcome(Level.NONE, "none")


@pytest.mark.parametrize("seconds, label", [(99, "whitelist(author,user)"), (100, "none")])
async def test_an_entry_can_expire_before_the_settlement(etc_dir: Path, seconds: int,
                                                         label: str) -> None:
    env = GateEnv(etc_dir, entry(WHITE, expires_at=NOW + 100), records=SPF)
    assert env.gate.candidate(env.ctx)
    env.clock.advance(seconds)
    assert (await env.gate.settle(env.ctx)).label == label


async def test_evidence_that_nobody_asked_for_is_no_proof(etc_dir: Path) -> None:
    """Only the network was listed at first, so nothing was looked up. An entry for the sender
    that appears then finds no evidence, although SPF passed."""
    env = GateEnv(etc_dir, f"noprocessingip {NET} server", records=SPF)
    assert env.gate.candidate(env.ctx)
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
    assert env.gate.candidate(env.ctx)
    assert env.clock.calls == 1


async def test_a_relayed_message_is_graded_by_its_origin(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, "noprocessingip 9.9.9.0/24 server", f"blacklistip {NET} server",
                  header="Subject: x\r\n")
    env.env.session.relay = True
    assert env.gate.candidate(env.ctx) is False  # the origin is unknown
    env.txn.origin_ip, env.txn.origin_net = parse_ip("9.9.9.9"), "9.9.9.9/32"
    assert (await env.settled()).label == "noprocessing(network,server)"


# --- time limits ------------------------------------------------------------------------------


async def test_settle_ends_at_its_own_deadline(etc_dir: Path) -> None:
    """Ruling P21: the engine sets no limit. The wait counts from the candidate on."""
    env = GateEnv(etc_dir, WHITE, records=SPF, policy={"checks.dmarc.timeout_ms": 250})
    env.dns.delay_s = 30.0
    started = time.monotonic()
    assert env.gate.candidate(env.ctx)
    assert (await env.gate.settle(env.ctx)).label == "none(author:fail)"
    assert 0.15 <= time.monotonic() - started < scaled(0.6)
    started = time.monotonic()
    await env.gate.settle(env.ctx)  # the same deadline, not a new one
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


async def test_the_session_can_still_cancel_the_wait(etc_dir: Path) -> None:
    env = GateEnv(etc_dir, WHITE, records=SPF)
    env.ctx.state = cast(StateStore, BrokenStore(hangs))
    task = asyncio.ensure_future(env.gate.protected(env.ctx, NET))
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
