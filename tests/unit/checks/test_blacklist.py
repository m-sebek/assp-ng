# SPDX-License-Identifier: GPL-3.0-or-later
"""Blacklists (lists design, spec 6): the envelope sender at RCPT, the authors in the HEADER
phase, and the client network at CONNECT, RCPT and, for relayed mail, in the HEADER phase."""
from __future__ import annotations

import dataclasses
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest

from asspng.checks.base import NEUTRAL, CheckContext, CheckResult, Phase
from asspng.checks.blacklist import (
    R_BLACKLISTED,
    R_BLACKLISTED_IP,
    BlacklistCheck,
    BlacklistIpCheck,
)
from asspng.checks.coverage import CHECK_ROWS, Row
from asspng.checks.engine import CheckEngine, Outcome
from asspng.checks.message import MAX_AUTHOR_DOMAINS
from asspng.checks.penalty_box import PenaltyBox
from asspng.checks.registry import default_checks
from asspng.config.model import ListenerKind
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.net.ipnet import parse_ip
from asspng.smtp.address import Address, parse_path
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.unit.checks.test_dnsbl import IP, DnsblEnv, make

NOW = 1_000_000.0
JANO, EVA = "jano@example.com", "eva@example.com"
SPAM = "x@spam.example"
ORIGIN = "203.0.113.7"


def entry(text: str, expires_at: float | None = None) -> ListEntry:
    """``"[auto ]<list> <pattern> <scope>"``."""
    auto = text.startswith("auto ")
    name, pattern, scope = text.removeprefix("auto ").split()
    return ListEntry(ListName(name), pattern, scope, auto,
                     expires_at if expires_at is not None or not auto else NOW + 3600)


def box(text: str) -> Address:
    local, _, domain = text.partition("@")
    return Address(local, domain)


class Env:
    """A message from ``sender`` with ``header``, from the public client ``IP`` on the port 25
    listener. The RCPT runs give the recipient; the HEADER runs have jano and eva."""

    def __init__(self, etc_dir: Path, *entries: str | ListEntry, sender: str = SPAM,
                 header: str = f"From: {SPAM}\r\n",
                 policy: dict[str, object] | None = None) -> None:
        self.clock = FakeClock(NOW)
        self.env: DnsblEnv = make(etc_dir, self.clock, policy=policy)
        self.ctx, self.txn, self.session = self.env.ctx, self.env.txn, self.env.session
        assert self.ctx.services is not None
        assert self.session.listener.kind is ListenerKind.SMTP
        self.lists = Lists(clock=self.clock.now)
        for item in entries:
            self.lists.index.put(entry(item) if isinstance(item, str) else item)
        self.ctx.services = dataclasses.replace(self.ctx.services, lists=self.lists)
        self.txn.mail_from = parse_path(f"<{sender}>") if sender else None
        self.txn.header = header.encode()

    @property
    def connect(self) -> CheckContext:
        """The context of the CONNECT phase: no transaction yet."""
        return dataclasses.replace(self.ctx, txn=None)

    async def rcpt(self, mailbox: str, check: BlacklistCheck | BlacklistIpCheck | None = None
                   ) -> CheckResult:
        self.txn.current_rcpt = box(mailbox)
        try:
            return await (check or BlacklistCheck()).run(self.ctx, Phase.RCPT)
        finally:
            self.txn.current_rcpt = None

    async def header(self, *mailboxes: str, check: BlacklistCheck | BlacklistIpCheck | None = None
                     ) -> CheckResult:
        self.txn.recipients = [box(mailbox) for mailbox in mailboxes or (JANO, EVA)]
        return await (check or BlacklistCheck()).run(self.ctx, Phase.HEADER)

    def hits(self) -> dict[str, int]:
        batch = self.lists.take()
        return {} if batch is None else {
            " ".join(key): count for key, (count, _) in batch.hits.items()}


Scores = list[tuple[int, str, str]]


def sink(scores: Scores) -> Callable[[object, int, str, str], Awaitable[None]]:
    """The engine's IP score sink: it records what reaches the penalty box."""
    async def add(ctx: object, score: int, reason: str, net: str) -> None:
        scores.append((score, reason, net))
    return add


def refused(reason: str, reply: Reply = R_BLACKLISTED) -> CheckResult:
    return CheckResult(True, reason=reason, reply=reply, skip_ip_score=True)


def scored(reason: str, reply: Reply = R_BLACKLISTED) -> CheckResult:
    return CheckResult(True, reason=reason, reply=reply, score_only=True, skip_ip_score=True)


# --- the checks -------------------------------------------------------------------------------


def test_attributes_replies_and_rows() -> None:
    assert (BlacklistCheck.name, BlacklistCheck.phases) == (
        "blacklist", {Phase.RCPT, Phase.HEADER})
    assert (BlacklistIpCheck.name, BlacklistIpCheck.phases) == (
        "blacklistip", {Phase.CONNECT, Phase.RCPT, Phase.HEADER})
    for check in (BlacklistCheck(), BlacklistIpCheck()):
        assert check.exempt == {"trusted", "authenticated"}
        assert CHECK_ROWS[check.name] is Row.PROTECTED
    assert R_BLACKLISTED == Reply.of(554, "5.7.1 Sender rejected by policy")
    assert R_BLACKLISTED_IP == Reply.of(554, "5.7.1 Access denied")


def test_registry_order(etc_dir: Path) -> None:
    env = Env(etc_dir)
    assert env.ctx.services is not None
    names = [check.name for check in default_checks(
        PenaltyBox(env.ctx.state, threshold=50, score_cap=100, score_ttl_s=3600, ladder_s=[60],
                   history_s=3600, clock=env.clock.now), env.ctx.services)]
    at = names.index
    assert at("blacklistip") == at("droplist") + 1
    assert at("blacklist") == at("spamtrap") + 1 < at("greylist")


async def test_without_entries_or_services_nothing_hits(etc_dir: Path) -> None:
    env = Env(etc_dir)
    assert await env.rcpt(JANO) == NEUTRAL
    assert await env.header() == NEUTRAL
    assert await BlacklistIpCheck().run(env.connect, Phase.CONNECT) == NEUTRAL
    env = Env(etc_dir, "blacklist @spam.example server")
    assert await BlacklistCheck().run(env.ctx, Phase.RCPT) == NEUTRAL  # no recipient
    env.ctx.services = None
    assert await env.rcpt(JANO) == NEUTRAL
    assert await env.header() == NEUTRAL


# --- blacklist, envelope (RCPT) -----------------------------------------------------------------


async def test_a_listed_sender_is_refused_for_the_recipient(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server")
    assert await env.rcpt(JANO) == refused("sender on the blacklist (server)")
    assert env.hits() == {"blacklist @spam.example server": 1}
    assert env.txn.authors is None  # ruling P3: no author is read before DATA


@pytest.mark.parametrize("scope,kind", [(f"user:{JANO}", "user"),
                                        ("domain:example.com", "domain")])
async def test_an_entry_counts_for_its_scope_only(etc_dir: Path, scope: str, kind: str) -> None:
    env = Env(etc_dir, f"blacklist {SPAM} {scope}")
    assert await env.rcpt(JANO) == refused(f"sender on the blacklist ({kind})")
    assert await env.rcpt("bob@other.example") == NEUTRAL
    assert env.hits() == {f"blacklist {SPAM} {scope}": 1}


async def test_the_spelling_of_the_sender_does_not_matter(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist partner@xn--bcher-kva.example server",
              sender="Partner@BÜCHER.example")
    assert (await env.rcpt(JANO)).hit


@pytest.mark.parametrize("sender", [
    '"partner"@firma.sk', r'"par\tner"@firma.sk', '"prvs=1234abcdef=partner"@firma.sk',
    '"SRS0=ab=cd=firma.sk=partner"@fwd.sk'])
async def test_quotes_do_not_hide_the_sender(etc_dir: Path, sender: str) -> None:
    """Ruling P47."""
    env = Env(etc_dir, "blacklist partner@firma.sk server", sender=sender)
    assert (await env.rcpt(JANO)).hit


async def test_quotes_do_not_hide_the_author_or_the_recipient(etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklist {SPAM} user:{JANO}",
              header='From: Offer <"x"@spam.example>\r\n')
    assert await env.header('"jano"@example.com') == refused("author on the blacklist (user)")
    assert (await env.rcpt('"jano"@example.com')).hit


async def test_a_mailbox_exception_lets_its_copy_through(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @firma.sk server", f"whitelist partner@firma.sk user:{JANO}",
              sender="partner@firma.sk")
    assert await env.rcpt(JANO) == NEUTRAL
    assert await env.rcpt(EVA) == refused("sender on the blacklist (server)")


async def test_an_expired_entry_does_nothing(etc_dir: Path) -> None:
    env = Env(etc_dir, entry("blacklist @spam.example server", expires_at=NOW + 10))
    assert (await env.rcpt(JANO)).hit
    env.clock.advance(10)
    assert await env.rcpt(JANO) == NEUTRAL
    assert await env.header() == NEUTRAL


async def test_the_null_sender_is_never_matched(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server", sender="")
    assert env.txn.mail_from is None
    assert await env.rcpt(JANO) == NEUTRAL


SRS = "SRS0=ab=cd=firma.sk=partner@fwd.sk"


@pytest.mark.parametrize("listed", ["@fwd.sk", "partner@firma.sk", "@.firma.sk"])
async def test_both_forms_of_the_envelope_hit(etc_dir: Path, listed: str) -> None:
    """Rulings P29 and P33: a listed forwarder and a listed original sender both hit."""
    env = Env(etc_dir, f"blacklist {listed} server", sender=SRS)
    assert await env.rcpt(JANO) == refused("sender on the blacklist (server)")


async def test_a_batv_tagged_sender_is_its_address(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist partner@firma.sk server", sender="prvs=1234=partner@firma.sk")
    assert (await env.rcpt(JANO)).hit


async def test_the_original_sender_s_entry_decides_alone(etc_dir: Path) -> None:
    """Ruling P33: the form as sent counts only when the decoded address has no entry."""
    env = Env(etc_dir, "blacklist @fwd.sk server", f"blacklist partner@firma.sk user:{JANO}",
              sender=SRS)
    assert (await env.rcpt(JANO)).reason == "sender on the blacklist (user)"
    assert env.hits() == {f"blacklist partner@firma.sk user:{JANO}": 1}


EXCEPTION = f"whitelist partner@firma.sk user:{JANO}"


@pytest.mark.parametrize("sender,listed", [
    ("prvs=1234=partner@firma.sk", "blacklist @firma.sk server"),
    ("SRS0=ab=cd=firma.sk=partner@fwd.example", "blacklist @fwd.example server"),
], ids=["BATV", "SRS forwarder"])
async def test_an_exception_for_the_original_sender_wins_over_the_form_as_sent(
        etc_dir: Path, sender: str, listed: str) -> None:
    """Ruling P33: a BATV or SRS form does not defeat a mailbox exception, and a user who
    trusts the original sender is not overruled by a listed forwarder."""
    env = Env(etc_dir, listed, EXCEPTION, sender=sender)
    assert await env.rcpt(JANO) == NEUTRAL
    assert await env.rcpt(EVA) == refused("sender on the blacklist (server)")
    assert env.hits() == {listed: 1}
    env = Env(etc_dir, listed, sender=sender)  # nobody has an entry for the original sender
    assert await env.rcpt(JANO) == refused("sender on the blacklist (server)")


async def test_an_automatic_entry_of_the_original_sender_does_not_beat_the_forwarder(
        etc_dir: Path) -> None:
    """Ruling P34: only a manual entry of the decoded address sets aside a blacklist entry of
    the address as sent (spec 3.3: automatic entries rank below manual ones)."""
    sender = "SRS0=ab=cd=firma.sk=partner@fwd.example"
    env = Env(etc_dir, "blacklist @fwd.example server", "auto whitelist partner@firma.sk server",
              sender=sender)
    assert await env.rcpt(JANO) == refused("sender on the blacklist (server)")
    assert env.hits() == {"blacklist @fwd.example server": 1}
    env = Env(etc_dir, "blacklist @fwd.example server", f"auto {EXCEPTION}", sender=sender)
    assert (await env.rcpt(JANO)).hit


async def test_whitelist_and_other_lists_never_hit(etc_dir: Path) -> None:
    env = Env(etc_dir, f"whitelist {SPAM} server", f"redlist {SPAM} server",
              f"noprocessing @spam.example user:{EVA}", f"blacklistip {IP}/32 domain:x.sk")
    assert await env.rcpt(JANO) == NEUTRAL
    assert await env.rcpt(EVA) == NEUTRAL
    assert await env.header() == NEUTRAL
    assert env.hits() == {}


async def test_an_automatic_whitelist_entry_does_not_beat_a_manual_blacklist(
        etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server", f"auto whitelist {SPAM} user:{JANO}")
    assert (await env.rcpt(JANO)).hit


# --- blacklist, author (HEADER) -----------------------------------------------------------------


async def test_an_author_listed_for_every_recipient_is_refused(etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklist @spam.example user:{JANO}", f"blacklist {SPAM} user:{EVA}",
              sender="bounce@esp.example")
    assert await env.header() == refused("author on the blacklist (user)")
    assert env.hits() == {f"blacklist @spam.example user:{JANO}": 1,
                          f"blacklist {SPAM} user:{EVA}": 1}


async def test_an_author_listed_for_some_recipients_only_scores(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example domain:example.com", sender="bounce@esp.example")
    assert await env.header(JANO, "bob@other.example") == scored(
        "author on the blacklist (domain)")
    assert env.hits() == {"blacklist @spam.example domain:example.com": 1}  # once per message


async def test_one_entry_for_every_recipient_counts_once(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server")
    assert await env.header(JANO, EVA, "bob@other.example") == refused(
        "author on the blacklist (server)")
    assert env.hits() == {"blacklist @spam.example server": 1}


async def test_the_envelope_is_not_looked_at_in_the_header_phase(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server", header="From: ok@good.example\r\n")
    assert await env.header() == NEUTRAL


async def test_every_author_is_looked_at(etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklist {SPAM} user:{JANO}", f"blacklist other@spam.example user:{EVA}",
              header="From: ok@good.example, Spam <X@Spam.Example>\r\n"
                     "From: other@spam.example\r\n")
    # each recipient refuses one of the authors: nobody gets a copy he wanted
    assert await env.header() == refused("author on the blacklist (user)")
    assert await env.header(EVA, "bob@other.example") == scored(
        "author on the blacklist (user)")


async def test_the_spelling_of_the_author_does_not_matter(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @xn--bcher-kva.example server",
              header="From: Partner <Partner@BÜCHER.example>\r\n")
    assert (await env.header()).hit


async def test_an_author_with_an_unusable_domain_is_skipped(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server",
              header=f"From: a@[192.0.2.1], b@exa_mple.com, c@xn--zz.example, {SPAM}\r\n")
    assert (await env.header()).hit


async def test_a_mailbox_exception_for_the_author(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server", f"whitelist {SPAM} user:{JANO}")
    assert await env.header() == scored("author on the blacklist (server)")
    assert await env.header(JANO) == NEUTRAL


async def test_only_the_first_distinct_author_addresses_are_looked_up(etc_dir: Path) -> None:
    others = [f"a{n}@good.example" for n in range(MAX_AUTHOR_DOMAINS - 1)]
    first = ", ".join([*others, "A0@GOOD.example", SPAM])  # a repeated address counts once
    env = Env(etc_dir, "blacklist @spam.example server", header=f"From: {first}\r\n")
    assert (await env.header()).hit
    env = Env(etc_dir, "blacklist @spam.example server",
              header=f"From: {', '.join([*others, 'b@good.example', SPAM])}\r\n")
    assert await env.header() == NEUTRAL


async def test_a_message_without_an_author(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklist @spam.example server", header="Subject: hello\r\n")
    assert await env.header() == NEUTRAL


# --- blacklistip -------------------------------------------------------------------------------


LISTED = f"blacklistip {IP}/32 server"


async def test_a_listed_client_is_refused_at_connect(etc_dir: Path) -> None:
    env = Env(etc_dir, "blacklistip 8.8.0.0/16 server")
    check = BlacklistIpCheck()
    assert await check.run(env.connect, Phase.CONNECT) == refused(
        "client on the blacklistip (server)", R_BLACKLISTED_IP)
    assert env.hits() == {"blacklistip 8.8.0.0/16 server": 1}
    # Ruling P35: RCPT decides by itself, whatever CONNECT found (a refusal ends the session)
    assert await env.rcpt(JANO, check) == refused(
        "client on the blacklistip (server)", R_BLACKLISTED_IP)
    assert await env.header(check=check) == NEUTRAL
    assert env.hits() == {"blacklistip 8.8.0.0/16 server": 1}


async def test_connect_and_rcpt_decide_each_through_the_engine(etc_dir: Path) -> None:
    """Ruling P35: in score mode the session and each recipient's decision score."""
    env = Env(etc_dir, LISTED, policy={"checks.blacklistip.mode": "score"})
    scores: Scores = []
    engine = CheckEngine([BlacklistIpCheck()], sink(scores), lambda n, x: None)
    assert (await engine.run_phase(Phase.CONNECT, env.connect)).outcome is Outcome.CONTINUE
    assert env.session.reasons == [("blacklistip: client on the blacklistip (server)", 20)]
    env.txn.current_rcpt = box(JANO)
    assert (await engine.run_phase(Phase.RCPT, env.ctx)).outcome is Outcome.CONTINUE
    assert env.txn.reasons == [("blacklistip: client on the blacklistip (server)", 20)]
    assert env.hits() == {LISTED: 2} and scores == []


@pytest.mark.parametrize("entries", [
    [f"blacklistip {IP}/32 domain:example.com"],
    [f"blacklistip {IP}/32 user:{JANO}"],
    [LISTED, "whitelistip 8.8.4.0/24 domain:example.com"],
    [LISTED, f"noprocessingip {IP}/32 user:{JANO}"],
    ["blacklistip 8.8.4.0/24 server", f"whitelistip {IP}/32 server"],
    [entry(LISTED, expires_at=NOW)],
], ids=["domain", "user", "narrower whitelistip", "narrower noprocessingip",
        "longer whitelistip prefix", "expired"])
async def test_connect_leaves_the_rest_to_rcpt(etc_dir: Path, entries: list[str]) -> None:
    env = Env(etc_dir, *entries)
    assert await BlacklistIpCheck().run(env.connect, Phase.CONNECT) == NEUTRAL
    assert env.hits() == {}


async def test_a_domain_exception_admits_only_its_recipients(etc_dir: Path) -> None:
    env = Env(etc_dir, LISTED, "whitelistip 8.8.4.0/24 domain:example.com")
    check = BlacklistIpCheck()
    assert await check.run(env.connect, Phase.CONNECT) == NEUTRAL
    assert await env.rcpt(JANO, check) == NEUTRAL
    assert await env.rcpt("bob@other.example", check) == refused(
        "client on the blacklistip (server)", R_BLACKLISTED_IP)
    assert env.hits() == {LISTED: 1}


async def test_rcpt_decides_entries_of_a_mailbox(etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklistip 8.8.4.0/24 user:{JANO}")
    check = BlacklistIpCheck()
    assert await env.rcpt(JANO, check) == refused(
        "client on the blacklistip (user)", R_BLACKLISTED_IP)
    assert await env.rcpt(EVA, check) == NEUTRAL


async def test_rcpt_decides_when_connect_did_not_run(etc_dir: Path) -> None:
    """With the check off for the server (the default policy), a recipient's own policy still
    decides at RCPT."""
    env = Env(etc_dir, LISTED)
    assert (await env.rcpt(JANO, BlacklistIpCheck())).hit


@pytest.mark.parametrize("kind", [ListenerKind.SUBMISSION, ListenerKind.SUBMISSIONS])
async def test_only_the_port_25_listener(etc_dir: Path, kind: ListenerKind) -> None:
    env = Env(etc_dir, LISTED)
    env.session.listener = dataclasses.replace(env.session.listener, kind=kind)
    check = BlacklistIpCheck()
    assert await check.run(env.connect, Phase.CONNECT) == NEUTRAL
    assert await env.rcpt(JANO, check) == NEUTRAL


@pytest.mark.parametrize("kind", [ListenerKind.SUBMISSION, ListenerKind.SUBMISSIONS])
async def test_a_relay_session_on_another_listener_is_not_looked_at(
        etc_dir: Path, kind: ListenerKind) -> None:
    env = Env(etc_dir, f"blacklistip {ORIGIN}/32 server")
    env.session.relay = True
    env.session.listener = dataclasses.replace(env.session.listener, kind=kind)
    env.txn.origin_ip = parse_ip(ORIGIN)
    assert await env.header(check=BlacklistIpCheck()) == NEUTRAL
    assert env.hits() == {}


async def test_a_relay_session_is_looked_at_for_its_origin(etc_dir: Path) -> None:
    env = Env(etc_dir, LISTED, f"blacklistip {ORIGIN}/32 server")
    env.session.relay = True
    check = BlacklistIpCheck()
    assert await check.run(env.connect, Phase.CONNECT) == NEUTRAL  # the relay itself is listed
    assert await env.rcpt(JANO, check) == NEUTRAL
    assert await env.header(check=check) == NEUTRAL  # the origin is not known yet
    env.txn.origin_ip = parse_ip(ORIGIN)
    assert await env.rcpt(JANO, check) == NEUTRAL  # only its HEADER phase
    assert await env.header(check=check) == refused(
        "originating address on the blacklistip (server)", R_BLACKLISTED_IP)
    assert env.hits() == {f"blacklistip {ORIGIN}/32 server": 1}


async def test_a_relayed_origin_listed_for_some_recipients_only_scores(etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklistip 203.0.113.0/24 user:{EVA}")
    env.session.relay = True
    env.txn.origin_ip = parse_ip(ORIGIN)
    check = BlacklistIpCheck()
    assert await env.header(check=check) == scored(
        "originating address on the blacklistip (user)", R_BLACKLISTED_IP)
    assert await env.header(JANO, check=check) == NEUTRAL


async def test_the_header_phase_of_a_direct_client_is_left_to_connect_and_rcpt(
        etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklistip {IP}/32 user:{JANO}")
    assert await env.header(check=BlacklistIpCheck()) == NEUTRAL


# --- through the engine ------------------------------------------------------------------------


async def test_hits_refuse_but_never_score_the_network(etc_dir: Path) -> None:
    policy = {"checks.blacklist.ip_score": 50, "checks.blacklistip.ip_score": 50}
    env = Env(etc_dir, "blacklist @spam.example server", f"blacklistip {IP}/32 user:{JANO}",
              policy=policy)
    scores: Scores = []
    engine = CheckEngine([BlacklistIpCheck(), BlacklistCheck()], sink(scores),
                         lambda n, x: None)
    env.txn.current_rcpt = box(JANO)
    decision = await engine.run_phase(Phase.RCPT, env.ctx)
    assert (decision.outcome, decision.reply) == (Outcome.REJECT, R_BLACKLISTED_IP)
    env.txn.current_rcpt = box(EVA)
    decision = await engine.run_phase(Phase.RCPT, env.ctx)
    assert (decision.outcome, decision.reply) == (Outcome.REJECT, R_BLACKLISTED)
    env.txn.current_rcpt = None
    env.txn.recipients = [box(JANO), box(EVA)]
    decision = await engine.run_phase(Phase.HEADER, env.ctx)
    assert (decision.outcome, decision.reply) == (Outcome.REJECT, R_BLACKLISTED)
    assert scores == [] and env.txn.held_ip == []


async def test_a_score_only_hit_adds_the_message_score(etc_dir: Path) -> None:
    env = Env(etc_dir, f"blacklist @spam.example user:{JANO}")
    engine = CheckEngine([BlacklistCheck()], sink([]), lambda n, x: None)
    env.txn.recipients = [box(JANO), box(EVA)]
    decision = await engine.run_phase(Phase.HEADER, env.ctx)
    assert decision.outcome is Outcome.CONTINUE
    assert env.txn.reasons == [("blacklist: author on the blacklist (user)", 20)]
