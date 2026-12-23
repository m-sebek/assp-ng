# SPDX-License-Identifier: GPL-3.0-or-later
"""Trust in whole SMTP dialogues (spec 4 and 5). The client is on a DNS blocklist throughout: a
message is delivered only when trust takes that result back, and refused with the blocklist's
554 otherwise. Every attack stands next to the genuine message that it imitates."""
from __future__ import annotations

import asyncio
import functools
import logging
from collections.abc import Callable, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple, cast

import dkim  # type: ignore[import-untyped]
import pytest

from asspng.checks import statewait as statewait_module
from asspng.checks import trust as trust_module
from asspng.checks.trust import Trust
from asspng.domains.index import DomainEntry, DomainIndex
from asspng.lists.live import Lists
from asspng.lists.model import ListEntry, ListName
from asspng.log.maillog import MaillogRecord, format_maillog
from asspng.net import lookup
from asspng.replies.sent import find, remember
from asspng.service.app import Application
from asspng.smtp.replies import R_AUTH_TEMPFAIL, R_TLS_READY, Reply
from asspng.tls.store import CertificateStore
from tests.session.conftest import PUBLIC_NET, PUBLIC_PEER, FakeBackend, Proxy, StartProxy
from tests.session.test_session_envelope import (
    FAILED_535,
    OK_235,
    SUBMISSION,
    USER,
    AuthBackend,
    plain,
)
from tests.support.dkim_keys import rsa_key, sign_by_hand
from tests.support.fake_dns import FakeDns
from tests.support.smtp_client import client_tls_context

QUEUED = Reply.of(250, "2.0.0 Ok: queued as FAKE1")
REJECTED = Reply.of(554, "5.7.1 Rejected by policy")
JANO, EVA = "jano@example.com", "eva@example.com"
PARTNER = "partner@firma.sk"
WHITE = f"whitelist {PARTNER} user:{JANO}"
TRUSTED = "whitelist(author,user)"
AUTH_CHECKS: dict[str, object] = {f"checks.{name}.mode": "score"
                                  for name in ("spf", "dkim", "dmarc")}
HERE = ["v=spf1 ip4:1.2.3.4 -all"]  # the client may send for the domain


@functools.cache
def key() -> tuple[bytes, str]:
    """The private DKIM key of every domain here, and its DNS record."""
    private, txt = rsa_key(1024)
    return private, txt.decode("ascii")


def records() -> dict[tuple[str, str], list[str]]:
    found = {("4.3.2.1.bl.spamcop.net", "A"): ["127.0.0.2"],
             ("bank.sk", "TXT"): ["v=spf1 -all"]}
    for domain in ("firma.sk", "gmail.com", "esp.sk", "l.sk", "fwd.sk"):
        found[domain, "TXT"] = HERE
    for domain in ("firma.sk", "bank.sk", "gmail.com"):
        found[f"_dmarc.{domain}", "TXT"] = ["v=DMARC1; p=reject"]
    for domain in ("firma.sk", "gmail.com"):
        found[f"sel._domainkey.{domain}", "TXT"] = [key()[1]]
    return found


def entry(text: str) -> ListEntry:
    """``"[auto ]<list> <pattern> <scope>"``."""
    auto = text.startswith("auto ")
    name, pattern, scope = text.removeprefix("auto ").split()
    return ListEntry(ListName(name), pattern, scope, auto, 4e9 if auto else None)


def local() -> DomainIndex:
    return DomainIndex([DomainEntry("example.com", False), DomainEntry("example.org", False)])


async def start(proxy_with: StartProxy, *entries: str, dns: FakeDns | None = None,
                backend: FakeBackend | None = None, layer: dict[str, object] | None = None,
                **kwargs: object) -> Proxy:
    lists = Lists()
    for text in entries:
        lists.index.put(entry(text))
    return await proxy_with(
        backend or FakeBackend(), **{"peer": PUBLIC_PEER, **kwargs}, domains=local, lists=lists,
        dns=dns or FakeDns(records()), default_layer={**AUTH_CHECKS, **(layer or {})})


async def send(proxy: Proxy, sender: str, message: bytes, rcpts: Sequence[str] = (JANO,),
               login: bool = False) -> tuple[Reply, MaillogRecord]:
    """One message in a session of its own (with ``login`` that of ``USER``): the reply to its
    data and its maillog record."""
    async with proxy.dialog() as c:
        await c.expect_banner()
        assert (await c.send("EHLO mail.sender.example")).code == 250
        if login:
            assert await c.send("STARTTLS") == R_TLS_READY
            await c.starttls(client_tls_context())
            assert (await c.send("EHLO mail.sender.example")).code == 250
            assert await c.send(f"AUTH PLAIN {plain()}") == OK_235
        assert (await c.send(f"MAIL FROM:<{sender}>")).code == 250
        for rcpt in rcpts:
            assert (await c.send(f"RCPT TO:<{rcpt}>")).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        reply = await c.reply(timeout=10.0)
    await proxy.wait_sessions()
    return reply, proxy.maillog[-1]


def mail(author: str, *fields: str, subject: str = "invoice") -> bytes:
    head = [f"From: {author}", "To: jano@example.com", f"Subject: {subject}",
            "Date: Mon, 14 Dec 2026 10:00:00 +0100", *fields]
    return "\r\n".join([*head, "", "Hello Jano", ""]).encode()


def signed(message: bytes, domain: str = "firma.sk", names: bytes = b"from:to:subject:date"
           ) -> bytes:
    return sign_by_hand(message, domain, "sel", key()[0], names=names)


def shown(record: MaillogRecord) -> dict[str, str]:
    """What the maillog says about trust (spec 5.6)."""
    return {name: record.extra[name] for name in ("trust", "covered") if name in record.extra}


# --- a partner on a listed server -------------------------------------------------------------


async def test_a_listed_partner_is_delivered_and_a_forged_one_is_not(
        proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, WHITE)
    assert isinstance(proxy.deps.engine._trust, Trust)
    reply, record = await send(proxy, PARTNER, mail(PARTNER))
    assert reply == QUEUED and record.result == "accepted"
    assert shown(record) == {"trust": TRUSTED, "covered": "dnsbl:100"}
    assert (record.extra["spf"], record.extra["dmarc"]) == ("pass", "pass(reject)")
    assert f"trust={TRUSTED} covered=dnsbl:100 " in format_maillog(record)
    [wire] = cast(FakeBackend, proxy.fake).messages
    assert b"dnsbl" not in wire and b"trust=" not in wire  # -5 for SPF: no bonus is needed

    reply, record = await send(proxy, "x@nospf.sk", mail(PARTNER))
    assert reply == REJECTED and record.result == "rejected"
    assert shown(record) == {"trust": "none(author:fail)"}
    assert len(cast(FakeBackend, proxy.fake).messages) == 1
    batch = proxy.deps.services.lists.take()
    assert batch is not None
    assert {key: count for key, (count, _) in batch.hits.items()} == {entry(WHITE).key: 1}
    assert proxy.check_errors == []


async def test_the_lowest_level_of_the_recipients_counts(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, WHITE, f"noprocessing {PARTNER} user:{EVA}")
    message = mail(PARTNER)
    reply, record = await send(proxy, PARTNER, message, [EVA, JANO])
    assert (reply, shown(record)["trust"]) == (QUEUED, TRUSTED)
    reply, record = await send(proxy, PARTNER, message, [EVA])
    assert (reply, shown(record)["trust"]) == (QUEUED, "noprocessing(author,user)")
    reply, record = await send(proxy, PARTNER, message, [EVA, JANO, "bob@example.com"])
    assert (reply, shown(record)) == (REJECTED, {"trust": "none(recipients)"})  # not bob
    reply, record = await send(proxy, PARTNER, message, ["bob@example.com"])
    assert (reply, shown(record)) == (REJECTED, {})


# --- attacks, each with the genuine message it imitates ----------------------------------------


class Case(NamedTuple):
    """``trust`` is the maillog field; None: not even a candidate. ``passes`` names the checks
    of SPF, DKIM and DMARC that pass all the same. The SPF record of the domain ``elsewhere``
    does not name the client."""

    entry: str
    sender: str
    message: Callable[[], bytes]
    trust: str | None
    passes: str
    elsewhere: str = ""

    def dns(self) -> FakeDns:
        found = records()
        if self.elsewhere:
            found[self.elsewhere, "TXT"] = ["v=spf1 -all"]
        return FakeDns(found)


def with_length() -> bytes:
    """The partner's message, signed with ``l=``, and the attacker's text below it."""
    message = mail(PARTNER)
    field: bytes = dkim.sign(message, b"sel", b"firma.sk", key()[0], length=True)
    assert b" l=" in field
    return field + message + b"Pay to another account\r\n"


def other_subject(names: bytes) -> bytes:
    return signed(mail(PARTNER), names=names).replace(b"Subject: invoice", b"Subject: Pay now")


LIST = f"whitelist partner@gmail.com user:{JANO}"
POSTED = "List-Post: <mailto:partner@gmail.com>"
SRS = "SRS0=ab=cd=firma.sk=partner@"  # sent on by the domain that follows

GENUINE = {
    "from the partner's server": Case(WHITE, PARTNER, lambda: mail(PARTNER), TRUSTED,
                                      "spf dmarc"),
    "signed and forwarded": Case(WHITE, "x@evil.sk", lambda: signed(mail(PARTNER)), TRUSTED,
                                 "dkim dmarc"),
    "signed, SRS": Case(WHITE, SRS + "fwd.sk", lambda: signed(mail(PARTNER)), TRUSTED,
                        "spf dkim dmarc"),
    "the bulk mailer itself": Case(
        f"whitelist @esp.sk user:{JANO}", "bounce@esp.sk", lambda: mail("news@nospf.sk"),
        "whitelist(envelope,user)", "spf"),
    "a list entered by hand": Case(
        LIST, "partner-bounces@gmail.com", lambda: mail("evil@gmail.com", POSTED),
        "whitelist(list,user)", "spf dmarc"),
    "a colleague's own envelope": Case(
        LIST, "partner@gmail.com", lambda: signed(mail("evil@gmail.com"), "gmail.com"),
        "whitelist(envelope,user)", "spf dkim dmarc"),
}

ATTACKS = {
    # nobody checks List-Post:
    "List-Post of a colleague": Case(
        LIST, "evil@gmail.com", lambda: mail("evil@gmail.com", POSTED), None, "spf dmarc"),
    "an automatic entry claimed through List-Post": Case(
        f"auto {LIST}", "partner-bounces@gmail.com", lambda: mail("evil@gmail.com", POSTED),
        None, "spf dmarc"),
    "a forged bounce address of the list": Case(
        LIST, "partner-bounces@gmail.com", lambda: mail("evil@gmail.com", POSTED),
        "none(list:fail)", "", elsewhere="gmail.com"),
    # a customer of a trusted bulk mailer (spec 4.3)
    "a bulk mailer's customer as the bank": Case(
        f"whitelist @esp.sk user:{JANO}", "bounce@esp.sk", lambda: mail("info@bank.sk"),
        "none(envelope:fail)", "spf"),
    # SPF proves the envelope address and nothing else
    "a forged author behind a domain without SPF": Case(
        WHITE, "x@nospf.sk", lambda: mail(PARTNER), "none(author:fail)", ""),
    "the same, SRS-encoded": Case(
        WHITE, SRS + "nospf.sk", lambda: mail(PARTNER), "none(author:fail)", ""),
    "a forwarder's own mailbox": Case(
        WHITE, "forward@firma.sk", lambda: mail(PARTNER), "none(author:fail)", "spf dmarc"),
    # in an SRS address SPF speaks for the forwarder
    "an SRS address": Case(
        WHITE, SRS + "fwd.sk", lambda: mail("x@evil.sk"), "none(envelope:fail)", "spf"),
    "an SRS address of the partner's provider": Case(
        f"whitelist @firma.sk user:{JANO}", "SRS0=ab=cd@firma.sk", lambda: mail("x@evil.sk"),
        "none(envelope:fail)", "spf"),
    # DKIM proves the author and never the envelope
    "an own signed message with a colleague's envelope": Case(
        LIST, "partner@gmail.com", lambda: signed(mail("evil@gmail.com"), "gmail.com"),
        "none(envelope:fail)", "dkim dmarc", elsewhere="gmail.com"),
    # a signature counts only when it covers what the reader sees
    "text below a message signed with l=": Case(
        WHITE, "x@evil.sk", with_length, "none(author:fail)", "dkim dmarc"),
    "a replay with another subject": Case(
        WHITE, "x@evil.sk", lambda: other_subject(b"from:to:date"), "none(author:fail)",
        "dkim dmarc"),
    "a replay with another, signed subject": Case(
        WHITE, "x@evil.sk", lambda: other_subject(b"from:subject"), "none(author:fail)", ""),
    "a replay with a reply address": Case(
        WHITE, "x@evil.sk", lambda: b"Reply-To: evil@evil.sk\r\n" + signed(mail(PARTNER)),
        "none(author:fail)", "dkim dmarc"),
    # the author must be written plainly
    "a second subject on top": Case(
        WHITE, "x@evil.sk", lambda: b"Subject: Pay now\r\n" + signed(mail(PARTNER)), None,
        "dkim dmarc"),
    "a second author": Case(
        WHITE, "x@evil.sk", lambda: b"From : ceo@bank.sk\r\n" + signed(mail(PARTNER)), None,
        "dkim"),
    "a signed author cut in two": Case(
        WHITE, "x@evil.sk",
        lambda: signed(mail("partner@firma.sk <evil@firma.sk>")).replace(
            b" <evil@", b"\r\nFrom x\r\n <evil@"), None, "dkim dmarc"),
}


def passing(record: MaillogRecord) -> str:
    return " ".join(name for name in ("spf", "dkim", "dmarc")
                    if record.extra[name].startswith("pass"))


@pytest.mark.parametrize("case", GENUINE.values(), ids=list(GENUINE))
async def test_the_genuine_message_is_trusted(proxy_with: StartProxy, case: Case) -> None:
    proxy = await start(proxy_with, case.entry)
    reply, record = await send(proxy, case.sender, case.message())
    assert (reply, record.extra.get("trust")) == (QUEUED, case.trust)
    assert passing(record) == case.passes and proxy.check_errors == []


@pytest.mark.parametrize("case", ATTACKS.values(), ids=list(ATTACKS))
async def test_the_attack_is_not(proxy_with: StartProxy, case: Case,
                                 caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, "asspng")
    proxy = await start(proxy_with, case.entry, dns=case.dns())
    reply, record = await send(proxy, case.sender, case.message())
    assert (reply, record.extra.get("trust")) == (REJECTED, case.trust)
    assert passing(record) == case.passes
    assert "covered" not in record.extra
    assert cast(FakeBackend, proxy.fake).messages == []
    assert proxy.deps.services.lists.take() is None  # no hit is counted
    assert await proxy.deps.state.keys("trust:*") == []
    listed = entry(case.entry).pattern
    assert not any(listed in r.getMessage() for r in caplog.records)
    assert proxy.check_errors == []


# --- replies (spec 8.2) -----------------------------------------------------------------------

COLLEAGUE = "jan.novak@firma.sk"  # jano wrote to info@firma.sk
MESSAGE_ID = "1@example.com"
REFERS = f"In-Reply-To: <{MESSAGE_ID}>"
ANSWERED = "whitelist(reply,user)"
UNPROVED = "none(reply:fail)"
SRS_COLLEAGUE = "SRS0=ab=cd=firma.sk=jan.novak@fwd.sk"


@pytest.mark.parametrize("login", [True, False], ids=["a user", "a web form"])
async def test_only_what_a_user_wrote_lets_a_colleague_answer(
        proxy_with: StartProxy, cert_store: CertificateStore, etc_dir: Path, login: bool) -> None:
    """The answer comes from a listed server and holds a phrase of ``black.txt``; either would
    refuse it. A web form on a trusted network sends its confirmation to any address that a
    visitor types in, so its Message-ID is no key."""
    trusted, message_id = etc_dir / "trusted-networks.txt", "2@example.org"
    if not login:
        trusted.write_text("1.2.3.4\n", encoding="utf-8")
    outbound = await start(proxy_with, backend=AuthBackend(), tls=cert_store,
                           listener=SUBMISSION if login else {})
    question = mail(USER, f"Message-ID: <{message_id}>")
    assert (await send(outbound, USER, question, ["info@firma.sk"], login))[0] == QUEUED
    trusted.unlink(missing_ok=True)
    assert (await find(outbound.deps.state, [message_id])).by(USER)  # remembered in any case

    (etc_dir / "regex").mkdir()
    (etc_dir / "regex" / "black.txt").write_text("Hello Jano\n", encoding="utf-8")
    refers = f"References: <0@x.example> <{message_id}>"
    answer = (QUEUED, {"trust": ANSWERED, "covered": "dnsbl:100,regex_black"})
    for fields, layer, outcome in (
            ((), {}, (REJECTED, {})), ((), {"checks.dnsbl.mode": "off"}, (REJECTED, {})),
            ((refers,), {}, answer if login else (REJECTED, {}))):
        # a proxy of its own each time: a refusal blocks the network
        inbound = await start(proxy_with, state=outbound.deps.state, layer=layer)
        reply, record = await send(inbound, COLLEAGUE, signed(mail(COLLEAGUE, *fields)), [USER])
        assert (reply, shown(record)) == outcome
        assert inbound.check_errors == []
        assert len(inbound.deps.services.lists.index) == 0  # it adds nothing to the whitelist
    assert await outbound.deps.state.keys("trust:*") == []  # and protects no network


class Answer(NamedTuple):
    """``trust`` is the maillog field; None: not even a candidate."""

    sender: str
    message: Callable[[], bytes]
    trust: str | None
    rcpts: Sequence[str] = (JANO,)
    spf: Sequence[str] = HERE  # the record of firma.sk
    broken: str = ""  # the name whose TXT lookup ends in a temporary error


def answer_of(author: str) -> bytes:
    return mail(author, REFERS)


ANSWERS = {
    "from his server": Answer(COLLEAGUE, lambda: answer_of(COLLEAGUE), ANSWERED),
    "from his server, for another author": Answer(
        COLLEAGUE, lambda: answer_of("x@nospf.sk"), ANSWERED),
    "signed and forwarded": Answer("x@evil.sk", lambda: signed(answer_of(COLLEAGUE)), ANSWERED),
    "signed, SRS": Answer(SRS_COLLEAGUE, lambda: signed(answer_of(COLLEAGUE)), ANSWERED),
}

FORGED_ANSWERS = {
    # the right Message-ID, but not the right domain
    "from another domain": Answer("x@esp.sk", lambda: answer_of("x@esp.sk"), None),
    "from a subdomain": Answer("x@sub.firma.sk", lambda: answer_of("x@sub.firma.sk"), None),
    # the right domain, but nothing proves it
    "without SPF and DKIM": Answer("x@nospf.sk", lambda: answer_of(COLLEAGUE), UNPROVED),
    "from a server that SPF does not name": Answer(
        COLLEAGUE, lambda: answer_of(COLLEAGUE), UNPROVED, spf=["v=spf1 -all"]),
    "with a broken signature": Answer(
        "x@nospf.sk", lambda: signed(answer_of(COLLEAGUE)).replace(b"Hello", b"Jello"), UNPROVED),
    "as the bank": Answer(COLLEAGUE, lambda: answer_of("info@bank.sk"), UNPROVED),
    "with a temporary error for DMARC": Answer(  # all else is right
        COLLEAGUE, lambda: signed(answer_of(COLLEAGUE)), UNPROVED, broken="_dmarc.firma.sk"),
    # signed by firma.sk, but the message does not name one author
    "with two From: fields": Answer(
        "x@evil.sk", lambda: b"From: x@evil.sk\r\n" + signed(answer_of(COLLEAGUE)), None),
    "with two addresses in From:": Answer(
        "x@evil.sk", lambda: signed(answer_of(f"{COLLEAGUE}, x@evil.sk")), None),
    # the right sender, but jano is the one who wrote
    "to eva": Answer(COLLEAGUE, lambda: answer_of(COLLEAGUE), None, [EVA]),
    "to jano and eva": Answer(
        COLLEAGUE, lambda: answer_of(COLLEAGUE), "none(recipients)", [JANO, EVA]),
    # in an SRS address SPF speaks for the forwarder, whatever it decodes to
    "forwarded, with a forged author": Answer(
        SRS_COLLEAGUE, lambda: answer_of(COLLEAGUE), UNPROVED),
    "forwarded, for another author": Answer(SRS_COLLEAGUE, lambda: answer_of("x@evil.sk"), None),
    "forwarded by the colleague's own provider": Answer(
        "SRS0=ab=cd@firma.sk", lambda: answer_of("x@evil.sk"), None),
}


async def receive(proxy_with: StartProxy, answer: Answer, known: bool
                  ) -> tuple[Proxy, Reply, MaillogRecord]:
    """``answer`` in a proxy of its own; ``known``: it remembers what jano wrote."""
    dns = FakeDns(records())
    dns.set("firma.sk", "TXT", list(answer.spf))
    dns.set("sub.firma.sk", "TXT", HERE)
    if answer.broken:
        dns.set(answer.broken, "TXT", lookup.Answer("error"))
    proxy = await start(proxy_with, dns=dns)
    if known:
        await remember(proxy.deps.state, MESSAGE_ID, JANO, ["firma.sk"], 90)
    reply, record = await send(proxy, answer.sender, answer.message(), answer.rcpts)
    assert proxy.check_errors == []
    return proxy, reply, record


@pytest.mark.parametrize("answer", ANSWERS.values(), ids=list(ANSWERS))
async def test_a_proved_answer_is_trusted(proxy_with: StartProxy, answer: Answer) -> None:
    for known, outcome in ((True, (QUEUED, {"trust": answer.trust, "covered": "dnsbl:100"})),
                           (False, (REJECTED, {}))):
        proxy, reply, record = await receive(proxy_with, answer, known)
        assert (reply, shown(record)) == outcome
        assert await proxy.deps.state.keys("trust:*") == []


@pytest.mark.parametrize("answer", FORGED_ANSWERS.values(), ids=list(FORGED_ANSWERS))
async def test_a_forged_answer_is_refused_as_without_the_memory(
        proxy_with: StartProxy, answer: Answer, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, "asspng")
    seen = []
    for known in (True, False):
        proxy, reply, record = await receive(proxy_with, answer, known)
        assert shown(record) == ({"trust": answer.trust} if known and answer.trust else {})
        assert cast(FakeBackend, proxy.fake).messages == []
        assert await proxy.deps.state.keys("trust:*") == []
        assert not any(MESSAGE_ID in value for value in record.extra.values())
        seen.append((reply, record.result, record.score))
    assert seen[0] == seen[1] and seen[0][0] == REJECTED
    for clear in (MESSAGE_ID, COLLEAGUE, JANO):
        assert not any(clear in r.getMessage() for r in caplog.records)


# --- what trust gives -------------------------------------------------------------------------


async def test_a_mailing_list_is_trusted_although_dmarc_fails(proxy_with: StartProxy) -> None:
    proxy = await start(proxy_with, f"whitelist list@l.sk user:{JANO}")
    message = mail("member@bank.sk", "List-Post: <mailto:list@l.sk>")
    reply, record = await send(proxy, "list-bounces@l.sk", message)
    assert reply == QUEUED
    assert shown(record) == {"trust": "whitelist(list,user)", "covered": "dnsbl:100"}
    assert record.extra["dmarc"] == "fail(reject)"
    reply, record = await send(proxy, "member@l.sk", message)  # any other address of the domain
    assert (reply, shown(record)) == (REJECTED, {})


RELAYED = ("Received: from mail.sender.example (mail.sender.example [8.8.4.4])\r\n"
           "\tby backup.example.com (Postfix) with ESMTPS id 4AbC;\r\n"
           "\tMon, 14 Dec 2026 10:00:00 +0100\r\n").encode()


async def test_a_relayed_message_is_graded_by_the_originating_address(
        proxy_with: StartProxy, etc_dir: Path) -> None:
    (etc_dir / "relay-networks.txt").write_text("1.2.3.0/24\n", encoding="utf-8")
    dns = FakeDns(records())
    dns.set("4.4.8.8.bl.spamcop.net", "A", ["127.0.0.2"])
    message = RELAYED + mail("x@nospf.sk")
    for network, outcome in (
            ("8.8.4.0/24", (QUEUED, {"trust": "noprocessing(network,server)",
                                     "covered": "dnsbl:100"})),
            ("1.2.3.4/32", (REJECTED, {}))):  # the relay's own address says nothing
        proxy = await start(proxy_with, f"noprocessingip {network} server", dns=dns)
        reply, record = await send(proxy, "x@nospf.sk", message)
        assert (reply, shown(record)) == outcome
        assert proxy.sessions[-1]._info.relay


@pytest.mark.parametrize("fields", [(), (REFERS,)],
                         ids=["no reference", "an unknown reference"])
async def test_without_a_matching_entry_nothing_changes(
        proxy_with: StartProxy, fields: tuple[str, ...]) -> None:
    """No additional DNS query, the same reply and the same maillog record."""
    seen = []
    for with_trust, entries in (
            (False, ()), (True, ()), (True, (f"whitelist {PARTNER} user:{EVA}",
                                             f"whitelist other@firma.sk user:{JANO}"))):
        proxy = await start(proxy_with, *entries)
        if not with_trust:
            proxy.deps.engine._trust = None
        reply, record = await send(proxy, PARTNER, signed(mail(PARTNER, *fields)))
        dns = cast(FakeDns, proxy.deps.services.dns)
        seen.append((reply, record.extra, record.score, sorted(dns.calls)))
    assert seen[0] == seen[1] == seen[2]
    assert seen[0][0] == REJECTED and "trust" not in seen[0][1]


async def test_a_trusted_network_adds_no_query(proxy_with: StartProxy) -> None:
    """The evidence about the sender cannot change anything, so nobody asks for it."""
    seen = []
    for with_trust in (False, True):
        proxy = await start(proxy_with, "noprocessingip 1.2.3.0/24 server")
        if not with_trust:
            proxy.deps.engine._trust = None
        reply, record = await send(proxy, "x@nospf.sk", mail("y@other.sk"))
        seen.append(sorted(cast(FakeDns, proxy.deps.services.dns).calls))
    assert seen[0] == seen[1]
    assert (reply, shown(record)) == (
        QUEUED, {"trust": "noprocessing(network,server)", "covered": "dnsbl:100"})


async def test_an_unprovable_sender_gets_the_bonus_only(proxy_with: StartProxy) -> None:
    """nospf.sk publishes nothing to check against: 60 points pass with the bonus of 30."""
    for entries, outcome in (
            ((f"noprocessing x@nospf.sk user:{JANO}",),
             (QUEUED, 30, {"trust": "bonus(author,user)"})), ((), (REJECTED, 60, {}))):
        proxy = await start(proxy_with, *entries, layer={
            "checks.dnsbl.mode": "score", "checks.dnsbl.score_listed": 60})
        reply, record = await send(proxy, "x@nospf.sk", mail("x@nospf.sk"))
        assert (reply.code, record.score, shown(record)) == (outcome[0].code, *outcome[1:])


async def test_a_forged_candidate_is_handled_as_without_the_lists(
        proxy_with: StartProxy) -> None:
    """Invariant 2 of spec 11, with the delivered header fields."""
    seen = []
    for entries in ((), (WHITE, f"noprocessing x@nospf.sk user:{EVA}")):
        proxy = await start(proxy_with, *entries, layer={
            "checks.dnsbl.mode": "score", "checks.dnsbl.score_listed": 10})
        reply, record = await send(proxy, "x@nospf.sk", mail(PARTNER))
        [wire] = cast(FakeBackend, proxy.fake).messages
        seen.append((reply, record.score, record.result,
                     [line for line in wire.split(b"\r\n") if b"X-ASSP-NG-ID" not in line]))
        assert shown(record) == ({"trust": "none(author:fail)"} if entries else {})
        assert (await proxy.box.status(PUBLIC_NET)).blocked_until is not None  # 100 IP score
    assert seen[0] == seen[1] and seen[0][1] == 40  # the listing and the DMARC failure


# --- the network (spec 5.5) -------------------------------------------------------------------


async def test_trusted_mail_protects_its_network_from_spam_but_not_from_abuse(
        proxy_with: StartProxy, cert_store: CertificateStore) -> None:
    proxy = await start(proxy_with, WHITE, backend=AuthBackend(), tls=cert_store,
                        listener={"auth": True}, config={"limits.auth.failures_per_net": 1})
    assert (await send(proxy, PARTNER, mail(PARTNER)))[0] == QUEUED
    reply, record = await send(proxy, "spam@evil.sk", mail("spam@evil.sk"))
    assert (reply, shown(record)) == (REJECTED, {})
    status = await proxy.box.status(PUBLIC_NET)
    assert (status.score, status.blocked_until) == (0, None)

    async with proxy.dialog() as c:
        await c.expect_banner()
        await c.send("EHLO mail.sender.example")
        assert await c.send("STARTTLS") == R_TLS_READY
        await c.starttls(client_tls_context())
        await c.send("EHLO mail.sender.example")
        assert await c.send(f"AUTH PLAIN {plain('wrong')}") == FAILED_535
        assert await c.send(f"AUTH PLAIN {plain('wrong')}") == R_AUTH_TEMPFAIL
    assert (await proxy.box.status(PUBLIC_NET)).score == 20  # checks.auth_limits.ip_score


async def test_without_trusted_mail_the_spam_blocks_the_network(proxy_with: StartProxy) -> None:
    """The control for the test above; a forged partner protects nothing."""
    proxy = await start(proxy_with, WHITE)
    assert (await send(proxy, "x@nospf.sk", mail(PARTNER)))[0] == REJECTED
    assert (await proxy.box.status(PUBLIC_NET)).blocked_until is not None


@pytest.mark.parametrize("sender, protected", [(PARTNER, True), ("x@nospf.sk", False)],
                         ids=["genuine", "forged"])
async def test_one_trusting_recipient_protects_the_network(
        proxy_with: StartProxy, sender: str, protected: bool) -> None:
    """Ruling P30: jano lists the partner, fero does not. The message to both is refused as
    without the lists, but the partner can still reach jano."""
    proxy = await start(proxy_with, WHITE)
    reply, record = await send(proxy, sender, mail(PARTNER), [JANO, "fero@example.com"])
    assert (reply, shown(record)) == (REJECTED, {"trust": "none(recipients)"})
    assert proxy.deps.services.lists.take() is None
    status = await proxy.box.status(PUBLIC_NET)
    assert await proxy.deps.state.keys("trust:*") == (
        [f"trust:net:{PUBLIC_NET}"] if protected else [])
    if protected:
        assert (status.score, status.hits, status.blocked_until) == (0, 0, None)
        reply, record = await send(proxy, PARTNER, mail(PARTNER))
        assert (reply, shown(record)["trust"]) == (QUEUED, TRUSTED)
    else:
        assert status.blocked_until is not None
        async with proxy.dialog() as c:
            assert (await c.reply()).code == 421  # refused at connect, also the partner
    assert proxy.check_errors == []


@pytest.mark.parametrize("sender, rcpts, trust, protected", [
    (PARTNER, [JANO], TRUSTED, True),
    ("bounce@firma.sk", [JANO], TRUSTED, True),
    ("x@evil.sk", [JANO], TRUSTED, False),
    ("x@evil.sk", [JANO, "bob@example.com"], "none(recipients)", False),
    ("bounce@esp.sk", [JANO], TRUSTED, False),
    (SRS + "fwd.sk", [JANO], TRUSTED, False),
], ids=["the partner", "his bounce address", "a replay", "a replay that nobody receives",
        "SPF of another domain", "SPF of a forwarder"])
async def test_only_spf_lets_a_sender_protect_the_network(
        proxy_with: StartProxy, sender: str, rcpts: list[str], trust: str,
        protected: bool) -> None:
    """Ruling P31. Anyone who holds one genuine signed message can send it again: DKIM proves
    the message, not the server that delivers it."""
    proxy = await start(proxy_with, WHITE)
    reply, record = await send(proxy, sender, signed(mail(PARTNER)), rcpts)
    assert (reply, shown(record)["trust"]) == (QUEUED if trust == TRUSTED else REJECTED, trust)
    assert record.extra["dkim"] == "pass(firma.sk)"
    assert await proxy.deps.state.keys("trust:*") == (
        [f"trust:net:{PUBLIC_NET}"] if protected else [])
    if reply == QUEUED:  # the refused replay scored the network already
        assert (await send(proxy, "spam@evil.sk", mail("spam@evil.sk")))[0] == REJECTED
    assert ((await proxy.box.status(PUBLIC_NET)).blocked_until is None) is protected
    async with proxy.dialog() as c:
        assert (await c.reply()).code == (220 if protected else 421)


async def test_protection_can_be_switched_off(proxy_with: StartProxy) -> None:
    """With ``trust.protect_days = 0`` a trusted message's own hits score its network, too."""
    for days, score in ((30, 0), (0, 10)):
        proxy = await start(proxy_with, WHITE, config={"trust.protect_days": days},
                            layer={"checks.dnsbl.mode": "off", "checks.dkim.ip_score_fail": 10})
        broken = signed(mail(PARTNER)).replace(b"Hello", b"Jello")
        reply, record = await send(proxy, PARTNER, broken)
        assert (reply, shown(record)["trust"]) == (QUEUED, TRUSTED)
        assert (await proxy.box.status(PUBLIC_NET)).score == score


async def test_a_state_store_that_hangs_delays_no_message(
        proxy_with: StartProxy, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(statewait_module, "STATE_WAIT_S", 0.05)
    proxy = await start(proxy_with, WHITE)
    state = proxy.deps.state
    real = state.set_hash

    async def set_hash(key: str, values: dict[str, str], ttl_s: int | None) -> None:
        if key.startswith("trust:"):
            await asyncio.sleep(3600)
        await real(key, values, ttl_s)
    monkeypatch.setattr(state, "set_hash", set_hash)
    async with asyncio.timeout(5):
        reply, record = await send(proxy, PARTNER, mail(PARTNER))
    assert (reply, shown(record)["trust"]) == (QUEUED, TRUSTED)
    assert proxy.check_errors == []


# --- errors (spec 10) -------------------------------------------------------------------------


@pytest.mark.parametrize("call, trust", [(1, None), (2, None), (3, "none(error)")])
async def test_an_error_in_the_trust_code_means_no_trust(
        proxy_with: StartProxy, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture, call: int, trust: str | None) -> None:
    """The first calls look for a candidate, the third settles the level."""
    proxy = await start(proxy_with, WHITE)
    # what the service does with a check's error
    monkeypatch.setattr(proxy.deps.engine, "_on_error", functools.partial(
        Application._on_check_error, cast(Application, SimpleNamespace(_health=proxy.health))))
    calls = []
    real = trust_module.grade

    def grade(*args: object) -> object:
        calls.append(args)
        if len(calls) == call:
            raise ValueError(PARTNER)
        return real(*args)  # type: ignore[arg-type]
    monkeypatch.setattr(trust_module, "grade", grade)
    reply, record = await send(proxy, PARTNER, mail(PARTNER))
    assert (reply, record.extra.get("trust")) == (REJECTED, trust)
    assert len(calls) == call
    assert proxy.health.events.count("check_error") == 1
    assert "check trust failed: ValueError" in caplog.text and PARTNER not in caplog.text
