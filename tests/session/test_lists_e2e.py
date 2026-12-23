# SPDX-License-Identifier: GPL-3.0-or-later
"""Lists and trust end to end (lists design, spec 3 to 7 and 10): the real ``Application`` with
its Redis and database, the lists filled through the ``assp-ng`` commands while it runs, and
every check in its default mode. Each message that trust lets through stands next to the same
message without the entry. Greylisting and SameSubject are off where a refusal is the point: the
first would answer before the message is seen, the second counts a subject for all senders."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import itertools
import logging
import shutil
import sqlite3
import sys
from collections.abc import Awaitable, Callable, Iterator, Sequence
from pathlib import Path
from typing import NamedTuple

import pytest
import spf  # type: ignore[import-untyped]

import asspng
from asspng.cli.main import main
from asspng.lists.live import Lists
from asspng.smtp.replies import R_DATA_GO, R_SCORE, Reply
from tests.support.dkim_keys import rsa_key, sign
from tests.support.e2e import Env, result_of, serve_as, wait_until
from tests.support.fake_mta import FakeMta
from tests.support.smtp_client import SmtpDialog, smtp_dialog

JANO, EVA = "jano@example.com", "eva@example.com"
PARTNER = "partner@firma.sk"
PARTNER_IP = "1.2.3.4"  # in the partner's SPF record
OTHER_IP = "5.6.7.8"
ALL_ON = ()  # for ``Env.off``: greylisting and SameSubject too


class Answer(NamedTuple):
    """The reply that decided about a message, and what it answered: ``RCPT`` or ``DATA``."""

    to: str
    reply: Reply


QUEUED = Answer("DATA", Reply.of(250, "2.0.0 Ok: queued as FAKE1"))
SCORED = Answer("DATA", R_SCORE)
GREYLISTED = Answer("RCPT", Reply.of(451, "4.7.1 Please try again later"))
BLACKLISTED = Answer("RCPT", Reply.of(554, "5.7.1 Sender rejected by policy"))
AUTHOR_BLACKLISTED = Answer("DATA", BLACKLISTED.reply)

AsspNg = Callable[..., Awaitable[str]]
Submissions = Callable[..., Awaitable[Answer]]


@functools.cache
def key() -> tuple[bytes, str]:
    """The partner's DKIM key and its DNS record."""
    private, txt = rsa_key(1024)
    return private, txt.decode("ascii")


def install(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """The shipped regex files, as ``assp-ng config init`` writes them, and the domains of these
    tests. pyspf has its own way to the same records."""
    shutil.copytree(Path(asspng.__file__).parent / "data" / "regex", env.etc / "regex")
    records = {
        ("example.com", "MX"): ["10 mx.example.com"],
        ("example.com", "TXT"): ["v=spf1 ip4:9.9.9.9 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        ("firma.sk", "MX"): ["10 mail.firma.sk"],
        ("firma.sk", "TXT"): [f"v=spf1 ip4:{PARTNER_IP} -all"],
        ("_dmarc.firma.sk", "TXT"): ["v=DMARC1; p=reject"],
        ("sel._domainkey.firma.sk", "TXT"): [key()[1]],
        ("spam.example", "MX"): ["10 mail.spam.example"],
        ("4.3.2.1.half.dnsbl.example", "A"): ["127.0.0.2"],
    }
    for (name, rdtype), values in records.items():
        env.dns.set(name, rdtype, values)
    env.system["dnsbl.zones"] = ["half.dnsbl.example=>0.5"]  # one listing is a partial one
    env.ptr = "mail.hosting.example"
    monkeypatch.setattr(spf, "DNSLookup", env.dns.spf_lookup)


@pytest.fixture(autouse=True)
def installation(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    install(env, monkeypatch)


@pytest.fixture
def assp_ng(env: Env, capsys: pytest.CaptureFixture[str]) -> AsspNg:
    """``await assp_ng("whitelist add partner@firma.sk")``: the command as the admin types it, on
    the configuration of the running proxy; its output. It has an event loop of its own, so it
    runs in a thread."""
    async def run(command: str, code: int = 0) -> str:
        capsys.readouterr()
        done = await asyncio.to_thread(main, ["--config-dir", str(env.etc), *command.split()])
        output = capsys.readouterr()
        assert done == code, output
        return output.out if code == 0 else output.err

    return run


async def as_process(env: Env, command: str) -> None:
    """The command in a process of its own, as in real life: ``assp_ng`` runs it in a thread of
    the proxy's process, where its CPU work holds up the event loop."""
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "asspng.cli", "--config-dir", str(env.etc), *command.split(),
        cwd=Path(asspng.__file__).parents[1],
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    output, _ = await process.communicate()
    assert process.returncode == 0, output.decode()


def lists_of(env: Env) -> Lists:
    assert env.app is not None and env.app._runtime is not None
    return env.app._runtime.services.lists


def entries(env: Env) -> set[tuple[str, str, str]]:
    """What the running proxy knows: (list, pattern, scope)."""
    return {(e.list.value, e.pattern, e.scope) for e in lists_of(env).index.entries()}


async def reaches(env: Env, *expected: tuple[str, str, str]) -> None:
    """The proxy hears of a command's change by itself."""
    await wait_until(lambda: entries(env) == set(expected))


def counters(env: Env) -> dict[str, int]:
    assert env.app is not None
    found = env.app._health_snapshot()["counters"]
    assert isinstance(found, dict)
    return found


def mail(author: str, rcpt: str = JANO, *, subject: str = "Order 2026/118",
         text: str = "Hello Jano, the order is on its way.") -> bytes:
    return (f"From: {author}\r\nTo: {rcpt}\r\nSubject: {subject}\r\n"
            "Date: Sun, 20 Dec 2026 10:00:00 +0100\r\n"
            f"Message-ID: <118@{author.rpartition('@')[2]}>\r\n\r\n{text}\r\n").encode()


async def transaction(c: SmtpDialog, sender: str, message: bytes,
                      rcpts: Sequence[str] = (JANO,)) -> Answer:
    """One message in an open session."""
    assert (await c.send(f"MAIL FROM:<{sender}>")).code == 250
    for rcpt in rcpts:
        reply = await c.send(f"RCPT TO:<{rcpt}>", timeout=10)
        if reply.code != 250:
            assert (await c.send("RSET")).code == 250
            return Answer("RCPT", reply)
    assert await c.send("DATA") == R_DATA_GO
    await c.send_raw(message + b".\r\n")
    return Answer("DATA", await c.reply(timeout=30))


async def receive(env: Env, ip: str, sender: str, message: bytes,
                  rcpts: Sequence[str] = (JANO,), helo: str = "") -> tuple[Answer, str]:
    """One message from a client with the address ``ip``: the answer and the maillog line. The
    client says ``helo``, or else a name in the domain of the sender."""
    seen = len(env.maillog())
    async with serve_as(env, ip, "inbound") as (host, port), smtp_dialog(host, port) as c:
        await c.expect_banner()
        assert (await c.send(f"EHLO {helo or 'mail.' + sender.rpartition('@')[2]}")).code == 250
        answer = await transaction(c, sender, message, rcpts)
        assert (await c.send("QUIT")).code == 221
    await wait_until(lambda: len(env.maillog()) > seen)
    return answer, env.maillog()[seen]


def open_submissions(env: Env, monkeypatch: pytest.MonkeyPatch) -> Submissions:
    """A second listener for users. ``await submissions(login, rcpts)`` sends one message as a
    user with a password; ``sender`` is the envelope sender when it is not the login."""
    monkeypatch.setattr(FakeMta, "_credentials_ok",
                        staticmethod(lambda user, password: password == b"secret"))
    env.use_tls()
    env.listeners.append({**env.listeners[0], "name": "submissions", "kind": "submissions"})

    async def send(login: str, rcpts: Sequence[str], sender: str = "",
                   message: bytes = b"") -> Answer:
        async with env.dialog("submissions", tls=True) as c:
            await c.expect_banner()
            assert (await c.send("EHLO laptop.example")).code == 250
            secret = base64.b64encode(f"\0{login}\0secret".encode()).decode()
            assert (await c.send(f"AUTH PLAIN {secret}")).code == 235
            return await transaction(c, sender or login,
                                     message or mail(sender or login, rcpts[0]), rcpts)

    return send


@pytest.fixture
def submissions(env: Env, monkeypatch: pytest.MonkeyPatch) -> Submissions:
    return open_submissions(env, monkeypatch)


# --- a partner with a bad server ---------------------------------------------------------------


def from_bad_server() -> bytes:
    """Signed, but with a word that ``black.txt`` refuses."""
    message = mail(PARTNER, text="Hello Jano, the enlargement of the hall is done.")
    return sign(message, "firma.sk", "sel", key()[0])


async def test_partner_with_a_bad_server_gets_through(env: Env, assp_ng: AsspNg) -> None:
    """A generated reverse name, no TLS, a listing on one blocklist and an unlucky word."""
    env.off, env.ptr = ALL_ON, "1-2-3-4.dyn.provider.example"
    await env.start()
    assert await assp_ng("whitelist add partner@firma.sk") == (
        "partner@firma.sk added to whitelist (server)\n")
    await reaches(env, ("whitelist", PARTNER, "server"))
    answer, line = await receive(env, PARTNER_IP, PARTNER, from_bad_server())
    assert answer == QUEUED
    # generic PTR 15, the word 40, SPF and DKIM -5 each, trust -30; the listing is gone
    assert (" score=15 untrusted=95 trust=whitelist(author,server) "
            "covered=dnsbl:50,regex_black ") in line
    assert " tls=- " in line and " dmarc=pass(reject) " in line
    [(_, _, wire)] = env.mta.messages
    assert b"X-ASSP-NG-Warning" not in wire

    # his name on another server: no SPF, no signature, no help from the entry
    answer, line = await receive(env, OTHER_IP, PARTNER, mail(PARTNER), [EVA])
    assert answer == GREYLISTED
    assert len(env.mta.messages) == 1 and "check_error" not in counters(env)


async def test_the_same_partner_without_the_entry_is_refused(env: Env) -> None:
    env.ptr = "1-2-3-4.dyn.provider.example"
    await env.start()
    answer, line = await receive(env, PARTNER_IP, PARTNER, from_bad_server())
    assert answer == SCORED and result_of(line) == "rejected"
    assert " score=55 " in line and " trust=" not in line
    assert env.mta.messages == []


async def test_a_forged_partner_is_refused_with_the_entry(env: Env, assp_ng: AsspNg) -> None:
    await env.start()
    await assp_ng("whitelist add partner@firma.sk")
    await reaches(env, ("whitelist", PARTNER, "server"))
    answer, line = await receive(env, OTHER_IP, PARTNER, mail(PARTNER))
    assert answer == SCORED  # SPF fail 30, DMARC 30
    assert " score=60 untrusted=60 trust=none(author:fail) " in line
    assert env.mta.messages == []


# --- a service that sends as our own domain ----------------------------------------------------


async def test_noprocessingip_invoicing_service(env: Env, assp_ng: AsspNg) -> None:
    """It sends as the local domain and is missing in its SPF record: for the proxy that is a
    forgery, and an entry for the address helps no forger. An entry for the machine does."""
    billing = "billing@example.com"
    await env.start()
    await assp_ng("noprocessing add @example.com")
    await reaches(env, ("noprocessing", "@example.com", "server"))
    answer, line = await receive(env, OTHER_IP, billing, mail(billing))
    assert answer == SCORED and " trust=none(author:fail) " in line
    await env.stop()

    env.off = ALL_ON
    await env.start()
    await assp_ng("noprocessingip add 1.2.3.4 --note invoicing")
    await reaches(env, ("noprocessing", "@example.com", "server"),
                  ("noprocessingip", "1.2.3.4/32", "server"))
    answer, line = await receive(env, PARTNER_IP, billing, mail(billing))
    assert answer == QUEUED  # at the first attempt: greylisting is skipped, too
    assert " trust=noprocessing(network,server) " in line
    assert " covered=spf:30,dmarc:30,local_spoof:20,dnsbl:50 " in line


# --- what fills the whitelist ------------------------------------------------------------------


async def test_a_partner_can_answer_the_user_who_wrote_to_him(
        env: Env, submissions: Submissions) -> None:
    env.ptr = "1-2-3-4.dyn.provider.example"
    await env.start()
    assert await submissions(JANO, [PARTNER]) == QUEUED
    assert entries(env) == {("whitelist", PARTNER, f"user:{JANO}")}
    answer, line = await receive(env, PARTNER_IP, PARTNER, from_bad_server())
    assert answer == QUEUED and " trust=whitelist(author,user) " in line
    answer, line = await receive(env, PARTNER_IP, PARTNER, from_bad_server(), [EVA])
    assert answer == SCORED and " trust=" not in line  # she never wrote to him


async def test_web_form_confirmation_does_not_whitelist(
        env: Env, assp_ng: AsspNg, submissions: Submissions) -> None:
    """A visitor types an address into a form, and the web site writes to it: from a trusted
    network without a login, or with the password of ``info@``, which is on the redlist."""
    info, typed = "info@example.com", "visitor@spam.example"
    (env.etc / "trusted-networks.txt").write_text("203.0.113.80\n", encoding="utf-8")
    await env.start()
    answer, _ = await receive(env, "203.0.113.80", info, mail(info, typed), [typed])
    assert answer == QUEUED and entries(env) == set()

    await assp_ng("redlist add info@example.com")
    listed = ("redlist", info, "server")
    await reaches(env, listed)
    assert await submissions(info, [typed]) == QUEUED
    assert entries(env) == {listed}
    assert await submissions(JANO, [typed]) == QUEUED  # a person who writes there himself
    assert entries(env) == {listed, ("whitelist", typed, f"user:{JANO}")}
    assert len(env.mta.messages) == 3


async def test_one_customer_cannot_feed_anothers_whitelist(
        env: Env, assp_ng: AsspNg, submissions: Submissions) -> None:
    """The MTA lets a user send with any envelope sender; the whitelist does not follow."""
    await env.start()
    await assp_ng("domain add customer-b.example")
    assert env.app is not None
    await wait_until(lambda: len(env.app._domains.holder.index) == 2)  # type: ignore[union-attr]
    assert await submissions(JANO, [PARTNER], sender="boss@customer-b.example") == QUEUED
    assert entries(env) == set()
    assert await submissions("eva@customer-b.example", [PARTNER],
                             sender="boss@customer-b.example") == QUEUED
    assert entries(env) == {("whitelist", PARTNER, "user:boss@customer-b.example")}


# --- operation ---------------------------------------------------------------------------------


@contextlib.contextmanager
def database_outage(env: Env) -> Iterator[None]:
    """Every statement of the proxy and of the commands fails: the tables have other names."""
    database = str(env.system["database.url"]).removeprefix("sqlite:///")

    def rename(old: str, new: str) -> None:
        with contextlib.closing(sqlite3.connect(database)) as conn:
            for table in ("list_entry", "local_domain"):
                conn.execute(f"ALTER TABLE {old.format(table)} RENAME TO {new.format(table)}")
            conn.commit()

    rename("{}", "{}_away")
    try:
        yield
    finally:
        rename("{}_away", "{}")


async def test_database_outage_keeps_lists_and_mail_going(
        env: Env, assp_ng: AsspNg, submissions: Submissions,
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("asspng.service.app._LIST_REFRESH_S", 0.1)
    monkeypatch.setattr("asspng.service.app._LIST_FLUSH_S", 0.1)
    by_hand = [("whitelist", PARTNER, "server"), ("blacklist", "@spam.example", "server")]
    learned = ("whitelist", "new@firma.sk", f"user:{JANO}")
    await env.start()
    await assp_ng("whitelist add partner@firma.sk")
    await assp_ng("blacklist add @spam.example")
    await reaches(env, *by_hand)

    async def mail_is_decided_as_before() -> None:
        answer, line = await receive(env, PARTNER_IP, PARTNER, from_bad_server())
        assert answer == QUEUED and " trust=whitelist(author,server) " in line
        answer, _ = await receive(env, OTHER_IP, "x@spam.example", mail("x@spam.example"))
        assert answer == BLACKLISTED

    with database_outage(env):
        await wait_until(lambda: "loading the lists from the database failed" in env.log_text(
            "assp-ng.log"))
        await mail_is_decided_as_before()
        assert await submissions(JANO, ["new@firma.sk"]) == QUEUED
        assert entries(env) == {*by_hand, learned}  # his answer is welcome already
        error = await assp_ng("whitelist add other@firma.sk", code=1)
        assert error.startswith("error: ") and "firma.sk" not in error
        assert "writing list changes to the database failed" in env.log_text("assp-ng.log")
    await wait_until(lambda: lists_of(env).unwritten() == 0)  # what waited is written now
    assert "new@firma.sk" in await assp_ng("whitelist list")

    with database_outage(env):
        await env.stop()
        await env.start()
        assert lists_of(env).origin == "snapshot" and set(by_hand) <= entries(env)
        await mail_is_decided_as_before()
    await wait_until(lambda: lists_of(env).origin == "db")
    assert entries(env) == {*by_hand, learned}
    assert "session_error" not in counters(env) and "check_error" not in counters(env)


async def test_lists_change_while_mail_flows(env: Env) -> None:
    """Ten sessions send twenty messages each, half of them from a sender who is blacklisted
    and released again and again, the others from one who is whitelisted in the same way."""
    toggled = (("blacklist", "@spam.example"), ("whitelist", PARTNER))
    await env.start()
    index = lists_of(env).index
    # A thread writes the log: only after this line is what the start logged in the file.
    begin = "the lists change from here on"
    logging.getLogger("asspng.test").info(begin)
    await wait_until(lambda: begin in env.log_text("assp-ng.log"))
    flowing = True
    changes = 0

    async def change_lists() -> None:
        nonlocal changes
        for verb in itertools.cycle(("add", "del")):
            for name, pattern in toggled:
                await as_process(env, f"{name} {verb} {pattern}")
            await wait_until(lambda: len(index) == (2 if verb == "add" else 0))
            changes += 1
            if not flowing and verb == "del":
                return

    async def session(number: int) -> list[Answer]:
        sender = PARTNER if number % 2 else "x@spam.example"
        answers = []
        async with (serve_as(env, f"1.3.{number}.4", "inbound") as (host, port),
                    smtp_dialog(host, port) as c):
            await c.expect_banner()
            assert (await c.send("EHLO mail.sender.example")).code == 250
            for count in range(20):
                if count % 5 == 4:  # not before the lists have changed again
                    before = changes
                    await wait_until(lambda: changes > before, timeout=30)
                answers.append(await transaction(
                    c, sender, mail(sender, subject=f"Order {number}/{count}")))
            assert (await c.send("QUIT")).code == 221
        return answers

    env.dns.set("firma.sk", "TXT", ["v=spf1 ip4:1.3.0.0/16 -all"])
    async with asyncio.timeout(90):
        changing = asyncio.create_task(change_lists())
        answers = list(itertools.chain(*await asyncio.gather(*map(session, range(10)))))
        flowing = False
        await changing
    assert len(answers) == 200
    # the last one: the sender was listed between the two commands, and the author is refused
    assert {QUEUED, BLACKLISTED} <= set(answers) <= {QUEUED, BLACKLISTED, AUTHOR_BLACKLISTED}
    delivered = [line for line in env.maillog() if result_of(line) == "accepted"]
    assert len(env.mta.messages) == len(delivered) == answers.count(QUEUED) >= 100
    assert any(" trust=whitelist(author,server) " in line for line in delivered)
    assert any(" trust=" not in line for line in delivered if f"from=<{PARTNER}>" in line)
    assert index is lists_of(env).index  # changed in place, never rebuilt
    assert counters(env).keys() <= {"accepted", "rejected"}  # no error, nothing unevaluated
    logged = env.log_text("assp-ng.log").partition(begin)[2].splitlines()
    assert [line for line in logged if (" ERROR " in line or " WARNING " in line)
            and "asspng.checks.droplist" not in line] == []  # no DROP list was downloaded
