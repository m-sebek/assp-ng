# SPDX-License-Identifier: GPL-3.0-or-later
"""Replies and bounces end to end (lists design, spec 8 and 10): the real ``Application`` with
its Redis, database and token keys, and every check in its default mode. A user sends a message,
and what comes back is made from the bytes that the MTA got from the proxy."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Iterator, Sequence
from pathlib import Path

import pytest

from asspng.cli.main import main
from asspng.replies.tokens import GRACE_S, TOKEN_FIELD
from asspng.smtp.headers import field_values, split_header
from asspng.smtp.replies import Reply
from asspng.state.controller import StateMode
from tests.session.test_lists_e2e import (
    EVA,
    JANO,
    QUEUED,
    Answer,
    Submissions,
    counters,
    entries,
    install,
    mail,
    open_submissions,
    receive,
)
from tests.support.e2e import Env, wait_until
from tests.support.redis_server import RedisServer

INFO, JAN = "info@firma.example", "jan.novak@firma.example"
FIRMA_IP = "1.2.4.{}"  # all of them are in the SPF record of firma.example
STRANGER_IP = "5.6.7.8"
REFUSED = Answer("DATA", Reply.of(554, "5.7.1 Rejected by policy"))
NOT_SENT = Answer("DATA", Reply.of(550, "5.7.1 This answers a message that was not sent from here"))
WARNING = "backscatter: it answers a message that was not sent from here"
LEARNED = ("whitelist", INFO, f"user:{JANO}")

Write = Callable[..., Awaitable[bytes]]


@pytest.fixture(autouse=True)
def installation(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """With a token key, and the domain of a correspondent."""
    install(env, monkeypatch)
    env.dns.set("firma.example", "MX", ["10 mail.firma.example"])
    for name in ("firma.example", "mail.firma.example"):  # a null sender is checked by its HELO
        env.dns.set(name, "TXT", ["v=spf1 ip4:1.2.4.0/24 -all"])
    env.dns.set("_dmarc.firma.example", "TXT", ["v=DMARC1; p=reject"])
    env.write()
    assert main(["--config-dir", str(env.etc), "token", "init"]) == 0


@pytest.fixture
def submissions(env: Env, monkeypatch: pytest.MonkeyPatch) -> Submissions:
    return open_submissions(env, monkeypatch)


@pytest.fixture
def write(env: Env, submissions: Submissions) -> Write:
    """``await write(jano, rcpt)``: the user sends a message; what the MTA got."""
    async def send(login: str, rcpt: str, message: bytes = b"") -> bytes:
        logged = len(env.maillog())
        assert await submissions(login, [rcpt], message=message) == QUEUED
        await wait_until(lambda: len(env.maillog()) > logged)
        return env.mta.messages[-1][2]

    return send


def fields(message: bytes, name: str) -> list[str]:
    return field_values(split_header(message)[0], name)


def refers_to(sent: bytes) -> bytes:
    [message_id] = fields(sent, "Message-ID")
    return f"In-Reply-To: {message_id}\r\n".encode()


def answer_to(sent: bytes) -> bytes:
    """The answer of a colleague, with a word that ``black.txt`` refuses."""
    return refers_to(sent) + mail(JAN, text="Hello Jano, the enlargement of the hall is done.")


def vacation(sent: bytes) -> bytes:
    return b"Auto-Submitted: auto-replied\r\n" + refers_to(sent) + mail(INFO, text="I am away.")


def bounce(sent: bytes) -> bytes:
    """A delivery report of the correspondent's server, with the header that it got."""
    return (b"From: MAILER-DAEMON@mail.firma.example\r\nSubject: Undelivered mail\r\n"
            b"Date: Sun, 20 Dec 2026 10:00:00 +0100\r\nAuto-Submitted: auto-replied\r\n"
            b"Content-Type: multipart/report; report-type=delivery-status; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nNo such user here.\r\n"
            b"--B\r\nContent-Type: message/rfc822-headers\r\n\r\n" + split_header(sent)[0]
            + b"\r\n--B--\r\n")


# a spammer wrote it in jano's name
FORGED = bounce(mail(JANO, "victim@firma.example").replace(b"<118@", b"<0@"))


async def restart_after_the_grace_period(env: Env) -> None:
    """As if the key had been in use for longer than that."""
    await env.stop()
    record = env.cache / "tokens.json"
    data = json.loads(record.read_text(encoding="utf-8"))
    data["since"] -= GRACE_S + 60
    record.write_text(json.dumps(data), encoding="utf-8")
    await env.start()


async def bounced(env: Env, message: bytes, rcpts: Sequence[str] = (JANO,)
                  ) -> tuple[Answer, str]:
    """A message with a null sender comes in: the answer and what the maillog calls it."""
    answer, line = await receive(env, FIRMA_IP.format(9), "", message, rcpts,
                                 helo="mail.firma.example")
    return answer, line.partition(" backscatter=")[2].split(" ")[0]


# --- replies ----------------------------------------------------------------------------------


@pytest.mark.parametrize("own_id", [True, False], ids=["with an id", "without an id"])
async def test_a_colleague_may_answer_the_user_who_wrote(
        env: Env, write: Write, own_id: bool) -> None:
    """jano writes to info@, and jan.novak@ answers. He is on no list; without trust his answer
    is refused for the word."""
    await env.start()
    message = mail(JANO, INFO)
    if not own_id:  # then the proxy adds one
        message = message.replace(f"Message-ID: <118@{JANO.partition('@')[2]}>\r\n".encode(), b"")
        assert fields(message, "Message-ID") == []
    sent = await write(JANO, INFO, message)
    assert entries(env) == {LEARNED}

    for ip, rcpts, code, trust in (
            (FIRMA_IP.format(1), [JANO], 250, "whitelist(reply,user)"),
            (FIRMA_IP.format(2), [EVA], 554, ""),  # she did not write to him
            (FIRMA_IP.format(3), [JANO, EVA], 554, "none(recipients)"),
            (STRANGER_IP, [JANO], 554, "none(reply:fail)")):  # a forger who knows the id
        answer, line = await receive(env, ip, JAN, answer_to(sent), rcpts)
        assert (answer.to, answer.reply.code) == ("DATA", code)
        assert line.partition(" trust=")[2].split(" ")[0] == trust
        assert (" covered=regex_black " in line) is (code == 250)
    assert len(env.mta.messages) == 2
    assert entries(env) == {LEARNED}  # an answer adds nothing
    assert "check_error" not in counters(env)


async def test_a_message_that_the_user_only_resent(env: Env, write: Write) -> None:
    """jan.novak@ wrote it, with a Message-ID of his choice, and jano redirects it to info@. An
    "answer" to that id gets no trust, but the bounce of the redirected message is genuine."""
    env.default_toml = 'checks.backscatter.mode = "block"\n'
    await env.start()
    await restart_after_the_grace_period(env)
    resent = (f"Resent-From: {JANO}\r\nResent-To: {INFO}\r\n"
              "Resent-Date: Sun, 20 Dec 2026 11:00:00 +0100\r\n").encode()
    sent = await write(JANO, INFO, resent + mail(JAN, JANO))
    answer, line = await receive(env, FIRMA_IP.format(1), JAN, answer_to(sent))
    assert answer == REFUSED and " trust=" not in line

    [token] = fields(sent, TOKEN_FIELD)
    without_token = sent.replace(f"{TOKEN_FIELD}: {token}\r\n".encode(), b"")
    assert fields(without_token, TOKEN_FIELD) == []
    for message in (bounce(sent), bounce(without_token), vacation(sent)):
        assert await bounced(env, message) == (QUEUED, "valid")
    assert "check_error" not in counters(env)


# --- bounces and automatic replies ------------------------------------------------------------


async def test_only_what_answers_our_own_mail_is_not_marked(env: Env, write: Write) -> None:
    await env.start()
    await restart_after_the_grace_period(env)
    sent = await write(JANO, INFO)
    assert len(fields(sent, TOKEN_FIELD)) == 1

    for message, rcpt, verdict in (
            (bounce(sent), JANO, "valid"), (vacation(sent), JANO, "valid"),
            (bounce(sent), EVA, "missing"), (vacation(sent), EVA, "missing"),
            (FORGED, JANO, "missing")):
        assert await bounced(env, message, [rcpt]) == (QUEUED, verdict)
        wire = env.mta.messages[-1][2]
        assert fields(wire, "X-ASSP-NG-Warning") == ([] if verdict == "valid" else [WARNING])
    assert "check_error" not in counters(env)


async def test_block_mode_refuses_after_the_grace_period(env: Env, write: Write) -> None:
    env.default_toml = 'checks.backscatter.mode = "block"\n'
    await env.start()
    sent = await write(JANO, INFO)
    assert await bounced(env, FORGED) == (QUEUED, "missing")  # it may answer older mail
    assert fields(env.mta.messages[-1][2], "X-ASSP-NG-Warning") == []

    await restart_after_the_grace_period(env)
    delivered = len(env.mta.messages)
    assert await bounced(env, FORGED) == (NOT_SENT, "missing")
    assert len(env.mta.messages) == delivered
    assert await bounced(env, bounce(sent)) == (QUEUED, "valid")  # sent before the restart


# --- operation --------------------------------------------------------------------------------


@pytest.fixture
def own_redis(env: Env, tmp_path: Path) -> Iterator[RedisServer]:
    """A Redis of this test only, which keeps its data over a restart."""
    (tmp_path / "redis").mkdir()
    server = RedisServer(tmp_path / "redis", persistent=True)
    server.start()
    env.system["redis.url"] = server.url
    try:
        yield server
    finally:
        server.stop()


async def state_is(env: Env, mode: StateMode) -> None:
    def reached() -> bool:
        assert env.app is not None
        return env.app._health_snapshot()["mode"] == mode.name

    await wait_until(reached)


async def test_an_outage_of_redis(env: Env, write: Write, own_redis: RedisServer) -> None:
    """Mail goes on, the token proves a bounce, and what only Redis knows is neutral. In block
    mode, and without a grace period: trouble of Redis refuses nothing."""
    env.default_toml = 'checks.backscatter.mode = "block"\n'
    await env.start()
    await restart_after_the_grace_period(env)

    async def colleague(number: int, sent: bytes) -> tuple[Answer, bool]:
        """A colleague answers from a server of his own: whether he is trusted."""
        answer, line = await receive(env, FIRMA_IP.format(number), JAN, answer_to(sent))
        return answer, " trust=whitelist(reply,user) " in line

    before = await write(JANO, INFO, mail(JANO, INFO).replace(b"<118@", b"<before@"))
    assert await colleague(1, before) == (QUEUED, True)

    await asyncio.to_thread(own_redis.stop)
    during = await write(JANO, INFO, mail(JANO, INFO).replace(b"<118@", b"<during@"))
    assert len(fields(during, TOKEN_FIELD)) == 1
    await state_is(env, StateMode.DEGRADED)
    assert await bounced(env, bounce(before)) == (QUEUED, "valid")
    assert await bounced(env, vacation(before)) == (QUEUED, "neutral")
    assert fields(env.mta.messages[-1][2], "X-ASSP-NG-Warning") == []
    assert await bounced(env, FORGED) == (QUEUED, "missing")  # only marked
    assert await colleague(2, before) == (REFUSED, False)
    assert await colleague(3, during) == (QUEUED, True)  # the proxy's own memory knows it

    await asyncio.to_thread(own_redis.start)
    await state_is(env, StateMode.NORMAL)
    assert await bounced(env, FORGED) == (NOT_SENT, "missing")
    assert await bounced(env, vacation(before)) == (QUEUED, "valid")
    assert await colleague(4, before) == (QUEUED, True)
    # What was sent during the outage is forgotten: so references alone never refuse.
    assert await bounced(env, vacation(during)) == (QUEUED, "missing")
    assert await bounced(env, bounce(during)) == (QUEUED, "valid")
    assert "check_error" not in counters(env) and "session_error" not in counters(env)
