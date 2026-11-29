# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R34, section 4: DMARC for every author. The review (out of R33's scope, probe
``test_probe_two_from.py``) delivered a p=reject spoof under the policy action when its
``From:`` named a second address or it carried a second ``From:`` field: DMARC was permerror
without a policy. Now every distinct author domain is evaluated (RFC 7489 6.6.1) and the
strictest published policy applies; DMARC passes only when every author domain passes. The
authors come from one bounded reader over the header block, also above its size bound."""
from __future__ import annotations

from pathlib import Path

import pytest

from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_exhaustion_routes import REJECTS
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    BANK_PEER,
    OTHER,
    OTHER_PEER,
    QUEUED,
    RCPT,
    SELECTOR,
    Start,
    bank_key,
    envelope,
    greylist_round,
    layer,
    plain,
    records,
    start,
)
from tests.support.dkim_keys import sign
from tests.support.fake_dns import FakeDns

PAD = b"(" + b"x" * 5000 + b")"
SHAPES = {
    "control": lambda m: m,
    "second-address": lambda m: m.replace(b"From: service@bank.example.net\r\n",
                                          b"From: service@bank.example.net, x@y.example\r\n"),
    "second-field": lambda m: b"From: x@y.example\r\n" + m,
    "long-padded-from": lambda m: m.replace(
        b"From: service@bank.example.net\r\n",
        b"From: " + PAD + b" (x@y.example) service@bank.example.net " + PAD + b"\r\n"),
    # review C2: RFC 5322 obs-from, alone and next to the attacker's own From:
    "space-before-colon": lambda m: m.replace(b"From: ", b"From : ", 1),
    "space-before-colon+attacker": lambda m: m.replace(b"From: ", b"From : ", 1).replace(
        b"To: ", b"From: <x@sender.example.org>\r\nTo: ", 1),
    "tab-before-colon": lambda m: m.replace(b"From: ", b"From\t: ", 1),
}


@pytest.mark.parametrize("shape", list(SHAPES))
async def test_a_spoof_with_more_authors_is_rejected_by_the_strictest_policy(
        start: Start, etc_dir: Path, fake_clock: FakeClock, shape: str) -> None:  # noqa: F811
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    proxy = await start(OTHER_PEER, dns=FakeDns(records()))
    helo, author = f"mx.{OTHER}", f"service@{BANK}"
    await greylist_round(proxy, fake_clock, helo, author)
    async with proxy.dialog() as c:
        assert await envelope(c, helo, author) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(SHAPES[shape](plain(author)) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == author][-1]
    assert reply == REJECTS, (reply, record.extra)
    assert record.extra["dmarc"] == "fail(reject)"


IDN_BANKS = {
    "b\u00e4nk": ("b\u00e4nk.example.net", "xn--bnk-qla.example.net"),
    # review N2: IDNA 2003 read it as grossbank.example.net, a domain anyone can register
    "gro\u00dfbank": ("gro\u00dfbank.example.net", "xn--grobank-2va.example.net"),
}


@pytest.mark.parametrize("bank", list(IDN_BANKS))
@pytest.mark.parametrize("form", ["a-label", "utf-8"])
async def test_an_idn_authors_policy_applies_in_both_forms(
        start: Start, etc_dir: Path, fake_clock: FakeClock, form: str,  # noqa: F811
        bank: str) -> None:
    """Review I1 (probe ``test_idn_author``): a p=reject IDN domain named in raw UTF-8
    (RFC 6532) got 250 with dmarc=permerror(); its A-label form 550. Now both are 550.
    Review N2 (probe ``test_idna2003_vs_2008``): the raw UTF-8 ``gro\u00dfbank`` got 250
    ``dmarc=none()``, DMARC having asked ``_dmarc.grossbank``; IDNA 2008 (UTS 46,
    non-transitional) gives the registered ``xn--grobank-2va``."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    uname, aname = IDN_BANKS[bank]
    dns = FakeDns({**records(), (aname, "TXT"): ["v=spf1 ip4:1.2.3.4 -all"],
                   (f"_dmarc.{aname}", "TXT"): ["v=DMARC1; p=reject"]})
    proxy = await start(OTHER_PEER, dns=dns)
    helo, sender = f"mx.{OTHER}", f"x@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    name = uname if form == "utf-8" else aname
    message = plain(sender).replace(f"From: {sender}\r\n".encode(),
                                    f"From: <service@{name}>\r\n".encode("utf-8"))
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = proxy.maillog[-1]
    assert reply == Reply.of(550, f"5.7.1 DMARC policy of {aname} rejects this message"), \
        (reply, record.extra)


async def test_a_message_whose_authors_all_pass_is_delivered(
        start: Start, etc_dir: Path, fake_clock: FakeClock) -> None:  # noqa: F811
    """Two author domains of the bank, both aligned with its signature: DMARC passes."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (f"_dmarc.mail.{BANK}", "TXT"): ["v=DMARC1; p=reject"]})
    proxy = await start(BANK_PEER, dns=dns)
    helo, sender = f"mail.{BANK}", f"statements@{BANK}"
    await greylist_round(proxy, fake_clock, helo, sender)
    key, _ = bank_key()
    message = plain(sender).replace(f"From: {sender}\r\n".encode(),
                                    f"From: {sender}, alerts@mail.{BANK}\r\n".encode())
    async with proxy.dialog() as c:
        assert await envelope(c, helo, sender) == Reply.of(250, "2.0.0 Ok")
        assert (await c.send("DATA")).code == 354
        await c.send_raw(sign(message, BANK, SELECTOR, key) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = proxy.maillog[-1]
    assert reply == QUEUED, (reply, record.extra)
    assert record.extra["dmarc"] == "pass(reject)"
