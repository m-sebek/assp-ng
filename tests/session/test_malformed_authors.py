# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R37b: an author set the reader cannot use fails DMARC with ``reject``. Every review
round since R33 found another author the reader dropped, and a dropped author made DMARC
``permerror`` without a policy: the last ones (review R36 C2) one invisible character in the
bank's domain (ZWJ, a direction mark), which IDNA 2008 refuses, delivered a ``p=reject``
spoof under the policy action and hid a forged local sender. R37b closes the class by
outcome: the author set is USABLE only when it names at least one address and at most ten
distinct domains, each normalising (IDNA 2008, UTS 46 non-transitional) to LDH labels, no
address literal; anything else is MALFORMED: DMARC ``fail`` with ``reject``, no query
(RFC 7489 6.6.1), maillog ``dmarc_reason=malformed-author``. ``local_spoof`` finds a local
domain among malformed authors by its skeleton (format and ignorable code points removed,
NFKC, case folded, dot look-alikes as dots); such an author can never be authenticated."""
from __future__ import annotations

from pathlib import Path

import pytest

from asspng.domains.index import DomainEntry, DomainIndex
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.session.test_v1_checks_e2e import (  # noqa: F401 (the start fixture)
    BANK,
    LOCAL,
    OTHER,
    OTHER_PEER,
    RCPT,
    Start,
    envelope,
    greylist_round,
    layer,
    plain,
    records,
    start,
)
from tests.support.fake_dns import FakeDns

MALFORMED = Reply.of(550, "5.7.1 DMARC: malformed author")
BANK_FORMS = {
    "ZWJ": "ba\u200dnk.example.net",
    "ZWNJ": "ba‌nk.example.net",
    "LRM": f"{BANK}‎",
    "RLM": f"{BANK}‏",
    "PDF": f"{BANK}‬",
    "LRI": f"⁦{BANK}",
    "one-dot leader": "bank․example.net",
    "NBSP before the dot": "bank .example.net",
}
LOCAL_FORMS = {
    "ZWJ": "exa\u200dmple.com",
    "RLM": f"{LOCAL}‏",
    "NBSP before the dot": "example .com",
    "one-dot leader": "example․com",
}
FILLER = ", ".join(f"a{n}@filler{n}.example" for n in range(11))


async def deliver(start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
                  from_value: str | None, subject: str = "Your monthly statement"
                  ) -> tuple[Reply, dict[str, str], bytes]:
    proxy = await start(OTHER_PEER, dns=FakeDns(records()))
    helo, sender = f"mx.{OTHER}", f"x@{OTHER}"
    await greylist_round(proxy, fake_clock, helo, sender)
    message = plain(sender, subject)
    field = f"From: {sender}\r\n".encode()
    message = message.replace(field, b"" if from_value is None
                              else f"From:{from_value}\r\n".encode("utf-8"))
    async with proxy.dialog() as c:
        assert (await envelope(c, helo, sender)).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == sender][-1]
    wire = b""
    if reply.code == 250:
        [wire] = [m for m in proxy.fake.messages if subject.encode() in m]
    return reply, dict(record.extra), wire


@pytest.mark.parametrize("action", ["policy", "score"])
@pytest.mark.parametrize("form", list(BANK_FORMS))
async def test_an_invisible_character_in_the_banks_domain_fails_dmarc_with_reject(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        form: str, action: str) -> None:
    """Review R36 C2 (probe ``test_probe_authors_r36.py``): 250 ``dmarc=permerror()`` under
    the policy action, 0 points under score. Now 550 under policy, DMARC's reject score
    (30) under score."""
    if action == "policy":
        layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    reply, extra, wire = await deliver(start, etc_dir, fake_clock,
                                       f" <service@{BANK_FORMS[form]}>")
    assert extra["dmarc"] == "fail(reject)", (reply, extra)
    assert extra["dmarc_reason"] == "malformed-author"
    if action == "policy":
        assert reply == MALFORMED, (reply, extra)
    else:
        assert reply.code == 250 and b"dmarc=30" in wire, (reply, extra)


@pytest.mark.parametrize("form", list(LOCAL_FORMS))
async def test_a_local_domain_in_a_malformed_form_is_a_forged_local_sender(
        start: Start, etc_dir: Path, fake_clock: FakeClock, form: str) -> None:  # noqa: F811
    """Review R36 C2: ``carol@exa`` ZWJ ``mple.com`` or ``carol@example.com`` RLM was 250
    without a score. Its skeleton is the local domain: ``local_spoof`` hits, and with
    DMARC's reject score the default score action refuses the message (50 points)."""
    reply, extra, _ = await deliver(start, etc_dir, fake_clock,
                                    f" carol@{LOCAL_FORMS[form]}", "Lunch")
    assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, extra)
    assert extra["dmarc_reason"] == "malformed-author"


@pytest.mark.parametrize("author", ["carol@ä.example.com",
                                    "carol@ｅｘａｍｐｌｅ.com",
                                    "carol@sub.example.com"])
async def test_a_local_author_among_more_than_ten_is_found(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, author: str) -> None:
    """Review R36 I1: among more than ten authors a non-ASCII subdomain of a local domain
    served with its subdomains, or its fullwidth form, was not found: 250 with DMARC's 30
    points only. Found by its skeleton now: 554 under the default score action."""
    import tests.session.test_v1_checks_e2e as e2e
    index = DomainIndex([DomainEntry(LOCAL, True)])  # example.com with its subdomains
    monkeypatch.setattr(e2e, "local", lambda: index)
    reply, extra, _ = await deliver(start, etc_dir, fake_clock, f" {author}, {FILLER}",
                                    "Lunch")
    assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, extra)
    assert extra["dmarc"] == "fail(reject)" and extra["dmarc_reason"] == "malformed-author"


@pytest.mark.parametrize("value", [None, "", " undisclosed-recipients:;", " user@[192.0.2.1]",
                                   " nobody"])
async def test_no_usable_author_fails_dmarc_with_reject(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        value: str | None) -> None:
    """No ``From:``, an empty or group-only one, an address literal, an address without a
    domain: ``permerror`` without a policy before (spec 10 (c)'s limit), ``fail(reject)``
    now, without a query."""
    layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    reply, extra, _ = await deliver(start, etc_dir, fake_clock, value)
    assert reply == MALFORMED, (reply, extra)
    assert extra["dmarc"] == "fail(reject)" and extra["dmarc_reason"] == "malformed-author"


@pytest.mark.parametrize("value,dmarc", [
    (f" x@{OTHER}", "none()"),
    (f" Doe, John <x@{OTHER}>", "none()"),  # review R37 N1: an unquoted comma
    (f' "boss@{BANK}" <x@{OTHER}>', "none()"),  # an address in a display name: no author
    (f" Service <service@{BANK}>", "fail(reject)"),
])
async def test_legitimate_and_ordinary_authors_keep_their_verdict(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        value: str, dmarc: str) -> None:
    reply, extra, _ = await deliver(start, etc_dir, fake_clock, value)
    assert extra["dmarc"] == dmarc and "dmarc_reason" not in extra, (reply, extra)
    assert reply.code == 250


@pytest.mark.parametrize("action", ["policy", "score"])
@pytest.mark.parametrize("domain", ["xn--bank-676a.example.net", "xn--bank-176a.example.net"])
async def test_the_banks_invalid_a_label_fails_dmarc_with_reject(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        domain: str, action: str) -> None:
    """Review R37 C2 (probe ``B-alabel``): ``ba`` ZWJ ``nk`` written as its A-label was a
    usable author (``dmarc=none()``, 250 under policy); a webmail that decodes A-labels
    without the CONTEXTJ rule shows the bank's name."""
    if action == "policy":
        layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    reply, extra, wire = await deliver(start, etc_dir, fake_clock, f" Bank <service@{domain}>")
    assert extra["dmarc_reason"] == "malformed-author", (reply, extra)
    if action == "policy":
        assert reply == MALFORMED
    else:
        assert reply.code == 250 and b"dmarc=30" in wire


PAD = "x" * 4200
SKELETON_FORMS = {
    "A-label of exa ZWJ mple": " Carol <carol@xn--example-j06c.com>",
    "U+2800 inside": " <carol@exa\u2800mple.com>",
    "trailing NBSP (scan, > 4 KiB)": f' "{PAD}" <carol@example.com\u00a0>',
    "trailing U+3000 (scan, > 4 KiB)": f' "{PAD}" <carol@example.com\u3000>',
    "NBSP after the @": " <carol@\u00a0example.com>",
    "middle dot": " <carol@example\u00b7com>",
}


@pytest.mark.parametrize("form", list(SKELETON_FORMS))
async def test_every_malformed_spelling_of_the_local_domain_is_a_forged_local_sender(
        start: Start, etc_dir: Path, fake_clock: FakeClock, form: str) -> None:  # noqa: F811
    """Review R37 C2, I2, N3 (probes ``B-alabel``, ``B-skeleton``): the local domain as an
    invalid A-label was a usable, non-local author (250, no score); with a blank glyph, a
    trailing blank on the > 4 KiB path, a blank after the ``@`` or a middle dot it was
    malformed without a skeleton match (250, 30 points). The skeleton now reads them all as
    the local domain: ``local_spoof`` hits, 554 under the default score action."""
    reply, extra, _ = await deliver(start, etc_dir, fake_clock, SKELETON_FORMS[form], "Lunch")
    assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, extra)


RELAY_PEER = ("4.4.4.4", 40000)


def relayed(helo: str, address: str, author: str, sender: str) -> bytes:
    """A message as the relay's MTA received it from ``address`` with ``helo``."""
    received = (f"Received: from {helo} (unknown [{address}])\r\n"
                f"\tby backup.{LOCAL} (Postfix) with ESMTP id 4AbC\r\n"
                f"\tfor <{RCPT}>; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()
    return received + plain(sender).replace(f"From: {sender}".encode(),
                                            f"From: {author}".encode())


@pytest.mark.parametrize("origin", ["helo with by", "unreadable"])
@pytest.mark.parametrize("who", ["bank", "local"])
async def test_a_relayed_spoof_without_a_readable_origin_is_refused(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        who: str, origin: str) -> None:
    """Review R37 I1 (probe ``B-relay``): through a relay, ``HELO a by x`` ended the parser's
    from part at the HELO's own "by", the origin was unknown, SPF was "positively not run",
    and DMARC and ``local_spoof`` were neutral: 250 for the bank spoof under policy and a
    forged local sender under score. Ruling R38b reads SPF without an origin as no
    evidence: DMARC decides on DKIM alone, ``local_spoof`` sees a forgery; ruling R38c makes
    the HELO's second "by" an unreadable origin, as a private one is."""
    (etc_dir / "relay-networks.txt").write_text("4.4.4.4/32\n", encoding="utf-8")
    if who == "bank":
        layer(etc_dir, "user.d", RCPT, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (f"_dmarc.{LOCAL}", "TXT"): ["v=DMARC1; p=reject"]})
    proxy = await start(RELAY_PEER, dns=dns)
    helo, address = ("a by x", "8.8.4.4") if origin == "helo with by" else (
        "mail.attacker.example", "10.1.2.3")
    if who == "bank":
        sender, author = f"x@{OTHER}", f"service@{BANK}"
    else:
        sender = author = f"ceo@{LOCAL}"
    async with proxy.dialog() as c:  # a relay session is not greylisted
        assert (await envelope(c, f"backup.{LOCAL}", sender)).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(relayed(helo, address, author, sender) + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None and r.mail_from == sender][-1]
    if who == "bank":
        assert reply == Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message"), \
            (reply, record.extra)
    else:
        assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, record.extra)


PAYLOAD = '"x) ([1.2.3.4]) by (y"'  # 1.2.3.4: the bank's and the local domain's SPF server


def exim_received(envelope_from: str) -> bytes:
    return (f"Received: from mx.attacker.example ([8.8.4.4] helo=mx.attacker.example)\r\n"
            f"\tby backup.{LOCAL} with esmtp (Exim 4.96)\r\n"
            f"\t(envelope-from <{envelope_from}>)\r\n"
            f"\tid 1abcde-000123-AB\r\n"
            f"\tfor {RCPT}; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()


def postfix_received(rcpt: str) -> bytes:
    return (f"Received: from mx.attacker.example (unknown [8.8.4.4])\r\n"
            f"\tby backup.{LOCAL} (Postfix) with ESMTP id 4AbC\r\n"
            f"\tfor <{rcpt}>; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()


@pytest.mark.parametrize("layout", ["exim envelope-from", "postfix for"])
@pytest.mark.parametrize("who", ["bank", "local"])
async def test_an_address_after_the_relays_own_by_cannot_choose_the_origin(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        who: str, layout: str) -> None:
    """Review R38 F1 (probes ``R-exim-envelope-from``, ``R-postfix-for``): R38's "last by"
    read what the relay MTA writes after its own "by": a quoted local part in the MAIL FROM
    (Exim's envelope-from) or in the one RCPT (Postfix's ``for``) carrying
    ``) ([1.2.3.4]) by (`` chose 1.2.3.4, an SPF server of the spoofed domain: an aligned
    SPF pass, 250 under policy. Ruling R38c: a second "by" makes the origin unreadable, so
    SPF is no evidence (R38b): 550 for the bank spoof under policy, 554 for a forged local
    sender under the default score action."""
    (etc_dir / "relay-networks.txt").write_text("4.4.4.4/32\n", encoding="utf-8")
    if who == "bank":  # for every recipient of the domain: the payload's one too
        layer(etc_dir, "domain.d", LOCAL, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (LOCAL, "TXT"): ["v=spf1 ip4:1.2.3.4 -all"],
                   (f"_dmarc.{LOCAL}", "TXT"): ["v=DMARC1; p=reject"]})
    proxy = await start(RELAY_PEER, dns=dns)
    domain = BANK if who == "bank" else LOCAL
    author = f"service@{BANK}" if who == "bank" else f"ceo@{LOCAL}"
    if layout == "exim envelope-from":
        sender, rcpt = f"{PAYLOAD}@{domain}", RCPT
        received = exim_received(sender)
    else:
        sender, rcpt = f"x@{domain}", f"{PAYLOAD}@{LOCAL}"
        received = postfix_received(rcpt)
    body = plain(f"x@{OTHER}").replace(f"From: x@{OTHER}".encode(), f"From: {author}".encode())
    message = received + body
    async with proxy.dialog() as c:  # a relay session is not greylisted
        assert (await envelope(c, f"backup.{LOCAL}", sender, rcpt)).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(message + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    if who == "bank":
        assert reply == Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message"), \
            (reply, record.extra)
    else:
        assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, record.extra)
    # ruling R38d: the payload's "by" after the MTA's own one gives no origin
    assert record.extra["spf"] == "none"


def communigate_received(verb: str) -> bytes:
    """CommuniGate Pro's layout: the client's address first, the HELO literal in a comment
    (1.2.3.4: the bank's and the local domain's SPF server)."""
    return (f"Received: from [8.8.4.4] ({verb} [1.2.3.4])\r\n"
            f"\tby backup.{LOCAL} (CommuniGate Pro SMTP 6.3.12)\r\n"
            f"\twith ESMTP id 12345 for {RCPT}; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()


@pytest.mark.parametrize("case", ["bank, policy", "bank, score", "local, score"])
@pytest.mark.parametrize("verb", ["HELO", "EHLO", "helo"])
async def test_a_helo_literal_in_communigates_comment_never_chooses_the_origin(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        verb: str, case: str) -> None:
    """Ruling R38f: ``from [8.8.4.4] (HELO [1.2.3.4]) by …`` matched the Postfix layout with
    ``HELO`` as the reverse name, so the client's HELO literal 1.2.3.4, an SPF server of the
    spoofed domain, was the origin: an aligned SPF pass, 250 under policy. The origin is
    the address CommuniGate writes first: SPF fails, 550 under policy, 554 under score."""
    who, action = case.split(", ")
    (etc_dir / "relay-networks.txt").write_text("4.4.4.4/32\n", encoding="utf-8")
    if action == "policy":
        layer(etc_dir, "domain.d", LOCAL, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (LOCAL, "TXT"): ["v=spf1 ip4:1.2.3.4 -all"],
                   (f"_dmarc.{LOCAL}", "TXT"): ["v=DMARC1; p=reject"]})
    proxy = await start(RELAY_PEER, dns=dns)
    sender = f"x@{BANK}" if who == "bank" else f"x@{LOCAL}"
    author = f"service@{BANK}" if who == "bank" else f"ceo@{LOCAL}"
    body = plain(f"x@{OTHER}").replace(f"From: x@{OTHER}".encode(), f"From: {author}".encode())
    async with proxy.dialog() as c:  # a relay session is not greylisted
        assert (await envelope(c, f"backup.{LOCAL}", sender)).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(communigate_received(verb) + body + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    assert record.extra["spf"] == "fail", (reply, record.extra)
    if case == "bank, policy":
        assert reply == Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message")
    else:
        assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, record.extra)


IDN_LOCAL = "b\u00e4nk.example"
IDN_FORMS = {
    "CGJ between a and its mark, ZWJ": "ba\u034f\u0308n\u200dk.example",
    "ZWJ between a and its mark": "ba\u200d\u0308nk.example",
    "LRM between a and its mark": "ba\u200e\u0308nk.example",
}


@pytest.mark.parametrize("form", list(IDN_FORMS))
async def test_an_invisible_character_cannot_split_a_letter_from_its_mark(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    """Review R38 F2 (probe ``IDN-skeleton``): the R38 skeleton removed invisible code points
    after NFKC, so one between ``a`` and U+0308 blocked their composition: the skeleton
    ``ba\u0308nk.example`` missed the local ``b\u00e4nk.example`` (250, 30 points)."""
    import tests.session.test_v1_checks_e2e as e2e
    index = DomainIndex([DomainEntry(LOCAL, False), DomainEntry(IDN_LOCAL, False)])
    monkeypatch.setattr(e2e, "local", lambda: index)
    reply, extra, _ = await deliver(start, etc_dir, fake_clock,
                                    f" <ceo@{IDN_FORMS[form]}>", "Lunch")
    assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, extra)


UNBALANCED = {
    # review R38c N1: an unbalanced "(" in the HELO put the MTA's own "by" at depth 1, and
    # the payload after it chose 1.2.3.4 again: 250, spf=pass, dmarc=pass(reject)
    "postfix, HELO 'x (y [9.9.9.9]', payload in the RCPT": (
        "postfix", "x (y [9.9.9.9]", "x@{domain}", f"{PAYLOAD}@{LOCAL}"),
    "exim, HELO 'x(', payload in the MAIL FROM": (
        "exim", "x(", f"{PAYLOAD}@{{domain}}", RCPT),
    # R38's case, pinned for the bank under both actions too (review R38c N3)
    "postfix, HELO 'a by x'": ("postfix", "a by x", "x@{domain}", RCPT),
    # review R38d M2: an address-literal HELO, the client's own "by" and a mimicked from
    # part: the layout without a reverse name read 1.2.3.4 up to that "by"
    "postfix, HELO '[1.2.3.4] by junk'": ("postfix", "[1.2.3.4] by junk", "x@{domain}", RCPT),
    # review R38c: text before a literal in Exim's helo= (the R38c parser read 1.2.3.4)
    "exim, helo=x[1.2.3.4]": ("exim", "x[1.2.3.4]", "x@{domain}", RCPT),
    "exim without rDNS, helo=x[1.2.3.4]": ("exim no rdns", "x[1.2.3.4]", "x@{domain}", RCPT),
}


def received_with_helo(layout: str, helo: str, envelope_from: str, rcpt: str) -> bytes:
    if layout.startswith("exim"):
        client = ("[8.8.4.4] (" if layout == "exim no rdns"
                  else "mx.attacker.example ([8.8.4.4] ")
        return (f"Received: from {client}helo={helo})\r\n"
                f"\tby backup.{LOCAL} with esmtp (Exim 4.96)\r\n"
                f"\t(envelope-from <{envelope_from}>)\r\n"
                f"\tid 1abcde-000123-AB\r\n"
                f"\tfor {rcpt}; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()
    return (f"Received: from {helo} (unknown [8.8.4.4])\r\n"
            f"\tby backup.{LOCAL} (Postfix) with ESMTP id 4AbC\r\n"
            f"\tfor <{rcpt}>; Thu, 19 Nov 2026 10:00:00 +0100\r\n").encode()


@pytest.mark.parametrize("case", ["bank, policy", "bank, score", "local, score"])
@pytest.mark.parametrize("shape", list(UNBALANCED))
async def test_a_helo_the_layout_never_writes_gives_no_origin(
        start: Start, etc_dir: Path, fake_clock: FakeClock,  # noqa: F811
        shape: str, case: str) -> None:
    """Ruling R38d (review R38c N1, N3): the origin is read only from a strictly shaped
    from part. These HELOs give no origin, so SPF is no evidence (R38b): the bank spoof is
    550 under policy and, under the default score action, 250 with DMARC's 30 points only
    (no SPF fail score without an origin: spec 10); a forged local sender is 554."""
    layout, helo, envelope_from, rcpt = UNBALANCED[shape]
    who, action = case.split(", ")
    (etc_dir / "relay-networks.txt").write_text("4.4.4.4/32\n", encoding="utf-8")
    if action == "policy":  # for every recipient of the domain: the payload's one too
        layer(etc_dir, "domain.d", LOCAL, 'dmarc.action = "policy"\n')
    dns = FakeDns({**records(), (LOCAL, "TXT"): ["v=spf1 ip4:1.2.3.4 -all"],
                   (f"_dmarc.{LOCAL}", "TXT"): ["v=DMARC1; p=reject"]})
    proxy = await start(RELAY_PEER, dns=dns)
    domain = BANK if who == "bank" else LOCAL
    author = f"service@{BANK}" if who == "bank" else f"ceo@{LOCAL}"
    sender = envelope_from.format(domain=domain)
    received = received_with_helo(layout, helo, sender, rcpt)
    body = plain(f"x@{OTHER}").replace(f"From: x@{OTHER}".encode(), f"From: {author}".encode())
    async with proxy.dialog() as c:  # a relay session is not greylisted
        assert (await envelope(c, f"backup.{LOCAL}", sender, rcpt)).code == 250
        assert (await c.send("DATA")).code == 354
        await c.send_raw(received + body + b".\r\n")
        reply = await c.reply(timeout=30.0)
    await proxy.wait_sessions(timeout=30.0)
    record = [r for r in proxy.maillog if r.txn is not None][-1]
    assert record.extra["spf"] == "none", (reply, record.extra)
    if case == "bank, policy":
        assert reply == Reply.of(550, f"5.7.1 DMARC policy of {BANK} rejects this message")
    elif case == "bank, score":
        assert reply.code == 250 and record.extra["dmarc"] == "fail(reject)"
        [wire] = proxy.fake.messages  # type: ignore[attr-defined]
        assert b"X-ASSP-NG-Score: 30 (dmarc=30)" in wire
    else:
        assert reply == Reply.of(554, "5.7.1 Message score too high"), (reply, record.extra)
