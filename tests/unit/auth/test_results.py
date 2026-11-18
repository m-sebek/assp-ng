# SPDX-License-Identifier: GPL-3.0-or-later
from asspng.auth.results import (
    AuthResults,
    DkimSignature,
    DmarcResult,
    SpfResult,
    authentication_results,
)


def test_authentication_results_value() -> None:
    res = AuthResults(
        spf=SpfResult("pass", "example.com", "mailfrom"),
        dkim=[
            DkimSignature("example.com", "sel1", "pass"),
            DkimSignature("other.org", "s2", "fail"),
        ],
        dmarc=DmarcResult("fail", "example.com", "reject"),
    )
    assert authentication_results(
        "mx.example.sk", res, "sender@example.com"
    ) == (
        "mx.example.sk; spf=pass smtp.mailfrom=sender@example.com; "
        "dkim=pass header.d=example.com header.s=sel1; "
        "dkim=fail header.d=other.org header.s=s2; "
        "dmarc=fail (p=reject) header.from=example.com"
    )


def test_helo_identity_and_empty_sender() -> None:
    res = AuthResults(spf=SpfResult("none", "mail.example.org", "helo"))
    assert authentication_results("mx", res, "") == (
        "mx; spf=none smtp.helo=mail.example.org"
    )
    res = AuthResults(spf=SpfResult("pass", "mail.example.org", "mailfrom"))
    assert authentication_results("mx", res, "") == (
        "mx; spf=pass smtp.helo=mail.example.org"
    )


def test_no_policy_has_no_comment() -> None:
    res = AuthResults(dmarc=DmarcResult("none", "example.com", ""))
    assert authentication_results("mx", res, "a@b.c") == (
        "mx; dmarc=none header.from=example.com"
    )


def test_nothing_ran_gives_none() -> None:
    assert authentication_results("mx", AuthResults(), "a@b.c") is None
    assert authentication_results("mx", AuthResults(dkim=[]), "a@b.c") is None
