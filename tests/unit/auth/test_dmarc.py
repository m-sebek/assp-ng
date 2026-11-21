# SPDX-License-Identifier: GPL-3.0-or-later
"""DMARC record parsing, discovery and alignment (RFC 7489)."""
from __future__ import annotations

import pytest

from asspng.auth.dmarc import DmarcRecord, evaluate_dmarc, parse_record
from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature, DmarcResult, SpfResult
from asspng.net.lookup import Answer
from tests.support.fake_dns import FakeDns

PSL = PublicSuffixList.parse("com\nuk\nco.uk\n")


def rec(p: str = "none", sp: str | None = None, adkim: str = "r", aspf: str = "r",
        pct: int = 100, testing: bool = False) -> DmarcRecord:
    return DmarcRecord(p, sp, adkim, aspf, pct, testing)


def test_parse_basic() -> None:
    assert parse_record("v=DMARC1; p=reject; sp=quarantine; pct=50; adkim=s; aspf=S; t=y") \
        == rec("reject", "quarantine", "s", "s", 50, True)
    assert parse_record("v=DMARC1;p=NONE;") == rec("none")
    assert parse_record("v=DMARC1; p=none; rua=mailto:a@b.example; foo") == rec("none")


@pytest.mark.parametrize("text", [
    "", "garbage", "p=none; v=DMARC1", "v=dmarc1; p=none", "v=DMARC1", "v=DMARC1; p=bogus",
    "v=DMARC1; sp=none"])
def test_parse_garbage_is_none(text: str) -> None:
    assert parse_record(text) is None


def test_parse_defaults_for_invalid_values() -> None:
    assert parse_record("v=DMARC1; p=none; sp=x; adkim=q; aspf=; pct=abc; t=n") == rec("none")
    assert parse_record("v=DMARC1; p=none; pct=101") == rec("none")
    assert parse_record("v=DMARC1; p=none; pct=-1") == rec("none")
    assert parse_record("v=DMARC1; p=none; pct=0") == rec("none", pct=0)


def txt(name: str, *values: str) -> FakeDns:
    return FakeDns({(name, "TXT"): list(values)})


SPF_OK = SpfResult("pass", "example.com", "mailfrom")
SPF_NONE = SpfResult("none", "example.com", "mailfrom")  # evaluated, definitive, no pass
DKIM_OK = [DkimSignature("example.com", "s", "pass")]
_NO_SIGNATURES: list[DkimSignature] = []  # evaluated: the message has no signature


async def ev(d: FakeDns, domain: str = "example.com", spf: SpfResult | None = SPF_NONE,
             dkim: list[DkimSignature] | None = _NO_SIGNATURES) -> DmarcResult:
    """Both checks evaluated by default; ``None`` means that check was not evaluated."""
    return await evaluate_dmarc(d, PSL, domain, spf, dkim)


async def test_no_record_is_none() -> None:
    assert await ev(FakeDns()) == DmarcResult("none", "example.com", "")


async def test_pass_by_spf_and_by_dkim() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject")
    assert await ev(d, spf=SPF_OK) == DmarcResult("pass", "example.com", "reject")
    assert await ev(d, dkim=DKIM_OK) == DmarcResult("pass", "example.com", "reject")


async def test_fail_without_authentication() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject")
    assert await ev(d) == DmarcResult("fail", "example.com", "reject")
    failed = [DkimSignature("example.com", "s", "fail")]
    soft = SpfResult("softfail", "example.com", "mailfrom")
    assert (await ev(d, spf=soft, dkim=failed)).result == "fail"


@pytest.mark.parametrize("adkim,aspf,spf_domain,dkim_domain,expected", [
    ("r", "r", "mail.example.com", "mail.example.com", "pass"),
    ("s", "r", "mail.example.com", "mail.example.com", "pass"),  # SPF relaxed passes
    ("r", "s", "mail.example.com", "mail.example.com", "pass"),  # DKIM relaxed passes
    ("s", "s", "mail.example.com", "mail.example.com", "fail"),
    ("s", "s", "example.com", "example.com", "pass"),
    ("s", "s", "example.com", "mail.example.com", "pass"),  # SPF strict aligned
    ("r", "s", "mail.example.com", "other.org", "fail"),
])
async def test_alignment_matrix(adkim: str, aspf: str, spf_domain: str, dkim_domain: str,
                                expected: str) -> None:
    d = txt("_dmarc.example.com", f"v=DMARC1; p=reject; adkim={adkim}; aspf={aspf}")
    out = await ev(d, spf=SpfResult("pass", spf_domain, "mailfrom"),
                   dkim=[DkimSignature(dkim_domain, "s", "pass")])
    assert out.result == expected


async def test_unaligned_dkim_pass_does_not_pass() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject")
    out = await ev(d, dkim=[DkimSignature("esp.example.net", "s", "pass")])
    assert out == DmarcResult("fail", "example.com", "reject")


async def test_helo_identity_aligns() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject")
    spf = SpfResult("pass", "mail.example.com", "helo")
    assert (await ev(d, spf=spf)).result == "pass"


async def test_organisational_fallback_uses_sp() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject; sp=none")
    assert await ev(d, "mail.example.com") == DmarcResult("fail", "mail.example.com", "none")
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject")
    assert await ev(d, "mail.example.com") == DmarcResult("fail", "mail.example.com", "reject")
    assert d.calls == [("_dmarc.mail.example.com", "TXT"), ("_dmarc.example.com", "TXT")]


async def test_author_record_wins_over_organisational() -> None:
    d = FakeDns({("_dmarc.mail.example.com", "TXT"): ["v=DMARC1; p=none"],
                 ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]})
    assert (await ev(d, "mail.example.com")).policy == "none"
    assert d.calls == [("_dmarc.mail.example.com", "TXT")]


async def test_no_fallback_for_the_organisational_domain() -> None:
    d = FakeDns()
    await ev(d)
    assert d.calls == [("_dmarc.example.com", "TXT")]


async def test_multiple_valid_records_mean_none() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject", "v=DMARC1; p=none")
    assert await ev(d) == DmarcResult("none", "example.com", "")
    one_valid = txt("_dmarc.example.com", "v=DMARC1; p=reject", "something else")
    assert (await ev(one_valid)).policy == "reject"


async def test_multiple_at_author_level_falls_back() -> None:
    d = FakeDns({("_dmarc.mail.example.com", "TXT"): ["v=DMARC1; p=none", "v=DMARC1; p=none"],
                 ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine"]})
    assert (await ev(d, "mail.example.com")).policy == "quarantine"


async def test_pct_lowers_one_step() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject; pct=50")
    assert (await ev(d)).policy == "quarantine"
    d = txt("_dmarc.example.com", "v=DMARC1; p=quarantine; pct=50")
    assert (await ev(d)).policy == "none"
    d = txt("_dmarc.example.com", "v=DMARC1; p=none; pct=50")
    assert (await ev(d)).policy == "none"


async def test_testing_lowers_and_both_lower_once() -> None:
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject; t=y")
    assert (await ev(d)).policy == "quarantine"
    d = txt("_dmarc.example.com", "v=DMARC1; p=reject; t=y; pct=10")
    assert (await ev(d)).policy == "quarantine"


async def test_temperror() -> None:
    d = FakeDns({("_dmarc.example.com", "TXT"): Answer("error")})
    assert await ev(d) == DmarcResult("temperror", "example.com", "")
    d = FakeDns({("_dmarc.mail.example.com", "TXT"): Answer("nodata"),
                 ("_dmarc.example.com", "TXT"): Answer("error")})
    assert await ev(d, "mail.example.com") == DmarcResult("temperror", "mail.example.com", "")


# --- review C1: missing or temporary evidence is never a failure --------------------------

REJECT = "v=DMARC1; p=reject"
TEMP = DmarcResult("temperror", "example.com", "reject")


async def test_dkim_not_evaluated_is_temperror() -> None:  # (a) pool busy, timeout, off
    assert await ev(txt("_dmarc.example.com", REJECT), dkim=None) == TEMP


async def test_aligned_dkim_temperror_is_temperror() -> None:  # (b)
    d = txt("_dmarc.example.com", REJECT)
    temp = [DkimSignature("esp.example.net", "s", "fail"),
            DkimSignature("mail.example.com", "s", "temperror")]  # relaxed: aligned
    assert await ev(d, dkim=temp) == TEMP
    strict = txt("_dmarc.example.com", REJECT + "; adkim=s")
    assert (await ev(strict, dkim=temp)).result == "fail"  # strict: not aligned


async def test_unaligned_dkim_temperror_still_fails() -> None:
    d = txt("_dmarc.example.com", REJECT)
    out = await ev(d, dkim=[DkimSignature("esp.example.net", "s", "temperror")])
    assert out == DmarcResult("fail", "example.com", "reject")


async def test_spf_not_evaluated_is_temperror() -> None:  # (c) off, exempt, no origin
    assert await ev(txt("_dmarc.example.com", REJECT), spf=None) == TEMP


async def test_aligned_spf_temperror_is_temperror() -> None:  # (d)
    d = txt("_dmarc.example.com", REJECT)
    assert await ev(d, spf=SpfResult("temperror", "bounce.example.com", "mailfrom")) == TEMP
    other = SpfResult("temperror", "esp.example.net", "mailfrom")  # not aligned
    assert (await ev(d, spf=other)).result == "fail"


async def test_definitive_results_still_fail() -> None:
    d = txt("_dmarc.example.com", REJECT)
    spf = SpfResult("pass", "esp.example.net", "mailfrom")  # an unaligned pass
    dkim = [DkimSignature("example.com", "s", "fail"),
            DkimSignature("example.com", "t", "permerror"),
            DkimSignature("esp.example.net", "s", "pass")]
    assert await ev(d, spf=spf, dkim=dkim) == DmarcResult("fail", "example.com", "reject")
    assert (await ev(d, spf=SpfResult("fail", "example.com", "mailfrom"))).result == "fail"


async def test_an_aligned_pass_wins_over_missing_evidence() -> None:
    d = txt("_dmarc.example.com", REJECT)
    assert (await ev(d, spf=SPF_OK, dkim=None)).result == "pass"
    assert (await ev(d, spf=None, dkim=DKIM_OK)).result == "pass"
