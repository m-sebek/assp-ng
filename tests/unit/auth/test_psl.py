# SPDX-License-Identifier: GPL-3.0-or-later
from asspng.auth.psl import PSL_PATH, PublicSuffixList

FIXTURE = """\
// comment
// ===BEGIN ICANN DOMAINS===
com
uk
co.uk
*.ck
!www.ck
sk
// ===BEGIN PRIVATE DOMAINS===
blogspot.com
中国
"""


def psl() -> PublicSuffixList:
    return PublicSuffixList.parse(FIXTURE)


def test_org_domain_simple() -> None:
    assert psl().org_domain("mail.example.co.uk") == "example.co.uk"
    assert psl().org_domain("A.B.Example.COM.") == "example.com"
    assert psl().public_suffix("x.blogspot.com") == "blogspot.com"


def test_wildcard_and_exception_rules() -> None:
    p = psl()
    assert p.public_suffix("a.b.ck") == "b.ck"
    assert p.org_domain("a.b.ck") == "a.b.ck"
    assert p.org_domain("x.a.b.ck") == "a.b.ck"
    assert p.public_suffix("www.ck") == "ck"
    assert p.org_domain("x.www.ck") == "www.ck"
    assert p.org_domain("co.uk") == "co.uk"
    assert p.org_domain("com") == "com"


def test_unknown_tld_implicit_rule() -> None:
    assert psl().public_suffix("a.example.zzz") == "zzz"
    assert psl().org_domain("a.example.zzz") == "example.zzz"


def test_idn_rules_match_a_labels() -> None:
    p = psl()
    assert p.public_suffix("example.xn--fiqs8s") == "xn--fiqs8s"
    assert p.org_domain("www.example.中国") == "example.xn--fiqs8s"
    assert p.known_tld("xn--fiqs8s")


def test_known_tld() -> None:
    p = psl()
    assert p.known_tld("COM")
    assert p.known_tld("uk")
    assert p.known_tld("ck")
    assert not p.known_tld("zzz")
    assert not p.known_tld("blogspot")


def test_load_system_list() -> None:
    p = PublicSuffixList.load(PSL_PATH)
    assert p.org_domain("a.b.example.com") == "example.com"
    assert p.known_tld("sk")
