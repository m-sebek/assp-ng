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


def _old_suffix_len(lib: PublicSuffixList, labels: list[str]) -> int:
    """The R31 search (every suffix, longest first), the reference for the shortcut."""
    n = len(labels)
    best = 1
    for i in range(n):
        cand = ".".join(labels[i:])
        size = n - i
        if cand in lib._exceptions:
            return size - 1
        if cand in lib._rules:
            best = max(best, size)
        if i > 0 and cand in lib._wildcards:
            best = max(best, size + 1)
    return best


def test_the_suffix_search_stops_early_with_the_same_result() -> None:
    """Ruling R35: the search starts at the shortest suffix and stops at one no rule ends
    with (org_domain runs for every author on the event loop); the system list gives the
    same public suffix as the full search for every rule, wildcard and exception with
    labels added in front, and for ordinary names."""
    lib = PublicSuffixList.load(PSL_PATH)
    names: list[str] = []
    for rule in sorted(lib._rules | lib._wildcards | lib._exceptions):
        names += [rule, f"a.{rule}", f"b.a.{rule}", f"x-1.b.a.{rule}"]
    names += ["example.com", "a.b.example.co.uk", "x9.s3.amazonaws.com", "com", "zz",
              "a.b.c.d.e.f.example.org"]
    for name in names:
        labels = name.split(".")
        assert lib._suffix_len(labels) == _old_suffix_len(lib, labels), name
