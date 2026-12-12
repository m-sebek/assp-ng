# SPDX-License-Identifier: GPL-3.0-or-later
import pytest

from asspng.auth.psl import PublicSuffixList
from asspng.lists.model import (
    SERVER,
    ListEntry,
    ListError,
    ListName,
    address_patterns,
    covers,
    parse_pattern,
    scope_within,
    scopes_of,
)

PSL = PublicSuffixList.parse("com\nsk\nuk\nco.uk\nexample\nwordpress.com\n")


@pytest.mark.parametrize("text, stored", [
    ("Partner@Firma.SK", "partner@firma.sk"),
    ("partner@BÜCHER.example", "partner@xn--bcher-kva.example"),
    ("josé@firma.sk", "josé@firma.sk"),
    ("@Firma.sk.", "@firma.sk"),
    ("@.firma.sk", "@.firma.sk"),
])
def test_address_patterns_are_normalised(text, stored):
    assert parse_pattern(ListName.WHITELIST, text, PSL) == stored


def test_idn_and_a_label_are_one_entry():
    assert (parse_pattern(ListName.WHITELIST, "partner@xn--bcher-kva.example", PSL)
            == parse_pattern(ListName.WHITELIST, "partner@BÜCHER.example", PSL))
    assert (parse_pattern(ListName.WHITELIST, "josé@firma.sk", PSL)
            != parse_pattern(ListName.WHITELIST, "jose@firma.sk", PSL))


@pytest.mark.parametrize("text", [
    "", "firma.sk", "@", "@.", "@.sk", "@co.uk", "@.co.uk", "a@b@c.sk", "a b@c.sk",
    "a@[192.0.2.1]", "@*.firma.sk", "x" * 320 + "@firma.sk", "@a:b@c.sk", "<a@c.sk>"])
def test_bad_address_patterns(text):
    with pytest.raises(ListError) as info:
        parse_pattern(ListName.BLACKLIST, text, PSL)
    assert "\n" not in str(info.value) and "Error" not in str(info.value)


def test_full_addresses_at_a_public_suffix_can_be_listed():
    assert parse_pattern(ListName.WHITELIST, "a@co.uk", PSL) == "a@co.uk"
    assert (parse_pattern(ListName.WHITELIST, "DoNotReply@wordpress.com", PSL)
            == "donotreply@wordpress.com")
    for bad in ("@co.uk", "@.co.uk", "@wordpress.com", "@.sk"):
        with pytest.raises(ListError):
            parse_pattern(ListName.WHITELIST, bad, PSL)


def test_networks():
    assert parse_pattern(ListName.WHITELISTIP, "203.0.113.0/24", PSL) == "203.0.113.0/24"
    assert parse_pattern(ListName.WHITELISTIP, "203.0.113.7", PSL) == "203.0.113.7/32"
    assert parse_pattern(ListName.NODELAYIP, "2001:DB8::/48", PSL) == "2001:db8::/48"
    assert parse_pattern(ListName.NODELAYIP, "::ffff:203.0.113.7", PSL) == "203.0.113.7/32"
    assert parse_pattern(ListName.NODELAYIP, "::ffff:203.0.113.0/120", PSL) == "203.0.113.0/24"
    for bad in ("203.0.113.5/24", "0.0.0.0/0", "::/0", "::ffff:0:0/96", "firma.sk", ""):
        with pytest.raises(ListError):
            parse_pattern(ListName.BLACKLISTIP, bad, PSL)


def test_is_ip():
    assert ListName.NODELAYIP.is_ip and ListName.WHITELISTIP.is_ip
    assert not ListName.REDLIST.is_ip and ListName.NOPROCESSING.value == "noprocessing"


def test_address_patterns_most_specific_first():
    assert address_patterns("a@x.firma.sk") == [
        "a@x.firma.sk", "@x.firma.sk", "@.x.firma.sk", "@.firma.sk", "@.sk"]
    assert address_patterns("a@localhost") == ["a@localhost", "@localhost", "@.localhost"]
    assert address_patterns("postmaster@") == ["postmaster@"]


def test_covers():
    W, IP = ListName.WHITELIST, ListName.WHITELISTIP
    assert covers(W, "@.firma.sk", "@firma.sk") and covers(W, "@.firma.sk", "@.x.firma.sk")
    assert covers(W, "@firma.sk", "a@firma.sk") and not covers(W, "@firma.sk", "@.firma.sk")
    assert not covers(W, "@.firma.sk", "a@mojafirma.sk")
    assert covers(W, "a@firma.sk", "a@firma.sk") and not covers(W, "a@firma.sk", "@firma.sk")
    assert covers(IP, "203.0.113.0/24", "203.0.113.7/32")
    assert not covers(IP, "203.0.113.7/32", "203.0.113.0/24")
    assert not covers(IP, "2001:db8::/32", "203.0.113.7/32")


def test_scopes():
    assert scopes_of("jano@example.sk") == ("user:jano@example.sk", "domain:example.sk", "server")
    assert scopes_of("@example.sk") == ("domain:example.sk", "server")
    assert scopes_of("") == scopes_of("postmaster@") == (SERVER,)
    assert scope_within("domain:example.sk", "user:jano@example.sk")
    assert not scope_within("domain:example.sk", "user:jano@sub.example.sk")
    assert not scope_within("user:jano@example.sk", "server")
    assert scope_within("server", "domain:example.sk") and scope_within("server", "server")


def test_entry():
    entry = ListEntry(ListName.WHITELIST, "a@firma.sk", "server", expires_at=100.0)
    assert entry.key == (ListName.WHITELIST, "a@firma.sk", "server")
    assert entry.live(99.0) and not entry.live(100.0)
    assert ListEntry(ListName.WHITELIST, "a@firma.sk", "server").live(1e12)
