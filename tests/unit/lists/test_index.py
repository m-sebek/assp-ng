# SPDX-License-Identifier: GPL-3.0-or-later
from collections import Counter
from ipaddress import ip_address, ip_network

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from asspng.lists.index import ListIndex
from asspng.lists.model import ListEntry, ListName

NOW = 1_800_000_000.0
J = "jano@example.sk"


def E(name, pattern, scope, auto=False, expires=None):
    return ListEntry(ListName(name), pattern, scope, auto, expires)


def ip(text):
    return ip_address(text)


@pytest.mark.parametrize("entries, winner", [
    # narrower scope before specificity
    ([E("blacklist", "partner@firma.sk", "server"),
      E("whitelist", "@.firma.sk", f"user:{J}")], "whitelist"),
    ([E("blacklist", "partner@firma.sk", "server"),
      E("whitelist", "@.firma.sk", "domain:example.sk")], "whitelist"),
    ([E("blacklist", "partner@firma.sk", "domain:example.sk"),
      E("whitelist", "@.firma.sk", f"user:{J}")], "whitelist"),
    # specificity before list order
    ([E("blacklist", "@firma.sk", "server"), E("whitelist", "partner@firma.sk", "server")],
     "whitelist"),
    ([E("blacklist", "@.firma.sk", "server"), E("whitelist", "@firma.sk", "server")], "whitelist"),
    # list order last
    ([E("whitelist", "@firma.sk", "server"), E("noprocessing", "@firma.sk", "server"),
      E("blacklist", "@firma.sk", "server")], "blacklist"),
    ([E("whitelist", "@firma.sk", "server"), E("noprocessing", "@firma.sk", "server")],
     "noprocessing"),
    # automatic entries rank below every manual one
    ([E("noprocessing", "@firma.sk", "server"),
      E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "noprocessing"),
    ([E("blacklist", "@firma.sk", "server"),
      E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "blacklist"),
    ([E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "whitelist"),
    # an expired entry does not count
    ([E("blacklist", "partner@firma.sk", "server", expires=NOW), E("whitelist", "@firma.sk",
      "server")], "whitelist"),
    ([E("blacklist", "@firma.sk", "server", expires=NOW),
      E("whitelist", "partner@firma.sk", f"user:{J}", auto=True)], "whitelist"),
])
def test_effective(entries, winner):
    for order in (entries, entries[::-1]):
        found = ListIndex(order).effective("partner@firma.sk", J, NOW)
        assert found is not None and found.list == winner


def test_the_longest_parent_wins():
    index = ListIndex([E("blacklist", "@.firma.sk", "server"),
                       E("whitelist", "@.mail.firma.sk", "server")])
    assert index.effective("a@mail.firma.sk", J, NOW).list == "whitelist"
    assert index.effective("a@x.mail.firma.sk", J, NOW).list == "whitelist"
    assert index.effective("a@x.firma.sk", J, NOW).list == "blacklist"
    assert index.effective("a@firma.sk", J, NOW).list == "blacklist"
    assert index.effective("a@xfirma.sk", J, NOW) is None


def test_a_domain_pattern_does_not_cover_subdomains():
    index = ListIndex([E("whitelist", "@firma.sk", "server")])
    assert index.effective("a@firma.sk", J, NOW) is not None
    assert index.effective("a@mail.firma.sk", J, NOW) is None


def test_narrowest_automatic_entry():
    wide = E("whitelist", "partner@firma.sk", "server", auto=True, expires=NOW + 1)
    narrow = E("whitelist", "partner@firma.sk", f"user:{J}", auto=True, expires=NOW + 1)
    index = ListIndex([wide, narrow])
    assert index.effective("partner@firma.sk", J, NOW) == narrow
    assert index.effective("partner@firma.sk", "eva@example.sk", NOW) == wide


def test_other_mailboxes_do_not_match():
    index = ListIndex([E("whitelist", "@firma.sk", f"user:{J}"),
                       E("whitelist", "@iny.sk", "domain:example.sk")])
    assert index.effective("a@firma.sk", J, NOW) is not None
    for mailbox in ("eva@example.sk", "jano@example.com", "@example.sk", ""):
        assert index.effective("a@firma.sk", mailbox, NOW) is None
    for mailbox in (J, "eva@example.sk", "@example.sk"):
        assert index.effective("a@iny.sk", mailbox, NOW) is not None
    for mailbox in ("jano@example.com", "@example.com", "eva@mail.example.sk", ""):
        assert index.effective("a@iny.sk", mailbox, NOW) is None


def test_null_sender_and_empty_index():
    index = ListIndex()
    assert len(index) == 0 and index.entries() == []
    assert index.effective("a@firma.sk", J, NOW) is None
    assert index.effective_ip(ip("203.0.113.7"), J, NOW) is None
    index.put(E("blacklist", "@.firma.sk", "server"))
    assert index.effective("", J, NOW) is None


@pytest.mark.parametrize("wide, narrow, inside, outside", [
    ("203.0.113.0/24", "203.0.113.7/32", "203.0.113.7", "203.0.113.8"),
    ("2001:db8::/48", "2001:db8::7/128", "2001:db8::7", "2001:db8::8"),
])
def test_effective_ip(wide, narrow, inside, outside):
    index = ListIndex([E("blacklistip", wide, "server"), E("whitelistip", narrow, "server")])
    assert index.effective_ip(ip(inside), J, NOW).list == "whitelistip"
    assert index.effective_ip(ip(outside), J, NOW).list == "blacklistip"

    index = ListIndex([E("blacklistip", narrow, "server"),
                       E("whitelistip", wide, "domain:example.sk")])
    assert index.effective_ip(ip(inside), J, NOW).list == "whitelistip"
    assert index.effective_ip(ip(inside), "@example.sk", NOW).list == "whitelistip"
    assert index.effective_ip(ip(inside), "a@example.com", NOW).list == "blacklistip"
    assert index.effective_ip(ip(outside), "a@example.com", NOW) is None


def test_ip_list_order():
    order = ["blacklistip", "noprocessingip", "whitelistip"]
    entries = [E(name, "203.0.113.0/24", "server") for name in order]
    for first in range(3):
        for some in (entries[first:], entries[first:][::-1]):
            assert ListIndex(some).effective_ip(ip("203.0.113.7"), J, NOW).list == order[first]


def test_address_families_are_separate():
    index = ListIndex([E("blacklistip", "::/8", "server"), E("whitelistip", "0.0.0.0/8", "server")])
    assert index.effective_ip(ip("0.0.0.1"), "", NOW).list == "whitelistip"
    assert index.effective_ip(ip("::1"), "", NOW).list == "blacklistip"


def test_redlist_covers_by_any_scope():
    for scope in ("server", "domain:example.sk", f"user:{J}"):
        for pattern in ("partner@firma.sk", "@firma.sk", "@.firma.sk"):
            for auto in (False, True):
                index = ListIndex([E("redlist", pattern, scope, auto)])
                assert index.redlisted("partner@firma.sk", J, NOW)
                assert index.effective("partner@firma.sk", J, NOW) is None
    index = ListIndex([E("redlist", "@firma.sk", f"user:{J}"),
                       E("redlist", "@stary.sk", "server", expires=NOW),
                       E("whitelist", "@iny.sk", "server")])
    assert not index.redlisted("partner@firma.sk", "eva@example.sk", NOW)
    assert not index.redlisted("partner@stary.sk", J, NOW)
    assert not index.redlisted("partner@iny.sk", J, NOW)


def test_nodelay_is_not_an_effective_entry():
    entry = E("nodelayip", "203.0.113.0/24", "domain:example.sk")
    index = ListIndex([entry])
    assert index.effective_ip(ip("203.0.113.7"), J, NOW) is None
    assert index.nodelay(ip("203.0.113.7"), J, NOW) == entry
    assert index.nodelay(ip("203.0.113.7"), "a@example.com", NOW) is None
    assert index.nodelay(ip("203.0.114.7"), J, NOW) is None
    assert not ListIndex([E("whitelistip", "203.0.113.0/24", "server")]).nodelay(
        ip("203.0.113.7"), J, NOW)


def test_vouched_needs_server_scope():
    addr = ip("203.0.113.7")
    for name in ("whitelistip", "noprocessingip"):
        assert ListIndex([E(name, "203.0.113.0/24", "server")]).vouched(addr, NOW)
        assert not ListIndex([E(name, "203.0.113.0/24", "server", expires=NOW)]).vouched(addr, NOW)
        for scope in ("domain:example.sk", f"user:{J}"):
            assert not ListIndex([E(name, "203.0.113.0/24", scope)]).vouched(addr, NOW)
        assert not ListIndex([E(name, "203.0.113.0/24", "server"),
                              E("blacklistip", "203.0.113.7/32", "server")]).vouched(addr, NOW)
    for name in ("nodelayip", "blacklistip"):
        assert not ListIndex([E(name, "203.0.113.0/24", "server")]).vouched(addr, NOW)


def test_has_narrower_ip():
    addr = ip("203.0.113.7")
    for name in ("whitelistip", "noprocessingip"):
        for scope in ("domain:example.sk", f"user:{J}"):
            index = ListIndex([E("blacklistip", "203.0.113.7/32", "server"),
                               E(name, "203.0.113.0/24", scope)])
            assert index.has_narrower_ip(addr, NOW)
            assert not index.has_narrower_ip(ip("203.0.114.7"), NOW)
            assert not index.has_narrower_ip(ip("2001:db8::1"), NOW)
        assert not ListIndex([E(name, "203.0.113.0/24", "server")]).has_narrower_ip(addr, NOW)
        assert not ListIndex([E(name, "203.0.113.0/24", f"user:{J}", expires=NOW)]
                             ).has_narrower_ip(addr, NOW)
    for name in ("nodelayip", "blacklistip"):
        assert not ListIndex([E(name, "203.0.113.0/24", f"user:{J}")]).has_narrower_ip(addr, NOW)


def test_put_replaces_and_drop_removes():
    index = ListIndex()
    for name, pattern in (("whitelist", "@.firma.sk"), ("whitelistip", "203.0.113.0/24")):
        old, new = E(name, pattern, "server", auto=True, expires=NOW), E(name, pattern, "server")
        index.put(old)
        assert index.get(old.key) == old and len(index) == 1
        index.put(new)
        assert index.get(old.key) == new and len(index) == 1 and index.entries() == [new]
        index.drop(E(name, pattern, f"user:{J}").key)  # unknown: nothing happens
        assert len(index) == 1
        index.drop(new.key)
        index.drop(new.key)
        assert index.get(new.key) is None and len(index) == 0 and index.entries() == []
    assert index.effective("a@firma.sk", J, NOW) is None
    assert index.effective_ip(ip("203.0.113.7"), J, NOW) is None


def test_dropping_one_of_two_patterns_of_a_size_keeps_the_other():
    index = ListIndex([E("whitelist", "@.firma.sk", "server"),
                       E("whitelist", "@.druha.sk", "server"),
                       E("whitelistip", "203.0.113.0/24", "server"),
                       E("whitelistip", "203.0.114.0/24", "server"),
                       E("blacklistip", "203.0.114.0/24", f"user:{J}")])
    index.drop((ListName.WHITELIST, "@.druha.sk", "server"))
    index.drop((ListName.WHITELISTIP, "203.0.113.0/24", "server"))
    assert index.effective("a@x.firma.sk", "", NOW) is not None
    assert index.effective_ip(ip("203.0.114.7"), "", NOW).list == "whitelistip"
    assert index.effective_ip(ip("203.0.114.7"), J, NOW).list == "blacklistip"


class CountingDict(dict):
    """Counts the lookups per scope (the last part of an EntryKey)."""

    def __init__(self, *args):
        super().__init__(*args)
        self.lookups = Counter()

    def get(self, key, default=None):
        self.lookups[key[2]] += 1
        return super().get(key, default)


def lookups(index, address):
    index._entries = counting = CountingDict(index._entries)
    index.effective(address, J, NOW)
    return counting.lookups


LONG_NAME = "x@" + ".".join(["a"] * 126)


def test_long_names_probe_only_stored_suffix_lengths():
    index = ListIndex([E("whitelist", "@.firma.sk", "server"),
                       E("blacklist", "@.x.org", f"user:{J}"),
                       E("whitelist", "partner@firma.sk", "domain:example.sk")])
    counts = lookups(index, LONG_NAME)
    assert set(counts) == {f"user:{J}", "domain:example.sk", "server"}
    assert max(counts.values()) <= 12
    assert index.effective("x@" + "a." * 122 + "firma.sk", J, NOW).pattern == "@.firma.sk"


def test_a_dropped_parent_pattern_is_no_longer_probed():
    index = ListIndex([E("whitelist", "@.firma.sk", "server")])
    before = lookups(index, LONG_NAME)
    long_pattern = E("blacklist", "@." + ".".join(["a"] * 120), "server")
    index.put(long_pattern)
    index.put(long_pattern)
    assert lookups(index, LONG_NAME) != before
    index.drop(long_pattern.key)
    assert lookups(index, LONG_NAME) == before


class Sizes(list):
    """Counts how often the suffix lengths are gone through."""
    rounds = 0

    def __iter__(self):
        self.rounds += 1
        return super().__iter__()


def test_the_patterns_of_an_address_are_computed_once():
    """One message asks for up to four addresses and a hundred mailboxes, in turn."""
    index = ListIndex([E("whitelist", f"@.{'a' * n}.sk", "server") for n in range(1, 60)])
    index._suffixes.ordered = sizes = Sizes(index._suffixes.ordered)
    senders = ["a@x.sk", "b@x.sk", "a@aa.sk", LONG_NAME]
    for n in range(100):
        for sender in senders:
            found = index.effective(sender, f"u{n}@example.sk", NOW)
            assert (found is not None) is (sender == "a@aa.sk")
    assert sizes.rounds == len(senders)


def test_only_parent_patterns_that_exist_are_looked_up():
    """A long name has a parent of nearly every stored length, but no entry has that parent."""
    index = ListIndex([E("whitelist", "@." + "b" + ".a" * n, "server") for n in range(1, 120)])
    counts = lookups(index, LONG_NAME)
    assert set(counts.values()) == {6}  # the address and its domain in three lists, per scope
    parent = E("whitelist", "@.a.a", "server")
    index.put(parent)
    assert index.effective(LONG_NAME, J, NOW) == parent


def test_few_addresses_are_remembered():
    index = ListIndex([E("whitelist", "@.sk.example", "server")])
    for n in range(1000):
        index.effective(f"u{n}@sk.example", J, NOW)
    assert len(index._patterns) <= 16


def test_remembered_patterns_follow_every_put_and_drop():
    address = "a@x.firma.sk"
    wide, narrow = (E("whitelist", p, "server") for p in ("@.firma.sk", "@.x.firma.sk"))
    other = E("blacklist", "@.y.firma.sk", "server")  # as long as the narrow one
    twin = E("noprocessing", "@.firma.sk", "server")  # the pattern of the wide one
    index = ListIndex()
    assert index.effective(address, J, NOW) is None
    for step, entry, expected in (
            (index.put, wide, wide), (index.put, narrow, narrow), (index.put, other, narrow),
            (index.drop, narrow, wide), (index.put, narrow, narrow), (index.drop, other, narrow),
            (index.drop, narrow, wide), (index.put, twin, twin), (index.put, wide, twin),
            (index.drop, twin, wide), (index.drop, wide, None)):
        step(entry if step == index.put else entry.key)
        assert index.effective(address, J, NOW) == expected
    assert (index._suffixes.ordered, index._parents) == ([], {})  # nothing is left behind


# --- comparison with a slow implementation written from section 3.3 of the spec ----------

ADDRESS_LISTS = ("blacklist", "noprocessing", "whitelist")      # rule 3, in this order
NETWORK_LISTS = ("blacklistip", "noprocessingip", "whitelistip")


def scope_rank(scope, mailbox):
    """Rule 1: 0 for the mailbox, 1 for its domain, 2 for the server; None: another scope."""
    if scope == "server":
        return 2
    kind, _, name = scope.partition(":")
    if kind == "domain" and mailbox.endswith("@" + name):
        return 1
    return 0 if kind == "user" and mailbox == name else None


def address_specificity(pattern, address):
    """Rule 2: higher is more specific; None when the pattern does not cover the address."""
    domain = address.rpartition("@")[2]
    if pattern == address:
        return 1001
    if pattern == "@" + domain:
        return 1000
    if pattern.startswith("@.") and (domain == pattern[2:] or domain.endswith(pattern[1:])):
        return len(pattern)
    return None


def network_specificity(pattern, addr):
    net = ip_network(pattern)
    return net.prefixlen if addr in net else None


def slow_effective(entries, names, specificity, what, mailbox):
    ranked = []
    for entry in {e.key: e for e in entries}.values():
        scope, specific = scope_rank(entry.scope, mailbox), specificity(entry.pattern, what)
        expired = entry.expires_at is not None and entry.expires_at <= NOW
        if entry.list in names and scope is not None and specific is not None and not expired:
            ranked.append((entry.auto, scope, -specific, names.index(entry.list), entry))
    return min(ranked, key=lambda r: r[:4])[4] if ranked else None


SCOPES = ("server", "domain:example.sk", f"user:{J}", "user:eva@example.sk")
MAILBOXES = (J, "eva@example.sk", "jano@example.com", "@example.sk", "")
PATTERNS = ("partner@firma.sk", "@firma.sk", "@.firma.sk", "@mail.firma.sk", "@.mail.firma.sk",
            "@.il.firma.sk")
ADDRESSES = ("partner@firma.sk", "iny@firma.sk", "partner@mail.firma.sk", "a@x.mail.firma.sk",
             "a@xfirma.sk", "")
NETWORKS = ("203.0.113.7/32", "203.0.113.0/24", "203.0.0.0/8", "128.0.0.0/1",
            "2001:db8::7/128", "2001:db8::/32", "cb00:7100::/24")  # the /24s: equal leading bits
IPS = tuple(map(ip, ("203.0.113.7", "203.0.113.8", "203.0.112.7", "198.51.100.1",
                     "2001:db8::7", "2001:db8::8", "2001:db8:1::7", "cb00:7107::")))


def entries_of(names, patterns):
    return st.builds(E, st.sampled_from(names), st.sampled_from(patterns), st.sampled_from(SCOPES),
                     st.booleans(), st.sampled_from([None, None, NOW, NOW + 1]))


ADDRESS_ENTRIES = entries_of((*ADDRESS_LISTS, "redlist"), PATTERNS)
NETWORK_ENTRIES = entries_of((*NETWORK_LISTS, "nodelayip"), NETWORKS)


@settings(max_examples=400, deadline=None)
@given(st.lists(ADDRESS_ENTRIES, max_size=20))
def test_effective_equals_the_slow_implementation(entries):
    index = ListIndex(entries)
    for mailbox in MAILBOXES:
        for address in ADDRESSES:
            assert index.effective(address, mailbox, NOW) == slow_effective(
                entries, ADDRESS_LISTS, address_specificity, address, mailbox)
            assert index.redlisted(address, mailbox, NOW) == (slow_effective(
                entries, ("redlist",), address_specificity, address, mailbox) is not None)


@settings(max_examples=400, deadline=None)
@given(st.lists(NETWORK_ENTRIES, max_size=20))
def test_effective_ip_equals_the_slow_implementation(entries):
    index = ListIndex(entries)
    for addr in IPS:
        for mailbox in MAILBOXES:
            assert index.effective_ip(addr, mailbox, NOW) == slow_effective(
                entries, NETWORK_LISTS, network_specificity, addr, mailbox)
            assert index.nodelay(addr, mailbox, NOW) == slow_effective(
                entries, ("nodelayip",), network_specificity, addr, mailbox)
        server = slow_effective(entries, NETWORK_LISTS, network_specificity, addr, "")
        assert index.vouched(addr, NOW) == (
            server is not None and server.list in ("whitelistip", "noprocessingip"))
        assert index.has_narrower_ip(addr, NOW) == any(
            e.scope != "server" and e.list in ("whitelistip", "noprocessingip")
            and addr in ip_network(e.pattern) and (e.expires_at is None or e.expires_at > NOW)
            for e in {e.key: e for e in entries}.values())


def all_lookups(index):
    return ([(index.effective(a, m, NOW), index.redlisted(a, m, NOW))
             for a in ADDRESSES for m in MAILBOXES]
            + [(index.effective_ip(i, m, NOW), index.nodelay(i, m, NOW))
               for i in IPS for m in MAILBOXES]
            + [(index.vouched(i, NOW), index.has_narrower_ip(i, NOW)) for i in IPS])


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.booleans(), st.one_of(ADDRESS_ENTRIES, NETWORK_ENTRIES)),
                max_size=40))
def test_put_and_drop_equal_a_rebuild(steps):
    index, expected = ListIndex(), {}
    for put, entry in steps:
        if put:
            index.put(entry)
            expected[entry.key] = entry
        else:
            index.drop(entry.key)
            expected.pop(entry.key, None)
        all_lookups(index)  # what they remember must not outlive the next step
    assert {e.key: e for e in index.entries()} == expected and len(index) == len(expected)
    assert len(index.entries()) == len(expected)
    assert all(index.get(key) == entry for key, entry in expected.items())
    assert all_lookups(index) == all_lookups(ListIndex(index.entries()))
