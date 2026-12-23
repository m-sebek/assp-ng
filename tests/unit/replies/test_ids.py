# SPDX-License-Identifier: GPL-3.0-or-later
import time

from asspng.replies.ids import MAX_IDS, message_ids, own_id, references
from tests.support.timing import scaled


def test_ids() -> None:
    assert message_ids("<a@x>") == ["a@x"]
    assert message_ids("\r\n <a@x>\r\n\t<b@y>") == ["a@x", "b@y"]
    assert message_ids('Your message of "Mon, 1 Dec" <a@x>') == ["a@x"]
    assert message_ids("<long\r\n -id@x>") == ["long-id@x"]
    assert message_ids("a@x") == message_ids("<>") == message_ids("< >") == []
    assert message_ids("<A@X>") == ["A@X"]                       # case counts


def test_the_last_ten_distinct_ids_of_a_value_count() -> None:
    ids = [f"{n}@x" for n in range(12)]
    value = " ".join(f"<{i}> <{i}>" for i in ids)
    assert MAX_IDS == 10
    assert message_ids(value) == ids[2:]


def test_the_last_ten_references_count() -> None:
    ids = [f"{n}@x" for n in range(12)]
    header = ("References: " + " ".join(f"<{i}>" for i in ids) + "\r\n").encode()
    assert references(header) == tuple(ids[2:])


def test_in_reply_to_comes_first_and_doubles_are_dropped() -> None:
    assert references(b"References: <a@x> <b@x>\r\nIn-Reply-To: <b@x>\r\n") == ("b@x", "a@x")


def test_references_of_every_field_count() -> None:
    header = b"References : <a@x>\r\nSubject: <no@x>\r\nreferences:\r\n <b@x>\r\n"
    assert references(header) == ("a@x", "b@x")
    assert references(b"Subject: s\r\n") == ()


def test_own_id() -> None:
    assert own_id(b"Subject: s\r\n") is None
    assert own_id(b"Message-ID:\r\n <a@x>\r\n") == "a@x"
    assert own_id(b"Message-Id : a@x\r\n") == own_id(b"Message-ID:\r\n") == ""


def test_bytes_that_are_not_utf_8_do_not_raise() -> None:
    header = b"Message-ID: <\xff@x>\r\nReferences: \xfe <\xff@x>\r\n"
    assert own_id(header) == "\udcff@x"
    assert references(header) == ("\udcff@x",)


def test_the_last_16_kib_of_a_value_are_read() -> None:
    for longer, found in ((0, ["a@x"]), (1, [])):
        value = "<a@x>".ljust(16 * 1024 + longer, "x")
        assert message_ids(value) == found
        for name in ("References", "In-Reply-To"):
            assert references(f"{name}: {value}\r\n".encode()) == tuple(found)
            # of all fields of one name together
            assert references(f"{name}: <b@x>\r\n{name}: {value}\r\n".encode()) == tuple(found)
        assert own_id(f"Message-ID: {value}\r\n".encode()) == "".join(found)


def test_hostile_references_are_bounded() -> None:
    size = 200 * 1024
    for piece in (b"<", b"<a@x>", b"<\r\n ", b"\r\n <a@x>"):
        header = b"References: " + piece * (size // len(piece)) + b"\r\n"
        header += b"In-Reply-To: " + piece * (size // len(piece)) + b"\r\n"
        started = time.perf_counter()
        found = references(header)
        assert time.perf_counter() - started < scaled(0.05)
        assert len(found) <= 2 * MAX_IDS
