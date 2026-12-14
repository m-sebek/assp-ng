# SPDX-License-Identifier: GPL-3.0-or-later
"""Ruling R33, part 1: the proxy reads the DKIM-Signature fields from the buffered header
block on the event loop, exactly as the worker's header split (``split_message``) sees them,
and names the keys to look up; the worker gets the key records as data."""
from __future__ import annotations

import inspect
import re
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import asspng.auth.dkim as ours
from asspng.auth.dkim import (
    MAX_SIGNATURE_FIELDS,
    header_signatures,
    signature_fields,
    signed_names,
    split_message,
    table_lookup,
)
from tests.support.timing import scaled

FIELD = (b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=Example.COM; s=Sel;\r\n"
         b"\th=from:to; bh=AAAA; b=AAAA\r\n")
HEADER = b"Received: from x\r\n" + FIELD + b"From: a@example.com\r\nSubject: hi\r\n"


def reference(message: bytes) -> list[bytes] | None:
    """What the worker's header split gives: the DKIM-Signature values, or None when dkimpy
    could not parse the header (no signatures are verified then)."""
    try:
        fields, _ = split_message(message)
    except Exception:
        return None
    values = [value for name, value in fields if name.lower() == b"dkim-signature"]
    return values[:MAX_SIGNATURE_FIELDS]


# Header lines over the shapes the split distinguishes: fields (DKIM-Signature among
# them, in any case), continuation lines, mbox "From " lines, lines that are no field,
# a leading colon, a CR inside a line; the line breaks are CRLF or a bare LF.
LINES = st.sampled_from([
    b"DKIM-Signature: d=a.example; s=x", b"dkim-signature:v=1", b"DKIM-SIGNATURE:",
    b"dkim-signature :x", b"From: a@b", b"From x y", b"From  x", b"Subject: s",
    b"x-a:b", b"::x", b":", b" folded", b"\tfolded: x", b" ", b"no field here",
    b"a\rb: c", b"d:\r", b"\r", b"DKIM-Signature: x\rDKIM-Signature: y",
])
BREAKS = st.sampled_from([b"\r\n", b"\n"])


@settings(max_examples=1500, deadline=None)
@given(st.lists(st.tuples(LINES, BREAKS), max_size=12), st.booleans(),
       st.sampled_from([b"", b"\r\n", b"\n"]))
def test_the_fields_are_the_workers(lines: list[tuple[bytes, bytes]], body: bool,
                                    end: bytes) -> None:
    """``signature_fields`` equals the worker's split on any header (property test)."""
    header = b"".join(line + brk for line, brk in lines)
    message = header + (end + b"body\r\n" if body else end)
    assert signature_fields(message) == reference(message)


@pytest.mark.parametrize("message", [
    b"", b"\r\n", b"\r\nbody", FIELD, HEADER, HEADER + b"\r\nbody\r\n",
    b"From x\r\n" + FIELD + b"From y\r\n\tmore\r\n\r\n",  # a continuation after "From "
    b"From x\r\n folded\r\n",  # a continuation before any field
    b" folded\r\n" + FIELD,  # a leading continuation line
    FIELD + b"no field here\r\n",  # a line that is no field
    FIELD.replace(b"\r\n", b"\n") + b"\nbody",  # bare line feeds
    FIELD.rstrip(b"\r\n"),  # no line break at all
    FIELD + b"DKIM-Signature: x\r",  # a CR at the very end
    FIELD * 3 + b"x-a: b\r\n" + FIELD,
])
def test_edge_cases_are_the_workers(message: bytes) -> None:
    assert signature_fields(message) == reference(message)


def test_at_most_max_signature_fields_are_read() -> None:
    message = b"".join(b"DKIM-Signature: d=a.example; s=s%d\r\n" % n for n in range(100))
    fields = signature_fields(message + b"\r\n")
    assert fields is not None and len(fields) == MAX_SIGNATURE_FIELDS == 64
    assert fields[-1] == b" d=a.example; s=s63\r\n"


def test_header_signatures_name_the_keys() -> None:
    [sig] = header_signatures(HEADER)
    assert (sig.index, sig.domain, sig.selector) == (0, "example.com", "Sel")
    assert sig.field == FIELD[len(b"DKIM-Signature:"):]
    # dkimpy asks for s=._domainkey.d=. with the tags as written; the table name is lower
    # case without the final dot, the query name as written
    assert sig.key == "sel._domainkey.example.com"
    assert sig.query == "Sel._domainkey.Example.COM"
    assert not sig.over_bound


@pytest.mark.parametrize("selector", [b"a..b", b"x" * 64, b"\xff"])
def test_a_key_name_that_is_no_domain_name_is_not_queried(selector: bytes) -> None:
    """The sender writes s= and d=: a name that is not a domain name is the sender's error
    (no key: permerror), never a query."""
    field = b"DKIM-Signature: d=example.com; s=" + selector + b"; h=from; bh=A; b=A\r\n"
    [sig] = header_signatures(field)
    assert sig.key is not None and sig.query == ""


def test_a_signature_without_s_or_d_names_no_key() -> None:
    [no_s, no_d, garbage] = header_signatures(
        b"DKIM-Signature: d=example.com; h=from\r\nDKIM-Signature: s=x; h=from\r\n"
        b"DKIM-Signature: v=1; garbage\r\n")
    assert no_s.key is None and no_d.key is None and garbage.key is None


def test_an_over_bound_field_is_marked_and_names_no_key() -> None:
    """Ruling R29 applies first: an over-bound field is permerror without a lookup; its
    tags only label it, and only a field of few tags is parsed for them (the tag parse
    costs a few Python steps per tag on the event loop)."""
    long_field = (b"DKIM-Signature: d=example.com; s=sel; h=from; bh=A; b="
                  + b"A" * 9000 + b"\r\n")
    run = b"DKIM-Signature: d=example.com; s=sel; h=from" + b" " * 65 + b"; bh=A; b=A\r\n"
    tags = b"DKIM-Signature: d=example.com; s=sel" + b"; x=y" * 2000 + b"\r\n"
    [long_sig, run_sig, tags_sig] = header_signatures(long_field + run + tags)
    assert long_sig.over_bound and long_sig.key is None and long_sig.domain == "example.com"
    assert run_sig.over_bound and run_sig.key is None and run_sig.domain == "example.com"
    assert tags_sig.over_bound and tags_sig.key is None and tags_sig.domain == ""


def test_the_worker_lookup_answers_from_the_table() -> None:
    """The table holds the records found (bytes) and the names without a record (None);
    a name not in it was not answered in time: the lookup raises, so the signature is a
    temperror (genuine DNS trouble)."""
    lookup = table_lookup({"sel._domainkey.example.com": b"v=DKIM1; p=x",
                           "gone._domainkey.example.com": None})
    assert lookup(b"SEL._domainkey.example.COM.") == b"v=DKIM1; p=x"
    assert lookup(b"gone._domainkey.example.com.") is None
    with pytest.raises(TimeoutError):
        lookup(b"slow._domainkey.example.com.")
    # a name with a final dot of its own is another name (and not a valid one)
    with pytest.raises(TimeoutError):
        lookup(b"sel._domainkey.example.com..")


def test_the_worker_has_no_resolver() -> None:
    """Ruling R33: the workers never do DNS. The worker-side resolver and the test-only
    static DNS table are gone."""
    import asspng.auth.dkim_worker as worker
    for name in ("resolve_txt", "txt_lookup", "default_dns"):
        assert not hasattr(ours, name)
    assert not hasattr(worker, "DnsTable") and "dns" not in worker.__dict__
    assert list(inspect.signature(worker.serve).parameters) == ["conn"]
    assert list(inspect.signature(worker.process_main).parameters) == ["conn"]


def test_the_split_is_cheap_on_the_event_loop() -> None:
    """A 256 KiB header block of minimal fields (the session's header limit): dkimpy's
    header split took about 39 ms here; the signature fields take a few."""
    header = b"a:\r\n" * (256 * 1024 // 4 - 40) + FIELD
    best = min(_timed(header) for _ in range(5))
    assert best < scaled(0.015), best


def _timed(header: bytes) -> float:
    started = time.perf_counter()
    assert len(header_signatures(header)) == 1
    return time.perf_counter() - started


def test_parse_signatures_reads_the_same_fields() -> None:
    """The worker considers the same fields, so the indexes the proxy sends name them."""
    message = b"".join(b"DKIM-Signature: d=a.example; s=s%d\r\n" % n for n in range(70))
    found = ours.parse_signatures(message + b"\r\nbody\r\n", timeout_s=1.0)
    assert found is not None and len(found.fields) == MAX_SIGNATURE_FIELDS
    assert found.tags == [(s.domain, s.selector) for s in header_signatures(message)]


def test_a_non_ascii_signer_is_read_as_its_idna_2008_a_labels() -> None:
    """Review N2: a raw UTF-8 ``d=`` (RFC 8616) is the name the core normalises it to, so the
    ranking and DMARC compare it with the authors' A-labels."""
    from asspng.auth.dkim import header_signatures
    header = ("DKIM-Signature: v=1; a=rsa-sha256; d=gro\u00dfbank.example; s=s; h=from; "
              "bh=A; b=A\r\nFrom: a@example.com\r\n").encode()
    assert [s.domain for s in header_signatures(header)] == ["xn--grobank-2va.example"]


# --- what a signature leaves out (spec 4.1, ruling P27) ----------------------------------------


@pytest.mark.parametrize("names, others, partial", [
    (b"from:subject", b"Subject: x\r\n", False),
    (b"from:subject:reply-to", b"Subject: x\r\nReply-To: y\r\n", False),
    (b"from \t:\r\n Subject", b"SUBJECT: x\r\n", False),
    (b"from:subject", b"To: x\r\n Reply-To: folded\r\nX-Reply-To: y\r\n", False),
    (b"from", b"To: x\r\n", False),
    (b"from", b"Subject: x\r\n", True),
    (b"from:subject", b"Subject: x\r\nreply-to: y\r\n", True),
    (b"from:xsubject:subject x", b"Subject: x\r\n", True),
    (b"from:reply-to", b"Subject: x\r\nReply-To: y\r\n", True),
])
def test_a_signature_that_leaves_out_what_the_reader_sees_is_partial(
        names: bytes, others: bytes, partial: bool) -> None:
    field = b"DKIM-Signature: v=1; d=a.example; s=s; h=" + names + b"; bh=A; b=A\r\n"
    [sig] = header_signatures(field + b"From: a@a.example\r\n" + others)
    assert sig.partial is partial


@given(st.binary(max_size=40).map(lambda b: b.replace(b";", b":")))
def test_the_signed_names_are_read_as_dkimpy_reads_them(names: bytes) -> None:
    """dkimpy splits at blanks and colons with a regex that is quadratic in blanks; ours is
    linear, because it runs on the event loop."""
    names = names.strip()
    assert signed_names(names) == [x.lower() for x in re.split(rb"\s*:\s*", names)]
