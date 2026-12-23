# SPDX-License-Identifier: GPL-3.0-or-later
"""Which messages a program answered on its own (spec 8.3)."""
from __future__ import annotations

import pytest

from asspng.checks.automatic import is_auto_reply


@pytest.mark.parametrize("field", [
    b"Auto-Submitted: auto-replied (vacation)",
    b'Auto-Submitted: AUTO-REPLIED; owner-email="x"',
    b"Auto-Submitted: no\r\nAuto-Submitted: auto-replied",
    b"X-Autoreply: yes",
    b"X-Autorespond: Re: s",
    b"X-Autoreply: no\r\nX-Autoreply: yes",
    b"Precedence: auto_reply",
    b"Precedence: auto-reply",
    b"Precedence: AutoReply",
])
def test_an_automatic_reply(field: bytes) -> None:
    assert is_auto_reply(b"Subject: s\r\n" + field + b"\r\n")


@pytest.mark.parametrize("field", [
    b"Auto-Submitted: auto-generated",
    b"Auto-Submitted: no",
    b"X-Autoreply: no",
    b"X-Autorespond: No (never)",
    b"Precedence: bulk",
    b"Precedence: list",
    b"Subject: auto-replied",
])
def test_not_an_automatic_reply(field: bytes) -> None:
    assert not is_auto_reply(b"From: a@b.example\r\n" + field + b"\r\n")
