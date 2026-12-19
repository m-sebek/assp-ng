# SPDX-License-Identifier: GPL-3.0-or-later
"""Spamhaus DROP list, check and stale alert."""
from __future__ import annotations

import json
import io
import os
import urllib.request
from pathlib import Path
from typing import cast

import pytest

from asspng.checks.base import NEUTRAL, Phase
from asspng.checks.droplist import (
    DropList,
    DroplistCheck,
    StaleWatch,
    droplist_path,
    _NoRedirect,
    fetch_text,
    parse_drop_lines,
    write_atomic,
)
from asspng.checks.services import CheckServices
from asspng.net.ipnet import parse_ip
from asspng.smtp.replies import Reply
from tests.conftest import FakeClock
from tests.unit.checks.test_limits import Env


def write(path: Path, networks: list[str]) -> Path:
    path.write_text(json.dumps({"updated": "2026-11-20T00:00:00+00:00", "networks": networks}))
    return path


def test_contains_v4_and_v6(tmp_path: Path) -> None:
    drop = DropList.load(write(tmp_path / "d.json", ["192.0.2.0/24", "2001:db8::/32",
                                                     "198.51.100.7/32"]))
    assert len(drop) == 3
    assert drop.contains(parse_ip("192.0.2.200"))
    assert drop.contains(parse_ip("198.51.100.7"))
    assert not drop.contains(parse_ip("198.51.100.8"))
    assert not drop.contains(parse_ip("192.0.3.1"))
    assert drop.contains(parse_ip("2001:db8:1::5"))
    assert not drop.contains(parse_ip("2001:db9::1"))
    assert not DropList.empty().contains(parse_ip("192.0.2.1"))


@pytest.mark.parametrize("content", [
    "not json", "[]", '{"networks": "x"}', '{"networks": ["300.0.0.0/8"]}',
    '{"networks": ["192.0.2.1/24"]}', '{"networks": [1]}', '{"updated": "x"}'])
def test_bad_file_raises(tmp_path: Path, content: str) -> None:
    path = tmp_path / "d.json"
    path.write_text(content)
    with pytest.raises(ValueError):
        DropList.load(path)


def test_reload_if_changed(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = write(tmp_path / "d.json", ["192.0.2.0/24"])
    drop = DropList.load(path)
    assert drop.reload_if_changed(path) is drop
    write(path, ["203.0.113.0/24"])
    os.utime(path, (drop.updated + 10, drop.updated + 10))
    fresh = drop.reload_if_changed(path)
    assert fresh is not drop and fresh.contains(parse_ip("203.0.113.9"))
    assert not fresh.contains(parse_ip("192.0.2.1"))
    # a bad file keeps the old list and warns once
    path.write_text("garbage")
    os.utime(path, (drop.updated + 30, drop.updated + 30))
    with caplog.at_level("WARNING"):
        assert fresh.reload_if_changed(path) is fresh
        assert fresh.reload_if_changed(path) is fresh
    assert len([r for r in caplog.records if "not reloaded" in r.message]) == 1
    # a missing file keeps the list too
    assert fresh.reload_if_changed(tmp_path / "missing.json") is fresh


def test_droplist_path(etc_dir: Path) -> None:
    from asspng.config.loader import load_config
    config = load_config(etc_dir)
    assert droplist_path(config) == Path("/var/lib/assp-ng/cache/droplist.json")


def test_parse_drop_lines_strict() -> None:
    text = ('{"cidr":"192.0.2.0/24","sblid":"SBL1"}\n\n{"cidr":"2001:db8::/32"}\n'
            '{"type":"metadata","records":2}\n')
    assert parse_drop_lines(text) == ["192.0.2.0/24", "2001:db8::/32"]
    for bad in ('{"cidr":"x"}', "[1]", "{}", "nope", '{"cidr":"192.0.2.1/24"}'):
        with pytest.raises(ValueError):
            parse_drop_lines(bad)


class _Services:
    def __init__(self, drop: DropList) -> None:
        self.droplist = drop


async def test_check_hit_and_reply(etc_dir: Path, fake_clock: FakeClock,
                                   tmp_path: Path) -> None:
    env = Env(etc_dir, fake_clock)
    drop = DropList.load(write(tmp_path / "d.json", ["192.0.2.0/24"]))
    env.ctx.services = cast(CheckServices, _Services(drop))
    check = DroplistCheck()
    res = await check.run(env.ctx, Phase.CONNECT)
    assert res.hit and res.reply == Reply.of(554, "5.7.1 Access denied")
    assert res.reason == "client network on Spamhaus DROP"
    assert check.name == "droplist" and check.phases == {Phase.CONNECT, Phase.HEADER}
    assert check.exempt == {"trusted"}
    assert res.ip_net == env.session.net_key
    env.session.relay = True  # a relay is checked by its message's origin at HEADER
    assert not (await check.run(env.ctx, Phase.CONNECT)).hit


async def test_a_vouched_client_is_not_checked(etc_dir: Path, fake_clock: FakeClock,
                                               tmp_path: Path) -> None:
    env = Env(etc_dir, fake_clock)
    drop = DropList.load(write(tmp_path / "d.json", ["192.0.2.0/24"]))
    env.ctx.services = cast(CheckServices, _Services(drop))
    env.session.vouched = True
    assert await DroplistCheck().run(env.ctx, Phase.CONNECT) == NEUTRAL
    # A vouched relay says nothing about the origin of the mail that it relays.
    env.session.relay = True
    env.txn.origin_ip, env.txn.origin_net = parse_ip("192.0.2.99"), "192.0.2.0/24"
    res = await DroplistCheck().run(env.ctx, Phase.HEADER)
    assert res.hit and res.reason == "originating network on Spamhaus DROP"


async def test_check_miss(etc_dir: Path, fake_clock: FakeClock) -> None:
    env = Env(etc_dir, fake_clock)
    env.ctx.services = cast(CheckServices, _Services(DropList.empty()))
    assert not (await DroplistCheck().run(env.ctx, Phase.CONNECT)).hit


def test_stale_droplist_alerts_once() -> None:
    now = [10 * 86400.0]
    sent: list[tuple[str, str]] = []
    watch = StaleWatch(lambda e, m: sent.append((e, m)), lambda: now[0])
    fresh = DropList([], updated=now[0] - 6 * 86400)
    old = DropList([], updated=now[0] - 8 * 86400)
    watch.check(fresh)
    assert sent == []
    watch.check(old)
    watch.check(old)
    assert [e for e, _ in sent] == ["droplist-stale"]
    now[0] += 3600
    watch.check(old)
    assert len(sent) == 1
    now[0] += 86400
    watch.check(old)
    assert len(sent) == 2


def test_missing_file_never_alerts_and_warns_once(caplog: pytest.LogCaptureFixture) -> None:
    sent: list[tuple[str, str]] = []
    watch = StaleWatch(lambda e, m: sent.append((e, m)), lambda: 1e9)
    with caplog.at_level("WARNING"):
        watch.check(DropList.empty())
        watch.check(DropList.empty())
    assert sent == []
    assert len([r for r in caplog.records if "no Spamhaus DROP data yet" in r.message]) == 1


def test_write_failure_leaves_no_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                           ) -> None:
    target = tmp_path / "droplist.json"
    target.write_text("old")

    def boom(src: object, dst: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        write_atomic(target, "new", None)
    assert [p.name for p in tmp_path.iterdir()] == ["droplist.json"]
    assert target.read_text() == "old"


class _Resp:
    def __init__(self, size: int) -> None:
        self._data = io.BytesIO(b"x" * size)

    def read(self, n: int = -1) -> bytes:
        return self._data.read(n)

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _Opener:
    def __init__(self, size: int) -> None:
        self.size = size

    def open(self, request: urllib.request.Request, timeout: float) -> _Resp:
        return _Resp(self.size)


def test_fetch_caps_the_body_size() -> None:
    assert fetch_text("https://x.test/a", _Opener(1000)) == "x" * 1000
    with pytest.raises(OSError):
        fetch_text("https://x.test/a", _Opener(9 * 1024 * 1024))


def test_fetch_enforces_a_total_deadline() -> None:
    ticks = iter([0.0, 0.0, 61.0, 62.0, 63.0])
    with pytest.raises(OSError):
        fetch_text("https://x.test/a", _Opener(5 * 1024 * 1024), clock=lambda: next(ticks))


def test_fetch_refuses_http_and_redirects() -> None:
    with pytest.raises(OSError):
        fetch_text("http://x.test/a", _Opener(10))
    request = urllib.request.Request("https://x.test/a")
    with pytest.raises(OSError):
        _NoRedirect().redirect_request(
            request, io.BytesIO(), 302, "Found", {}, "http://evil.test/")
