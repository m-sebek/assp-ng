# SPDX-License-Identifier: GPL-3.0-or-later
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa

from asspng.cli.config_cmd import Deps
from asspng.cli.main import main
from asspng.db.lists import ListRepository
from asspng.db.migrate import upgrade
from asspng.db.schema import audit_log, list_entry
from asspng.domains.index import DomainEntry
from asspng.lists.model import Batch, ListName, Sent
from asspng.state.base import StateError
from asspng.state.memory_store import MemoryStore

SECRET_URL = "mysql+pymysql://asspng:hunter2@db.example/asspng?ssl_ca=/etc/ssl/certs/ca.pem"
JANO = "user:jano@example.sk"


class FakeDomains:
    def list(self) -> list[DomainEntry]:
        return [DomainEntry("example.sk", False, True)]

    def close(self) -> None:
        pass


class Store(MemoryStore):
    def __init__(self, env: "Env") -> None:
        super().__init__(1000, time.time)
        self.env = env

    async def publish(self, channel: str, message: str) -> None:
        if self.env.redis_down:
            raise StateError("redis publish failed: ConnectionError")
        self.env.order.append("publish")
        self.env.published.append((channel, message))


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.url = f"sqlite:///{tmp_path / 'lists.db'}"
        upgrade(self.url)
        self.redis_down = False
        self.db_down = False
        self.published: list[tuple[str, str]] = []
        self.order: list[str] = []
        self.repo_args: list[tuple[str, str]] = []

    def make_repo(self, url: str, instance: str) -> ListRepository:
        self.repo_args.append((url, instance))
        if self.db_down:
            raise RuntimeError(f"cannot connect to {url}")
        return ListRepository(self.url, instance)

    def deps(self) -> Deps:
        domains: Any = lambda url, instance: FakeDomains()  # noqa: E731
        return Deps(actor=lambda: "tester", list_repo_factory=self.make_repo,
                    repo_factory=domains,
                    store_factory=lambda url, prefix, timeout: Store(self))

    def query(self, table: sa.Table) -> list[sa.Row[tuple[object, ...]]]:
        engine = sa.create_engine(self.url)
        try:
            with engine.connect() as conn:
                return list(conn.execute(sa.select(table).order_by(table.c.id)))
        finally:
            engine.dispose()

    def write_auto(self, address: str, scope: str) -> None:
        repo = ListRepository(self.url, "mx1")
        now = time.time()
        repo.write(Batch({(scope, address): Sent(now, now + 365 * 86400)}, {}))
        repo.close()


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


@pytest.fixture
def run(etc_dir: Path, env: Env) -> Callable[..., int]:
    (etc_dir / "assp-ng.toml").write_text(
        'instance = "mx1"\n[database]\nurl = "%s"\n' % SECRET_URL
        + '[redis]\nurl = "rediss://:redispw@r.example:6380/3"\n\n'
        + (etc_dir / "assp-ng.toml").read_text())

    def call(*argv: str) -> int:
        return main(["--config-dir", str(etc_dir), *argv], deps=env.deps())
    return call


def out_of(capsys: pytest.CaptureFixture[str]) -> tuple[str, str]:
    captured = capsys.readouterr()
    return captured.out, captured.err


def test_add_writes_then_publishes_and_a_second_add_updates(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("whitelist", "add", "Partner@Firma.SK") == 0
    out, _ = out_of(capsys)
    assert out.strip() == "partner@firma.sk added to whitelist (server)"
    assert [r.pattern for r in env.query(list_entry)] == ["partner@firma.sk"]
    assert env.published == [("events", "lists-changed")]
    assert env.order == ["publish"]
    assert env.repo_args == [(SECRET_URL, "mx1")]
    assert run("whitelist", "add", "partner@firma.sk", "--note", "again") == 0
    assert out_of(capsys)[0].strip() == "partner@firma.sk updated in whitelist (server)"
    assert len(env.published) == 2
    actions = [r.action for r in env.query(audit_log)]
    assert actions == ["list.add", "list.add"]
    assert env.query(audit_log)[0].actor == "tester (cli)"


def test_blacklist_add_reports_what_it_replaced(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("whitelist", "add", "partner@firma.sk", JANO, "--note", "x") == 0
    assert run("noprocessing", "add", "partner@firma.sk") == 0
    capsys.readouterr()
    assert run("blacklist", "add", "@firma.sk") == 0
    lines = out_of(capsys)[0].splitlines()
    assert lines[0] == "removed from noprocessing: partner@firma.sk (server)"
    assert lines[1] == f"removed from whitelist: partner@firma.sk ({JANO})"
    assert lines[2] == "@firma.sk added to blacklist (server)"


def test_show_lists_covering_entries_in_the_order_of_the_design(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "@firma.sk", "--note", "supplier")
    run("whitelist", "add", "@.firma.sk")
    run("redlist", "add", "partner@firma.sk")
    run("noprocessing", "add", "partner@firma.sk", "domain:example.sk", "--expires", "30d")
    env.write_auto("partner@firma.sk", JANO)
    run("whitelist", "add", "@other.sk")
    capsys.readouterr()
    assert run("whitelist", "show", "Partner@firma.sk") == 0
    lines = out_of(capsys)[0].splitlines()
    assert lines[0].split() == [
        "LIST", "ENTRY", "SCOPE", "SOURCE", "EXPIRES", "HITS", "LAST", "HIT", "NOTE"]
    rows = [line.split() for line in lines[1:]]
    assert [(r[0], r[1], r[2]) for r in rows] == [
        ("noprocessing", "partner@firma.sk", "domain:example.sk"),
        ("redlist", "partner@firma.sk", "server"),
        ("whitelist", "@firma.sk", "server"),
        ("whitelist", "@.firma.sk", "server"),
        ("whitelist", "partner@firma.sk", JANO),
    ]
    assert rows[0][3] == "manual" and rows[0][4] == datetime.fromtimestamp(
        time.time() + 30 * 86400).strftime("%Y-%m-%d")
    assert rows[2][4] == "never" and rows[2][5] == "0" and rows[2][6] == "-"
    assert rows[4][3] == "auto"


def test_show_a_network_and_nothing_found(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelistip", "add", "203.0.113.0/24")
    run("blacklistip", "add", "203.0.113.7")
    run("nodelayip", "add", "198.51.100.0/24")
    capsys.readouterr()
    assert run("whitelistip", "show", "203.0.113.7") == 0
    rows = [line.split()[:2] for line in out_of(capsys)[0].splitlines()[1:]]
    assert rows == [["blacklistip", "203.0.113.7/32"], ["whitelistip", "203.0.113.0/24"]]
    assert run("whitelist", "show", "nobody@nowhere.example") == 0
    assert out_of(capsys)[0].strip() == "not listed"


def test_list_shows_one_scope_sorted_without_expired(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "b@x.sk", "domain:example.sk")
    run("whitelist", "add", "a@x.sk", "domain:example.sk")
    run("whitelist", "add", "c@x.sk")
    run("whitelist", "add", "old@x.sk", "domain:example.sk", "--expires", "1s")
    time.sleep(1.2)
    capsys.readouterr()
    assert run("whitelist", "list", "domain:example.sk") == 0
    rows = [line.split()[1] for line in out_of(capsys)[0].splitlines()[1:]]
    assert rows == ["a@x.sk", "b@x.sk"]
    assert run("whitelist", "list") == 0
    assert len(out_of(capsys)[0].splitlines()) == 4


def test_del_removes_exactly_that_entry(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "@firma.sk")
    run("whitelist", "add", "a@firma.sk")
    published = len(env.published)
    capsys.readouterr()
    assert run("whitelist", "del", "@firma.sk") == 0
    assert out_of(capsys)[0].strip() == "@firma.sk removed from whitelist (server)"
    assert len(env.published) == published + 1
    run("whitelist", "show", "a@firma.sk")
    assert "a@firma.sk" in out_of(capsys)[0]
    assert run("whitelist", "del", "@firma.sk") == 1
    assert "not on whitelist" in out_of(capsys)[1]
    assert len(env.published) == published + 1


def test_del_all_erases_a_scope_and_needs_a_real_scope(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "a@x.sk", JANO)
    run("whitelist", "add", "b@x.sk", JANO)
    run("whitelist", "add", "c@x.sk")
    capsys.readouterr()
    assert run("whitelist", "del", "--all") == 2
    assert run("whitelist", "del", "--all", "server") == 2
    assert run("whitelist", "del", "--all", JANO, "extra@x.sk") == 2
    assert run("whitelist", "del") == 2
    assert run("whitelist", "del", "--all", JANO) == 0
    assert out_of(capsys)[0].strip().endswith(f"2 entries removed from whitelist ({JANO})")
    assert [r.pattern for r in env.query(list_entry) if r.deleted_at is None] == ["c@x.sk"]


@pytest.mark.parametrize("argv", [
    ("whitelist", "add", "not an address"),
    ("whitelist", "add", "@.sk"),
    ("whitelistip", "add", "203.0.113.7/24"),
    ("whitelist", "add", "a@x.sk", "sys"),
    ("whitelist", "add", "a@x.sk", "default"),
    ("whitelist", "add", "a@x.sk", "user:x"),
    ("whitelist", "add", "a@x.sk", "--expires", "0"),
    ("whitelist", "add", "a@x.sk", "--expires", "soon"),
    ("whitelist", "add", "a@x.sk", "--expires", "99999999999d"),
    ("whitelist", "add", "a@x.sk", "--note", "n" * 256),
    ("whitelist", "show", "203.0.113.7"),
])
def test_bad_input_exits_2_and_writes_nothing(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str],
        argv: tuple[str, ...]) -> None:
    assert run(*argv) == 2
    out, err = out_of(capsys)
    assert out == "" and err.startswith("error: ")
    assert env.query(list_entry) == [] and env.published == []


def test_a_note_of_255_characters_is_accepted(run: Callable[..., int]) -> None:
    assert run("whitelist", "add", "a@x.sk", "--note", "n" * 255) == 0


def test_a_scope_of_a_foreign_domain_warns_but_works(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("whitelist", "add", "a@x.sk", "domain:example.com") == 0
    out, err = out_of(capsys)
    assert "added to whitelist" in out
    assert err.strip() == ("warning: example.com is not a local domain; the entry has no "
                           "effect until it is")
    assert run("whitelist", "add", "a@x.sk", "user:jano@example.com") == 0
    assert "example.com is not a local domain" in out_of(capsys)[1]
    assert run("whitelist", "add", "a@x.sk", JANO) == 0
    assert out_of(capsys)[1] == ""


def test_redis_down_saves_the_entry_and_warns(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    env.redis_down = True
    assert run("blacklist", "add", "@spam.example") == 0
    out, err = out_of(capsys)
    assert "added to blacklist" in out
    assert "warning" in err and "StateError" in err and "redispw" not in err
    assert len(env.query(list_entry)) == 1


def test_database_down_exits_1_without_the_url(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    env.db_down = True
    for argv in (("whitelist", "add", "a@x.sk"), ("whitelist", "list"),
                 ("whitelist", "show", "a@x.sk"), ("whitelist", "del", "a@x.sk")):
        assert run(*argv) == 1
        out, err = out_of(capsys)
        assert "hunter2" not in out + err and "db.example" not in out + err
        assert "RuntimeError" in err


def test_a_sqlalchemy_error_is_reported_by_type_only(
        run: Callable[..., int], env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    engine = sa.create_engine(env.url)
    with engine.begin() as conn:
        conn.execute(sa.text("drop table list_entry"))
    engine.dispose()
    assert run("whitelist", "add", "secret@x.sk") == 1
    out, err = out_of(capsys)
    assert "secret@x.sk" not in err and "OperationalError" in err


def test_every_list_has_its_commands(run: Callable[..., int],
                                     capsys: pytest.CaptureFixture[str]) -> None:
    for name in ListName:
        pattern = "203.0.113.0/24" if name.is_ip else "@x.sk"
        assert run(name.value, "add", pattern) == 0
        assert run(name.value, "list") == 0
        assert run(name.value, "del", pattern) == 0
    assert "usage" not in out_of(capsys)[1]


def test_show_a_domain_pattern_finds_what_covers_it(
        run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "@firma.sk")
    run("whitelist", "add", "@.sk.example")
    run("whitelist", "add", "@.firma.sk")
    run("whitelist", "add", "a@firma.sk")
    capsys.readouterr()
    assert run("whitelist", "show", "@firma.sk") == 0
    assert [ln.split()[1] for ln in out_of(capsys)[0].splitlines()[1:]] == [
        "@firma.sk", "@.firma.sk"]
    assert run("whitelist", "show", "@.mail.firma.sk") == 0
    assert [ln.split()[1] for ln in out_of(capsys)[0].splitlines()[1:]] == ["@.firma.sk"]


def test_list_and_show_print_a_note_column_only_when_a_note_exists(
        run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "plain@firma.sk")
    capsys.readouterr()
    run("whitelist", "list")
    assert out_of(capsys)[0].splitlines()[0].endswith("LAST HIT")
    run("whitelist", "add", "@firma.sk", "--note", "supplier")
    capsys.readouterr()
    for argv in (("list",), ("show", "plain@firma.sk")):
        assert run("whitelist", *argv) == 0
        lines = out_of(capsys)[0].splitlines()
        assert lines[0].endswith("LAST HIT  NOTE")
        cells = {ln.split()[1]: ln.split()[7:] for ln in lines[1:]}
        assert cells["@firma.sk"] == ["supplier"] and cells["plain@firma.sk"] == []


def test_a_note_cannot_carry_control_characters_to_the_terminal(
        run: Callable[..., int], capsys: pytest.CaptureFixture[str]) -> None:
    run("whitelist", "add", "a@firma.sk", "--note", "x\x1b[31mred\nnext")
    capsys.readouterr()
    run("whitelist", "list")
    out = out_of(capsys)[0]
    assert "\x1b" not in out and len(out.splitlines()) == 2
    assert out.splitlines()[1].endswith("x [31mred next")
