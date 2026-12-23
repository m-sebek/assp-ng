# SPDX-License-Identifier: GPL-3.0-or-later
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from asspng.cli.config_cmd import DEFAULT_DIR
from asspng.cli.main import main
from asspng.replies.keyfile import load_token_keys, render_token_keys
from asspng.replies.tokens import TokenKey, TokenKeys
from tests.unit.cli.test_config_cmd import DB_TOML, Fakes, fakes, run

__all__ = ["fakes", "run"]  # the fixtures of the config command tests


def secrets_of(etc: Path) -> list[str]:
    return [k.secret.hex() for k in load_token_keys(etc / "token-keys").keys]


def test_init_creates_the_file_once(etc_dir: Path, run: Callable[..., int], fakes: Fakes,
                                    capsys: pytest.CaptureFixture[str]) -> None:
    path = etc_dir / "token-keys"
    assert run("token", "init") == 0
    assert capsys.readouterr().out == f"wrote {path}\n"
    assert len(load_token_keys(path).keys) == 1
    assert len(load_token_keys(path).keys[0].id) == 8
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    before = path.read_bytes()
    assert run("token", "init") == 0
    assert capsys.readouterr().out == f"{path} already exists\n"
    assert path.read_bytes() == before
    assert not fakes.audits and not fakes.commands


def test_init_works_before_the_configuration_is_edited(etc_dir: Path,
                                                       run: Callable[..., int]) -> None:
    (etc_dir / "assp-ng.toml").write_text("this is not toml")
    assert run("token", "init") == 0
    assert load_token_keys(etc_dir / "token-keys")


def test_rotate_adds_a_key(etc_dir: Path, run: Callable[..., int], fakes: Fakes,
                           capsys: pytest.CaptureFixture[str]) -> None:
    path = etc_dir / "token-keys"
    (etc_dir / "assp-ng.toml").write_text(
        (etc_dir / "assp-ng.toml").read_text() + DB_TOML)
    assert run("token", "init") == 0
    [old] = load_token_keys(path).keys
    capsys.readouterr()
    assert run("token", "rotate") == 0
    new, kept = load_token_keys(path).keys
    assert kept == old and new.id != old.id
    out = capsys.readouterr().out
    assert new.id in out and "dropped 0 old keys" in out
    assert (f"Copy {path} to every other proxy that shares this mail and reload it there."
            in out.splitlines())
    [audit] = fakes.audits
    assert audit["action"] == "token.rotate" and audit["actor"] == "tester"
    assert audit["details"] == {"added": new.id, "removed": []}
    for secret in secrets_of(etc_dir):
        assert secret not in out and secret not in str(fakes.audits)
    assert not list(etc_dir.rglob("*.bak")) and not list(etc_dir.rglob("*.tmp"))
    assert fakes.commands == []  # not the system directory


def test_rotate_drops_old_keys(etc_dir: Path, run: Callable[..., int], fakes: Fakes,
                               capsys: pytest.CaptureFixture[str]) -> None:
    path = etc_dir / "token-keys"
    (etc_dir / "assp-ng.toml").write_text(
        (etc_dir / "assp-ng.toml").read_text() + DB_TOML)
    path.write_text(render_token_keys(TokenKeys((
        TokenKey("0000000b", 200 * 86400, b"b" * 32),
        TokenKey("0000000a", 100 * 86400, b"a" * 32)))))
    assert run("token", "rotate") == 0
    assert "dropped 1 old key\n" in capsys.readouterr().out
    assert [k.id for k in load_token_keys(path).keys][1:] == ["0000000b"]
    assert fakes.audits[0]["details"] == {
        "added": load_token_keys(path).keys[0].id, "removed": ["0000000a"]}


def test_rotate_creates_a_missing_file(etc_dir: Path, run: Callable[..., int],
                                       fakes: Fakes) -> None:
    assert run("token", "rotate") == 0
    assert len(load_token_keys(etc_dir / "token-keys").keys) == 1
    assert not fakes.audits  # no database


def test_rotate_leaves_a_malformed_file(etc_dir: Path, run: Callable[..., int], fakes: Fakes,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    path = etc_dir / "token-keys"
    path.write_text("nonsense-secret\n")
    assert run("token", "rotate") == 1
    captured = capsys.readouterr()
    assert "line 1 is malformed" in captured.err
    assert "nonsense" not in captured.out + captured.err
    assert path.read_text() == "nonsense-secret\n" and not fakes.audits


def test_rotate_needs_a_valid_configuration(etc_dir: Path, run: Callable[..., int]) -> None:
    (etc_dir / "assp-ng.toml").write_text("this is not toml")
    assert run("token", "rotate") == 1
    assert not (etc_dir / "token-keys").exists()


def test_rotate_reloads_the_service(etc_dir: Path, run: Callable[..., int], fakes: Fakes,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("asspng.cli.config_cmd.DEFAULT_DIR", etc_dir)
    assert run("token", "rotate") == 0
    assert ["systemctl", "reload", "assp-ng-proxy"] in fakes.commands
    fakes.reload_rc = 1
    assert run("token", "rotate") == 1


def test_rotate_without_a_reload(etc_dir: Path, run: Callable[..., int], fakes: Fakes,
                                 monkeypatch: pytest.MonkeyPatch,
                                 capsys: pytest.CaptureFixture[str]) -> None:
    """Several proxies that share mail: none may sign with a key that the others lack."""
    monkeypatch.setattr("asspng.cli.config_cmd.DEFAULT_DIR", etc_dir)
    path = etc_dir / "token-keys"
    (etc_dir / "assp-ng.toml").write_text(
        (etc_dir / "assp-ng.toml").read_text() + DB_TOML)
    assert run("token", "rotate", "--no-reload") == 0
    assert fakes.commands == []
    added = load_token_keys(path).keys[0].id
    assert capsys.readouterr().out.splitlines() == [
        f"added key {added}, dropped 0 old keys",
        f"Copy {path} to every other proxy that shares this mail, then reload all of them within "
        "15 days, this one too: systemctl reload assp-ng-proxy"]
    assert [audit["action"] for audit in fakes.audits] == ["token.rotate"]


def test_rotate_refuses_a_clock_behind_the_newest_key(
        etc_dir: Path, run: Callable[..., int], fakes: Fakes, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    path = etc_dir / "token-keys"
    created = 1_797_933_600  # 2026-12-22T10:00:00Z
    path.write_text(render_token_keys(TokenKeys((TokenKey("0000000a", created, b"a" * 32),))))
    before = path.read_bytes()
    monkeypatch.setattr("time.time", lambda: created - 0.5)
    assert run("token", "rotate") == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == (
        f"error: {path}: the clock says 2026-12-22T09:59:59Z, but the newest key is of "
        "2026-12-22T10:00:00Z; nothing was written\n")
    assert path.read_bytes() == before and not fakes.audits and not fakes.commands
    monkeypatch.setattr("time.time", lambda: float(created))
    assert run("token", "rotate") == 0
    assert len(load_token_keys(path).keys) == 2


def test_the_help_says_how_long_the_old_key_stays(capsys: pytest.CaptureFixture[str]) -> None:
    for words, text in ((("--help",), "30 days"), (("rotate", "--help"), "within 15 days")):
        assert main(["token", *words]) == 0
        assert text in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("command", ["init", "rotate"])
def test_the_system_directory_needs_root(command: str, fakes: Fakes,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    fakes.euid = 1000
    argv = ["--config-dir", str(DEFAULT_DIR), "token", command]
    assert main(argv, deps=fakes.deps()) == 1
    assert "needs root" in capsys.readouterr().err
