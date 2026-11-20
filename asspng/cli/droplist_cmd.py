# SPDX-License-Identifier: GPL-3.0-or-later
"""``assp-ng droplist update [--output PATH]``: download the Spamhaus DROP list.

Exit 0 on success, 1 with a one-line reason on any failure (the old file stays).
"""
from __future__ import annotations

import argparse
import grp
import pwd
from pathlib import Path

from asspng.checks.droplist import (
    DROP_V4_URL,
    DROP_V6_URL,
    MIN_NETWORKS,
    droplist_path,
    parse_drop_lines,
    render,
    write_atomic,
)
from asspng.cli.config_cmd import CliError, Deps, _etc
from asspng.config.errors import ConfigError
from asspng.config.loader import load_config


def _owner() -> tuple[int, int] | None:
    try:
        return pwd.getpwnam("assp-ng").pw_uid, grp.getgrnam("assp-ng").gr_gid
    except KeyError:
        return None


def cmd_droplist_update(args: argparse.Namespace, deps: Deps) -> int:
    if args.output:
        target = Path(args.output)
    else:
        try:
            target = droplist_path(load_config(_etc(args)))
        except ConfigError:
            raise CliError(1, "the configuration is invalid; run 'assp-ng config check'") \
                from None
    networks: list[str] = []
    for url in (DROP_V4_URL, DROP_V6_URL):
        try:
            networks += parse_drop_lines(deps.droplist_fetch(url))
        except ValueError as exc:
            raise CliError(1, f"the list from {url} is malformed: {exc}") from None
        except Exception as exc:  # urllib errors may quote more than we want to print
            raise CliError(1, f"download of {url} failed ({type(exc).__name__})") from None
    if len(networks) < MIN_NETWORKS:
        raise CliError(1, f"only {len(networks)} networks downloaded (at least {MIN_NETWORKS} "
                          "expected); the old list is kept")
    target.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    write_atomic(target, render(networks), _owner() if deps.geteuid() == 0 else None)
    print(f"wrote {len(networks)} networks to {target}")
    return 0


def add_parser(subparsers: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    droplist = subparsers.add_parser("droplist", help="Spamhaus DROP list")
    sub = droplist.add_subparsers(dest="droplist_command", required=True, metavar="COMMAND")
    p = sub.add_parser("update", help="download the list (run daily by a systemd timer)")
    p.add_argument("--output", default=None, metavar="PATH",
                   help="write here instead of <paths.cache>/droplist.json")
    p.set_defaults(func=cmd_droplist_update)
