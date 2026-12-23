# SPDX-License-Identifier: GPL-3.0-or-later
"""``assp-ng token init | rotate``: the file with the secret token keys.

Key ids may be printed and audited, the keys never. ``init`` reads no configuration, because
the installer runs it before assp-ng.toml is edited.
"""
from __future__ import annotations

import argparse
import time

from asspng.cli.config_cmd import (SERVICE, CliError, Deps, _etc, _load, _require_dir,
                                   _require_root, audit_change, create_token_keys,
                                   reload_service)
from asspng.config import editor
from asspng.replies.keyfile import (KEEP_DAYS, KEY_FILE, RELOAD_DAYS, load_token_keys,
                                    render_token_keys, rotated, time_text)
from asspng.replies.tokens import TokenKeys


def cmd_init(args: argparse.Namespace, deps: Deps) -> int:
    etc = _etc(args)
    _require_root(etc, deps)
    _require_dir(etc)
    with editor.locked(etc):
        created = create_token_keys(etc)
    print(f"wrote {created}" if created else f"{etc / KEY_FILE} already exists")
    return 0


def cmd_rotate(args: argparse.Namespace, deps: Deps) -> int:
    etc = _etc(args)
    _require_root(etc, deps)
    _require_dir(etc)
    snap = _load(etc)  # before the change: the audit entry needs the database
    path = etc / KEY_FILE
    with editor.locked(etc):
        keys = load_token_keys(path)
        if keys.problem == "missing":
            keys = TokenKeys()
        elif keys.problem:
            raise CliError(1, f"{path}: {keys.problem}; nothing was written")
        now = int(time.time())
        if keys and now < keys.keys[0].created:
            # the new key would get a wrong date, and a later rotation drop a key too early
            raise CliError(1, f"{path}: the clock says {time_text(now)}, but the newest key is "
                              f"of {time_text(keys.keys[0].created)}; nothing was written")
        new = rotated(keys, now)
        editor.write_secret(path, render_token_keys(new))
    added = new.keys[0].id
    kept = {key.id for key in new.keys}
    removed = [key.id for key in keys.keys if key.id not in kept]
    print(f"added key {added}, dropped {len(removed)} old key{'' if len(removed) == 1 else 's'}")
    if args.no_reload:
        print(f"Copy {path} to every other proxy that shares this mail, then reload all of them "
              f"within {RELOAD_DAYS} days, this one too: systemctl reload {SERVICE}")
    else:
        print(f"Copy {path} to every other proxy that shares this mail and reload it there.")
    audit_change(deps, snap, "token.rotate", KEY_FILE, {"added": added, "removed": removed})
    return 0 if args.no_reload else reload_service(etc, deps)


def add_parser(subparsers: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    token = subparsers.add_parser("token", help="manage the secret keys of the thread tokens")
    sub = token.add_subparsers(dest="token_command", required=True, metavar="COMMAND")

    p = sub.add_parser("init", help="create the key file unless it exists")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("rotate", help="add a new key; the old one stays in the file for at least "
                                      f"{KEEP_DAYS} days")
    p.add_argument("--no-reload", action="store_true",
                   help=f"do not reload {SERVICE}, which would sign with the new key at once. Use "
                        "it when several proxies share mail: copy the key file to all of them "
                        f"first, then reload them all within {RELOAD_DAYS} days, this one too")
    p.set_defaults(func=cmd_rotate)
