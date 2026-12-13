# SPDX-License-Identifier: GPL-3.0-or-later
"""``assp-ng whitelist | noprocessing | blacklist | redlist | whitelistip | noprocessingip |
blacklistip | nodelayip`` with ``add | del | list | show`` (lists design 3.5).

Exit codes: 0 success, 1 operational failure, 2 usage error. Addresses are printed (the admin
typed them and the audit log holds them), but no output or error shows the database URL or a
password, and database errors are reported by their type only: their text quotes addresses.
"""
from __future__ import annotations

import argparse
import time
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, datetime
from ipaddress import ip_network
from typing import TypeVar

from asspng.auth.psl import PublicSuffixList
from asspng.cli.config_cmd import CliError, Deps
from asspng.cli.ops_cmd import (
    _actor,
    _config,
    _db_call,
    _duration,
    _publish_event,
    _repo_args,
    _table,
    _warn,
)
from asspng.cli.scope import ScopeError, parse_scope
from asspng.db.lists import ListRepository, ListRow
from asspng.domains.index import DomainIndex
from asspng.proxy.session_util import sanitized_text
from asspng.lists.model import (
    SERVER,
    ListError,
    ListName,
    address_patterns,
    covers,
    parse_pattern,
)
from asspng.lists.refresher import EVENT_LISTS_CHANGED

_T = TypeVar("_T")
MAX_NOTE = 255  # list_entry.note
_MAX_EXPIRY = datetime(9999, 12, 31, tzinfo=UTC).timestamp()
_HEADERS = ("LIST", "ENTRY", "SCOPE", "SOURCE", "EXPIRES", "HITS", "LAST HIT")

_HELP = {
    ListName.WHITELIST: "authenticated senders on this list are trusted (whitelist level)",
    ListName.NOPROCESSING: "authenticated senders on this list are never rejected as spam",
    ListName.BLACKLIST: "mail from addresses and domains on this list is rejected",
    ListName.REDLIST: "addresses on this list never feed the automatic whitelist",
    ListName.WHITELISTIP: "mail from these networks is trusted, never greylisted or penalised",
    ListName.NOPROCESSINGIP: "like whitelistip, and the sender is never rejected as spam",
    ListName.BLACKLISTIP: "mail from these networks is rejected",
    ListName.NODELAYIP: "mail from these networks is never greylisted",
}
# The order within one scope and pattern: strongest first, the lists without a verdict last.
_RANK = {name: i for i, name in enumerate((
    ListName.BLACKLIST, ListName.NOPROCESSING, ListName.WHITELIST, ListName.REDLIST,
    ListName.BLACKLISTIP, ListName.NOPROCESSINGIP, ListName.WHITELISTIP, ListName.NODELAYIP))}


def _lists_like(name: ListName) -> tuple[ListName, ...]:
    return tuple(n for n in ListName if n.is_ip == name.is_ip)


# --- helpers -----------------------------------------------------------------------------

def _pattern(deps: Deps, name: ListName, text: str) -> str:
    try:  # a network needs no suffix list, so its commands work without the file
        psl = PublicSuffixList.parse("") if name.is_ip else deps.psl_factory()
        return parse_pattern(name, text, psl)
    except ListError as exc:
        raise CliError(2, str(exc)) from None


def _scope(text: str | None) -> str:
    if text is None or text == SERVER:
        return SERVER
    if text in ("sys", "default"):
        raise CliError(2, "invalid scope: use server, domain:<domain> or user:<address>")
    try:
        return parse_scope(text).text
    except ScopeError as exc:
        raise CliError(2, f"invalid scope: {exc}") from None


def _expires_at(text: str | None) -> float | None:
    if text is None:
        return None
    seconds = _duration(text)
    if seconds <= 0:
        raise CliError(2, "the expiry must be a positive duration, for example 90d")
    at = time.time() + seconds
    if at > _MAX_EXPIRY:
        raise CliError(2, "the expiry is too far ahead")
    return at


def _date(at: float | None, none: str) -> str:
    return none if at is None else datetime.fromtimestamp(at).strftime("%Y-%m-%d")


def _with_repo(deps: Deps, config_args: argparse.Namespace, work: Callable[[ListRepository], _T]
               ) -> tuple[_T, Callable[[], None]]:
    """Run ``work`` on a repository; also returns the function that notifies the proxies."""
    config = _config(config_args)
    repo = _db_call(lambda: deps.list_repo_factory(*_repo_args(config)))
    try:
        result = _db_call(lambda: work(repo))
    finally:
        repo.close()
    return result, lambda: _publish_event(deps, config, EVENT_LISTS_CHANGED)


def _warn_if_not_local(deps: Deps, config_args: argparse.Namespace, scope: str) -> None:
    if scope == SERVER:
        return
    domain = scope.rpartition("@")[2] if scope.startswith("user:") else scope[len("domain:"):]
    try:
        config = _config(config_args)
        repo = deps.repo_factory(*_repo_args(config))
        try:
            local = DomainIndex(repo.list()).is_local(domain)
        finally:
            repo.close()
    except Exception:  # only a courtesy; the entry is saved either way
        return
    if not local:
        _warn(f"{domain} is not a local domain; the entry has no effect until it is")


# --- commands ----------------------------------------------------------------------------

def cmd_add(args: argparse.Namespace, deps: Deps) -> int:
    name: ListName = args.list_name
    pattern = _pattern(deps, name, args.pattern)
    scope = _scope(args.scope)
    expires_at = _expires_at(args.expires)
    if args.note is not None and len(args.note) > MAX_NOTE:
        raise CliError(2, f"the note is longer than {MAX_NOTE} characters")
    result, notify = _with_repo(deps, args, lambda repo: repo.add(
        name, pattern, scope, note=args.note, expires_at=expires_at, actor=_actor(deps)))
    notify()
    for removed_name, removed_pattern, removed_scope in result.removed:
        print(f"removed from {removed_name.value}: {removed_pattern} ({removed_scope})")
    verb = "added to" if result.created else "updated in"
    print(f"{pattern} {verb} {name.value} ({scope})")
    _warn_if_not_local(deps, args, scope)
    return 0


def cmd_del(args: argparse.Namespace, deps: Deps) -> int:
    name: ListName = args.list_name
    if args.all:
        if args.pattern is None or args.scope is not None:
            raise CliError(2, "give one scope with --all: domain:<domain> or user:<address>")
        scope = _scope(args.pattern)
        if scope == SERVER:
            raise CliError(2, "--all needs a domain or user scope, not server")
        count, notify = _with_repo(
            deps, args, lambda repo: repo.erase(name, scope, actor=_actor(deps)))
        if count:
            notify()
        print(f"{count} {'entry' if count == 1 else 'entries'} removed from "
              f"{name.value} ({scope})")
        return 0
    if args.pattern is None:
        raise CliError(2, "give a pattern, or --all with a scope")
    pattern = _pattern(deps, name, args.pattern)
    scope = _scope(args.scope)
    removed, notify = _with_repo(
        deps, args, lambda repo: repo.remove(name, pattern, scope, actor=_actor(deps)))
    if not removed:
        raise CliError(1, f"not on {name.value}: {pattern} ({scope})")
    notify()
    print(f"{pattern} removed from {name.value} ({scope})")
    return 0


def _print_rows(rows: Sequence[ListRow]) -> None:
    """The table; a NOTE column only when a row has a note."""
    with_notes = any(r.note for r in rows)
    _table(_HEADERS + (("NOTE",) if with_notes else ()),
           [(r.entry.list.value, r.entry.pattern, r.entry.scope, r.source,
             _date(r.entry.expires_at, "never"), str(r.hits), _date(r.last_hit, "-"),
             *((sanitized_text(r.note),) if with_notes else ())) for r in rows])


def cmd_list(args: argparse.Namespace, deps: Deps) -> int:
    name: ListName = args.list_name
    scope = None if args.scope is None else _scope(args.scope)
    rows, _ = _with_repo(deps, args, lambda repo: repo.rows([name], scope=scope))
    if not rows:
        print("no entries")
        return 0
    _print_rows(rows)
    return 0


def _covering(name: ListName, stored: str) -> list[str]:
    """The patterns that cover ``stored``, most specific first."""
    if name.is_ip:
        net = ip_network(stored)
        return [str(net.supernet(new_prefix=p)) for p in range(net.prefixlen, 0, -1)]
    at = stored.rfind("@")
    found = [stored] if at > 0 else []
    domain = stored[at + 1:].removeprefix(".")
    for pattern in address_patterns("@" + domain):
        if pattern not in found and (at > 0 or not stored.startswith("@.") or
                                     pattern.startswith("@.")):
            found.append(pattern)
    return [p for p in found if covers(name, p, stored)]


def cmd_show(args: argparse.Namespace, deps: Deps) -> int:
    name: ListName = args.list_name
    stored = _pattern(deps, name, args.pattern)
    patterns = _covering(name, stored)
    names: Collection[ListName] = _lists_like(name)
    rows, _ = _with_repo(deps, args, lambda repo: repo.rows(names, patterns=patterns))
    if not rows:
        print("not listed")
        return 0
    narrow = {"user": 0, "domain": 1}

    def order(row: ListRow) -> tuple[bool, int, int, int]:
        entry = row.entry
        return (entry.auto, narrow.get(entry.scope.partition(":")[0], 2),
                patterns.index(entry.pattern), _RANK[entry.list])

    _print_rows(sorted(rows, key=order))
    return 0


# --- parser ------------------------------------------------------------------------------

def add_parser(subparsers: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    for name in ListName:
        what = "a network" if name.is_ip else "an address, @domain or @.domain"
        parser = subparsers.add_parser(name.value, help=_HELP[name], description=_HELP[name])
        sub = parser.add_subparsers(dest="list_command", required=True, metavar="COMMAND")
        scope_help = "server (default), domain:<local domain> or user:<local mailbox>"

        p = sub.add_parser("add", help=f"add {what}, or change its note or expiry")
        p.add_argument("pattern", metavar="PATTERN")
        p.add_argument("scope", nargs="?", metavar="SCOPE", help=scope_help)
        p.add_argument("--note", default=None, help=f"up to {MAX_NOTE} characters")
        p.add_argument("--expires", default=None, metavar="DURATION",
                       help="for example 90d; without it the entry is permanent")
        p.set_defaults(func=cmd_add, list_name=name)

        p = sub.add_parser("del", help="delete exactly this entry, or all of a scope")
        p.add_argument("pattern", nargs="?", metavar="PATTERN")
        p.add_argument("scope", nargs="?", metavar="SCOPE", help=scope_help)
        p.add_argument("--all", action="store_true",
                       help="delete every entry of the one scope given instead of a pattern")
        p.set_defaults(func=cmd_del, list_name=name)

        p = sub.add_parser("list", help="list the live entries, of one scope or of all")
        p.add_argument("scope", nargs="?", metavar="SCOPE")
        p.set_defaults(func=cmd_list, list_name=name)

        p = sub.add_parser("show", help="show every entry that covers a pattern")
        p.add_argument("pattern", metavar="PATTERN")
        p.set_defaults(func=cmd_show, list_name=name)
