# SPDX-License-Identifier: GPL-3.0-or-later
"""``assp-ng dnsbl test``: check every DNSBL and RWL zone against its documented test entries.

127.0.0.2 must be listed and 127.0.0.1 must not be. A resolver the zone refuses (Spamhaus
answers ``127.255.255.254`` to public resolvers) shows up here right after installation.
Exit 0 when every zone is ok, 1 otherwise.
"""
from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from ipaddress import IPv4Address
from typing import cast

from asspng.checks.dnsbl import Zone, classify, parse_zones, query_name
from asspng.cli.config_cmd import CliError, Deps, _etc
from asspng.config.errors import ConfigError
from asspng.config.loader import load_config
from asspng.net.lookup import Answer, Dns
from asspng.proxy.session_util import config_seconds

_POSITIVE = IPv4Address("127.0.0.2")
_NEGATIVE = IPv4Address("127.0.0.1")
_SPAMHAUS = "zen.spamhaus.org"
_DNSWL = "list.dnswl.org"
_MEANINGS = {
    (_SPAMHAUS, "127.255.255.252"): "typo in the query",
    (_SPAMHAUS, "127.255.255.254"):
        "query through a public or open resolver: use a local recursive resolver",
    (_SPAMHAUS, "127.255.255.255"): "excessive number of queries",
    (_DNSWL, "127.0.0.255"): "query limit exceeded",
}


def _error_code(zone: str, answer: Answer) -> str | None:
    if answer.status != "ok":
        return None
    for value in answer.values:
        if classify(zone, [value]) == "error":
            return value
    return None


def _verdict(zone: str, positive: Answer, negative: Answer) -> str:
    if positive.status == "error" or negative.status == "error":
        return "no answer"
    for answer in (positive, negative):
        code = _error_code(zone, answer)
        if code is not None:
            return f"error {code} ({_MEANINGS.get((zone, code), 'error code of the zone')})"
    if positive.status != "ok" or classify(zone, positive.values) != "listed":
        return "not listing the test entry"
    if negative.status == "ok" and classify(zone, negative.values) == "listed":
        return "lists 127.0.0.1"
    return "ok"


async def _test_zone(dns: Dns, zone: Zone) -> str:
    positive, negative = await asyncio.gather(
        dns.query(query_name(_POSITIVE, zone.name), "A"),
        dns.query(query_name(_NEGATIVE, zone.name), "A"))
    return f"{zone.name}: {_verdict(zone.name, positive, negative)}"


async def _test_all(dns: Dns, zones: Sequence[Zone]) -> list[str]:
    return list(await asyncio.gather(*(_test_zone(dns, zone) for zone in zones)))


def cmd_dnsbl_test(args: argparse.Namespace, deps: Deps) -> int:
    try:
        config = load_config(_etc(args))
        zones = parse_zones(cast("Sequence[str]", config.get("dnsbl.zones"))) \
            + parse_zones(cast("Sequence[str]", config.get("rwl.zones")))
        timeout = config_seconds(config, "timeouts.dns")
    except (ConfigError, ValueError):
        raise CliError(1, "the configuration is invalid; run 'assp-ng config check'") from None
    if not zones:
        print("no DNSBL or RWL zones configured")
        return 0
    lines = asyncio.run(_test_all(deps.dns_factory(timeout), zones))
    print("\n".join(lines))
    return 0 if all(line.endswith(": ok") for line in lines) else 1


def add_parser(subparsers: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    dnsbl = subparsers.add_parser("dnsbl", help="DNS blocklists and allowlists")
    sub = dnsbl.add_subparsers(dest="dnsbl_command", required=True, metavar="COMMAND")
    p = sub.add_parser("test", help="check every configured zone against its test entries")
    p.set_defaults(func=cmd_dnsbl_test)
