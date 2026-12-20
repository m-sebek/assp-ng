# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the ``master.cf`` and ``main.cf`` changes that move Postfix behind ASSP-NG.

The plan is pure text editing, byte-faithful (the text carries undecodable bytes as
surrogates and keeps the file's line endings): public listeners are commented out (never
deleted) and two internal ``smtpd`` services are appended. With the ``dnsbl`` and
``greylisting`` features, ``main.cf`` loses the Postfix-level DNSBL and postgrey (spec 2a, 7),
and with the ``spam`` feature the milter of a local rspamd that does not sign outgoing mail.
A ``master.cf`` that already carries our services and a ``main.cf`` without them yield an empty
plan.
"""
from __future__ import annotations

import datetime as dt
import difflib
import ipaddress
import re
from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field

from asspng.postfix.inspect import (DKIM_NOTE, MARKER_ADDED, MARKER_DISABLED, Finding,
                                    MILTER_PARAMS, MasterService, PostfixState,
                                    entry_address, entry_texts, is_public_listener,
                                    is_rspamd_milter, list_entries, milter_place,
                                    rspamd_milters, service_port, split_lines)

# Findings whose entries are removed from main.cf.
_MAIN_KINDS = frozenset({"dnsbl", "postgrey", "postscreen", "rspamd"})
# Overrides whose loss changes how mail is filtered or signed.
_FILTER_KEYS = frozenset({"content_filter", "smtpd_milters", "non_smtpd_milters",
                          "milter_macro_daemon_name", "receive_override_options"})


@dataclass
class Plan:
    master_text_new: str
    notes: list[str] = field(default_factory=list)
    disabled: list[tuple[str, str]] = field(default_factory=list)  # (name, type)
    added: list[tuple[str, str]] = field(default_factory=list)
    main_text_new: str | None = None  # None: main.cf stays as it is
    main_keys: list[str] = field(default_factory=list)  # the main.cf parameters that change


_RESTRICTION_PARAM = re.compile(r"smtpd_[a-z_]+_restrictions")
_PARAM_BLOCK = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)([ \t]*=)(.*)\Z", re.S)
_ZONE_ENTRY = re.compile(r"reject_(?:rbl_client|rhsbl_(?:client|sender|helo|recipient"
                         r"|reverse_client))")
# A comment line inside a value; directly after the "=" a "#" is an ordinary character.
_COMMENT_LINE = re.compile(r"(?<=\n)[ \t]*#[^\n]*")
_Span = tuple[int, int]
POSTSCREEN_NOTE = "postscreen_dnsbl_sites (DNSBL is done by ASSP-NG)"
RSPAMD_STAYS = "rspamd stays: it signs outgoing mail (DKIM)"
RSPAMD_REMOTE = ("rspamd stays: it runs on another host, so whether it signs outgoing mail "
                 "(DKIM) cannot be checked here")
RSPAMD_ABSENT = ("rspamd stays: its configuration is not on this host (a container?), so "
                 "whether it signs outgoing mail (DKIM) cannot be checked here")


def _is_postgrey(target: str) -> bool:
    return "10023" in target or "postgrey" in target


def _without(value: str, entries: list[_Span], removed: set[int]) -> str | None:
    """The value without the ``removed`` entries (indexes). None when an entry like ``#old``
    would come to the start of a line: Postfix would take the line for a comment.

    This works line by line, so that a line from which nothing goes keeps its bytes. A line
    that loses all its entries goes (of the first one the line end stays). Within a line, an
    entry that stays keeps the separator that preceded it. Only when nothing but removed
    entries follows the last entry that stays, the separators behind that one go too.
    """
    last = max((n for n in range(len(entries)) if n not in removed), default=-1)
    trailing = (0 <= last < len(entries) - 1
                and not _COMMENT_LINE.search(value, entries[last][1]))
    cuts: list[_Span] = []
    start = end = 0
    for line in split_lines(value):
        end += len(line)
        if any(entries[n][0] < end < entries[n][1] for n in removed):
            continue  # a removed { } entry goes on in the next line: take them together
        here = [n for n, span in enumerate(entries) if span[0] < end and span[1] > start]
        line_end = end - len(line) + len(line.rstrip("\r\n"))
        stay = [n for n in here if n not in removed]
        if here and not stay:
            cuts.append((start, end) if start else (start, line_end))
        elif stay:
            if here[0] != stay[0]:
                if start and value[entries[stay[0]][0]] == "#":
                    return None
                cuts.append((entries[here[0]][0], entries[stay[0]][0]))
            cuts += [(entries[n - 1][1], entries[n][1]) for n in here
                     if n in removed and n > stay[0]]
            if trailing and last == stay[-1] and entries[last][1] <= end:
                cuts.append((entries[last][1], line_end))
        start = end
    out, position = "", 0
    for cut_start, cut_end in cuts:
        out += value[position:cut_start]
        position = max(position, cut_end)
    return out + value[position:]


def _braces_match(value: str) -> bool:
    depth = 0
    for char in value:
        depth += (char == "{") - (char == "}")
        if depth < 0:
            return False
    return not depth


def _replaced_milters(entries: list[str]) -> list[_Span]:
    return [(n, n) for n, entry in enumerate(entries)
            if is_rspamd_milter(entry) and milter_place(entry) == "local"]


def _replaced_restrictions(entries: list[str]) -> list[_Span]:
    """The DNSBL and postgrey restrictions with their argument, and with a ``warn_if_reject``
    before them: left behind, it would turn the next restriction into a mere warning."""
    runs: list[_Span] = []
    words = [entry.lower() for entry in entries]  # Postfix ignores the case of these names
    n = 0
    while n + 1 < len(entries):
        if _ZONE_ENTRY.fullmatch(words[n]) or (words[n] == "check_policy_service"
                                               and _is_postgrey(entry_address(entries[n + 1]))):
            first = n
            while first and words[first - 1] == "warn_if_reject":
                first -= 1
            runs.append((first, n + 1))
            n += 1
        n += 1
    return runs


def _replaced(name: str, value: str) -> tuple[set[int], list[str]]:
    """The entries of one restrictions or milter parameter that ASSP-NG replaces (indexes), and
    one note for each of them with its argument."""
    texts = entry_texts(value)
    runs = (_replaced_milters if name in MILTER_PARAMS else _replaced_restrictions)(texts)
    return ({n for first, last in runs for n in range(first, last + 1)},
            [f"{name}: " + " ".join(texts[first:last + 1]) for first, last in runs])


def strip_value(name: str, value: str) -> tuple[str, list[str]]:
    """What the plan makes of the value of one restrictions or milter parameter: it loses the
    DNSBL and postgrey restrictions, or the milter of a local rspamd. With one note each. An
    odd value that cannot be edited safely stays as it is, without a note."""
    # Blank out the comment lines; every offset stays.
    live = _COMMENT_LINE.sub(lambda m: " " * len(m.group()), value)
    removed, notes = _replaced(name, live)
    # Braces do not match, for example, when a comment in the first column cuts an entry in two.
    if not removed or not _braces_match(live):
        return value, []
    new = _without(value, list_entries(live), removed)
    return (value, []) if new is None else (new, notes)


def _parameter_end(lines: list[str], start: int) -> int:
    """The index behind the last line that Postfix reads as part of the parameter: comment and
    blank lines inside it do not end it."""
    end = start + 1
    for n in range(end, len(lines)):
        text = lines[n].strip()
        if text and not text.startswith("#"):
            if lines[n][0] not in " \t":
                break
            end = n + 1
    return end


def _remove(main_text: str, *, milters: bool) -> tuple[str, list[str], dict[str, list[str]]]:
    """The new text, one note per removal, and the changed parameters, each with the notes of
    its last definition (the one that Postfix uses)."""
    lines = split_lines(main_text)
    out: list[str] = []
    notes: list[str] = []
    keys: dict[str, list[str]] = {}
    i = 0
    while i < len(lines):
        first = lines[i]
        if not first.strip() or first[0] in " \t#":
            out.append(first)
            i += 1
            continue
        # What is edited ends at a comment in the first column or a blank line.
        j = i + 1
        while j < len(lines) and lines[j][0] in " \t" and lines[j].strip():
            j += 1
        block = "".join(lines[i:j])
        match = _PARAM_BLOCK.match(block)
        name = match.group(1) if match else ""
        if match and name == "postscreen_dnsbl_sites":
            notes.append(POSTSCREEN_NOTE)
            keys[name] = [POSTSCREEN_NOTE]
            i = _parameter_end(lines, i)
            continue
        i = j
        if match and (_RESTRICTION_PARAM.fullmatch(name) or milters and name in MILTER_PARAMS):
            value, found = strip_value(name, match.group(3))
            block = name + match.group(2) + value
            notes.extend(found)
            if found or name in keys:
                keys[name] = found
        out.append(block)
    return "".join(out), notes, keys


def remove_restrictions(main_text: str) -> tuple[str, list[str]]:
    """Remove what ASSP-NG replaces from ``main.cf``; return the new text and one note per
    removal.

    In ``smtpd_*_restrictions`` values (including continuation lines) it removes
    ``reject_rbl_client <zone>``, ``reject_rhsbl_* <zone>`` and ``check_policy_service
    <target>`` where the target holds ``10023`` or ``postgrey``, each with a ``warn_if_reject``
    before it; a value that becomes empty stays as an empty parameter. A
    ``postscreen_dnsbl_sites`` parameter goes entirely (ruling R22). Comments and every other
    line stay byte-identical.
    """
    text, notes, _keys = _remove(main_text, milters=False)
    return text, notes


def _rspamd_notes(state: PostfixState, can_disable: bool, changed: dict[str, list[str]]
                  ) -> list[str]:
    """Why rspamd entries are still there with the plan (rulings P40, P41 and P44)."""
    notes: list[str] = []
    signs = remote = False
    for name in MILTER_PARAMS:
        gone = Counter(note.removeprefix(f"{name}: ") for note in changed.get(name, []))
        for entry in Counter(rspamd_milters(state.main.get(name, ""))) - gone:
            place = milter_place(entry)
            if place == "remote":
                remote = True
            elif state.rspamd_dkim:
                signs = True
            elif can_disable or place == "unknown":
                notes.append(f"main.cf: {name} keeps an rspamd entry that the plan cannot "
                             f"remove: {entry}")
    return ([RSPAMD_ABSENT if state.rspamd_absent else RSPAMD_STAYS] * signs
            + [RSPAMD_REMOTE] * remote + notes)


def _restriction_notes(state: PostfixState, changed: dict[str, list[str]]) -> list[str]:
    """What Postfix still reads although it should go: a comment in the first column hides it
    from the plan, or the value is too odd to be edited."""
    return [f"main.cf: {name} keeps an entry that the plan cannot remove: "
            + note.removeprefix(f"{name}: ")
            for name, value in state.main.items() if _RESTRICTION_PARAM.fullmatch(name)
            for note in Counter(_replaced(name, value)[1]) - Counter(changed.get(name, []))]


def _loopback(host: str) -> tuple[str, str]:
    """Return (service address, xclient host) for a loopback backend; refuse anything else."""
    if host == "localhost":
        return "127.0.0.1", "127.0.0.1"
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(bare)
    except ValueError:
        ip = None
    if ip is None or not ip.is_loopback:
        raise ValueError(f"backend host {host!r} must be a loopback IP address literal "
                         "(or localhost)")
    return ("[::1]", "[::1]") if ip.version == 6 else (str(ip), "127.0.0.1")


def _options(xhost: str, auth: bool) -> list[str]:
    if auth:
        return ["smtpd_sasl_auth_enable=yes", "smtpd_tls_auth_only=no",
                f"smtpd_authorized_xclient_hosts={xhost}",
                "smtpd_client_restrictions=permit_sasl_authenticated,reject"]
    return ["smtpd_sasl_auth_enable=no", f"smtpd_authorized_xclient_hosts={xhost}"]


def _chroot_column(state: PostfixState, public: list[MasterService]) -> str:
    lines = split_lines(state.master_text)
    for svc in [s for s in public if s.command == "smtpd"] + \
            [s for s in state.services if s.command == "smtpd"]:
        fields = lines[svc.line_start - 1].split()
        if len(fields) > 4:
            return fields[4]
    return "n"


def _is_ours(state: PostfixState, svc: MasterService) -> bool:
    lines = split_lines(state.master_text)
    return svc.line_start >= 2 and lines[svc.line_start - 2].startswith(MARKER_ADDED)


def _unique_backends(backends: Sequence[tuple[str, int, bool]]
                     ) -> list[tuple[str, str, int, bool]]:
    unique: list[tuple[str, str, int, bool]] = []
    for host, port, auth in backends:
        if not 0 < port < 65536:
            raise ValueError(f"backend port {port} is out of range")
        shost, xhost = _loopback(host)
        for h, _x, p, a in unique:
            if (h, p) == (shost, port):
                if a != auth:
                    raise ValueError(f"port {port} is used for both an authenticated and an "
                                     "unauthenticated backend")
                break
        else:
            unique.append((shost, xhost, port, auth))
    return unique


def build_plan(state: PostfixState, findings: Sequence[Finding],
               backends: Sequence[tuple[str, int, bool]], *,
               listener_ports: Collection[int],
               today: dt.date | None = None, drop_overrides: bool = False) -> Plan:
    """Return the new ``master.cf`` text; raise ``ValueError`` if it cannot be done safely.

    ``listener_ports`` are the ports of the configured ASSP-NG listeners: a public Postfix
    service is disabled only when one of them covers its port.
    """
    day = (today or dt.datetime.now(dt.timezone.utc).date()).isoformat()
    todo: list[tuple[str, str, int, bool]] = []
    by_name = {s.name: s for s in state.services}
    for shost, xhost, port, auth in _unique_backends(backends):
        name = f"{shost}:{port}"
        existing = by_name.get(name)
        if existing is None:
            if port in state.ports_in_use:
                raise ValueError(f"port {port} is already in use by another process; "
                                 "choose another backend port in assp-ng.toml")
            todo.append((shost, xhost, port, auth))
        elif not _is_ours(state, existing):
            raise ValueError(f"master.cf already defines a service {existing.name} that "
                             "assp-ng did not add; choose another backend port")
    public = [s for s in state.services if is_public_listener(s)]
    disable: list[MasterService] = []
    if any(f.kind == "listener" and f.can_disable for f in findings):
        uncovered = [s for s in public if service_port(s) not in listener_ports]
        if uncovered:
            raise ValueError(
                "refusing to disable public Postfix services that no ASSP-NG listener "
                "covers (they would stop accepting mail): "
                + ", ".join(f"{s.name} (port {service_port(s)})" for s in uncovered))
        disable = public
    notes: list[str] = []
    main_new: str | None = None
    changed: dict[str, list[str]] = {}
    removable = {f.kind for f in findings if f.can_disable}
    if removable & _MAIN_KINDS:
        text, removals, changed = _remove(state.main_text, milters="rspamd" in removable)
        if removals:
            main_new = text
            notes.extend(f"main.cf: remove {r}" for r in removals)
        notes.extend(_restriction_notes(state, changed))
    main_keys = list(changed)
    rspamd_notes = _rspamd_notes(state, "rspamd" in removable, changed)
    notes.extend(rspamd_notes)
    notes.extend(f"rspamd counts as the DKIM signer: cannot read {what}"
                 for what in state.rspamd_unread)
    if not todo and not disable:
        if main_new is None:
            notes.append("master.cf already has the assp-ng internal services and no public "
                         "listener left to disable: nothing to change")
            return Plan(state.master_text, notes)
        return Plan(state.master_text, notes, main_text_new=main_new, main_keys=main_keys)

    risky = sorted({k for s in disable for k in s.options if k in _FILTER_KEYS})
    if risky and (state.rspamd_dkim or state.amavis_dkim) and not drop_overrides:
        doubt = [f"cannot read {what}" for what in state.rspamd_unread]
        if state.rspamd_dkim and state.rspamd_absent:
            doubt.append("its configuration is not on this host")
        raise ValueError(
            "disabling the public services drops " + ", ".join(risky) + " while a DKIM "
            "signer (rspamd/amavis) is active, so mail may stop being signed or filtered; "
            + (f"rspamd counts as a signer: {', '.join(doubt)}; " if doubt else "")
            + "review the plan and pass --drop-overrides to go ahead")
    for svc in disable:
        if svc.options:
            notes.append(f"'{svc.name}' is disabled and its overrides are dropped: "
                         + ", ".join(f"{k}={v}" for k, v in svc.options.items()))

    eol = "\r\n" if "\r\n" in state.master_text else "\n"
    lines = split_lines(state.master_text)
    for svc in sorted(disable, key=lambda s: s.line_start, reverse=True):
        block = ["#" + line for line in lines[svc.line_start - 1:svc.line_end]]
        if block and not block[-1].endswith("\n"):
            block[-1] += eol
        lines[svc.line_start - 1:svc.line_end] = [f"{MARKER_DISABLED} {day}{eol}", *block]
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += eol
    chroot = _chroot_column(state, public)
    for shost, xhost, port, auth in todo:
        lines.append(eol + f"{MARKER_ADDED} {day}" + eol)
        lines.append(f"{shost}:{port} inet n - {chroot} - - smtpd" + eol)
        lines.extend(f"  -o {opt}{eol}" for opt in _options(xhost, auth))

    for svc in disable:
        notes.append(f"public service '{svc.name}' is commented out")
    notes.append("Postfix will be restarted, then ASSP-NG (assp-ng-proxy) restarted; no other "
                 "service is stopped in this release")
    for f in findings:
        if f.kind == "dkim-signer":
            notes.append(f"DKIM: {DKIM_NOTE}")
        elif not f.can_disable and not (f.kind == "rspamd" and rspamd_notes):
            notes.append(f"keep for now: {f.description} (needs: {f.replaced_by})")
    return Plan("".join(lines), notes, [(s.name, s.type) for s in disable],
                [(f"{h}:{p}", "inet") for h, _x, p, _a in todo], main_new, main_keys)


def render_diff(old: str, new: str, name: str = "master.cf") -> str:
    """A unified diff of ``master.cf`` (or of the file ``name``); empty when nothing changes."""
    return "".join(difflib.unified_diff(split_lines(old), split_lines(new),
                                        f"{name} (current)", f"{name} (planned)"))
