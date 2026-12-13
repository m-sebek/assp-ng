# SPDX-License-Identifier: GPL-3.0-or-later
"""Local domain index and its on-disk snapshot.

The relay decision asks the index whether a recipient domain is local. The snapshot
lets the proxy start, or keep working, while MySQL is down.
"""

import json
import logging
import os
import tempfile
from collections.abc import Callable, Container, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

import idna

from asspng.smtp.address import AddressError, domain_skeleton, normalize_domain

log = logging.getLogger(__name__)

_SNAPSHOT_VERSION = 1
_SNAPSHOT_MODE = 0o640


@dataclass(frozen=True)
class DomainEntry:
    domain: str
    include_subdomains: bool
    enabled: bool = True


def _is_storable(domain: str) -> bool:
    """Reject empty names and stray brackets; a bracketed literal must be whole."""
    if domain == "":
        return False
    if domain.startswith("["):
        return "[" not in domain[1:] and "]" not in domain[:-1]
    return "[" not in domain and "]" not in domain


def _u_form(domain: str) -> str | None:
    """The U-label form of a normalised name with an ``xn--`` label (IDNA 2008), or None."""
    if "xn--" not in domain:
        return None
    try:
        return idna.decode(domain)
    except UnicodeError:  # an A-label that does not decode: no U-label form
        return None


class DomainIndex:
    """Set-based lookup of local domains.

    ``len()`` counts the valid entries held, including disabled ones. An IDN entry is held
    in both forms, its A-labels and its U-labels (ruling R36), and every entry by the
    skeletons of both forms (ruling R37b: ``skeleton_local``, for authors that do not
    normalise).
    """

    def __init__(self, entries: Iterable[DomainEntry], available: bool = True) -> None:
        self.available = available
        self._count = 0
        self._exact: set[str] = set()
        self._with_subdomains: set[str] = set()
        self._a_form: dict[str, str] = {}  # a U-label form -> its normalised name
        self._skeletons: dict[str, str] = {}  # a skeleton -> its entry's normalised name
        self._skeleton_subs: dict[str, str] = {}  # the same, served with its subdomains
        for entry in entries:
            try:
                domain = normalize_domain(entry.domain)
            except AddressError:
                log.warning("skipping local domain entry with invalid domain %r", entry.domain)
                continue
            if not _is_storable(domain):
                log.warning("skipping local domain entry with invalid domain %r", entry.domain)
                continue
            self._count += 1
            if not entry.enabled:
                continue
            forms = [domain]
            u_form = _u_form(domain)
            if u_form is not None and u_form != domain:
                self._a_form[u_form] = domain
                forms.append(u_form)
            self._exact.update(forms)
            subdomains = entry.include_subdomains and not domain.startswith("[")
            if subdomains:
                self._with_subdomains.update(forms)
            if not domain.startswith("["):
                for form in forms:
                    skeleton = domain_skeleton(form)
                    self._skeletons.setdefault(skeleton, domain)
                    if subdomains:
                        self._skeleton_subs.setdefault(skeleton, domain)
        self._longest = max(map(len, self._with_subdomains), default=0)
        self._longest_skeleton = max(map(len, self._skeleton_subs), default=0)

    @classmethod
    def unavailable(cls) -> "DomainIndex":
        return cls([], available=False)

    def __len__(self) -> int:
        return self._count

    def is_local(self, domain: str) -> bool:
        if domain == "":
            return True
        return self.local_name(domain) is not None

    def holds(self, name: str) -> bool:
        """Whether a name already normalised (``normalize_domain``) is local."""
        return self._match(name) is not None

    def skeleton_local(self, raw: str) -> str | None:
        """The normalised name of the local entry whose skeleton ``raw``'s skeleton is, or
        falls under (a subdomain of an entry served with its subdomains), else None
        (ruling R37b: an author domain that does not normalise, or one of a malformed
        author set, can still name a local domain). Linear in ``raw``."""
        if not raw or raw.startswith("["):
            return None
        skeleton = domain_skeleton(raw)
        name = self._skeletons.get(skeleton)
        if name is not None:
            return name
        parent = _parent(skeleton, self._skeleton_subs, self._longest_skeleton)
        return None if parent is None else self._skeleton_subs[parent]

    def local_name(self, domain: str) -> str | None:
        """The normalised name of ``domain`` when it is local, else None. A non-ASCII name
        is first looked up by its U-label form (lowercased, no IDNA call: a local IDN
        domain or an ASCII prefix below it); else it is normalised (IDNA 2008)."""
        if domain.isascii():
            try:
                name = normalize_domain(domain)
            except AddressError:
                return None
            return name if name and self._match(name) is not None else None
        raw = domain.lower()
        if raw.endswith("."):
            raw = raw[:-1]
        found = self._match(raw)
        if found is not None and found in self._a_form:
            prefix = raw[:len(raw) - len(found)]  # "" or "labels."
            if not prefix:
                return self._a_form[found]
            if prefix.isascii() and all(0 < len(x) <= 63 for x in prefix[:-1].split(".")):
                return prefix + self._a_form[found]
        try:
            name = normalize_domain(domain)
        except AddressError:
            return None
        return name if name and self._match(name) is not None else None

    def _match(self, name: str) -> str | None:
        """The entry ``name`` falls under: itself, or the parent served with its
        subdomains (either form), or None."""
        if name in self._exact:
            return name
        if name.startswith("[") or not self._with_subdomains:
            return None
        return _parent(name, self._with_subdomains, self._longest)


def _parent(name: str, parents: Container[str], longest: int) -> str | None:
    """The deepest parent of ``name`` in ``parents`` (a.b.example.com -> b.example.com ->
    example.com -> com). Only the suffixes at most ``longest`` long are tried: a long name
    costs no more than a short one."""
    dot = name.find(".", max(0, len(name) - longest - 1))
    while dot != -1:
        if name[dot + 1:] in parents:
            return name[dot + 1:]
        dot = name.find(".", dot + 1)
    return None


def save_snapshot(path: Path, entries: Sequence[DomainEntry]) -> None:
    """Write the snapshot atomically, mode 0640."""
    payload = {
        "version": _SNAPSHOT_VERSION,
        "entries": [
            {
                "domain": e.domain,
                "include_subdomains": e.include_subdomains,
                "enabled": e.enabled,
            }
            for e in entries
        ],
    }
    write_snapshot(path, lambda fh: json.dump(payload, fh))


def write_snapshot(path: Path, write: Callable[[TextIO], None]) -> None:
    """Replace a snapshot file by what ``write`` puts into it: temp file, fsync, rename, mode
    0640. After a failure the old file is still there."""
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            write(fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, _SNAPSHOT_MODE)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def load_snapshot(path: Path) -> list[DomainEntry] | None:
    """Return the snapshot entries, or None if missing, unreadable or corrupt."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != _SNAPSHOT_VERSION \
            or isinstance(data.get("version"), bool):
        return None
    raw = data.get("entries")
    if not isinstance(raw, list):
        return None
    result: list[DomainEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            return None
        domain = item.get("domain")
        sub = item.get("include_subdomains")
        enabled = item.get("enabled")
        if not isinstance(domain, str) or not isinstance(sub, bool) \
                or not isinstance(enabled, bool):
            return None
        result.append(DomainEntry(domain, sub, enabled))
    return result
