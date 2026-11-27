# SPDX-License-Identifier: GPL-3.0-or-later
"""Public suffix list (publicsuffix.org algorithm) for DMARC and TLD checks."""
from __future__ import annotations

from pathlib import Path

from asspng.smtp.address import AddressError, normalize_domain

PSL_PATH = Path("/usr/share/publicsuffix/public_suffix_list.dat")


def _labels(domain: str) -> list[str] | None:
    try:
        name = normalize_domain(domain.strip())
    except AddressError:
        return None
    return name.split(".") if name else None


class PublicSuffixList:
    def __init__(
        self, rules: set[str], wildcards: set[str], exceptions: set[str]
    ) -> None:
        self._rules = rules  # normal rules
        self._wildcards = wildcards  # rule minus the leading "*."
        self._exceptions = exceptions  # rule minus the leading "!"
        self._tlds = {r.rsplit(".", 1)[-1] for r in rules | wildcards | exceptions}
        # Every suffix of every rule: a name's suffix outside this set cannot be extended to
        # one that matches, so the search stops there (linear in the labels that matter).
        self._stems: set[str] = set()
        for rule in rules | wildcards | exceptions:
            labels = rule.split(".")
            self._stems.update(".".join(labels[i:]) for i in range(len(labels)))

    @classmethod
    def parse(cls, text: str) -> PublicSuffixList:
        rules: set[str] = set()
        wildcards: set[str] = set()
        exceptions: set[str] = set()
        for line in text.splitlines():
            line = line.split()[0] if line.split() else ""
            if not line or line.startswith("//"):
                continue
            kind = rules
            if line.startswith("!"):
                kind, line = exceptions, line[1:]
            elif line.startswith("*."):
                kind, line = wildcards, line[2:]
            labels = _labels(line)
            if labels is None:
                continue
            kind.add(".".join(labels))
        return cls(rules, wildcards, exceptions)

    @classmethod
    def load(cls, path: Path = PSL_PATH) -> PublicSuffixList:
        return cls.parse(path.read_text(encoding="utf-8"))

    def _suffix_len(self, labels: list[str]) -> int:
        """Number of labels in the public suffix of the (non-empty) name: the longest
        matching exception decides (its rule less one label), else the longest matching rule
        or wildcard (``*.cand`` matches the name one label longer than ``cand``), else 1
        (the implicit ``*`` rule). The suffixes are tried from the shortest and the search
        stops at the first one no rule ends with."""
        n = len(labels)
        best = 1  # implicit "*" rule
        exception = 0
        cand = ""
        for size in range(1, n + 1):
            label = labels[n - size]
            cand = f"{label}.{cand}" if cand else label
            if cand not in self._stems:
                break
            if cand in self._exceptions:
                exception = size
            if cand in self._rules:
                best = max(best, size)
            if size < n and cand in self._wildcards:
                best = max(best, size + 1)
        return exception - 1 if exception else best

    def public_suffix(self, domain: str) -> str:
        labels = _labels(domain)
        if labels is None:
            return ""
        return ".".join(labels[len(labels) - self._suffix_len(labels):])

    def org_domain(self, domain: str) -> str:
        labels = _labels(domain)
        if labels is None:
            return domain
        keep = self._suffix_len(labels) + 1
        if keep > len(labels):
            return ".".join(labels)
        return ".".join(labels[len(labels) - keep:])

    def known_tld(self, label: str) -> bool:
        labels = _labels(label)
        return labels is not None and len(labels) == 1 and labels[0] in self._tlds
