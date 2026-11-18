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
        """Number of labels in the public suffix of the (non-empty) name."""
        n = len(labels)
        best = 1  # implicit "*" rule
        for i in range(n):
            cand = ".".join(labels[i:])
            size = n - i
            if cand in self._exceptions:
                return size - 1
            if cand in self._rules:
                best = max(best, size)
            if i > 0 and cand in self._wildcards:
                # "*.cand" matches the name one label longer
                best = max(best, size + 1)
        return best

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
