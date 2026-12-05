# SPDX-License-Identifier: GPL-3.0-or-later
"""Sender domain check (ASSP v1): an unknown TLD, no MX, or neither MX nor address records."""
from __future__ import annotations

from collections.abc import Sequence
from typing import cast

from asspng.auth.psl import PublicSuffixList
from asspng.auth.results import DkimSignature
from asspng.checks.base import (
    NEUTRAL,
    CheckContext,
    CheckResult,
    Phase,
    Unevaluated,
    wait_budget,
)
from asspng.checks.lookups import collect_answers, note_late
from asspng.checks.message import (
    MAX_READ_AUTHORS,
    AuthorDomains,
    author_domains,
    transaction_author_domains,
)
from asspng.checks.services import CheckServices
from asspng.domains.index import DomainIndex
from asspng.smtp.address import AddressError, normalize_domain

_NULL_MX = "0 ."
_EMPTY = frozenset({"nxdomain", "nodata"})


def _domain(ctx: CheckContext) -> str | None:
    """The normalised sender domain, or None for a null sender, an address literal or a
    domain that cannot be normalised."""
    sender = ctx.txn.mail_from if ctx.txn is not None else None
    if sender is None or not sender.domain:
        return None
    try:
        domain = normalize_domain(sender.domain)
    except AddressError:
        return None
    if not domain or domain.startswith("["):
        return None
    return domain


def _known_tld(ctx: CheckContext, domain: str) -> bool:
    services = ctx.services
    return services is None or services.psl.known_tld(domain.rsplit(".", 1)[-1])


class SenderDomainCheck:
    """Outcomes ``invalid_tld``, ``no_mx_no_a`` (also a null MX, RFC 7505) and ``no_mx``.
    A lookup that fails, times out, answers with an error or ended LATE is neutral (ruling
    R37a: a LATE answer is a diagnostic, noted in the maillog field ``late``)."""

    name = "sender_domain"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})
    maillog_field = "sender_domain"  # shows "unevaluated" (review R36 N4)

    def prefetch(self, ctx: CheckContext, trigger: Phase) -> None:
        if trigger is Phase.MAIL:
            self._start(ctx)

    @staticmethod
    def _start(ctx: CheckContext) -> None:
        """Start the MX, A and AAAA queries, unless they are running or done already."""
        if ctx.services is None or ctx.lookups is None:
            return
        domain = _domain(ctx)
        if domain is None or not _known_tld(ctx, domain):
            return
        number = ctx.txn.number if ctx.txn is not None else 0
        for key, rdtype in (("mx", "MX"), ("a", "A"), ("aaaa", "AAAA")):
            ctx.lookups.start_dns(f"t{number}:{key}", ctx.services.dns, domain, rdtype)

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        domain = _domain(ctx)
        if domain is None or ctx.services is None or ctx.lookups is None or ctx.txn is None:
            return NEUTRAL
        if not _known_tld(ctx, domain):
            return self._hit(ctx, "invalid_tld", f"sender domain {domain} has an unknown TLD")
        self._start(ctx)  # off by default, on for this recipient: not prefetched (review I6)
        number = ctx.txn.number
        timeout_s = wait_budget(cast(int, ctx.setting("checks.sender_domain.timeout_ms")) / 1000)
        answers = await collect_answers(
            ctx.lookups, [f"t{number}:{k}" for k in ("mx", "a", "aaaa")], timeout_s)
        mx, a, aaaa = answers
        if any(x is not None and x.status == "late" for x in answers):
            note_late(ctx.txn, ctx.services, self.name)
        if mx is None or (mx.status != "ok" and mx.status not in _EMPTY):
            return NEUTRAL
        if mx.status == "ok":
            if mx.values and all(v.strip() == _NULL_MX for v in mx.values):
                return self._hit(ctx, "no_mx_no_a", f"sender domain {domain} has a null MX")
            return NEUTRAL
        if any(x is not None and x.status == "ok" for x in (a, aaaa)):
            return self._hit(ctx, "no_mx", f"sender domain {domain} has no MX")
        if all(x is not None and x.status in _EMPTY for x in (a, aaaa)):
            return self._hit(ctx, "no_mx_no_a",
                             f"sender domain {domain} has no MX and no address")
        return NEUTRAL

    @staticmethod
    def _hit(ctx: CheckContext, outcome: str, reason: str) -> CheckResult:
        return CheckResult(
            True, msg_score=cast(int, ctx.setting(f"checks.sender_domain.score_{outcome}")),
            ip_score=cast(int, ctx.setting(f"checks.sender_domain.ip_score_{outcome}")),
            reason=reason)


def signer_covers(psl: PublicSuffixList, signer: str, domain: str) -> bool:
    """A DKIM signature's ``d=`` (``signer``) is ``domain`` or a parent of it in the same
    organisational domain (``d=com`` never covers example.com)."""
    d = signer.lower().rstrip(".")
    if d == domain:
        return True
    return domain.endswith("." + d) and psl.org_domain(d) == psl.org_domain(domain)


def _dkim_covers(services: CheckServices, sig: DkimSignature, domain: str) -> bool:
    return signer_covers(services.psl, sig.domain, domain)


def sender_domains(ctx: CheckContext, from_addresses: Sequence[str]) -> list[str]:
    """The normalised envelope sender domain (first) and ``From:`` domains, each once."""
    return with_envelope(ctx, author_domains(from_addresses))


def local_sender_domains(ctx: CheckContext, services: CheckServices) -> tuple[str, ...]:
    """The local domains among the envelope sender domain and the author domains, in that
    order, computed once per transaction: the DKIM ranking and ``local_spoof`` share them
    (one ``is_local`` per author on the event loop, ruling R35)."""
    txn = ctx.txn
    assert txn is not None
    if txn.local_domains is None:
        authors = transaction_author_domains(txn)
        txn.local_domains = local_domains_of(services.domains(),
                                             with_envelope(ctx, authors.domains))
    return txn.local_domains


def local_domains_of(index: DomainIndex, domains: Sequence[str]) -> tuple[str, ...]:
    """The local domains among the normalised ``domains``, each once, in order."""
    return tuple(dict.fromkeys(domain for domain in domains if index.holds(domain)))


# local_spoof reads at most this many distinct raw author domains by skeleton; a message
# naming more is a hit (ruling R37b: no legitimate From: names 64 domains).
MAX_SKELETON_AUTHORS = MAX_READ_AUTHORS


def malformed_local_author(index: DomainIndex, authors: AuthorDomains) -> str | None:
    """The local domain the first of ``authors``' raw domains names by its skeleton (ruling
    R37b), or None; at most ``MAX_SKELETON_AUTHORS`` are looked at."""
    for raw in authors.raw[:MAX_SKELETON_AUTHORS]:
        name = index.skeleton_local(raw)
        if name is not None:
            return name
    return None


def with_envelope(ctx: CheckContext, from_domains: Sequence[str]) -> list[str]:
    """The normalised envelope sender domain (first) and the normalised ``from_domains``,
    each once."""
    envelope = _domain(ctx)
    domains = dict.fromkeys(([] if envelope is None else [envelope]) + list(from_domains))
    return list(domains)


class LocalSpoofCheck:
    """A local domain in the envelope sender or a ``From:`` address that neither SPF nor
    DKIM authenticates. It hits only on definitive evidence: DKIM was evaluated without a
    covering pass and, for the envelope domain, SPF was evaluated and did not pass. Missing
    evidence is neutral (our failure must never score, as in ruling R27): DKIM not evaluated
    (off, exempt, pool busy, timeout), SPF not evaluated for the envelope domain (off, exempt,
    a relayed message without an originating address), or a temporary SPF or DKIM error for
    the domain. The check therefore needs ``spf`` and ``dkim`` on. Ruling R34: the
    ``From:`` addresses come from the header block on the event loop (``message.authors``;
    any author counts), and a missing SPF or DKIM result is not neutral unless that check
    positively did not run (off, exempt, SPF without an originating address: ruling R35,
    a missing result is never neutral): the check is then not evaluated (the message is
    tempfailed in block or score mode), unless a definitive hit or an authenticating pass
    decides."""

    name = "local_spoof"
    phases = frozenset({Phase.HEADER})
    exempt = frozenset({"trusted", "authenticated"})  # relays: SPF of the originating address

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult:
        services, txn = ctx.services, ctx.txn
        if services is None or txn is None:
            return NEUTRAL
        authors = transaction_author_domains(txn)
        if len(authors.raw) > MAX_SKELETON_AUTHORS:
            return CheckResult(True, reason="too-many-authors: more than "
                               f"{MAX_SKELETON_AUTHORS} author domains")
        if authors.malformed:  # such an author can never be authenticated (ruling R37b)
            name = malformed_local_author(services.domains(), authors)
            if name is not None:
                return CheckResult(True, reason=f"malformed author of the local domain {name}")
        envelope = _domain(ctx)
        missing: list[str] = []
        # the authors come from the header block on the event loop (ruling R34)
        for domain in local_sender_domains(ctx, services):
            status = self._status(ctx, services, domain, domain == envelope)
            if status == "forged":
                return CheckResult(True, reason=f"unauthenticated local sender domain {domain}")
            if status == "unevaluated":
                missing.append(domain)
        if missing:
            raise Unevaluated(f"no evidence for the local sender domain {missing[0]}")
        return NEUTRAL

    @staticmethod
    def _status(ctx: CheckContext, services: CheckServices, domain: str,
                is_envelope: bool) -> str:
        """``forged`` when the evidence says ``domain`` is not authenticated; ``ok`` when SPF
        or DKIM passed for it, or the evidence is missing because DKIM (or for the envelope
        domain SPF) was not run (off, exempt); ``unevaluated`` when, without a pass, a
        covering signature or the envelope's SPF is ``temperror`` (ruling R37a: any
        temporary error is the 451, whatever its cause) or the evidence is missing because
        the proxy could not evaluate it (ruling R34)."""
        txn = ctx.txn
        assert txn is not None
        dkim, spf = txn.auth.dkim, txn.auth.spf
        covering = [sig for sig in dkim or () if _dkim_covers(services, sig, domain)]
        own_spf = (is_envelope and spf is not None and spf.identity == "mailfrom"
                   and spf.domain == domain)
        if any(sig.result == "pass" for sig in covering) or (
                own_spf and spf is not None and spf.result == "pass"):
            return "ok"
        if any(sig.result == "temperror" for sig in covering) or (
                own_spf and spf is not None and spf.result == "temperror"):
            return "unevaluated"
        # a missing result is not evaluated unless its check positively did not run (off or
        # exempt: ruling R35, a missing result is never neutral; without an originating
        # address SPF is "none", ruling R38b)
        if dkim is None:
            return "ok" if "dkim" in txn.skipped else "unevaluated"
        if not is_envelope:
            return "forged"
        if spf is None:
            return "ok" if "spf" in txn.skipped else "unevaluated"
        return "forged"
