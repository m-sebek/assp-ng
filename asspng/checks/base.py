# SPDX-License-Identifier: GPL-3.0-or-later
"""Check framework types: phases, modes, results, session/transaction views, context."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Protocol

from asspng.auth.results import AuthResults
from asspng.config.model import ConfigSnapshot, ListenerConfig
from asspng.config.policy import Policy
from asspng.config.registry import Level, Registry
from asspng.checks.coverage import Level as TrustLevel
from asspng.checks.pool import Ticket
from asspng.config.settings import REGISTRY
from asspng.lists.model import ListEntry
from asspng.net.dns import PtrResult
from asspng.net.ipnet import IPAddress, is_private
from asspng.proxy.buffer import MessageBuffer
from asspng.proxy.connections import ConnectionTracker
from asspng.smtp.address import Address
from asspng.smtp.replies import Reply
from asspng.state.base import StateStore

if TYPE_CHECKING:
    from asspng.checks.identity import Identities
    from asspng.checks.lookups import Lookups
    from asspng.checks.message import AuthorDomains, ParsedMessage
    from asspng.checks.services import CheckServices
    from asspng.replies.sent import Sent


class Phase(Enum):
    CONNECT = 1
    HELO = 2
    AUTH = 3
    MAIL = 4
    RCPT = 5
    HEADER = 6
    BODY = 7
    GREETING = 8


class Mode(Enum):
    OFF = "off"
    BLOCK = "block"
    MONITOR = "monitor"
    SCORE = "score"
    TEST = "test"


@dataclass(frozen=True)
class CheckResult:
    hit: bool
    msg_score: int = 0
    ip_score: int = 0
    reason: str = ""
    reply: Reply | None = None
    temporary: bool = False
    bonus: int = 0  # <= 0: added to the message score in BLOCK and SCORE mode, hit or not
    score_only: bool = False  # a hit in BLOCK mode scores instead of rejecting
    skip_ip_score: bool = False  # the hit adds no IP score
    enforce: bool = False  # a hit that blocks in SCORE mode too (MONITOR and TEST only log)
    mark: str = ""  # forces the warning band, with this text in X-ASSP-NG-Warning
    ip_net: str = ""  # network key for the IP score; empty means the session's
    # Non-empty: the check could not produce its evidence because of the proxy's own
    # resources (ruling R34), and this says why; such a result never scores.
    unevaluated: str = ""


NEUTRAL = CheckResult(False)


class Unevaluated(Exception):
    """A check's evidence could not be produced because of the proxy's own resources (ruling
    R34: no thread or worker in time, a full pool, a job that did not end, a read error):
    neither a pass nor a failure. A check raises it (or returns a result with
    ``unevaluated``); the engine then tempfails the message when the check is in block or
    score mode (``R_UNCHECKED``). ``field`` names the maillog field that shows
    ``unevaluated`` ("" for none). The reason never carries message content."""

    def __init__(self, reason: str, field: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.field = field


WAIT_MARGIN_S = 0.05


def wait_budget(timeout_s: float, margin_s: float = WAIT_MARGIN_S) -> float:
    """How long a check waits for its lookups within its engine budget ``timeout_s``: a margin
    less, so that it ends with its own neutral or partial result before the engine ends it
    (review I7). ``margin_s`` also covers the work the check still does after the wait."""
    return max(0.0, timeout_s - margin_s)


def weighted_hit(weight: float, msg_score: int, ip_score: int, *, reason: str,
                 ip_net: str = "") -> CheckResult:
    """A hit of a check whose rules carry weights (v1's weighted regexes, review I9): at a
    summed weight of 1 or more the full ``msg_score`` and ``ip_score`` (0 meaning "the
    check's setting", as for any hit). Below 1 the scores are scaled and rounded and the hit
    only scores, never blocks; a scaled IP score of 0 adds none, and a message score that
    rounds to 0 is no hit (the engine would read 0 as "use the setting")."""
    if weight >= 1:
        return CheckResult(True, msg_score=msg_score, ip_score=ip_score, reason=reason,
                           ip_net=ip_net)
    msg, ip = round(msg_score * weight), round(ip_score * weight)
    if msg <= 0:
        return NEUTRAL
    return CheckResult(True, msg_score=msg, ip_score=ip, skip_ip_score=ip <= 0,
                       score_only=True, reason=reason, ip_net=ip_net)


def check_budget(ctx: CheckContext, name: str) -> float:
    """The engine budget of check ``name`` in seconds: its ``timeout_ms`` for this policy."""
    return int(str(ctx.setting(f"checks.{name}.timeout_ms"))) / 1000


@dataclass(frozen=True)
class CheckSettings:
    mode: Mode
    msg_score: int
    ip_score: int
    timeout_s: float


@dataclass(frozen=True)
class TrustOutcome:
    """How far a message is trusted, settled once at the end of the HEADER phase (spec 5)."""

    level: TrustLevel = TrustLevel.NONE
    label: str = ""  # maillog: "whitelist(author,user)", "none(author:fail)"; no address
    # Spec 5.5: protect this message's network from now on, because SPF ties a trusted sender to
    # it (ruling P31). Also at level NONE, when only some recipients trust him (ruling P30).
    protects: bool = False
    # The entries used, for the hit counters; none when the message answers a user's own.
    entries: tuple[ListEntry, ...] = ()


@dataclass
class SessionInfo:
    session_id: str
    client_ip: IPAddress
    net_key: str
    listener: ListenerConfig
    tls_version: str | None
    auth_user: str | None
    helo: str | None
    trusted: bool
    exempt: bool
    messages: int
    protocol_errors: int
    invalid_recipients: int
    # Results of the checks before MAIL (CONNECT, HELO, AUTH): every new transaction starts
    # from them, so they count for each message of the session (ruling R62).
    score: int = 0
    reasons: list[tuple[str, int]] = field(default_factory=list)
    would_reject: list[str] = field(default_factory=list)
    early_data: bool = False
    relay: bool = False
    # A server-wide whitelistip or noprocessingip entry held for the client when the session
    # started (lists design, spec 5.4); in a relay session that is the relay, not the sender.
    vouched: bool = False
    ptr: PtrResult | None = None
    flags: set[str] = field(default_factory=set)  # per-session markers
    # The session's outstanding SPF job per client network (ruling R33: at most one).
    spf_jobs: dict[str, Ticket] = field(default_factory=dict)


def spared_from_ip_score(session: SessionInfo) -> bool:
    """Whether the client never collects IP score: trusted, exempt, vouched for by the lists,
    authenticated, a relay (the IP score of its messages goes to their originating network,
    spec 5.4) or a private address. The session's own abuse scoring uses this; the check engine
    too, except that it scores the originating network of a relay session's message."""
    return (session.trusted or session.exempt or session.vouched or bool(session.auth_user)
            or session.relay or is_private(session.client_ip))


@dataclass
class TransactionInfo:
    number: int
    mail_from: Address | None
    recipients: list[Address]
    current_rcpt: Address | None
    policy: Policy | None
    score: int
    reasons: list[tuple[str, int]]
    would_reject: list[str]
    warn: bool
    message: MessageBuffer | None
    score_limit_noted: bool = False
    auth: AuthResults = field(default_factory=AuthResults)
    log: dict[str, str] = field(default_factory=dict)  # extra maillog fields
    marks: list[str] = field(default_factory=list)
    origin_ip: IPAddress | None = None
    origin_net: str = ""
    parsed: ParsedMessage | None = None
    header: bytes = b""  # the message's header block, once it is buffered (HEADER phase)
    # Ruling R34: the checks whose results were not evaluated (any mode), with the reason;
    # those in block or score mode (``affected``) tempfail the message at the end of DATA.
    unevaluated: dict[str, str] = field(default_factory=dict)
    affected: list[str] = field(default_factory=list)
    # The checks that positively did not run for this transaction (off, exempt, or a check
    # that says so, as SPF without an originating address): a missing result of any other
    # check is read as not evaluated (ruling R35: a missing result is never neutral).
    skipped: set[str] = field(default_factory=set)
    # The IP scores of the end-of-DATA phases (points, reason, network, check), sent once the
    # message's outcome is known: a message tempfailed as not checked adds none (its retry is
    # checked again).
    held_ip: list[tuple[int, str, str, str]] = field(default_factory=list)
    spf_ticket: Ticket | None = None  # the admission record of this transaction's SPF job
    authors: tuple[str, ...] | None = None  # the From: addresses (``message.authors``)
    author_domains: AuthorDomains | None = None  # ``message.transaction_author_domains``
    local_domains: tuple[str, ...] | None = None  # ``sender.local_sender_domains``
    # Trust (spec 5): the settled outcome, None unless the message is a candidate; the points
    # taken back per check; the checks whose rejection became points; the trust bonus within
    # ``score`` (<= 0); and whether each network asked about is protected (spec 5.5).
    trust: TrustOutcome | None = None
    covered: dict[str, int] = field(default_factory=dict)
    softened: list[str] = field(default_factory=list)
    trust_bonus: int = 0
    protected_nets: dict[str, bool] = field(default_factory=dict)
    # What the trust gate keeps of a candidate until it is settled: its identities, the event
    # loop's time at which the wait for the evidence ends (None: it needs none), and what the
    # state store remembers of the messages it refers to.
    trust_waits: tuple[Identities, float | None, Sent] | None = None
    # How long the message has waited for the state store through ``statewait.ask_state``, in
    # seconds: these waits share one limit (ruling F9). ``same_subject`` has its own.
    state_waited_s: float = 0.0
    # A recorded result of a candidate refuses the message unless trust takes it back; without
    # the lists the phase would have ended there (ruling P20).
    refusal_waits: bool = False
    # How far the highest score at the end of a phase, without the trust bonus, was above
    # ``scoring.warn``, less what trust took back of it; negative: not reached.
    warn_margin: int = -1


@dataclass
class CheckContext:
    """The checks' view of a session. ``tap(direction, text)`` is the session's debug tap
    (spec 8.11): the engine writes one ``CHK`` line per check decision to it. ``services``
    are the shared check services and ``lookups`` the session's early lookups (spec 5.1)."""

    session: SessionInfo
    txn: TransactionInfo | None
    config: ConfigSnapshot
    default_policy: Policy
    sender_policy: Policy | None
    state: StateStore
    clock: Callable[[], float]
    connections: ConnectionTracker
    registry: Registry = field(default=REGISTRY)
    tap: Callable[[str, str], None] | None = None
    services: CheckServices | None = None
    lookups: Lookups | None = None

    def setting(self, key: str) -> object:
        """Resolve a setting by its level (SYSTEM, RECIPIENT or SENDER)."""
        level = self.registry.get(key).level
        if level is Level.SYSTEM:
            return self.config.get(key)
        if level is Level.RECIPIENT:
            if self.txn is not None and self.txn.policy is not None:
                return self.txn.policy.values[key]
            return self.default_policy.values[key]
        if self.sender_policy is not None:
            return self.sender_policy.values[key]
        return self.registry.coerce(key, self.registry.get(key).default)


class TrustGate(Protocol):
    """Who is trusted: the engine asks, and treats an error as no trust (spec 10)."""

    async def candidate(self, ctx: CheckContext) -> bool:
        """Whether at least one recipient could trust the message at all (start of HEADER). It
        runs for every message; only one that refers to another waits for the state store, a
        second at most."""
        ...

    async def settle(self, ctx: CheckContext) -> TrustOutcome:
        """The final level of a candidate, once SPF, DKIM and DMARC are known."""
        ...

    async def protected(self, ctx: CheckContext, net: str) -> bool:
        """Whether trusted mail came from ``net`` lately (spec 5.5)."""
        ...


class Check(Protocol):
    name: str
    phases: frozenset[Phase]
    exempt: frozenset[str]  # subset of {"trusted", "authenticated", "relay"}
    # Optional: ``maillog_field``, the maillog field that shows ``unevaluated`` when the
    # engine had to stop waiting for the check (ruling R35).

    async def run(self, ctx: CheckContext, phase: Phase) -> CheckResult: ...

    # Optional: ``prefetch(self, ctx: CheckContext, trigger: Phase) -> None`` starts early
    # lookups; the engine calls it through ``CheckEngine.prefetch`` when it exists.
