# SPDX-License-Identifier: GPL-3.0-or-later
"""Every ASSP-NG setting: type, default, level, range and description.

The descriptions are the source of the user documentation and of default.toml.
"""
from __future__ import annotations

import os

from asspng.config.registry import Level, Registry, Setting

REGISTRY = Registry()

S, R, U = Level.SYSTEM, Level.RECIPIENT, Level.SENDER
MODES = ("off", "block", "monitor", "score", "test")


def _add(key: str, kind: str, default: object, desc: str, level: Level = S, *,
         choices: tuple[str, ...] | None = None, minimum: float | None = None,
         maximum: float | None = None, non_empty: bool = False,
         fingerprint: bool = True, default_text: str | None = None) -> None:
    """Register a setting. A recipient-level setting takes part in the policy fingerprint
    unless ``fingerprint`` is False: the reply to it is per recipient, so no split is needed.
    Recipients with different fingerprints cannot share a transaction, except one of a login or a
    trusted network when they differ only in what does not apply to it
    (``CheckEngine.concerns``)."""
    REGISTRY.register(Setting(
        key, kind, default, level, desc, choices=choices, minimum=minimum, maximum=maximum,
        fingerprint=level is Level.RECIPIENT and fingerprint, non_empty=non_empty,
        default_text=default_text))


def _count(key: str, default: int, desc: str, level: Level = S, minimum: int = 0) -> None:
    _add(key, "int", default, desc, level, minimum=minimum)


def _check(name: str, ip_score: int, desc: str, level: Level = S, *, mode: str = "block",
           msg_score: int = 0, timeout_ms: int = 1000,
           modes: tuple[str, ...] = MODES, fingerprint: bool = True,
           mode_desc: str | None = None, ip_desc: str | None = None,
           msg_desc: str | None = None) -> None:
    """Register the settings that every check has. ``mode_desc``, ``ip_desc`` and ``msg_desc``
    replace the usual text where it would be wrong."""
    p = f"checks.{name}"
    _add(f"{p}.mode", "str", mode,
         mode_desc or f"Mode of the {desc} check: off disables it, block rejects when it "
         "fails, monitor only logs, score adds msg_score to the message score, test logs "
         "what block would do. ip_score applies in every mode except off.",
         level, choices=modes, fingerprint=fingerprint)
    _add(f"{p}.ip_score", "int", ip_score,
         ip_desc or f"Penalty-box score added to the client IP when the {desc} check fails, in "
         "every mode except off; 0 adds nothing.",
         level, minimum=0, fingerprint=fingerprint)
    _add(f"{p}.msg_score", "int", msg_score,
         msg_desc or f"Score added to the message when the {desc} check fails; used only in score "
         "mode, where 0 adds nothing.",
         level, minimum=0, fingerprint=fingerprint)
    _add(f"{p}.timeout_ms", "int", timeout_ms,
         f"Maximum time in milliseconds the {desc} check may take before it is skipped.",
         level, minimum=1, fingerprint=fingerprint)


def _outcome(check: str, outcome: str, msg: int, ip: int, desc: str) -> None:
    """Register the message and IP score of one named outcome of a check."""
    p = f"checks.{check}"
    _add(f"{p}.score_{outcome}", "int", msg,
         f"Score added to the message when {desc}; 0 adds nothing.", R, minimum=0)
    _add(f"{p}.ip_score_{outcome}", "int", ip,
         f"Penalty-box score added to the client IP when {desc}; 0 adds nothing.",
         R, minimum=0)


def _bonus(check: str, outcome: str, value: int, desc: str) -> None:
    """Register the negative score (a bonus) given for one outcome of a check."""
    _add(f"checks.{check}.bonus_{outcome}", "int", value,
         f"Score added to the message (a negative value lowers it) when {desc}; "
         "0 adds nothing.", R, minimum=-100, maximum=0)


# --- identity -------------------------------------------------------------
_add("instance", "str", "", "Name of this ASSP-NG instance, used in logs and alerts.")
_add("hostname", "str", "",
     "Host name announced in the SMTP banner and headers; empty means the system FQDN.")
_add("banner.text", "str", "", "Extra text appended to the SMTP greeting banner.")

# --- storage ----------------------------------------------------------------
_add("database.url", "str", "", "Database connection URL for persistent data.")
_add("redis.url", "str", "redis://localhost:6379/0", "Redis connection URL for shared state.")
_add("redis.key_prefix", "str", "asspng:", "Prefix for every key ASSP-NG stores in Redis.")
_add("redis.op_timeout_ms", "int", 1000,
     "Maximum time in milliseconds for one Redis operation.", minimum=1)
_add("state.on_redis_failure", "str", "degraded",
     "Behaviour when Redis fails: degraded keeps working on local memory, "
     "tempfail answers with a temporary SMTP error.",
     choices=("degraded", "tempfail"))
_count("state.failures_to_degrade", 3,
       "Consecutive Redis failures after which the state backend switches to degraded mode; "
       "an operation that was given up after 0.5 s or more without an answer is a failure, too, "
       "but several at the same time are only one.",
       minimum=1)
_count("state.unreachable_to_degrade_s", 2,
       "Seconds Redis may stay unreachable before the state backend switches to degraded mode; "
       "0 switches at the first failure.")
_count("state.probe_interval_s", 10,
       "Seconds between probes that check whether Redis has recovered.", minimum=1)
_count("state.memory_max_entries", 200000,
       "Maximum number of entries kept in the local in-memory state fallback.", minimum=1)

# --- network ----------------------------------------------------------------
_add("network.ipv4_prefix", "int", 32,
     "IPv4 prefix length that groups client addresses into one \"network\" for limits and "
     "the penalty box; 32 treats every address on its own, 0 puts all of them in one.",
     minimum=0, maximum=32)
_add("network.ipv6_prefix", "int", 64,
     "IPv6 prefix length that groups client addresses into one \"network\" for limits and "
     "the penalty box; 128 treats every address on its own, 0 puts all of them in one.",
     minimum=0, maximum=128)

# --- limits -----------------------------------------------------------------
_count("limits.net.concurrent", 5,
       "Maximum simultaneous connections from one client network (the addresses grouped by "
       "network.ipv4_prefix and network.ipv6_prefix).", minimum=1)
_count("limits.net.connections_per_minute", 30,
       "Maximum new connections per minute from one client network (grouped by "
       "network.ipv4_prefix and network.ipv6_prefix).", minimum=1)
_count("limits.instance.concurrent", 500,
       "Maximum simultaneous connections accepted by this instance.", minimum=1)
_count("limits.session.messages", 50,
       "Maximum messages accepted in one SMTP session.", minimum=1)
_count("limits.session.protocol_errors", 5,
       "Protocol errors tolerated in one SMTP session before it is closed.", minimum=1)
_count("limits.session.invalid_recipients", 5,
       "Invalid recipients tolerated in one SMTP session before it is closed.", minimum=1)
_count("limits.message.recipients", 100,
       "Maximum recipients accepted for one message.", minimum=1)
_count("limits.auth.failures_per_net", 5,
       "Failed authentication attempts allowed per client network (grouped by "
       "network.ipv4_prefix and network.ipv6_prefix) within limits.auth.window.",
       minimum=1)
_count("limits.auth.failures_per_user", 10,
       "Failed authentication attempts allowed per user name within limits.auth.window.",
       minimum=1)
_add("limits.auth.window", "duration", "15m",
     "Time window in which failed authentication attempts are counted; a duration such as "
     "90, 30s, 15m, 1h or 7d (a bare number is seconds).", minimum=1)
_count("limits.user.messages_per_minute", 30,
       "Maximum messages one authenticated user may send per minute.", U, minimum=1)
_count("limits.user.messages_per_hour", 300,
       "Maximum messages one authenticated user may send per hour.", U, minimum=1)
_count("limits.user.recipients_per_hour", 1000,
       "Maximum recipients one authenticated user may address per hour.", U, minimum=1)

# --- penalty box --------------------------------------------------------------
_count("penalty_box.threshold", 50,
       "IP score at which a client network is put into the penalty box.", minimum=1)
_count("penalty_box.score_cap", 100,
       "Highest score an IP can accumulate.", minimum=1)
_add("penalty_box.score_ttl", "duration", "3h",
     "Time after which an IP score decays to zero without new offences (the default is ASSP "
     "v1's BlackExpiration of 180 minutes); a duration such as 30m, 3h or 7d (a bare number "
     "is seconds).", minimum=1)
_add("penalty_box.ladder", "list[duration]", ["24h", "7d", "30d"],
     "Ban durations for the first, second and later offences of the same client; a list "
     "of durations such as [\"24h\", \"7d\", \"30d\"] (a bare number is seconds). The last "
     "one repeats for further offences.",
     minimum=1, non_empty=True)
_add("penalty_box.history", "duration", "90d",
     "How long past offences are remembered when choosing the next ban duration; a duration "
     "such as 30d or 90d (a bare number is seconds).", minimum=1)
_count("abuse.protocol_error_ip_score", 10,
       "Score added to the client IP when a session exceeds its protocol error limit; "
       "0 adds nothing.")
_count("abuse.invalid_recipient_ip_score", 10,
       "Score added to the client IP when a session exceeds its invalid recipient limit; "
       "0 adds nothing.")
_count("abuse.relay_denied_ip_score", 10,
       "Score added to the client IP for an attempt to relay to a non-local domain; "
       "0 adds nothing.")
_count("abuse.auth_failure_ip_score", 10,
       "Score added to the client IP when it tries to authenticate again after a "
       "temporary authentication failure; 0 adds nothing.")

# --- checks -------------------------------------------------------------------
_check("conn_limits", 5, "connection limits")
_check("penalty_box", 0, "penalty box")
_check("session_limits", 0, "session limits")
_check("auth_limits", 20, "authentication limits")
_check("user_rate", 0, "per-user rate limit", U)

# Checks of subproject 2a. Each registers its mode, scores and timeout; named outcomes and
# bonuses follow the check they belong to.
_check("early_talker", 20, "early talker", msg_score=20)
_add("checks.early_talker.wait_ms", "int", 0,
     "Milliseconds the greeting is held back to see whether the client speaks first "
     "(ASSP v1 early talker detection); 0 sends the greeting at once and waits for nothing.",
     S, minimum=0)
_check("droplist", 40, "Spamhaus DROP (client IP on the Spamhaus DROP list)", msg_score=40)
_check("helo_forged", 150, "forged HELO (the client claims one of our own names)",
       R, msg_score=150)
_check("spamtrap", 50, "spam trap (recipient is a configured trap address)", R, msg_score=50,
       fingerprint=False)
_check("greylist", 0, "greylisting", R, fingerprint=False)
_check("helo_format", 10, "HELO format (the HELO is not a valid host name or address literal)",
       R, mode="score", msg_score=10)
_check("ptr", 0, "reverse DNS (PTR)", R, mode="score")
_outcome("ptr", "missing", 10, 10, "the client address has no reverse DNS name")
_outcome("ptr", "generic", 15, 15, "the reverse DNS name looks generated (a dynamic address)")
_check("sender_domain", 0, "sender domain", R, mode="score", timeout_ms=3000)
_outcome("sender_domain", "no_mx", 10, 10, "the sender domain has no MX record")
_outcome("sender_domain", "no_mx_no_a", 15, 15,
         "the sender domain has neither an MX nor an address record")
_outcome("sender_domain", "invalid_tld", 15, 15,
         "the sender domain ends in an unknown top-level domain")
_check("spf", 0, "SPF", R, mode="score", timeout_ms=5000)
_outcome("spf", "neutral", 5, 5, "SPF evaluates to neutral")
_outcome("spf", "softfail", 20, 20, "SPF evaluates to softfail")
_outcome("spf", "fail", 30, 30, "SPF evaluates to fail")
_outcome("spf", "error", 10, 10, "SPF evaluates to permerror")
_outcome("spf", "none", 0, 0, "the sender domain publishes no SPF record")
_bonus("spf", "pass", -5, "SPF passes")
# Ruling R34 (it was 12000, ruling R33; 8000, ruling R31): a DKIM job that cannot finish its
# local or aligned signatures in time tempfails the message, so the worker's share must hold
# at least twice the worst legitimate case on a host with one competing CPU-bound process.
# Measured in a worker process (r34-report.md): a 50 MiB message of text with two valid
# relaxed body variants takes 2.9 s, 5.5 s on a CPU shared with a CPU-bound process (base64:
# 1.6 s and 2.9 s). The key lookups may take a quarter of the budget (3.75 s; they end with
# the core resolver's timeouts.dns, 3 s), so the worker keeps at least 11.15 s, 2.0 times the
# shared-CPU case. Forged signatures cost only their b= (0.32 s on a shared CPU, R33).
_check("dkim", 0, "DKIM", R, mode="score", timeout_ms=15000)
_outcome("dkim", "fail", 5, 0, "a DKIM signature is present but does not verify")
_bonus("dkim", "pass", -5, "a DKIM signature verifies")
_add("checks.dkim.max_signatures", "int", 5,
     "Maximum number of DKIM signatures verified in one message; further signatures are "
     "ignored.", S, minimum=1)
_add("checks.dkim.max_body_variants", "int", 2,
     "Maximum number of body variants (body canonicalisation, hash algorithm and l= "
     "length) whose body hash is computed for one message; a signature that needs another "
     "variant is a permanent error. Signatures of one variant share one body hash.",
     S, minimum=1)
_add("checks.dkim.processes", "int", min(4, os.cpu_count() or 1),
     "Number of worker processes that verify DKIM signatures, outside the proxy process "
     "(dkimpy holds the Python interpreter lock while it works on a message); each busy one "
     "holds a message of up to max_message_size in memory. Read at start: a change needs a "
     "restart.", S, minimum=1, default_text="min(4, CPU count)")
_add("checks.dkim.per_network", "int", 1,
     "Number of DKIM jobs one client network (by network.ipv4_prefix and network.ipv6_prefix; "
     "for relayed mail the originating network) may have in the worker processes at a time. "
     "Its further jobs wait behind its own, after other networks' jobs. A job that cannot "
     "start or finish in time, whoever's jobs held it back, is not evaluated, and the "
     "message is answered 451 (try again later) when DKIM, DMARC or local_spoof is in block "
     "or score mode. Read at start: a change needs a restart.", S, minimum=1)
_check("dmarc", 0, "DMARC", R, mode="score", timeout_ms=3000,
       modes=("off", "monitor", "score", "test"),
       mode_desc="Mode of the DMARC check: off disables it, monitor only logs, score applies "
       "dmarc.action (which decides whether a failure only scores or follows the domain's "
       "policy), test logs what dmarc.action would do; a rejection is chosen with "
       "dmarc.action, not with the mode. ip_score applies in every mode except off.")
_outcome("dmarc", "reject", 30, 0, "DMARC fails and the domain policy is reject")
_outcome("dmarc", "quarantine", 15, 0, "DMARC fails and the domain policy is quarantine")
_outcome("dmarc", "none", 0, 0, "DMARC fails and the domain policy is none")
_add("dmarc.action", "str", "score",
     "What a DMARC failure leads to: score adds the outcome score of the domain's policy "
     "above; policy follows the domain's policy: reject rejects the message (550), "
     "quarantine adds the score and marks the message as suspicious (X-ASSP-NG-Warning and "
     "the subject tag), none adds the score.",
     R, choices=("score", "policy"))
_check("local_spoof", 20, "local sender spoofing (a local sender address from an "
       "unauthenticated outside client)", R, mode="score", msg_score=20)
_check("dnsbl", 0, "DNS blocklist", R, timeout_ms=5000)
_outcome("dnsbl", "listed", 100, 100, "the client IP is listed by enough DNS blocklists")
_outcome("dnsbl", "partial", 50, 50, "the client IP is listed by some DNS blocklists")
_check("rwl", 0, "DNS allowlist", R, mode="score", timeout_ms=3000)
_bonus("rwl", "low", -5, "the client IP is on a DNS allowlist with low trust")
_bonus("rwl", "medium", -10, "the client IP is on a DNS allowlist with medium trust")
_bonus("rwl", "high", -15, "the client IP is on a DNS allowlist with high trust")
_check("tls_bonus", 0, "TLS bonus", R, mode="score")
_bonus("tls_bonus", "tls", -10, "the client delivers over TLS")
_check("same_subject", 150, "same subject (many messages with one subject)", R,
       mode="score", msg_score=150)
_check("mail_loop", 0, "mail loop (too many of our own Received headers)", R)
_check("mime_limits", 20, "MIME limits (a message with more parts, levels of nesting or "
       "parameters than can be read)", R, msg_score=40)
_check("regex_black", 40, "regular-expression blacklist", R, msg_score=40)
_check("regex_bomb", 20, "regular-expression bomb words in the body", R,
       mode="score", msg_score=20)
_check("regex_header", 20, "regular-expression header rules", R, mode="score", msg_score=20)
_check("blacklist", 0, "blacklist (sender or author address on the blacklist)", R,
       msg_score=20)
_check("blacklistip", 0, "IP blacklist (client network on the IP blacklist)", R, msg_score=20)
_check("backscatter", 0, "backscatter (bounce or automatic reply to mail that was never sent)", R,
       mode="score", msg_score=20,
       mode_desc="Mode of the backscatter (bounce or automatic reply to mail that was never sent) "
       "check: off disables it, score adds msg_score and marks the message (X-ASSP-NG-Warning), "
       "block rejects a message that brings back the header of another one without a proof that "
       "it was sent from here and treats every other hit as score does, monitor only logs, test "
       "logs what block would do.",
       ip_desc="Penalty-box score added to the client IP, in every mode except off, for a "
       "message that brings back the header of another one without a proof that it was sent from "
       "here; no other hit of the backscatter check adds it, nor one that block mode would only "
       "score (in the grace period, or while Redis does not answer); 0 adds nothing.",
       msg_desc="Score added to a bounce or automatic reply without a proof that the message it "
       "answers was sent from here, in score mode and for what block mode does not reject; 0 "
       "adds nothing.")
_add("checks.backscatter.score_unknown", "int", 10,
     "Score added to a bounce or automatic reply that gives nothing to judge it by, and in the "
     "grace period (the first 14 days with token keys) to one without a proof; 0 adds nothing.",
     R, minimum=0)

# --- DNS blocklists and allowlists -------------------------------------------------
_add("dnsbl.zones", "list[str]",
     ["zen.spamhaus.org=>1=>v6", "bl.spamcop.net=>1", "dnsbl-1.uceprotect.net=>0.5=>v6",
      "bl.spameatingmonkey.net=>0.8", "b.barracudacentral.org=>1",
      "v4.fullbogons.cymru.com=>1"],
     "DNS blocklist zones, each written zone=>weight, or zone=>weight=>v6 when the zone also "
     "lists IPv6 addresses. Each zone that lists the client IP adds its weight times "
     "dnsbl.max_weight to a sum. The client counts as listed when that sum reaches "
     "dnsbl.max_weight or when dnsbl.max_hits zones list it, and as partial when some zone "
     "lists it but both limits are below. So a zone with weight 1 is enough alone. ASSP v1 "
     "wrote small weights as divisors: its 2 is 0.5 here.")
_add("dnsbl.max_weight", "int", 50,
     "Multiplier applied to every zone weight, and the sum of the zone contributions at "
     "which the client IP counts as listed.",
     S, minimum=1)
_add("dnsbl.max_hits", "int", 2,
     "Number of listing zones at which the client IP counts as listed even when the "
     "summed contribution is below dnsbl.max_weight; otherwise a listing counts as "
     "partial.", S, minimum=1)
_add("rwl.zones", "list[str]", ["list.dnswl.org"],
     "DNS allowlist zones that are queried for the client IP.")

# --- greylisting, repeated subjects, mail loops, spam traps, regular expressions ---
_add("greylist.embargo", "duration", "5m",
     "How long a new sender, client and recipient triplet is temporarily refused.")
_add("greylist.window", "duration", "28h",
     "How long after the first attempt a retry of a greylisted triplet is accepted.")
_add("greylist.expiry", "duration", "36d",
     "How long an accepted greylist triplet stays known without further mail.")
_add("greylist.ipv4_prefix", "int", 24,
     "Prefix length in bits of an IPv4 client address used in a greylist triplet.",
     S, minimum=0, maximum=32)
_add("greylist.ipv6_prefix", "int", 64,
     "Prefix length in bits of an IPv6 client address used in a greylist triplet.",
     S, minimum=0, maximum=128)
_add("same_subject.limit", "int", 5,
     "Number of messages with the same subject within the interval that is still accepted; "
     "more than this marks the subject as repeated.",
     S, minimum=1)
_add("same_subject.interval", "duration", "1h",
     "Time window in which messages with the same subject are counted.")
_add("same_subject.expiry", "duration", "360d",
     "How long a remembered subject is kept before it is forgotten.")
_add("mail_loop.max_own", "int", 10,
     "Number of Received headers added by this host at which a message counts as a loop; "
     "a message with more than 100 Received headers in total is a loop as well "
     "(RFC 5321 6.3).",
     S, minimum=1)
_add("spamtrap.addresses", "list[str]", [],
     "Recipient addresses that are spam traps; a message to one of them fails the check.")

# --- whitelist and trust -----------------------------------------------------------
_add("trust.enabled", "bool", True,
     "When false, neither the lists nor a reply to the recipient's own message give trust to "
     "this recipient's mail; blacklists still work.",
     R)
_add("trust.bonus", "int", 30,
     "Points taken off the message score at every trust level, so trusted mail is not "
     "rejected for points that a listed correspondent's mail collects anyway.",
     R, minimum=0, maximum=100)
_add("trust.protect_days", "int", 30,
     "Number of days that trusted mail protects its client network from the penalty box; "
     "0 turns the protection off.", S, minimum=0, maximum=36500)
_add("whitelist.auto", "bool", True,
     "Feed the automatic whitelist: the recipients of a message that a logged-in user sends "
     "are added to the whitelist, and replies to it are trusted for replies.days. Read for "
     "the local envelope sender when the message is sent, so a change does not touch replies "
     "to earlier messages.",
     R, fingerprint=False)
_add("whitelist.auto_scope", "str", "user",
     "Whom an automatically whitelisted address is trusted by: user (the sending mailbox "
     "only), domain (the whole domain of the sending mailbox) or server (every recipient). "
     "Read for the local envelope sender.",
     R, choices=("user", "domain", "server"), fingerprint=False)
_add("whitelist.auto_days", "int", 365,
     "Lifetime in days of an automatic whitelist entry, counted from the last message sent "
     "to that address. Read for the local envelope sender.",
     R, minimum=1, maximum=36500, fingerprint=False)
_add("whitelist.auto_trusted", "bool", False,
     "Also feed the automatic whitelist from mail sent by a trusted network without a "
     "login. Read for the local envelope sender.", R, fingerprint=False)
_add("whitelist.auto_max_recipients", "int", 50,
     "A message with more recipients than this adds nothing to the automatic whitelist. "
     "Read for the local envelope sender.", R, minimum=1, fingerprint=False)

# --- replies and bounces -----------------------------------------------------------
_add("replies.days", "int", 90,
     "How many days sent messages are remembered, to recognise replies, bounces and "
     "automatic replies.", S, minimum=1, maximum=3650)

_add("regex.max_score", "int", 70,
     "Largest score that each regular-expression check (regex_black, regex_bomb, "
     "regex_header) can add to a message; each check is capped on its own.")
_add("regex.max_hits", "int", 3,
     "Number of matching rules after which the search of one rule file stops; each rule "
     "file of a regular-expression check counts on its own.",
     S, minimum=1)
_add("regex.max_body_bytes", "int", 65536,
     "Number of bytes of the message body that the regular-expression rules look at.",
     S, minimum=1024)
_add("regex.search_timeout_ms", "int", 250,
     "Milliseconds the searches of one rule file may take per message, over all the texts "
     "it is searched in; then that file's search is abandoned and its matches so far count.",
     S, minimum=1)
# Ruling R39: the regex searches run in worker processes. In the proxy's threads each rule
# re-took the GIL after its search and waited for the switch interval while another thread
# ran Python code: the shipped bomb.txt over 64 KiB took 14.6 s instead of 35 ms.
_add("checks.regex.processes", "int", min(4, os.cpu_count() or 1),
     "Number of worker processes that search the regular-expression rule files of the "
     "content checks (regex_black, regex_bomb, regex_header), outside the proxy process (in "
     "its threads the proxy's other work slowed every rule down); each holds the compiled "
     "rule files and the texts of one message. Read at start: a change needs a restart.",
     S, minimum=1, default_text="min(4, CPU count)")
_add("checks.regex.per_network", "int", 1,
     "Number of regular-expression jobs one client network (by network.ipv4_prefix and "
     "network.ipv6_prefix; for relayed mail the originating network) may have in the regex "
     "worker processes at a time. Its further jobs wait behind its own, after other "
     "networks' jobs. A job that cannot start or finish in time, whoever's jobs held it "
     "back, is not evaluated, and the message is answered 451 (try again later) when the "
     "regex check is in block or score mode. Read at start: a change needs a restart.",
     S, minimum=1)

# --- worker pool ------------------------------------------------------------------
_add("pool.threads", "int", 8,
     "Number of worker threads that run the message parse; SPF evaluation has threads of its "
     "own (checks.spf.threads) and the regular-expression searches run in worker processes "
     "(checks.regex.processes).",
     S, minimum=1)
_add("checks.pool.per_network", "int", 0,
     "Number of running jobs one client network (by network.ipv4_prefix and "
     "network.ipv6_prefix; for relayed mail the originating network) may have in the check "
     "thread pool (the message parse); 0 means a quarter of pool.threads, at least 1. Its "
     "further jobs wait behind its own, after other "
     "networks' jobs. A job that cannot run or finish in time, whoever's jobs held it back, "
     "is not evaluated, and the message is answered 451 (try again later) when a check "
     "that needs it is in block or score mode. Read at start: a change needs a restart.",
     S, minimum=0)
_add("pool.queue", "int", 64,
     "Number of jobs that may wait for a worker thread, as many DKIM jobs for a DKIM "
     "worker process and as many regular-expression jobs for a regex worker process; "
     "further jobs are skipped. 0 allows no waiting jobs.", S, minimum=0)
# Ruling R34: SPF has a lane of its own. pyspf blocks a thread for each DNS query it waits for
# (up to the SPF budget when a sender's name servers do not answer), so it never shares the
# threads the message parse and the regular-expression searches need (review B2).
_add("checks.spf.threads", "int", 32,
     "Number of worker threads that evaluate SPF (pyspf waits for DNS in its thread); they "
     "never run the message parse or the regular-expression searches. Read at start: a "
     "change needs a restart.", S, minimum=1)
_add("checks.spf.queue", "int", 256,
     "Number of SPF evaluations that may wait for an SPF thread; further ones are not "
     "evaluated (the message is answered 451 when SPF, DMARC or local_spoof is in block or "
     "score mode). Read at start: a change needs a restart.", S, minimum=0)
# Ruling R35 (review I2): one IPv6 allocation holds many /64s, so the three pools admit IPv6
# clients by a coarser prefix: 64 idle sessions of one /48 with hanging SPF had held every SPF
# thread and tempfailed every other network's mail.
_add("checks.admission.ipv6_prefix", "int", 48,
     "IPv6 prefix length that groups client addresses (for relayed mail the originating "
     "address) into one network for the fair sharing of the SPF threads, the check thread "
     "pool and the DKIM and regex worker processes: a whole /48 gets one share. A provider whose "
     "outgoing servers share one /48 therefore shares one share; raise the value (at most "
     "64) to give its /56s or /64s a share each. IPv4 addresses keep network.ipv4_prefix.",
     S, minimum=32, maximum=64)
_add("checks.spf.per_network", "int", 4,
     "Number of SPF evaluations one client network (by network.ipv4_prefix and "
     "network.ipv6_prefix; for relayed mail the originating network) may run in the SPF "
     "threads at a time; its further ones wait behind its own, after other networks'. One "
     "SMTP session runs one at a time. Read at start: a change needs a restart.",
     S, minimum=1)

# --- scoring and test mode ----------------------------------------------------
_add("testmode", "bool", False,
     "When true, messages are only tagged and logged and never rejected.", R)
_add("scoring.limit", "int", 50,
     "Message score at or above which the message is rejected.", R, minimum=0)
_add("scoring.warn", "int", 35,
     "Message score at or above which the message is marked as suspicious.", R, minimum=0)
_add("scoring.add_header", "bool", True,
     "Add an X-ASSP-NG header with the score and reasons to accepted messages.", R)
_add("scoring.warn_subject_tag", "str", "",
     "Text prepended to the subject of suspicious messages; empty disables tagging.", R)

# --- timeouts -----------------------------------------------------------------
_count("timeouts.tls_handshake", 30, "Seconds allowed for a TLS handshake.", minimum=1)
_count("timeouts.backend_connect", 10,
       "Seconds allowed to connect to the backend mail server.", minimum=1)
_count("timeouts.backend_banner", 30,
       "Seconds to wait for the backend greeting banner.", minimum=1)
_count("timeouts.command", 300,
       "Seconds a client may be idle between SMTP commands.", minimum=1)
_count("timeouts.data_block", 180,
       "Seconds allowed between data blocks while a message is received.", minimum=1)
_count("timeouts.data_total", 600,
       "Seconds allowed to receive one complete message.", minimum=1)
_count("timeouts.backend_command", 300,
       "Seconds to wait for the backend to answer an SMTP command.", minimum=1)
_count("timeouts.backend_final", 600,
       "Seconds to wait for the backend answer after the end of message data.", minimum=1)
_count("timeouts.shutdown", 30,
       "Seconds that open sessions get to finish when the service stops.", minimum=1)
_count("timeouts.ptr", 3,
       "Seconds allowed for the reverse DNS lookup of the client address.", minimum=1)
_count("timeouts.dns", 3, "Seconds allowed for one DNS query made by a check.", minimum=1)

# --- buffers and size ---------------------------------------------------------
_count("buffer.memory_per_message", 1048576,
       "Bytes of one message kept in memory before it spills to the spool directory.",
       minimum=1)
_count("buffer.memory_total", 134217728,
       "Total bytes of message data kept in memory across all sessions.", minimum=1)
_count("max_message_size", 52428800, "Maximum accepted message size in bytes.", minimum=1)

# --- paths --------------------------------------------------------------------
_add("paths.spool", "str", "/var/lib/assp-ng/spool", "Directory for spooled message data.")
_add("paths.cache", "str", "/var/lib/assp-ng/cache", "Directory for cached data.")
_add("paths.run", "str", "/run/assp-ng", "Directory for runtime files such as sockets.")
_add("paths.log_dir", "str", "/var/log/assp-ng", "Directory for log files.")

# --- health, alerts, logging ----------------------------------------------------
_add("health.listen", "str", "127.0.0.1:8025",
     "Address and port of the health check endpoint, as host:port.")
_add("alerts.email", "str", "", "Email address that receives alerts; empty disables email alerts.")
_add("alerts.webhook", "str", "", "Webhook URL that receives alerts; empty disables the webhook.")
_add("alerts.smtp_server", "str", "127.0.0.1:10125",
     "SMTP server, as host:port, used to deliver alert email.")
_add("alerts.min_interval", "duration", "30m",
     "Minimum time between two alerts about the same problem; a duration such as 30m or 1h "
     "(a bare number is seconds).", minimum=1)
_add("log.level", "str", "info", "Minimum severity written to the log.",
     choices=("debug", "info", "warning", "error"))
_count("debug.max_size_mb", 100, "Maximum total size of debug logs in megabytes.", minimum=1)
_add("debug.default_duration", "duration", "30m",
     "How long a debug session lasts when no duration is given; a duration such as 30m or 2h "
     "(a bare number is seconds).", minimum=1)
_add("debug.max_duration", "duration", "24h",
     "Longest allowed debug session for a single client or user; a duration such as 24h "
     "(a bare number is seconds).", minimum=1)
_add("debug.max_duration_all", "duration", "1h",
     "Longest allowed debug session covering all traffic; a duration such as 1h "
     "(a bare number is seconds).", minimum=1)
_count("debug.ring_lines", 50,
       "Number of recent log lines kept per session for debug output; 0 keeps none.")

# --- memory and domains -----------------------------------------------------------
_count("memory.soft_limit_mb", 360,
       "Process memory in megabytes above which caches are trimmed.", minimum=1)
_count("memory.idle_trim_after_s", 60,
       "Seconds without open sessions after which freed memory is returned to the system; "
       "0 trims as soon as the instance is idle.")
_count("memory.trim_interval_s", 600,
       "Seconds between periodic memory trims.", minimum=1)
_count("domains.refresh_interval_s", 300,
       "Seconds between reloads of the list of local domains.", minimum=1)
