# ASSP-NG

ASSP-NG is a GPL-licensed SMTP anti-spam proxy written in Python, the successor
of ASSP v1. It sits in front of a mail server, runs a configurable set of checks
on each incoming message and accepts, rejects or defers it.

What it does:

- It stands in front of Postfix on ports 25, 587 and 465, with TLS, and hands logins on to it. Only
  users who logged in and trusted networks may relay.
- It checks incoming mail: SPF, DKIM and DMARC, DNS blocklists, greylisting, reverse DNS and HELO
  names, word lists, spam traps and repeated subjects. Networks that misbehave go to a penalty box.
- It keeps lists: whitelist, noprocessing, blacklist and redlist for addresses and domains, and four
  lists for networks. The whitelist fills itself with the people your users write to. A listed
  sender is trusted only with a proof of identity. A forged address gets no trust, at most some
  points off when its domain publishes nothing to check.
- It remembers what your users send, as hashes. Replies from the domain they wrote to are trusted,
  and bounces and automatic replies to mail that was never sent from here are marked or refused.
- Most checks can be set for the server, a domain or a mailbox. A test mode shows what would be
  refused before anything is.
- An assistant moves an existing Postfix behind it, and back.

Installation and daily use are described in [docs/installation.md](docs/installation.md), all
settings in [docs/configuration.md](docs/configuration.md).

The design is described in
[docs/superpowers/specs/2026-11-12-core-proxy-design.md](docs/superpowers/specs/2026-11-12-core-proxy-design.md).
Development setup is in [docs/development.md](docs/development.md).

Licensed under the GPL-3.0-or-later, see [LICENSE](LICENSE).
