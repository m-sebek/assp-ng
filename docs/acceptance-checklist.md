# Test server acceptance checklist

Manual acceptance of ASSP-NG on the test server (design spec 10.2 layer 6 and 10.4). Work through
the sections in order and write down the date, the result and any log excerpt for each item.

## Prerequisites

- [ ] A clean Debian 13 installation, installed by following [installation.md](installation.md)
      step by step, with no undocumented manual fix. Note every deviation.
- [ ] The three release-blocking items in installation.md are confirmed and written down: the
      `postfix@-` unit, real `postconf -M`/`postconf -P` captures and, on an ISPConfig host, the
      template mechanism.
- [ ] A real Postfix with XCLIENT enabled for `127.0.0.1` on the internal `smtpd` services on
      `127.0.0.1:10125` and `127.0.0.1:10587`.
- [ ] A Let's Encrypt certificate installed through the certbot deploy hook, and a renewal test
      (`certbot renew --dry-run`) that reloads ASSP-NG.
- [ ] `assp-ng config check` and `assp-ng status` are clean.

## Test mode first

New domains start in test mode (`testmode = true`), where rejections are only logged.

- [ ] Domain added with `assp-ng domain add` and `testmode = true` set for it.
- [ ] `maillog.log` shows `result=` values for real mail, and nothing is rejected.
- [ ] After the review period, test mode is switched off for the domain.

## swaks scenarios

Run against the public address of the test server.

- [ ] Plain delivery to a local mailbox on port 25 is accepted, and the backend receives the real
      client address through XCLIENT.
- [ ] Relay to a foreign domain without AUTH is refused.
- [ ] STARTTLS on port 25 works with the Let's Encrypt certificate, and SNI selects the right one.
- [ ] AUTH on port 587 without TLS is refused, and AUTH with STARTTLS succeeds.
- [ ] Wrong AUTH credentials are refused, and the password does not appear in any log.
- [ ] A message over the size limit gets `552`.
- [ ] The rate limits reject or defer at the configured thresholds.
- [ ] Repeated bad behaviour puts the client into the penalty box (`assp-ng pb list`), and
      `assp-ng pb remove` releases it.
- [ ] Stopping Redis switches ASSP-NG to the degraded mode, mail keeps flowing, and it recovers
      when Redis is back. Stopping Postfix gives `421` on new sessions.
- [ ] `assp-ng debug on` works while Redis is down, and the debug log has no AUTH payload.

## Lists and trust

See [Lists and trust](installation.md#8-lists-and-trust). Use an outside mailbox whose domain
has an SPF record that ends with `-all`, DKIM, and a DMARC record with `p=reject`.

- [ ] `assp-ng whitelist add` with the outside address prints `added to whitelist (server)`,
      `assp-ng whitelist show` prints the entry, and `assp-ng status` counts it.
- [ ] A local user sends a message to another outside address through port 587. Some seconds later
      `assp-ng whitelist list` shows that address with the scope `user:<the user's address>` and
      the source `auto`.
- [ ] A message that a foreign server sends with the listed address in `MAIL FROM` and `From:` is
      refused. The server must not be on a DNS allowlist (`rwl.zones`): a forgery gets 60 points,
      TLS takes 10 off, and the limit is 50. Greylisting answers the first attempt with `451`. Send
      the message again after 5 minutes (`greylist.embargo`): now it gets
      `554 5.7.1 Message score too high`, and `maillog.log` shows `trust=none(author:fail)`. A
      genuine message of the same sender is delivered with `trust=whitelist(…)`.
- [ ] After `assp-ng blacklist add` with another outside address, its mail is refused at `RCPT TO`
      with `554 5.7.1 Sender rejected by policy`.
- [ ] The lists survive a restart without the database. Stop it with
      `systemctl mask --runtime --now mariadb` (a plain `stop` is not enough: the restart would
      start it again), then `systemctl restart assp-ng-proxy`. `assp-ng status` shows the lists with
      `source snapshot`, the blacklisted sender is still refused, and other mail is delivered. After
      `systemctl unmask --runtime mariadb` and `systemctl start mariadb` the source is `db` within
      a minute.

## Replies and bounces

See [Replies](installation.md#replies) and
[Bounces and automatic replies](installation.md#bounces-and-automatic-replies). A bounce without a
proof is marked only 14 days after the service first started or reloaded with the key; before that
it gets 10 points. The other items work from the first day. Do not set `checks.backscatter.mode` to
`block` for a domain before all its mail has gone through ASSP-NG for 14 days.

- [ ] A local user sends a message to an outside mailbox through port 587. The source of the
      delivered message has the line `X-ASSP-NG-Thread-Token: v1.…`.
- [ ] The user sends a message to an address that does not exist, at a provider whose server accepts
      the message first or through a relay that sends the bounce. The bounce arrives without
      `X-ASSP-NG-Warning`, and `maillog.log` shows `backscatter=valid`. (When the foreign server
      refuses the address at once, your own Postfix writes the bounce, and it does not pass through
      ASSP-NG.)
- [ ] A forged bounce is marked. Send from a foreign server, with an empty `MAIL FROM`, a message of
      the type `multipart/report` whose part `message/rfc822-headers` has any `Message-ID` that was
      not sent from here (after a `451`, send it again some minutes later). It is delivered with
      `X-ASSP-NG-Warning: backscatter: …`, and `maillog.log` shows `backscatter=missing`.
- [ ] Switch on a vacation notice in the outside mailbox and write to it. The notice arrives without
      the mark, and `maillog.log` shows `backscatter=valid`.
- [ ] A local user writes to one mailbox of an outside domain, and another mailbox of that domain,
      which is on no list, answers with "Reply" (forward the message there with its headers, or use
      a shared mailbox). `maillog.log` shows `trust=whitelist(reply,user)`, and
      `assp-ng whitelist list` does not show the second address.

## Real clients on 587 and 465

- [ ] Thunderbird: account setup, sending and receiving on 587 with STARTTLS.
- [ ] Outlook: sending on 587 with STARTTLS, and on 465 with implicit TLS if that listener is
      enabled.
- [ ] A mobile mail client (Android and iOS): sending on 587 or 465.

## Operations

- [ ] `systemctl reload assp-ng-proxy` applies a valid change and keeps the old configuration
      after an invalid one.
- [ ] `systemctl kill -s KILL assp-ng-proxy` is followed by an automatic restart, and an alert
      mail arrives for a failed start.
- [ ] A logrotate run (`logrotate -f /etc/logrotate.d/assp-ng`) rotates the logs and the new
      files are written by the running service.
- [ ] `assp-ng postfix rollback` restores the previous Postfix setup, and `apply` works again.

## Definition of done (spec 10.4)

- [ ] All automated tests pass in CI.
- [ ] On the test server, mail for 1 or 2 domains flows in production mode for **14 days** with
      no lost mail and no restart caused by a crash.
- [ ] Memory and throughput are measured and documented in `docs/`.
- [ ] Installation following the documentation works on a clean Debian 13.
