# SPDX-License-Identifier: GPL-3.0-or-later
"""The real core resolver (``AsyncDns`` over dnspython's asynchronous resolver) against UDP
name servers on 127.0.0.1, threads of the test process that answer from a ``FakeDns`` table.
Nothing else is asked (``configure=False``): no real DNS.

dnspython waits ``min(resolver.timeout, lifetime)`` per attempt and moves to the next name
server at once when there is one (with a single server it backs off 0.1 s first), so a stall
ending just after the lifetime deadline makes the attempt timer, not the lifetime, end the
query, in the same task step that raises ``LifetimeTimeout`` (review R36 C1). ``FakeDns`` has
one timer and one server and does not show that.
"""
from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Mapping, Sequence

import dns.asyncresolver
import dns.flags
import dns.message
import dns.nameserver
import dns.rcode
import dns.rdatatype
import dns.rrset

from asspng.net.lookup import Answer, AsyncDns
from tests.support.fake_dns import FakeDns

NEVER = 3600.0  # an RTT that means "never answers" (a lame or dark server)


class LoopbackDns(FakeDns):
    """``query`` goes through the real ``AsyncDns`` (``lifetime_s``) to ``servers`` loopback
    name servers answering from the table after a per-name RTT (``rtts``, default 1 ms;
    ``NEVER``: no answer). An ``error`` entry answers SERVFAIL. ``on_start(name)`` is called
    when a query starts; ``statuses`` keeps each name's last status. ``close()`` stops the
    servers."""

    def __init__(self, records: Mapping[tuple[str, str], Answer | Sequence[str]],
                 rtts: Mapping[str, float] | None = None, servers: int = 2,
                 lifetime_s: float = 3.0) -> None:
        super().__init__(records, lifetime_s=None)
        self.rtts = dict(rtts or {})
        self.statuses: dict[str, str] = {}
        self.on_start: Callable[[str], None] | None = None
        self._socks: list[socket.socket] = []
        ports = []
        for _ in range(servers):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            self._socks.append(sock)
            ports.append(sock.getsockname()[1])
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = [dns.nameserver.Do53Nameserver("127.0.0.1", port)
                                for port in ports]
        self.core = AsyncDns(lifetime_s, resolver)

    def _serve(self, sock: socket.socket) -> None:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                return
            query = dns.message.from_wire(data)
            question = query.question[0]
            name = question.name.to_text().rstrip(".").lower()
            rdtype = dns.rdatatype.to_text(question.rdtype)
            reply = dns.message.make_response(query)
            reply.flags |= dns.flags.RA
            answer = self._answer(name, rdtype)
            if answer.status == "nxdomain":
                reply.set_rcode(dns.rcode.NXDOMAIN)
            elif answer.status == "error":
                reply.set_rcode(dns.rcode.SERVFAIL)
            elif answer.status == "ok":
                texts = []
                for value in answer.values:
                    if rdtype == "TXT":
                        chunks = [value[i:i + 200] for i in range(0, len(value), 200)]
                        texts.append(" ".join(f'"{chunk}"' for chunk in chunks))
                    elif rdtype in ("MX", "PTR"):
                        texts.append(value + ".")
                    else:
                        texts.append(value)
                reply.answer.append(dns.rrset.from_text_list(question.name, 60, "IN", rdtype,
                                                             texts))
            delay = self.rtts.get(name, 0.001)
            if delay >= NEVER:
                continue
            threading.Timer(delay, self._send, (sock, reply.to_wire(), addr)).start()

    @staticmethod
    def _send(sock: socket.socket, wire: bytes, addr: tuple[str, int]) -> None:
        try:
            sock.sendto(wire, addr)
        except OSError:  # closed meanwhile
            pass

    async def query(self, name: str, rdtype: str) -> Answer:
        self.calls.append((name, rdtype))
        key = name.rstrip(".").lower()
        if self.on_start is not None:
            self.on_start(key)
        answer = await self.core.query(name, rdtype)
        self.statuses[key] = answer.status
        return answer

    def close(self) -> None:
        for sock in self._socks:
            sock.close()


def stalled_at(start: float, seconds: float) -> None:
    """Block the calling thread (the event loop) until ``start + seconds`` (monotonic)."""
    time.sleep(max(0.0, start + seconds - time.monotonic()))
