# SPDX-License-Identifier: GPL-3.0-or-later
"""The Redis of the tests: a server that is started again is the same one for its clients."""

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import redis

from tests.support import redis_server as support
from tests.support.redis_server import RedisServer


@pytest.fixture
def server(tmp_path: Path) -> Iterator[RedisServer]:
    server = RedisServer(tmp_path, persistent=True)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def occupy(port: int) -> socket.socket:
    """Another program that takes the port while the server is stopped."""
    taken = socket.socket()
    taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    taken.bind(("127.0.0.1", port))
    taken.listen()
    return taken


def test_a_restart_waits_for_its_port(server: RedisServer) -> None:
    """The application under test keeps the URL, so another port would be a server that nobody
    asks."""
    url = server.url
    with redis.Redis.from_url(url) as client:
        client.set("before", "1")
    server.stop()
    taken = occupy(server.port)
    threading.Timer(0.5, taken.close).start()
    server.start()
    assert server.url == url
    with redis.Redis.from_url(url) as client:
        assert client.get("before") == b"1"


def test_a_restart_without_its_port_fails_clearly(
        server: RedisServer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(support, "RESTART_WAIT_S", 0.5)
    port = server.port
    server.stop()
    with occupy(port):
        started = time.monotonic()
        with pytest.raises(RuntimeError, match=f"port {port} .*taken"):
            server.start()
        assert time.monotonic() - started < 10
    assert server.port == port
