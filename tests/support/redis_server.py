# SPDX-License-Identifier: GPL-3.0-or-later
"""A private, throw-away ``redis-server`` for integration tests (never the system Redis)."""

import ctypes
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import redis

_PR_SET_PDEATHSIG = 1
RESTART_WAIT_S = 15.0  # so long a server that starts again waits for its port


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def _die_with_parent() -> Callable[[], None] | None:
    """A ``preexec_fn`` that kills the child when pytest dies (Linux only, else ``None``)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        prctl = libc.prctl
    except (OSError, AttributeError):
        return None

    def preexec() -> None:
        try:
            prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
        except Exception:  # best effort only
            pass

    return preexec


class RedisServer:
    """A ``redis-server`` child process on a free loopback port; can be stopped and restarted.
    Once it ran it keeps its port, because its clients keep the URL. With
    ``persistent`` its data outlives a restart, as on a server with ``appendonly yes``."""

    def __init__(self, workdir: Path, persistent: bool = False) -> None:
        self._dir = workdir
        self._appendonly = "yes" if persistent else "no"
        self.port = _free_port()
        self._used = False  # it ran on this port
        self._proc: subprocess.Popen[bytes] | None = None

    @property
    def url(self) -> str:
        return f"redis://127.0.0.1:{self.port}/0"

    def _alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _answers(self) -> bool:
        """Whether this very process answers, not another Redis that has the port, and has
        loaded its data: until then it refuses a PING."""
        client = redis.Redis(host="127.0.0.1", port=self.port, socket_timeout=1)
        try:
            return (client.ping() and self._proc is not None
                    and client.info("server")["process_id"] == self._proc.pid)
        except redis.exceptions.RedisError:
            return False
        finally:
            client.close()

    def start(self) -> None:
        if self._alive():
            return
        binary = shutil.which("redis-server")
        if binary is None:
            raise RuntimeError("redis-server binary not found in PATH (install redis-server)")
        if self._used:
            self._start_again(binary)
            return
        for attempt in range(3):
            if attempt:
                self.port = _free_port()  # the previous port may have been taken meanwhile
            if self._run(binary):
                self._used = True
                return
        raise RuntimeError("redis-server did not start after 3 attempts")

    def _start_again(self, binary: str) -> None:
        """Another program may have the port for a moment, such as a client that got it as the
        local port of a connection."""
        deadline = time.monotonic() + RESTART_WAIT_S
        while not self._run(binary):
            if time.monotonic() >= deadline:
                raise RuntimeError(f"redis-server did not start again on port {self.port} within "
                                   f"{RESTART_WAIT_S:g} s; is the port taken?")
            time.sleep(0.1)

    def _run(self, binary: str) -> bool:
        """Start the process; False when it ended or did not answer within 10 s."""
        self._proc = subprocess.Popen(
            [binary, "--port", str(self.port), "--bind", "127.0.0.1",
             "--save", "", "--appendonly", self._appendonly, "--dir", str(self._dir)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=_die_with_parent(),
        )
        deadline = time.monotonic() + 10
        while self._alive() and time.monotonic() < deadline:
            if self._answers():
                return True
            time.sleep(0.05)
        self.stop()
        return False

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


@pytest.fixture(scope="session")
def redis_server() -> Iterator[RedisServer]:
    workdir = Path(tempfile.mkdtemp(prefix="asspng-redis-"))
    server = RedisServer(workdir)
    try:
        server.start()
        yield server
    finally:
        server.stop()
        shutil.rmtree(workdir, ignore_errors=True)
