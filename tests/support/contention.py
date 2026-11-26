# SPDX-License-Identifier: GPL-3.0-or-later
"""CPU contention for tests (ruling R33, the reviewer's contention test of review C2): pin a
process to one CPU and run one CPU-bound process on the same CPU, so the pinned one gets
about half of it."""
from __future__ import annotations

import contextlib
import os
import subprocess
import sys
from collections.abc import Iterable, Iterator

_HOG = "while True:\n    pass\n"


@contextlib.contextmanager
def sharing_one_cpu(pids: Iterable[int]) -> Iterator[int]:
    """Pin ``pids`` to one CPU of this process's set, next to a CPU-bound process pinned to
    the same CPU; their affinity is restored afterwards. Yields the CPU."""
    cpu = max(os.sched_getaffinity(0))
    pids = list(pids)
    saved = {pid: os.sched_getaffinity(pid) for pid in pids}
    hog = subprocess.Popen([sys.executable, "-I", "-c", _HOG])
    try:
        os.sched_setaffinity(hog.pid, {cpu})
        for pid in pids:
            os.sched_setaffinity(pid, {cpu})
        yield cpu
    finally:
        hog.kill()
        hog.wait(10)
        for pid, cpus in saved.items():
            with contextlib.suppress(OSError):
                os.sched_setaffinity(pid, cpus)
