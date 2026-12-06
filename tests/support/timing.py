# SPDX-License-Identifier: GPL-3.0-or-later
"""Timing bounds that hold on a slower or busier host than the one they were measured on.

A speed test states its bound as measured on the development machine (idle, no coverage).
``scaled`` stretches that bound by how much slower this host runs a fixed pure-Python
workload right now, and by the slowdown of coverage tracing, so a slow CI runner or a loaded
host does not fail a test that only checks "linear, not quadratic" or "small on the event
loop". On the development machine the bound stays as written. A regression that a bound
exists for (quadratic work, a stall of seconds) is still far above it."""
from __future__ import annotations

import sys
import time

# Best of three runs of ``_workload`` on the development machine, idle (2026-12-06).
REFERENCE_S = 0.009
TRACING_FACTOR = 3.0  # coverage, as the gate runs it, slows the code under test about 3x


def _workload() -> None:
    text = "From: a@b.example, Carol <c@d.example>, " * 2000
    for _ in range(30):
        parts = [part.strip().lower() for part in text.split(",")]
        "".join(parts).encode("utf-8").decode("utf-8")


def tracing() -> bool:
    """Coverage (the gate) slows Python code down several times."""
    monitoring = getattr(sys, "monitoring", None)
    return sys.gettrace() is not None or (
        monitoring is not None and monitoring.get_tool(monitoring.COVERAGE_ID) is not None)


def slowness() -> float:
    """How many times slower than the reference this host runs the workload now (at least 1).
    Measured at each call, so it follows the load at the time of the test."""
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        _workload()
        best = min(best, time.perf_counter() - started)
    return max(1.0, best / REFERENCE_S)


def scaled(seconds: float) -> float:
    """``seconds`` as measured on the development machine, stretched for this host's current
    speed and for coverage tracing."""
    return seconds * slowness() * (TRACING_FACTOR if tracing() else 1.0)
