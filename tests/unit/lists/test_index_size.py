# SPDX-License-Identifier: GPL-3.0-or-later
"""The index at the size the design plans for (lists design 3.4 and 11): it stays in the memory of
every proxy, and every message asks it several times."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

# In a process of its own: what other tests allocated and freed would hide the growth. Every
# string is a new object and no address repeats, so nothing is shared: the worst case.
MEASURE = """
import gc, json, time
from asspng.lists.index import ListIndex
from asspng.lists.model import ListEntry, ListName

def resident_kb():
    with open("/proc/self/status") as status:
        return next(int(line.split()[1]) for line in status if line.startswith("VmRSS:"))

def entries(count):
    for i in range(count):
        yield ListEntry(ListName.WHITELIST, f"partner{i}@customer{i % 5000}.example",
                        f"user:user{i // 5}@example.com", True, 4e9 + i)

gc.collect()
before = resident_kb()
index = ListIndex(entries(200_000))
gc.collect()
grown = resident_kb() - before
started = time.perf_counter()
found = sum(index.effective(f"partner{i}@customer{i % 5000}.example",
                            f"user{i // 5}@example.com", 0.0) is not None
            for i in range(0, 200_000, 20))
print(json.dumps({"entries": len(index), "found": found, "mb": grown / 1024,
                  "seconds": time.perf_counter() - started}))
"""


def test_index_of_200000_entries() -> None:
    done = subprocess.run([sys.executable, "-c", MEASURE], cwd=ROOT, capture_output=True,
                          text=True, timeout=120, check=True)
    measured = json.loads(done.stdout)
    assert (measured["entries"], measured["found"]) == (200_000, 10_000)
    assert measured["mb"] < 120, measured
    assert measured["seconds"] < 1, measured
