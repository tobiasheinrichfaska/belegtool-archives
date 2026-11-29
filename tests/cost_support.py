# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Run one hostile input in a FRESH interpreter and report wall time and peak-RSS growth (a high-water mark is only
meaningful per process). Used by the cost tests."""
import json
import os
import subprocess
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

_CHILD = textwrap.dedent("""
    import json, sys, time
    sys.path[:0] = [{root!r}, {tests!r}]
    from belegtool_archives import archives
    from mail_support import Rec
    {assign}
    {build}
    try:
        import resource
        peak = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except ImportError:                      # Windows
        peak = None
    before = peak() if peak else 0
    t0 = time.perf_counter()
    c0 = time.process_time()
    archives.extract_email_to_structure(data, convert_member=Rec())
    seconds = time.perf_counter() - t0
    cpu = time.process_time() - c0
    print(json.dumps({{"seconds": seconds, "cpu": cpu, "rss_kb": (peak() - before) if peak else None}}))
""")


def measure(build: str, **constants):
    return _run(build, constants)[:2]


def measure_cpu(build: str, **constants):
    """CPU seconds of the extraction in the child (``process_time``): a loaded box stretches wall time, not CPU time."""
    return _run(build, constants)[2]


def _run(build, constants):
    """``build`` is Python source that assigns ``data`` (bytes); ``constants`` are made available to it as globals.
    Returns ``(seconds, rss_growth_mb or None)``; the RSS figure is Linux-only (``ru_maxrss`` is KiB there)."""
    assign = "\n".join(f"{k} = {v!r}" for k, v in constants.items()) or "pass"
    code = _CHILD.format(root=ROOT, tests=HERE, assign=assign, build=build)
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout.strip().splitlines()[-1])
    rss = out["rss_kb"]
    return out["seconds"], (rss / 1024 if rss is not None and sys.platform.startswith("linux") else None), out["cpu"]
