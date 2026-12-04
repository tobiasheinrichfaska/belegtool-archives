# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared helpers of the audit toolbox (tools/audit/). NOT part of the wheel; stdlib only.

Every script of the toolbox is meant to be started as ``python3 -I tools/audit/<script>.py ...``: with ``-I`` the
script directory is NOT on ``sys.path``, so each script begins with::

    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import common

and then calls :func:`setup_pkg` once to choose WHICH ``belegtool_archives`` is audited (``--pkg DIR``, else the
environment variable ``BELEGTOOL_PKG``, else the repository root next to ``tools/``). ``DIR`` is the directory that
CONTAINS the package ``belegtool_archives/`` (a checkout root, a ``git worktree``, an unpacked sdist).
"""
from __future__ import annotations

import datetime
import io
import json
import os
import resource
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from typing import Any, Callable, Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
MiB = 1 << 20

# ---------------------------------------------------------------------------------------------------- package choice


def resolve_pkg(pkg: Optional[str] = None) -> str:
    """Directory that contains ``belegtool_archives/``: argument, else $BELEGTOOL_PKG, else the repo root."""
    d = pkg or os.environ.get("BELEGTOOL_PKG") or REPO_ROOT
    d = os.path.abspath(d)
    if os.path.isfile(os.path.join(d, "archives.py")):          # the package dir itself was given
        d = os.path.dirname(d)
    if not os.path.isfile(os.path.join(d, "belegtool_archives", "archives.py")):
        raise SystemExit("no belegtool_archives/archives.py below %s (use --pkg DIR or BELEGTOOL_PKG)" % d)
    return d


FROZEN_NOW = datetime.datetime(2000, 1, 1)


def freeze_clock(A) -> None:
    """Mails without a date name nameless attachments after the system time: freeze it, so that runs made at different
    moments (old/new differentials) stay comparable. No effect on versions without that hook."""
    A._system_now = lambda: FROZEN_NOW


def setup_pkg(pkg: Optional[str] = None):
    """Put the chosen package first on ``sys.path``, import and return ``belegtool_archives.archives``."""
    d = resolve_pkg(pkg)
    sys.path.insert(0, d)
    sys.path.insert(1, os.path.join(HERE, "lib"))        # tarhdr, rawzip
    import logging
    logging.disable(logging.CRITICAL)
    import belegtool_archives.archives as A
    freeze_clock(A)
    return A


def pkg_args(parser) -> None:
    parser.add_argument("--pkg", default=None, help="directory containing belegtool_archives/ (default: $BELEGTOOL_PKG or the repo root)")


def load_msg_fixture():
    """tests/msg_fixture.py of the repo (synthetic CFB/.msg writer); None when the tests directory is absent."""
    for cand in (os.environ.get("BELEGTOOL_MSG_FIXTURE"), os.path.join(REPO_ROOT, "tests", "msg_fixture.py")):
        if cand and os.path.isfile(cand):
            import importlib.util
            spec = importlib.util.spec_from_file_location("msg_fixture", cand)
            mod = importlib.util.module_from_spec(spec)          # type: ignore[arg-type]
            sys.modules["msg_fixture"] = mod
            spec.loader.exec_module(mod)                          # type: ignore[union-attr]
            return mod
    return None


# ---------------------------------------------------------------------------------------------------- converters

PDF = b"%PDF-1.4\n%fake\n1 0 obj<<>>endobj\n%%EOF\n"
MINIMAL_PDF = b"%PDF-1.4\n%audit\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


def passthrough_convert(content: bytes, name: str) -> io.BytesIO:
    """Converter stand-in: a PDF passes unchanged, everything else becomes a minimal one-object PDF."""
    if bytes(content[:4]) == b"%PDF":
        return io.BytesIO(bytes(content))
    return io.BytesIO(MINIMAL_PDF)


def pdf_only_convert(content: bytes, name: str):
    """Converter stand-in used by the attacks: only PDFs pass, anything else is 'not a PDF' (ValueError)."""
    if bytes(content[:4]) == b"%PDF":
        return content
    raise ValueError("kein PDF")


# ---------------------------------------------------------------------------------------------------- input builders


def zbytes(entries, method=zipfile.ZIP_DEFLATED, prefix=b"") -> bytes:
    """zip from [(name, bytes)]."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for name, data in entries:
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 3, 4, 6))
            zi.compress_type = method
            z.writestr(zi, data)
    return prefix + b.getvalue()


def tarb(entries, mode="w") -> bytes:
    """tar from [(name, bytes)] (mode 'w', 'w:gz', 'w:bz2', 'w:xz')."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode) as t:
        for n, d in entries:
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return b.getvalue()


def tgz(entries) -> bytes:
    return tarb(entries, "w:gz")


EML_HEAD = b"From: a@b\r\nSubject: s\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"


def eml(parts: bytes, hdr: bytes = b"", ctype: bytes = b"multipart/mixed; boundary=BND", nl: bytes = b"\r\n") -> bytes:
    """A mail: From/Subject/MIME-Version + ``hdr`` + Content-Type ``ctype`` + blank line + ``parts``."""
    return (b"From: a@b" + nl + b"Subject: s" + nl + b"MIME-Version: 1.0" + nl + hdr + b"Content-Type: " + ctype + nl + nl + parts)


def pdf_part(boundary: bytes, name: bytes = b"A.pdf") -> bytes:
    import base64
    b64 = base64.encodebytes(PDF).replace(b"\n", b"\r\n")
    return (b"--" + boundary + b"\r\nContent-Type: application/pdf; name=\"" + name + b"\"\r\nContent-Disposition: attachment; filename=\""
            + name + b"\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64)


def msg_bytes(subject="S", body="b", attachments=()) -> Optional[bytes]:
    mf = load_msg_fixture()
    return mf.msg(subject, body, list(attachments)) if mf else None


# ---------------------------------------------------------------------------------------------------- result tree helpers


def flat(nodes, pre: str = "") -> List[str]:
    """Indented one-line-per-node listing of an extraction result (folders in [brackets], leaves with byte size)."""
    out: List[str] = []
    for n in nodes:
        if "children" in n:
            out.append(pre + "[" + n["name"] + "]")
            out += flat(n["children"], pre + "  ")
        elif "content" in n:
            c = n["content"]
            d = c.getvalue() if hasattr(c, "getvalue") else c
            out.append(pre + n["name"] + " (%dB)" % len(d))
        else:
            out.append(pre + "?" + str(n.get("name")))
    return out


def leaves_bytes(nodes) -> int:
    t = 0
    for n in nodes:
        if "children" in n:
            t += leaves_bytes(n["children"])
        elif "content" in n:
            c = n["content"]
            t += len(c.getbuffer()) if hasattr(c, "getbuffer") else len(c)
    return t


def count_leaves(nodes) -> int:
    return sum(1 for x in flat(nodes) if x.strip().endswith("B)"))


def stubs(nodes) -> List[str]:
    return [x for x in flat(nodes) if "nicht importierbar" in x]


def ser(nodes) -> List[Dict[str, Any]]:
    """Order-preserving JSON-able digest of a result tree (used by the corpus/fuzz differentials)."""
    import hashlib
    res: List[Dict[str, Any]] = []
    for n in nodes:
        if "children" in n:
            res.append({"F": n["name"], "c": ser(n["children"]), "k": sorted(n)})
        elif "content" in n:
            c = n["content"]
            d = c.getvalue() if hasattr(c, "getvalue") else bytes(c)
            res.append({"L": n["name"], "sha": hashlib.sha256(d).hexdigest()[:12], "n": len(d), "k": sorted(n)})
        else:
            res.append({"?": n.get("name"), "k": sorted(n)})
    return res


def flat_ser(tree, pre: str = "") -> List[str]:
    """Like :func:`flat` for a :func:`ser` digest."""
    out: List[str] = []
    for n in tree or []:
        if "F" in n:
            out.append(f"{pre}[{n['F']}]")
            out += flat_ser(n["c"], pre + "  ")
        elif "L" in n:
            out.append(f"{pre}{n['L']} ({n['n']}B {n['sha']})")
        else:
            out.append(f"{pre}?{n}")
    return out


# ---------------------------------------------------------------------------------------------------- measuring


class Hang(BaseException):
    """Raised by the alarm handler of :func:`measure` (BaseException: library code must not swallow it)."""


def _on_alarm(signum, frame):
    raise Hang()


def rss_mb() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


def measure(fn: Callable[[], Any], timeout: int = 60) -> Dict[str, Any]:
    """Run ``fn()`` once in THIS process with an alarm; report seconds, RSS growth (ru_maxrss delta, MiB) and the outcome.

    ``ok`` True -> ``res`` is the return value. ``ok`` False -> ``exc`` (class name or HANG(>Ns)), ``isValueError`` and ``msg``.
    Use one process per measurement (``run_isolated``): ru_maxrss never goes down."""
    signal.signal(signal.SIGALRM, _on_alarm)
    r0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    out: Dict[str, Any] = {}
    t = time.perf_counter()
    signal.alarm(timeout)
    try:
        res = fn()
        signal.alarm(0)
        out["ok"] = True
        out["res"] = res
    except Hang:
        out["ok"] = False
        out["exc"] = "HANG(>%ds)" % timeout
    except BaseException as e:           # noqa: BLE001 - the audit wants every outcome, including RecursionError/MemoryError
        signal.alarm(0)
        out["ok"] = False
        out["exc"] = type(e).__name__
        out["isValueError"] = isinstance(e, ValueError)
        out["msg"] = str(e)[:110]
    finally:
        signal.alarm(0)
    out["t"] = round(time.perf_counter() - t, 2)
    out["rss_mb"] = round((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - r0) / 1024)
    return out


def run_isolated(script: str, argv: List[str], timeout: int = 300, python: Optional[str] = None) -> Dict[str, Any]:
    """Run ``python3 -I script argv...`` in a child process (own address space, hard wall-clock limit).

    Returns ``{"rc", "wall", "killed", "results": [parsed 'RESULT {json}' lines], "stderr"}``. A crash (MemoryError kill,
    SIGSEGV, exceeding ``timeout``) is therefore a result, not an abort of the whole audit."""
    t0 = time.perf_counter()
    killed = False
    p = subprocess.Popen([python or sys.executable, "-I", script] + argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         cwd=tempfile.gettempdir())
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        killed = True
    results = []
    for line in out.decode("utf-8", "replace").splitlines():
        if line.startswith("RESULT "):
            try:
                results.append(json.loads(line[7:]))
            except ValueError:
                pass
    return {"rc": p.returncode, "wall": round(time.perf_counter() - t0, 2), "killed": killed, "results": results,
            "stderr": err.decode("utf-8", "replace")[-400:]}


def emit_result(obj: Dict[str, Any]) -> None:
    print("RESULT " + json.dumps(obj, ensure_ascii=False, default=str), flush=True)


# ---------------------------------------------------------------------------------------------------- misc


def rep(unit: str, n: int) -> str:
    """``unit`` repeated and cut to exactly ``n`` characters."""
    return (unit * (n // len(unit) + 1))[:n]


def pack_u32(*a: int) -> bytes:
    return struct.pack("<%dL" % len(a), *a)


def crc(b: bytes) -> int:
    return zlib.crc32(b)
