# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-1): the stdlib header parser is QUADRATIC in memory for a header made of many
RFC 2047 encoded words (``Subject: =?utf-8?q?a?= =?utf-8?q?a?= ...``): a 280 KB header costs 2.7 GB, a 700 KB one
gets the host killed by the kernel (no MemoryError to catch). Content-Type parameters blow up the same way and do
so already while PARSING. Any header whose raw value exceeds 16 KB is therefore read as empty / dropped.

The hostile mail runs in a CHILD process under ``RLIMIT_AS`` (Linux) so that a regression fails fast with a
MemoryError instead of taking the CI runner down; where that is unavailable (Windows/macOS) the child measures
its peak allocation with ``tracemalloc`` instead.
"""
import json
import subprocess
import sys
import textwrap

import pytest

_CHILD = textwrap.dedent('''
    import base64, io, json, os, sys
    sys.path.insert(0, {tests!r})
    from belegtool_archives import archives
    from helpers import create_valid_pdf

    mode, words = sys.argv[1], int(sys.argv[2])
    limited = False
    try:
        import resource
        if sys.platform.startswith("linux") and os.path.exists("/proc/self/status"):
            vm = int([l for l in open("/proc/self/status") if l.startswith("VmSize:")][0].split()[1]) * 1024
            resource.setrlimit(resource.RLIMIT_AS, (vm + 700 * 1024 * 1024, resource.RLIM_INFINITY))
            limited = True
    except ImportError:
        pass
    if not limited:
        import tracemalloc
        tracemalloc.start()

    W = b"=?utf-8?q?a?= " * words
    pdf = base64.encodebytes(create_valid_pdf()).decode().encode()
    if mode == "subject_and_filename":
        data = (b"From: a@b\\r\\nSubject: " + W + b"\\r\\nMIME-Version: 1.0\\r\\n"
                b"Content-Type: multipart/mixed; boundary=XX\\r\\n\\r\\n"
                b"--XX\\r\\nContent-Type: text/plain\\r\\n\\r\\nHallo\\r\\n"
                b"--XX\\r\\nContent-Type: application/pdf; name=a.pdf\\r\\n"
                b"Content-Disposition: attachment; filename=\\"" + W + b"\\"\\r\\n"
                b"Content-Transfer-Encoding: base64\\r\\n\\r\\n" + pdf + b"\\r\\n--XX--\\r\\n")
    elif mode == "content_type":
        data = (b"From: a@b\\r\\nSubject: x\\r\\nMIME-Version: 1.0\\r\\n"
                b"Content-Type: multipart/mixed; boundary=XX; name=" + W + b"\\r\\n\\r\\n"
                b"--XX\\r\\nContent-Type: text/plain\\r\\n\\r\\nHallo\\r\\n--XX--\\r\\n")
    else:  # forwarded mail: the hostile headers sit INSIDE the attached message
        inner = (b"From: c@d\\r\\nSubject: " + W + b"\\r\\nMIME-Version: 1.0\\r\\n"
                 b"Content-Type: multipart/mixed; boundary=YY\\r\\n\\r\\n"
                 b"--YY\\r\\nContent-Type: application/pdf; name=in.pdf\\r\\n"
                 b"Content-Disposition: attachment; filename=\\"" + W + b"\\"\\r\\n"
                 b"Content-Transfer-Encoding: base64\\r\\n\\r\\n" + pdf + b"\\r\\n--YY--\\r\\n")
        data = (b"From: a@b\\r\\nSubject: Fwd\\r\\nMIME-Version: 1.0\\r\\nContent-Type: multipart/mixed; boundary=XX\\r\\n\\r\\n"
                b"--XX\\r\\nContent-Type: message/rfc822\\r\\nContent-Disposition: attachment; filename=f.eml\\r\\n\\r\\n"
                + inner + b"\\r\\n--XX--\\r\\n")

    def flat(nodes):
        for n in nodes:
            yield n
            yield from flat(n.get("children", []))

    out = archives.extract_email_to_structure(
        data, convert_member=lambda c, n: io.BytesIO(c if n.endswith(".pdf") else create_valid_pdf()))
    res = {{"names": [n["name"] for n in flat(out)], "limited": limited}}
    if not limited:
        res["peak_mb"] = tracemalloc.get_traced_memory()[1] / 2**20
    print(json.dumps(res))
''')


def _run(mode, words=20000):
    import os
    tests_dir = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(tests_dir)
    env = dict(os.environ, PYTHONPATH=root + os.pathsep + os.environ.get("PYTHONPATH", ""))
    p = subprocess.run([sys.executable, "-c", _CHILD.format(tests=tests_dir), mode, str(words)],
                       capture_output=True, text=True, timeout=120, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    res = json.loads(p.stdout.strip().splitlines()[-1])
    if not res["limited"]:
        assert res["peak_mb"] < 300, res
    return res


def test_a_huge_subject_and_attachment_filename_cost_neither_memory_nor_the_attachment():
    names = _run("subject_and_filename")["names"]
    assert "a.pdf" in names, names                      # name falls back to the Content-Type ``name=``
    assert any(n.endswith(".txt") for n in names), names


def test_a_huge_content_type_is_harmless_while_parsing():
    names = _run("content_type")["names"]
    assert names and all("nicht importierbar" not in n and "Unbekannte" not in n for n in names), names


def test_a_forwarded_mail_with_hostile_headers_still_yields_its_attachment():
    names = _run("forwarded")["names"]
    assert "in.pdf" in names, names


def test_the_cap_only_touches_oversized_headers():
    from belegtool_archives import archives
    long_subject = "x" * 5000
    data = (f"From: a@b\r\nSubject: {long_subject}\r\n\r\nHallo\r\n").encode()
    names = [n["name"] for n in archives.extract_email_to_structure(
        data, convert_member=lambda c, n: __import__("io").BytesIO(b"%PDF-1.4"))]
    assert names and names[0].startswith("x" * 100), names
