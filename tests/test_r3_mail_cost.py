# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3, R3-1 / R3-5: what a mail's headers COST, and what the header cap keeps.

R3-1: ``policy.default`` re-ran the structured-header parser ~11x per part (150 ms for a 15 KB Content-Type, ~6-10 s
per MB of mail). The mail parser reads headers as plain strings now (compat32).
R3-5 + the exemption of the structural headers (Content-Type, Content-Disposition, Content-Transfer-Encoding,
MIME-Version) from the 16 KB cap: they are not dropped (a multipart mail would become one text body) but REDUCED, because
the stdlib's parameter parser is quadratic in some versions (Python 3.12.3: 800 KB of ``;`` after one ``"`` runs for
minutes). The hostile mails run in a child process with a timeout, so a regression fails fast instead of hanging CI.
"""
import base64
import io
import os
import subprocess
import sys
import textwrap
import time

import pytest

from belegtool_archives import archives
from mail_support import PDF, Rec, attachment_names, flat, mail

WORDS = " ".join("=?utf-8?q?a?=" for _ in range(1100))                # 15 KB: under the cap, very expensive to parse


def test_r31_structured_headers_are_never_run_through_the_registry_parser(monkeypatch):
    """Make the registry parser unreachable: the import must still work (it is not used at all)."""
    from email import _header_value_parser as hvp

    def boom(*a, **k):
        raise AssertionError("structured header parser used")

    monkeypatch.setattr(hvp, "get_parameter", boom)
    monkeypatch.setattr(hvp, "parse_content_type_header", boom)
    parts = b"".join(b"--BB\r\nContent-Type: application/pdf; name=\"%s%d.pdf\"\r\n\r\nx\r\n" % (WORDS.encode(), i)
                     for i in range(20))
    data = (b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n" + parts + b"--BB--\r\n")
    assert sum(1 for n in attachment_names(data) if n.endswith(".pdf")) == 20


def test_r31_many_parts_with_large_headers_are_cheap():
    parts = b"".join(b"--BB\r\nContent-Type: text/plain; name=\"%s\"\r\n\r\nx\r\n" % WORDS.encode() for _ in range(60))
    data = (b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n" + parts + b"--BB--\r\n")
    t = time.time()
    archives.extract_email_to_structure(data, convert_member=Rec())
    assert time.time() - t < 5.0                                         # was ~10 s (178 ms per part) with policy.default


_HOSTILE = textwrap.dedent('''
    import io, sys, time
    sys.path.insert(0, {tests!r})
    from belegtool_archives import archives
    from mail_support import PDF
    where, kind, size = sys.argv[1], sys.argv[2], int(sys.argv[3])
    junk = {{"semicolons": b'x="' + b";" * size,              # one open quote, then ';' for ever (quadratic on 3.12.3)
             "params": b";".join(b"p%d=v" % i for i in range(size // 8))}}[kind]
    top, att, disp = b"multipart/mixed; boundary=BB", b"application/pdf; name=r.pdf", b"attachment; filename=cd.pdf"
    if where == "root":   top += b"; " + junk
    if where == "ct":     att += b"; " + junk
    if where == "cd":     disp += b"; " + junk
    data = (b"From: a@b\\r\\nSubject: s\\r\\nContent-Type: " + top + b"\\r\\n\\r\\n--BB\\r\\nContent-Type: text/plain\\r\\n\\r\\nhi\\r\\n"
            b"--BB\\r\\nContent-Type: " + att + b"\\r\\nContent-Disposition: " + disp + b"\\r\\n\\r\\nx\\r\\n--BB--\\r\\n")
    t = time.time()
    out = archives.extract_email_to_structure(data, convert_member=lambda c, n: io.BytesIO(PDF))
    print(round(time.time() - t, 2), sorted(n["name"] for n in out))
''')


@pytest.mark.parametrize("where", ["root", "ct", "cd"])
@pytest.mark.parametrize("kind", ["semicolons", "params"])
def test_r31_a_700_kb_structural_header_costs_neither_cpu_nor_the_attachment(where, kind):
    tests_dir = os.path.dirname(os.path.abspath(__file__))
    env = dict(os.environ, PYTHONPATH=os.path.dirname(tests_dir) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    p = subprocess.run([sys.executable, "-c", _HOSTILE.format(tests=tests_dir), where, kind, "700000"],
                       capture_output=True, text=True, timeout=60, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    seconds, names = p.stdout.strip().splitlines()[-1].split(" ", 1)
    assert float(seconds) < 10.0, p.stdout
    assert "s.txt" in names, names                                       # the multipart structure survived (R3-5)
    assert ("cd.pdf" in names) == (where != "cd"), names                 # a name inside an absurd header is not read


def test_r35_a_content_type_above_the_cap_keeps_the_multipart_structure():
    params = b";".join(b"p%d=v" % i for i in range(3500))                # 27 KB
    data = (b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed;" + params + b"; boundary=BB\r\n\r\n"
            b"--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n--BB\r\nContent-Type: application/pdf; name=r.pdf\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(PDF) + b"\r\n--BB--\r\n")
    seen = {}
    archives.extract_email_to_structure(data, convert_member=lambda c, n: (seen.__setitem__(n, c), io.BytesIO(PDF))[1])
    assert "r.pdf" in seen and any(b"hi" in v for k, v in seen.items() if k.endswith(".txt")), seen.keys()


@pytest.mark.parametrize("boundary", ['"BB"', "BB"])
def test_r35_the_reduced_content_type_keeps_type_and_boundary(boundary):
    value = "multipart/mixed; " + "x=" + "y" * 20000 + "; boundary=" + boundary
    reduced = archives._reduced_structure_header(value)
    assert reduced == 'multipart/mixed; boundary="BB"'
    assert archives._reduced_structure_header("text/plain; " + "z" * 20000) == "text/plain"
    assert archives._reduced_structure_header("attachment; " + ";" * 20000) == "attachment"


# --- the move to raw string headers must not change what names/bodies the importer produces -----------------------------

@pytest.mark.parametrize("headers, expected", [
    (b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="R\xc3\xbcge \xe2\x82\xac.pdf"', "Rüge €.pdf"),
    (b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="R\xfcge.pdf"', "Rüge.pdf"),
    (b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename*=utf-8''R%C3%BCge%20%E2%82%AC.pdf",
     "Rüge €.pdf"),
    (b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename*0*=utf-8''R%C3%BC; filename*1*=ge.pdf",
     "Rüge.pdf"),
    (b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename*0="Ru"; filename*1="ge.pdf"', "Ruge.pdf"),
    (b'Content-Type: application/pdf; name="=?utf-8?q?R=C3=BCge_=E2=82=AC.pdf?="', "Rüge €.pdf"),
    (b'Content-Type: application/pdf; name="=?iso-8859-1?q?R=FCge.pdf?="', "Rüge.pdf"),
    (b'Content-Type: application/pdf; name="=?utf-8?b?UsO8Z2Uu?= =?utf-8?q?pdf?="', "Rüge.pdf"),
    (b'Content-Type: APPLICATION/PDF; NAME="UP.pdf"', "UP.pdf"),
    (b"Content-Type: application/pdf;name=nospace.pdf", "nospace.pdf"),
])
def test_r31_attachment_names_decode_as_before(headers, expected):
    assert expected in attachment_names(mail(headers)), expected


def test_r31_a_text_attachment_before_the_body_is_not_taken_as_the_body():
    """compat32 headers carry no parsed Content-Disposition: ``is_attachment`` must still tell an attached .txt from the body."""
    data = (b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n"
            b"--BB\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=notes.txt\r\n\r\nATTACHED\r\n"
            b"--BB\r\nContent-Type: text/plain\r\n\r\nTHE-BODY\r\n--BB--\r\n")
    seen = {}
    archives.extract_email_to_structure(data, convert_member=lambda c, n: (seen.__setitem__(n, c), io.BytesIO(PDF))[1])
    assert "notes.txt" in seen and b"ATTACHED" in seen["notes.txt"], seen.keys()
    body = [v for k, v in seen.items() if k != "notes.txt"]
    assert body and b"THE-BODY" in body[0] and b"ATTACHED" not in body[0], seen
