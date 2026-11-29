# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6: tests for the survivors of a fresh operator-based mutation run (118 mutants of the round-5 head).

89 mutants were killed by the existing suite, 20 survivors are killed here (each verified by re-applying its mutation to a
copy of the tree and running this file), 9 survivors are equivalent and deliberately NOT tested:
- `grafted = True` as initial value in the repair loop: only runs the four passes instead of breaking early, the tried-set
  bounds the work either way (no behavioural difference).
- `continue` -> `pass` after `not isinstance(sub._payload, list)`: defensive; 30 000 random boundaries never produced a
  non-list graft.
- `_budget_for` `and` -> `or`: every internal call threads the SAME converter, so both operands are always equal.
- `head[4:10]` -> `head[4:11]` in the .msg sniffer: `head` is always `data[:10]`, the slices are identical.
- `find(marker, at + 1)` -> `at + 2`: a hit at at+1 would need the preceding `-` to be a line start, impossible.
- `isinstance(payload, list) and payload` -> `or`: the payload of a message/rfc822 part is always a list.
- `truncated` flag when over the cap: the caller tests `len(out) > limit` first, the flag is never read then.
- code page 65001 -> 65002: `cp65001` is a Python alias of utf-8, the entry is only a readability marker.
- `head[3:5].isdigit()`: the next conjunct already forces `head[4] == "1"`.
Not tested either (INFO): `_split_member_path("/")` returns the name "/" instead of "" - a degenerate member name that the
host cleans like every other member name."""
import io
import os
import subprocess
import sys
import tarfile
import zipfile
from email.parser import BytesParser

import pytest

from belegtool_archives import archives, rtf_deencap
from helpers import create_valid_pdf
from mail_support import Rec, flat
from r5_support import eml, names, pdf_part


def _part(header, body):
    return BytesParser(policy=archives._MAIL_POLICY).parsebytes(header + b"\r\n\r\n" + body)


# ---- Q3 Q10 Q19 Q43: single-quote handling of a file name -------------------------------------------------------------------
@pytest.mark.parametrize("value, expected", [("'a'", "a"), ("'x.pdf'", "x.pdf"), ("''", "''"), ("'", "'"),
                                             ("'x.pdf", "'x.pdf"), ("x.pdf'", "x.pdf'"), ("O'Brien.pdf", "O'Brien.pdf")])
def test_tidy_quotes_single_quote_cases(value, expected):
    assert archives._tidy_quotes(value) == expected


# ---- Q22 Q23 Q28 Q35 Q41: the repaired multipart keeps its own subtype ---------------------------------------------------------
@pytest.mark.parametrize("header, expected", [
    (b"Content-Type: multipart/related;", 'multipart/related; boundary="II"'),
    (b"Content-Type: multipart/alternative", 'multipart/alternative; boundary="II"'),
    (b"Content-Type: multipart;", 'multipart/mixed; boundary="II"'),
    (b"Content-Type: ;multipart/related", 'multipart/related; boundary="II"'),       # lax branch (maintype is not multipart)
])
def test_repair_keeps_the_subtype(header, expected):
    assert archives._repair_for(_part(header, b"--II\r\nx\r\n--II--\r\n")) == expected


# ---- Q27: only a (lax) multipart is repaired, never a text part whose body looks like boundary lines ----------------------
def test_a_text_part_with_boundary_lines_is_left_alone():
    part = _part(b"Content-Type: text/plain", b"--ZZ\r\nx\r\n--ZZ--\r\n")
    assert archives._repair_for(part) is None


# ---- Q56: a lax multipart that cannot be split gives exactly ONE placeholder (not also an attachment) -----------------------
def test_an_unsplittable_lax_multipart_is_only_a_placeholder():
    parts = ("--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
             "--B\r\nContent-Type: multipart\r\nContent-Disposition: attachment; filename=zz.pdf\r\n\r\nno boundary here\r\n--B--\r\n")
    out = names(eml('multipart/mixed; boundary="B"', parts))
    assert not any(n.startswith("zz.pdf") for n in out), out
    assert sum("Anhänge" in n for n in out) == 1, out


# ---- Q14: after the member cap the listing ends with ONE "Weitere Teile" ---------------------------------------------------
def test_the_listing_ends_at_the_cap_placeholder(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 4)
    unsplit = '--B\r\nContent-Type: multipart/mixed\r\n\r\nthere is no boundary in here at all\r\n'
    parts = ("--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + "".join(pdf_part("B", f"p{i}.pdf") for i in range(3))
             + unsplit + pdf_part("B", "late1.pdf") + pdf_part("B", "late2.pdf"))
    out = names(eml('multipart/mixed; boundary="B"', parts + "--B--\r\n"))
    assert sum("Weitere Teile" in n for n in out) == 1, out


# ---- Q84 Q90: every nesting level costs exactly one level of the TOTAL folder depth --------------------------------------------
def _nested_zips(levels):
    blob = _zip({"doc.pdf": create_valid_pdf(pages=1)})
    for i in range(levels):
        blob = _zip({f"l{i}.zip": blob})
    return blob


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in members.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_nested_zips_count_one_folder_level_each(monkeypatch):
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 9)
    out = list(flat(archives.extract_zip_to_structure(_nested_zips(6))))
    assert any(n.endswith("doc.pdf") for n in out) and not any("zu tief" in n for n in out), out


def test_forwarded_mails_count_one_folder_level_each(monkeypatch):
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 5)
    blob = b"From: i@x\r\nSubject: l7\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
    for i in range(6, 0, -1):
        blob = ((b"From: i@x\r\nSubject: l%d\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B%d\r\n\r\n"
                 b"--B%d\r\nContent-Type: message/rfc822\r\n\r\n") % (i, i, i)) + blob + (b"\r\n--B%d--\r\n" % i)
    out = list(flat(archives.extract_email_to_structure(blob, convert_member=Rec())))
    assert any("zu tief verschachtelt" in n for n in out), out


# ---- Q94: a gz tar whose stream inflates past the 1 MiB read chunk ---------------------------------------------------------------
def test_a_gz_tar_larger_than_one_inflate_chunk_is_read_whole():
    buf = io.BytesIO()
    big = b"%PDF-1.4 " + os.urandom(3_000_000)
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for n, d in (("big.pdf", big), ("small.pdf", b"%PDF-1.4 x")):
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    out = archives.extract_tar_to_structure(buf.getvalue(), convert_member=lambda c, n: io.BytesIO(c))
    assert [n["name"] for n in out] == ["big.pdf", "small.pdf"]
    assert out[0]["content"].getvalue() == big


# ---- Q70: without the optional extra the package imports and .msg degrades (the real ImportError branch) --------------------
def test_import_without_olefile_degrades_msg():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = ("import sys\nsys.path.insert(0, %r)\nsys.modules['olefile'] = None\nsys.modules['compressed_rtf'] = None\n"
            "import belegtool_archives\nfrom belegtool_archives import msg_reader\n"
            "assert msg_reader.AVAILABLE is False\n"
            "try:\n    belegtool_archives.extract_email_to_structure(b'\\xd0\\xcf\\x11\\xe0\\xa1\\xb1\\x1a\\xe1' + bytes(600))\n"
            "except ValueError as e:\n    assert 'nicht installiert' in str(e), e\nelse:\n    raise SystemExit('no ValueError')\n") % root
    done = subprocess.run([sys.executable, "-I", "-W", "error", "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-1500:]


# ---- Q45 Q101 Q117: RTF de-encapsulation details -------------------------------------------------------------------------------
def test_a_starred_destination_that_is_not_htmltag_is_dropped_from_html():
    rtf = b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 {\\*\\generator Riched20 10.0;}{\\*\\htmltag64 <p>}x{\\*\\htmltag <b>}}"
    assert rtf_deencap.deencapsulate(rtf) == ("html", b"<p>x<b>")


def test_only_the_fallback_after_a_unicode_escape_is_skipped():
    rtf = b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 {\\*\\htmltag64 <p>}a\\u8364\\'80b\\'e4 c}"
    assert rtf_deencap.deencapsulate(rtf) == ("html", b"<p>a&#8364;b\xe4 c")


def test_a_starred_unicode_escape_does_not_swallow_the_next_hex_byte():
    rtf = b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 {\\*\\htmltag64 <p>}{\\*\\u8364}\\'e4 c}"
    assert rtf_deencap.deencapsulate(rtf) == ("html", b"<p>\xe4 c")


# ---- Q84: a mail container nested in a container (a file named *.eml) also costs exactly one folder level ---------------------
def test_nested_eml_files_count_one_folder_level_each(monkeypatch):
    import base64
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 9)
    blob = b"From: i@x\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
    for i in range(5):
        blob = (b"From: i@x\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
                b"Content-Type: application/octet-stream; name=n%d.eml\r\nContent-Disposition: attachment; filename=n%d.eml\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n" % (i, i) + base64.encodebytes(blob) + b"\r\n--B--\r\n")
    out = list(flat(archives.extract_email_to_structure(blob, convert_member=Rec())))
    assert not any("zu tief" in n for n in out) and any(n.endswith("s.txt") for n in out), out


# ---- Q84 (line 178): the same for tar nested in tar -------------------------------------------------------------------------------
def test_nested_tars_count_one_folder_level_each(monkeypatch):
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 9)

    def tar(name, data):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    blob = tar("doc.pdf", create_valid_pdf(pages=1))
    for i in range(6):
        blob = tar(f"l{i}.tar", blob)
    out = list(flat(archives.extract_tar_to_structure(blob)))
    assert any(n.endswith("doc.pdf") for n in out) and not any("zu tief" in n for n in out), out
