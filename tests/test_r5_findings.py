# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 5, findings R5-1 .. R5-6 as reproductions. Each test is a strict ``xfail`` while its
fix is not in (``OPEN``): the suite stays green, and the fix commit removes the id from ``OPEN`` -- a fixed bug whose
marker is left behind turns red (strict).

Mutants judged EQUIVALENT in round 5 (no test can tell them apart; reasoning checked in the code):
N19/N35/N36 (moot or a pure shortcut after the per-part repair), N37 (subtype length cap: any non-special subtype behaves like
``mixed``), N52 (``utf8`` is a native Python codec alias), P2 (every storage is its own ``listdir`` entry, indexing only the
last component yields the same index), P20 (a tag with a 001F stream always has a 001E stream too: same order), X10 (the boundary
parameter kept on a non-multipart is never read). N57 (zip ratio edge) belongs to PR #1."""
import io
import zipfile

import pytest

from belegtool_archives import archives
from r5_support import eml, pdf_part, names

OPEN = {"R5-1", "R5-2", "R5-3", "R5-4", "R5-5", "R5-6"}


def xf(ident):
    if ident in OPEN:
        return pytest.mark.xfail(strict=True, reason="audit round 5 " + ident)
    return lambda f: f


def _mixed(*parts):
    return eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: text/plain\r\n\r\nx\r\n" + "".join(parts) + "--B--\r\n")


# ---- R5-1: RFC 2231 file name beats the plain fallback when both are present -----------------------------------------------
@xf("R5-1")
@pytest.mark.parametrize("disp", [
    "attachment; filename*=UTF-8''%C3%9Cbersicht.pdf; filename=\"Ubersicht.pdf\"",
    "attachment; filename=\"Ubersicht.pdf\"; filename*=UTF-8''%C3%9Cbersicht.pdf",
    "attachment; filename*0*=UTF-8''%C3%9Cbers; filename*1*=icht.pdf; filename=\"Ubersicht.pdf\"",
])
def test_the_rfc2231_file_name_wins_over_the_ascii_fallback(disp):
    assert "Übersicht.pdf" in names(_mixed(pdf_part("B", disp=disp)))


@xf("R5-1")
def test_rfc2231_with_language_tag_and_latin1_beats_the_fallback():
    disp = "attachment; filename*=iso-8859-1'de'%FCbersicht.pdf; filename=\"u.pdf\""
    assert "übersicht.pdf" in names(_mixed(pdf_part("B", disp=disp)))


# ---- R5-6: sloppy quoting of a file name (policy.default tokenised these tolerantly, compat32 hands the junk through) --------
@xf("R5-6")
@pytest.mark.parametrize("disp", [
    "attachment; filename='x.pdf'",
    'attachment; filename=x.pdf"',
    'attachment; filename="x.pdf',
    'attachment; filename="x.pdf" size=3',
])
def test_a_sloppily_quoted_file_name_keeps_its_extension(disp):
    assert "x.pdf" in names(_mixed(pdf_part("B", disp=disp)))


# ---- R5-2: repairs are per part, not per raw Content-Type value ---------------------------------------------------------------
def _same_raw(ct):
    inner = f"Content-Type: {ct}\r\n\r\n" + pdf_part("IN", "inner.pdf") + "--IN--\r\n"
    return eml(ct, pdf_part("OUT", "outer.pdf") + f"--OUT\r\n{inner}--OUT--\r\n")


@xf("R5-2")
@pytest.mark.parametrize("ct", ["multipart/mixed", "multipart/mixed;"])
def test_the_inner_attachments_of_a_nested_multipart_with_the_same_raw_header_survive(ct):
    got = names(_same_raw(ct))
    assert {"outer.pdf", "inner.pdf"} <= set(got), got


@xf("R5-2")
@pytest.mark.parametrize("ct", ["multipart/mixed", "multipart/mixed;"])
def test_sibling_multiparts_with_the_same_raw_header_are_each_repaired(ct):
    kids = "".join(f"--OUT\r\nContent-Type: {ct}\r\n\r\n" + pdf_part(f"IN{i}", f"in{i}.pdf") + f"--IN{i}--\r\n" for i in (1, 2))
    got = names(eml(ct, pdf_part("OUT", "outer.pdf") + kids + "--OUT--\r\n"))
    assert {"outer.pdf", "in1.pdf", "in2.pdf"} <= set(got), got


# ---- R5-3: an unsplit-multipart placeholder is never dropped silently at the member cap -------------------------------------
UNSPLIT = '--B\r\nContent-Type: multipart/mixed\r\n\r\nthere is no boundary in here at all\r\n'


@xf("R5-3")
def test_an_unsplit_multipart_after_the_cap_is_reported_not_dropped(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 4)         # body + 3 pdf use the whole cap
    parts = "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + "".join(pdf_part("B", f"p{i}.pdf") for i in range(3)) + UNSPLIT
    out = names(eml('multipart/mixed; boundary="B"', parts + "--B--\r\n"))
    assert any("Weitere Teile" in n for n in out) and not any("Anhänge" in n for n in out), out


# ---- R5-4: RFC 2046 allows 70 boundary characters --------------------------------------------------------------------------
@xf("R5-4")
@pytest.mark.parametrize("length", [68, 69, 70])
def test_sniffer_accepts_a_boundary_up_to_the_rfc_limit(length):
    b = "b" * length
    assert archives._sniff_boundary(f"--{b}\r\nContent-Type: text/plain\r\n\r\nx\r\n--{b}--\r\n") == b


# ---- R5-5: a zip with an unsupported "version needed to extract" is the documented ValueError --------------------------------
@xf("R5-5")
def test_a_zip_with_an_unsupported_extract_version_is_the_documented_value_error():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.pdf", b"%PDF-1.4 x")
    raw = bytearray(b.getvalue())
    raw[raw.index(b"PK\x01\x02") + 6] = 255                                  # "version needed to extract" 25.5
    with pytest.raises(ValueError, match="Ungültiges ZIP-Archiv"):
        archives.extract_zip_to_structure(bytes(raw), convert_member=lambda c, n: b"%PDF-" + c)
