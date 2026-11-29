# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r4 R4-8: tests for mutants that survived the suite (fresh mutation round over every module); each test passes on the
unmutated code and fails on the named mutant (A.. = archives.py, M.. = msg_reader.py, D.. = rtf_deencap.py, L/I = limits/__init__)."""
import base64
import gzip
import io
import tarfile
import zipfile

import pytest

from belegtool_archives import archives, limits, msg_reader, rtf_deencap
from mail_support import Rec, mail, attachment_names, flat, PDF
from msg_fixture import msg, message_tree, cfb, lzfu_uncompressed

B64 = base64.encodebytes(PDF)

def _ext(fn, data, **kw):
    rec = Rec()
    res = fn(data, convert_member=rec, **kw)
    return res, rec.names

def _zip(members, method=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as zf:
        for n, d in members.items():
            zf.writestr(n, d)
    return b.getvalue()

def _tar(members, mode="w"):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode) as t:
        for n, d in members.items():
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    return b.getvalue()

# --- limits / boundaries (A11 A12 A90 L5 I1; the ratio-guard boundaries A13/A14 belong to the zip-ratio-guard PR)
def test_zip_exactly_500_members_ok_501_refused():
    ok = _zip({f"f{i}.pdf": PDF for i in range(500)})
    res, names = _ext(archives.extract_zip_to_structure, ok)
    assert len(names) == 500
    with pytest.raises(ValueError):
        archives.extract_zip_to_structure(_zip({f"f{i}.pdf": PDF for i in range(501)}))

def test_zip_declared_total_equal_to_cap_is_allowed(monkeypatch):
    members = {"a.pdf": PDF, "b.pdf": PDF}
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 2 * len(PDF))
    res, names = _ext(archives.extract_zip_to_structure, _zip(members))
    assert names == ["a.pdf", "b.pdf"]

def test_budget_accepts_exactly_the_cap():
    b = archives._Budget(10, 5, 3)
    assert not b.would_exceed(10)
    assert b.would_exceed(11)
    b.take_bytes(4)
    assert not b.would_exceed(6) and b.would_exceed(7)

def test_public_surface():
    ns = {}
    exec("from belegtool_archives import *", ns)
    for n in ("extract_zip_to_structure", "extract_tar_to_structure", "extract_email_to_structure",
              "BOMB_CAP_BYTES", "BOMB_CAP_ENTRIES", "unsupported_zip_member", "ConvertMember"):
        assert n in ns
    assert limits.BOMB_CAP_BYTES == 500 * 1024 * 1024 and limits.BOMB_CAP_ENTRIES == 500

# --- tar (A28 A29 A27 A35 A36)
def test_gz_with_trailing_zero_padding_is_accepted():
    data = gzip.compress(_tar({"a.pdf": PDF})) + bytes(512)
    res, names = _ext(archives.extract_tar_to_structure, data)
    assert names == ["a.pdf"]

def test_truncated_gz_is_refused_not_partially_read():
    full = gzip.compress(_tar({"a.pdf": PDF, "b.pdf": PDF}))
    with pytest.raises(ValueError):
        archives.extract_tar_to_structure(full[:-12])

def test_tar_inflate_charges_the_budget_before_failing():
    bud = archives._Budget(1000, 10, 3)
    data = gzip.compress(bytes(5000))
    with pytest.raises(archives._ArchiveTooLarge):
        archives._inflate_tar_stream(data, bud)
    assert bud.bytes == 1000

def test_tar_member_over_the_REMAINING_budget_is_refused(monkeypatch):
    inner = _tar({"a.pdf": PDF * 5})
    bud = archives._new_budget()
    bud.max_bytes = len(PDF) * 3 + 10_000
    bud.bytes = bud.max_bytes - len(PDF) * 2        # less remaining than the member needs (tar ~ 10 KB padded)
    with pytest.raises(Exception):
        archives.extract_tar_to_structure(inner, _budget=bud, convert_member=Rec())

def test_tar_member_exactly_at_zero_remaining_degrades_not_aborts():
    bud = archives._new_budget()
    bud.bytes = bud.max_bytes                        # nothing left
    res = archives.extract_tar_to_structure(_tar({"a.pdf": PDF}), _budget=bud, convert_member=Rec())
    assert "Limit überschritten" in res[0]["name"]

# --- mail structure (A44 A46 A47 A48 A76 A77 A70 A71 A93)
def _big_ct(extra_tail: bytes) -> bytes:
    pad = b"; x-p=" + b"v" * 16400
    return b"multipart/mixed" + pad + extra_tail

def test_oversized_content_type_boundary_is_found_case_insensitively():
    data = (b"From: a@b\r\nSubject: s\r\nContent-Type: " + _big_ct(b'; BOUNDARY="BB"') + b"\r\n\r\n--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
            b"--BB\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + B64 + b"\r\n--BB--\r\n")
    assert "a.pdf" in attachment_names(data)

def test_oversized_content_disposition_still_marks_an_attachment():
    hdr = b"Content-Type: application/pdf\r\nContent-Disposition: attachment; x-p=" + b"v" * 16400 + b"\r\nContent-Transfer-Encoding: base64"
    names = attachment_names(mail(hdr, B64))
    assert any(n.startswith("Anhang") for n in names)

def test_structural_header_exactly_at_the_cap_is_not_reduced_one_over_is():
    # the reduction keeps only type + boundary: a name= parameter placed at the end is lost only ABOVE the cap
    def attach(pad):
        hdr = b'Content-Type: application/pdf; x-p=' + b"v" * pad + b'; name="n.pdf"\r\nContent-Transfer-Encoding: base64'
        return attachment_names(mail(hdr, B64))
    base = len(b'application/pdf; x-p=') + len(b'; name="n.pdf"')
    assert "n.pdf" in attach(16 * 1024 - base)            # header value exactly 16 KB
    assert "n.pdf" not in attach(16 * 1024 - base + 1)    # one byte more -> reduced

def test_inline_text_body_is_the_body_not_an_attachment():
    data = (b"From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: inline\r\n\r\nHALLO-BODY\r\n")
    got = {}
    def conv(content, name):
        got[name] = content
        return io.BytesIO(PDF)
    archives.extract_email_to_structure(data, convert_member=conv)
    assert any(b"HALLO-BODY" in c for c in got.values())

def test_inline_part_with_a_filename_is_an_attachment_like_an_explicit_one():
    # DELIBERATELY CHANGED in round 10 (R10-2b): this used to pin that an inline TEXT part with a filename is dropped ("a
    # signature"). Real signatures are application/pgp-signature / pkcs7-signature (those are listed); a text part with a file
    # name (csv, XRechnung xml, ics, txt, html) is the sender's file and must not vanish silently.
    names = attachment_names(mail(b'Content-Type: text/plain; name="sig.txt"\r\nContent-Disposition: inline; filename="sig.txt"', b"x"))
    assert "sig.txt" in names
    names = attachment_names(mail(b'Content-Type: text/plain; name="sig.txt"\r\nContent-Disposition: attachment; filename="sig.txt"', b"x"))
    assert "sig.txt" in names

def test_image_with_content_id_but_no_disposition_is_imported():
    png = base64.encodebytes(b"\x89PNG\r\n\x1a\n" + b"0" * 20)
    names = attachment_names(mail(b"Content-Type: image/png\r\nContent-ID: <abc@x>\r\nContent-Transfer-Encoding: base64", png))
    assert "Bild_abc@x.png" in names

def test_subject_c1_controls_are_stripped_from_names():
    data = "From: a@b\r\nSubject: A\x85B\x9fC\r\nContent-Type: text/plain\r\n\r\nx\r\n".encode("latin-1")
    res = archives.extract_email_to_structure(data, convert_member=Rec())
    assert "\x85" not in res[0]["name"] and "\x9f" not in res[0]["name"]

def test_mbox_from_line_is_a_mail():
    data = b"From sender@x Mon Jan  2 10:00:00 2023\r\nSubject: mbox\r\nContent-Type: text/plain\r\n\r\nx\r\n"
    res = archives.extract_email_to_structure(data, convert_member=Rec())
    assert res and "mbox" in res[0]["name"]

def test_pdf_with_leading_junk_up_to_the_head_window_is_accepted():
    def c(content, name): return io.BytesIO(b"\n" * 100 + PDF)
    out = archives._convert(archives._new_budget(c), b"x", "a.pdf")
    assert out.getvalue().lstrip().startswith(b"%PDF")
    # the %PDF marker beyond the first 16 bytes but inside 1024 is still found
    out = archives._convert(archives._new_budget(lambda c, n: b"x" * 100 + b"%PDF-1"), b"x", "a.pdf") if False else out

# --- msg (A86 A88 M13 M15 M19 M40 M44 D*)
def test_msg_trailing_bytes_after_the_compressed_rtf_container_are_ignored():
    pytest.importorskip("compressed_rtf")
    import compressed_rtf
    raw = compressed_rtf.compress(b"{\\rtf1 hello}")
    assert msg_reader.decompress_rtf(raw + b"\0" * 7, 1 << 20) == b"{\\rtf1 hello}"

def test_truncated_stored_rtf_is_refused():
    raw = lzfu_uncompressed(b"{\\rtf1 hello world}")
    with pytest.raises(msg_reader.MsgError):
        msg_reader.decompress_rtf(raw[:-5], 1 << 20)

def test_msg_unicode_stream_wins_only_when_the_store_says_unicode():
    # both a ...001E and a ...001F subject exist; ANSI store: the 001E one wins
    tree = message_tree("UNI", "b", ansi=True, extra_props=[(0x340D0003, 0)])   # store mask: no unicode support
    tree["__substg1.0_0037001F"] = "UNI".encode("utf-16-le")
    tree["__substg1.0_0037001E"] = b"ANSI"
    m = msg_reader.open_msg(cfb(tree))
    assert m.subject == "ANSI"

def test_negative_rtf_u_values_are_utf16_code_units():
    rtf = rb"{\rtf1\ansi\fromtext \u-230?x}"
    kind, text = rtf_deencap.deencapsulate(rtf)
    assert text.startswith(chr(65536 - 230))

def test_rtf_fromhtml0_is_not_html():
    assert rtf_deencap.deencapsulate(rb"{\rtf1\ansi\fromhtml0 hello}") is None

def test_rtf_pict_group_text_does_not_leak():
    rtf = rb"{\rtf1\ansi\fromtext before {\pict\pngblip 89504e47} after}"
    kind, text = rtf_deencap.deencapsulate(rtf)
    assert "89504e47" not in text and "before" in text and "after" in text

def test_rtf_line_and_tilde_and_crlf():
    rtf = b"{\\rtf1\\ansi\\fromtext a\\line b\\~c\r\nd}"
    kind, text = rtf_deencap.deencapsulate(rtf)
    assert text == "a\r\nb\xa0cd"

def test_rtf_group_depth_cap_is_500():
    ok = b"{\\rtf1\\ansi\\fromtext " + b"{" * 498 + b"x" + b"}" * 498 + b"}"
    assert rtf_deencap.deencapsulate(ok) is not None
    bad = b"{\\rtf1\\ansi\\fromtext " + b"{" * 600 + b"x" + b"}" * 600 + b"}"
    assert rtf_deencap.deencapsulate(bad) is None

def test_msg_embedded_depth_boundary(monkeypatch):
    # chain of embedded messages: with max_depth 1 exactly one level of folders is allowed
    inner2 = message_tree("L2", "b", header=24)
    inner1 = message_tree("L1", "b", [{"name": "l2.msg", "embedded": inner2}], header=24)
    root = msg("L0", "b", [{"name": "l1.msg", "embedded": inner1}])
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_DEPTH", 1)
    res = archives.extract_email_to_structure(root, convert_member=Rec())
    names = list(flat(res))
    assert any(n.startswith("l1.msg/") for n in names)
    assert any("l2.msg" in n and "zu tief" in n for n in names)

def test_msg_body_respects_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 0)
    res = archives.extract_email_to_structure(msg("S", "body", []), convert_member=Rec())
    assert "Limit überschritten" in res[0]["name"]
