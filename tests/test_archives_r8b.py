# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""R8b: nameless parts, content-type extensions/dispatch, %PDF check on mail paths, body-less EML,
MSG body budget, MSG stub counting, MIME part pre-scan, deep MIME nesting."""
import base64
import io
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
from msg_fixture import msg

PDF = b"%PDF-1.4\n%x\n"
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 40


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _zip(name="a.pdf"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, PDF)
    return buf.getvalue()


def _part(headers: bytes, payload: bytes) -> bytes:
    b64 = base64.encodebytes(payload)
    return (b"--B\r\n" + headers + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64)


def _mixed(*parts: bytes, body=True) -> bytes:
    raw = b"Subject: S\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
    if body:
        raw += b"--B\r\nContent-Type: text/plain\r\n\r\nBody\r\n"
    return raw + b"".join(parts) + b"--B--\r\n"


# ---- 1: nameless non-text parts are attachments ----
def test_nameless_pdf_is_processed():
    nodes = archives.extract_email_to_structure(_mixed(_part(b"Content-Type: application/pdf", PDF)))
    leaf = [n for n in nodes if n["name"] == "namenloser Anhang 2026-11-29 07-15-42.pdf"]
    assert leaf and leaf[0]["content"].getvalue() == PDF, _names(nodes)


def test_nameless_zip_is_recursed():
    nodes = archives.extract_email_to_structure(_mixed(_part(b"Content-Type: application/zip", _zip())))
    z = [n for n in nodes if n["name"] == "namenloser Anhang 2026-11-29 07-15-42.zip"]
    assert z and [c["name"] for c in z[0]["children"]] == ["a.pdf"], _names(nodes)


def test_nameless_empty_payload_is_stub():
    raw = _mixed(b"--B\r\nContent-Type: application/pdf\r\n\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf – nicht importierbar (leer)" in names, names


# ---- 2: extension from the content type ----
@pytest.mark.parametrize("ctype,ext", [("image/gif", ".gif"), ("image/webp", ".webp"),
                                       ("image/jpeg", ".jpg"), ("image/png", ".png")])
def test_cid_and_nameless_image_extension(ctype, ext):
    raw = _mixed(_part(b"Content-Type: " + ctype.encode() + b"\r\nContent-ID: <logo@x>", JPEG),
                 _part(b"Content-Type: " + ctype.encode(), JPEG))
    names = _names(archives.extract_email_to_structure(raw))
    # both are nameless: the cid no longer shows up in the name (owner decision 2026-11-29)
    stem = "namenloser Anhang 2026-11-29 07-15-42"
    assert stem + ext in names and f"{stem} (2){ext}" in names, names


def test_ext_helper_fallbacks():
    assert archives._ext_for_ctype("application/x-unknown-thing") == ".bin"
    assert archives._ext_for_ctype("image/gif") == ".gif"
    assert archives._ext_for_ctype("application/zip") == ".zip"
    assert archives._ext_for_ctype("") == ".bin"


def test_nameless_unknown_type_gets_bin():
    raw = _mixed(_part(b"Content-Type: application/x-unknown-thing", b"data"))
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("namenloser Anhang 2026-11-29 07-15-42.bin") for n in names), names


def test_dotless_filename_uses_ctype_ext():
    raw = _mixed(_part(b"Content-Type: image/gif\r\nContent-Disposition: attachment; filename=Scan", JPEG))
    names = _names(archives.extract_email_to_structure(raw))
    assert "Scan.gif" in names, names


# ---- 3: dispatch by content type when the extension is unusable ----
@pytest.mark.parametrize("ctype", ["application/zip", "application/x-zip-compressed"])
def test_unusable_extension_zip_is_recursed(ctype):
    raw = _mixed(_part(b"Content-Type: " + ctype.encode()
                       + b"\r\nContent-Disposition: attachment; filename=Belege.2024", _zip()))
    nodes = archives.extract_email_to_structure(raw)
    z = [n for n in nodes if n["name"] == "Belege.2024.zip"]
    assert z and [c["name"] for c in z[0]["children"]] == ["a.pdf"], _names(nodes)


def test_known_extension_not_renamed():
    raw = _mixed(_part(b"Content-Type: application/zip\r\nContent-Disposition: attachment; filename=x.pdf", PDF))
    names = _names(archives.extract_email_to_structure(raw))
    assert "x.pdf" in names and "x.pdf.zip" not in names, names


def test_unusable_extension_octet_stream_untouched():
    raw = _mixed(_part(b"Content-Type: application/octet-stream\r\n"
                       b"Content-Disposition: attachment; filename=Belege.2024", b"zzz"))
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("Belege.2024") and not n.startswith("Belege.2024.") for n in names), names


@pytest.mark.needs_msg
def test_unusable_extension_msg_attachment_recursed():
    inner = msg("Innen", "Text")
    raw = _mixed(_part(b"Content-Type: application/vnd.ms-outlook\r\n"
                       b"Content-Disposition: attachment; filename=Mail.2024", inner))
    nodes = archives.extract_email_to_structure(raw)
    assert any(n["name"] == "Mail.2024.msg" and n.get("children") for n in nodes), _names(nodes)


# ---- 4: %PDF validation on mail paths ----
def test_eml_attachment_jpeg_named_pdf_rejected():
    raw = _mixed(_part(b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=Foto.pdf", JPEG))
    nodes = archives.extract_email_to_structure(raw)
    assert not any(n["name"] == "Foto.pdf" for n in nodes), _names(nodes)
    assert any(n["name"].startswith("Foto.pdf – nicht importierbar") for n in nodes), _names(nodes)


@pytest.mark.needs_msg
def test_msg_attachment_jpeg_named_pdf_rejected():
    nodes = archives.extract_email_to_structure(msg("S", "Text", [("Foto.pdf", JPEG)]))
    assert not any(n["name"] == "Foto.pdf" for n in nodes), _names(nodes)
    assert any(n["name"].startswith("Foto.pdf – nicht importierbar") for n in nodes), _names(nodes)


def test_mail_body_garbage_converter_output_rejected():
    raw = b"Subject: S\r\nContent-Type: text/plain\r\n\r\nHallo"
    nodes = archives.extract_email_to_structure(raw, convert_member=lambda c, n: b"not a pdf")
    assert nodes and all("content" not in n for n in nodes), _names(nodes)


@pytest.mark.needs_msg
def test_msg_body_garbage_converter_output_rejected():
    nodes = archives.extract_email_to_structure(msg("S", "Text"), convert_member=lambda c, n: b"not a pdf")
    assert all("content" not in n for n in nodes), _names(nodes)


# ---- 5: body-less EML ----
def test_bodyless_eml_has_no_phantom_body_stub():
    raw = _mixed(_part(b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf", PDF),
                 body=False)
    nodes = archives.extract_email_to_structure(raw)
    assert _names(nodes) == ["a.pdf"], _names(nodes)


# ---- 6: MSG body budget ----
@pytest.mark.needs_msg
def test_msg_body_read_is_capped_by_budget_and_charged(monkeypatch):
    caps = []
    orig = msg_reader.MsgMessage._stream_path

    def spy(self, path, cap):
        if path and path[-1].startswith("__substg1.0_1000"):
            caps.append(cap)
        return orig(self, path, cap)

    monkeypatch.setattr(msg_reader.MsgMessage, "_stream_path", spy)
    b = archives._new_budget()
    b.max_bytes = 1000
    b.max_work = 4000
    nodes = archives.extract_email_to_structure(msg("S", "x" * 5000), _budget=b)
    assert caps and all(c is not None and c <= 1000 for c in caps), caps
    assert any("zu groß" in n["name"] for n in nodes), _names(nodes)


@pytest.mark.needs_msg
def test_msg_body_charged_to_work():
    b = archives._new_budget()
    body = "y" * 300
    archives.extract_email_to_structure(msg("S", body), _budget=b)
    assert b.work >= 300, b.work


@pytest.mark.needs_msg
def test_main_body_cap_param():
    m = msg_reader.open_msg(msg("S", "z" * 500))
    with pytest.raises(msg_reader.MsgTooLarge):
        m.main_body(cap=100)
    assert m.main_body()[1]  # default cap still works (nothing wrongly cached)


# ---- 7: MSG stubs count as members ----
@pytest.mark.needs_msg
def test_msg_bodyless_stub_counts_as_member():
    b = archives._new_budget()
    nodes = archives.extract_email_to_structure(msg("S", None), _budget=b)
    assert nodes and b.members == 1, (b.members, _names(nodes))


@pytest.mark.needs_msg
def test_msg_too_large_body_stub_counts_as_member(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 100)
    b = archives._new_budget()
    nodes = archives.extract_email_to_structure(msg("S", "x" * 5000), _budget=b)
    assert any("zu groß" in n["name"] for n in nodes)
    assert b.members == 1, b.members


# ---- 8: part explosion pre-scan ----
def test_part_prescan_rejects_top_level(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    raw = b"Subject: S\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" + b"--B\r\n\r\nx\r\n" * 101
    with pytest.raises(ValueError, match=r"zu viele Teile \(> 100\)"):
        archives.extract_email_to_structure(raw)


def test_part_prescan_nested_degrades(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    inner = b"Subject: I\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n" + b"--I\r\n\r\nx\r\n" * 101
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("i.eml", inner)  # compressed: the outer pre-scan does not see the inner boundaries
    names = _names(archives.extract_zip_to_structure(buf.getvalue()))
    assert any("zu viele Teile" in n for n in names), names


def test_normal_mail_far_below_prescan():
    sig = b"Subject: S\r\n\r\nText\r\n-- \r\nSignatur\r\n" + b"\r\n-----Original Message-----\r\n" * 20
    assert sig.count(b"\n--") < 20 * archives._ARCHIVE_MAX_MEMBERS // 10
    assert archives.extract_email_to_structure(sig)


# ---- 9: deep MIME nesting ----
def test_deep_mime_nesting_specific_reason():
    n = 1500
    raw = b"Subject: S\r\nMIME-Version: 1.0\r\n"
    for i in range(n):
        raw += b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
        if i < n - 1:
            pass
    raw += b"Content-Type: text/plain\r\n\r\nx\r\n"
    names = _names(archives.extract_email_to_structure(raw))
    assert any("MIME-Struktur zu tief verschachtelt" in x for x in names), names
