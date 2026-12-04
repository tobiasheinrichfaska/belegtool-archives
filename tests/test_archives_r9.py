# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""R9: zip64 pre-check, order-independent sibling names, EML '\\r--' pre-scan, MSG body fallback on an
external cap, work charge for failed body reads, %PDF within the first KB, content-free technical parts."""
import base64
import io
import struct
import tarfile
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
from msg_fixture import cfb, lzfu_compressed, message_tree, msg

PDF = b"%PDF-1.4\n%x\n"


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


# ---- 1: zip64 locator decides the declared count ----
def _with_zip64_total(raw: bytes, total64: int) -> bytes:
    i = raw.rfind(b"PK\x05\x06")
    rec = struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, total64, total64, 0, 0)
    loc = struct.pack("<4sIQI", b"PK\x06\x07", 0, i, 1)
    return raw[:i] + rec + loc + raw[i:]


def test_zip64_locator_with_small_classic_count_is_used():
    raw = _with_zip64_total(_zip([("a.pdf", PDF)]), 1_000_000)
    assert archives._declared_zip_entries(raw) == 1_000_000
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(raw)


def test_zip_without_locator_keeps_classic_count():
    assert archives._declared_zip_entries(_zip([("a.pdf", PDF), ("b.pdf", PDF)])) == 2


# ---- 2: sibling names are unique whatever the order ----
def _sibling_names(nodes):
    return [n["name"] for n in nodes]


@pytest.mark.parametrize("reverse", [False, True])
def test_container_and_folder_siblings_are_unique_in_any_order(reverse):
    members = [("x.zip/a.pdf", PDF), ("x.zip", _zip([("in.pdf", PDF)]))]
    if reverse:
        members.reverse()
    names = _sibling_names(archives.extract_zip_to_structure(_zip(members)))
    assert len(names) == 2 and len({n.casefold() for n in names}) == 2, names
    assert sorted(names) == ["x.zip", "x.zip (2)"]
    assert names[1].endswith("(2)")  # the second arrival is renamed


@pytest.mark.parametrize("reverse", [False, True])
def test_folder_keeps_merging_after_rename(reverse):
    members = [("x.zip/a.pdf", PDF), ("x.zip", _zip([("in.pdf", PDF)])), ("x.zip/b.pdf", PDF)]
    if reverse:
        members = [members[1], members[0], members[2]]
    nodes = archives.extract_zip_to_structure(_zip(members))
    assert len(nodes) == 2, _sibling_names(nodes)
    folder = [n for n in nodes if sorted(c["name"] for c in n["children"]) == ["a.pdf", "b.pdf"]]
    assert len(folder) == 1


def test_leaf_vs_folder_collision_is_unique():
    for members in ([("d", PDF), ("d/a.pdf", PDF)], [("d/a.pdf", PDF), ("d", PDF)]):
        names = _sibling_names(archives.extract_zip_to_structure(_zip(members)))
        assert len({n.casefold() for n in names}) == 2, names


def test_tar_container_and_folder_unique():
    def tar(members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for name, data in members:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
        return buf.getvalue()
    for members in ([("x.zip/a.pdf", PDF), ("x.zip", _zip([("i.pdf", PDF)]))],
                    [("x.zip", _zip([("i.pdf", PDF)])), ("x.zip/a.pdf", PDF)]):
        names = _sibling_names(archives.extract_tar_to_structure(tar(members)))
        assert len({n.casefold() for n in names}) == 2, names


# ---- 3: EML pre-scan counts '\r--' too ----
def _eml(sep: bytes, n: int) -> bytes:
    head = b"Subject: S\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
    return head + sep.join(b"--B" for _ in range(n)) + sep + b"--B--" + sep


def test_bare_cr_boundaries_hit_the_prescan(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 10)  # 200 boundaries
    with pytest.raises(ValueError, match="zu viele Teile"):
        archives.extract_email_to_structure(_eml(b"\r", 300))


def test_crlf_boundaries_are_counted_once(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 10)
    archives.extract_email_to_structure(_eml(b"\r\n", 150))  # 300 if counted twice
    with pytest.raises(ValueError, match="zu viele Teile"):
        archives.extract_email_to_structure(_eml(b"\r\n", 250))


# ---- 4: main_body falls back past an oversized candidate ----
def _big_rtf():
    return lzfu_compressed(b"{\\rtf1 " + b"a" * 5000 + b"}")


@pytest.mark.needs_msg
def test_main_body_uses_text_when_rtf_exceeds_the_cap():
    m = msg_reader.open_msg(msg("S", "Hallo", rtf=_big_rtf()))
    assert m.main_body(cap=1000) == (".txt", b"Hallo")


@pytest.mark.needs_msg
def test_main_body_uses_text_when_html_stream_exceeds_the_cap():
    m = msg_reader.open_msg(msg("S", "Hallo", html=b"<p>" + b"x" * 5000 + b"</p>"))
    assert m.main_body(cap=1000) == (".txt", b"Hallo")


@pytest.mark.needs_msg
def test_main_body_still_raises_when_nothing_fits():
    m = msg_reader.open_msg(msg("S", None, rtf=_big_rtf()))
    with pytest.raises(msg_reader.MsgTooLarge):
        m.main_body(cap=1000)


@pytest.mark.needs_msg
def test_main_body_without_any_body_is_none():
    assert msg_reader.open_msg(msg("S", None)).main_body(cap=1000) is None


# ---- 5: failed body reads are charged to the work counter ----
@pytest.mark.needs_msg
def test_failed_body_reads_exhaust_the_work_budget(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 2000)  # work limit 8000
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_INPUT_BYTES_FACTOR", 1000)
    bomb = lzfu_compressed(b"{\\rtf1 " + b"a" * 20_000 + b"}")
    emb = [{"name": f"m{i}.msg", "embedded": message_tree("E", None, rtf=bomb, header=24)} for i in range(12)]
    nodes = archives.extract_email_to_structure(msg("S", "x", emb), convert_member=lambda c, n: io.BytesIO(PDF))
    names = [n["name"] for n in _walk(nodes)]
    assert any(archives._WORK_MSG in n for n in names), names


# ---- 6: %PDF within the first 1024 bytes ----
def test_check_pdf_head_window():
    ok = lambda b: archives._check_pdf(io.BytesIO(b))
    assert ok(b"\xef\xbb\xbf" + PDF)
    assert ok(b"\n  " + PDF)
    assert ok(b"x" * 1020 + b"%PDF")
    for bad in (b"\xff\xd8\xff\xe0" + b"\x00" * 40, b"x" * 1021 + b"%PDF", b"x" * 5000 + b"%PDF", b""):
        with pytest.raises(archives._InvalidPdf):
            ok(bad)


def test_bom_pdf_member_in_zip_imports():
    nodes = archives.extract_zip_to_structure(
        _zip([("a.pdf", b"\xef\xbb\xbf" + PDF)]), convert_member=lambda c, n: io.BytesIO(c))
    assert "content" in nodes[0]


def test_jpeg_named_pdf_still_fails():
    nodes = archives.extract_zip_to_structure(
        _zip([("a.pdf", b"\xff\xd8\xff\xe0" + b"\x00" * 40)]), convert_member=lambda c, n: io.BytesIO(c))
    assert "nicht importierbar" in nodes[0]["name"]


# ---- 7: nameless technical parts are skipped silently ----
def _part(ctype: bytes, payload: bytes, extra: bytes = b"") -> bytes:
    return (b"--B\r\nContent-Type: " + ctype + extra + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            + base64.encodebytes(payload))


def _mixed(*parts: bytes) -> bytes:
    raw = (b"Subject: S\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nBody\r\n")
    return raw + b"".join(parts) + b"--B--\r\n"


TECH = [b"application/pgp-signature", b"application/pkcs7-signature", b"application/x-pkcs7-signature",
        b"message/delivery-status", b"message/disposition-notification", b"message/feedback-report"]


@pytest.mark.parametrize("ctype", TECH)
def test_nameless_technical_part_is_skipped(ctype):
    nodes = archives.extract_email_to_structure(_mixed(_part(ctype, b"Reporting-MTA: dns; x\r\n")))
    assert len(nodes) == 1 and nodes[0]["name"].endswith(".txt"), [n["name"] for n in nodes]


def test_technical_parts_take_no_member(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 3)
    parts = [_part(TECH[i % len(TECH)], b"data") for i in range(30)]
    nodes = archives.extract_email_to_structure(_mixed(*parts, _part(b"application/pdf", PDF)),
                                                convert_member=lambda c, n: io.BytesIO(c))
    names = [n["name"] for n in nodes]
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in names and not any("Weitere" in n for n in names), names


def test_named_signature_keeps_current_behaviour():
    nodes = archives.extract_email_to_structure(
        _mixed(_part(b"application/pkcs7-signature", b"sig", b'; name="smime.p7s"')))
    assert any("smime" in n["name"] for n in nodes), [n["name"] for n in nodes]
