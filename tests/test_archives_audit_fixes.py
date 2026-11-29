# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests for the archives audit fixes (J zip charge-before-read,
G tar single charge + size unit, H inline-PDF attachment, I rfc822/zero-byte)."""
import gzip
import io
import tarfile
import zipfile
from email.message import EmailMessage

import pytest

from belegtool_archives import archives


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _corrupt_zip(size: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bad.bin", b"\x00" * size)
    raw = bytearray(buf.getvalue())
    i = raw.index(b"bad.bin")  # local header: CRC at offset 14 before the name
    raw[i - 16:i - 12] = b"\xde\xad\xbe\xef"
    # also patch central directory CRC
    j = raw.rindex(b"bad.bin")
    raw[j - 46 + 16:j - 46 + 20] = b"\xde\xad\xbe\xef"
    return bytes(raw)


def test_zip_bad_crc_member_is_charged(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 100 * 1024)
    blob = _corrupt_zip(40 * 1024)
    budget = archives._new_budget()
    res = archives.extract_zip_to_structure(blob, _budget=budget)
    assert any("nicht importierbar" in n["name"] for n in res)
    assert budget.bytes >= 40 * 1024


def test_nested_bad_crc_zips_stop_at_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 100 * 1024)
    inner = _corrupt_zip(40 * 1024)
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        for i in range(20):
            zf.writestr(f"n{i}.zip", inner)
    budget = archives._new_budget()
    try:
        archives.extract_zip_to_structure(outer.getvalue(), _budget=budget)
    except ValueError:
        pass
    # 20 * 40 KB would be 800 KB if uncharged; failed members are charged what they
    # inflated, and the budget never exceeds the cap (no declared-size drain).
    assert budget.bytes >= 2 * 40 * 1024
    assert budget.bytes <= 100 * 1024


def _tar_bytes(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("a.bin")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_tgz_charged_once_like_plain_tar(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 40 * 1024)
    payload = b"\x00" * (25 * 1024)  # tar stream ~26 KB; doubled would be >40 KB
    plain = archives.extract_tar_to_structure(_tar_bytes(payload))
    tgz = archives.extract_tar_to_structure(gzip.compress(_tar_bytes(payload)))
    assert [n["name"] for n in plain] == [n["name"] for n in tgz]
    assert not any("Limit" in n["name"] for n in tgz)


def test_tgz_stream_still_bounded_and_unit_not_zero_mb(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 4 * 1024)
    blob = gzip.compress(_tar_bytes(b"\x00" * (64 * 1024)))
    with pytest.raises(ValueError) as ei:
        archives.extract_tar_to_structure(blob)
    assert "0 MB" not in str(ei.value)
    assert "KB" in str(ei.value)


def _mail(build) -> bytes:
    msg = EmailMessage()
    msg["Subject"] = "T"
    msg["From"] = "a@b.de"
    msg["To"] = "c@d.de"
    msg.set_content("Body")
    build(msg)
    return msg.as_bytes()


def test_eml_inline_pdf_with_filename_is_attachment():
    def b(m):
        m.add_attachment(b"%PDF-1.4 x", maintype="application", subtype="pdf",
                         filename="Rechnung.pdf", disposition="inline")
    names = [n["name"] for n in archives.extract_email_to_structure(_mail(b))]
    assert any(n.startswith("Rechnung.pdf") for n in names), names


def test_eml_unknown_leaf_with_filename_gets_stub():
    def b(m):
        m.add_attachment(b"zzz", maintype="application", subtype="x-foo",
                         filename="x.foo", disposition="inline")
    names = [n["name"] for n in archives.extract_email_to_structure(_mail(b))]
    assert any(n.startswith("x.foo") for n in names), names  # imported or stubbed, never dropped


def test_eml_rfc822_attachment_is_nested_not_flattened():
    inner = EmailMessage()
    inner["Subject"] = "Innen"
    inner["From"] = "x@y.de"
    inner.set_content("Inner body")
    inner.add_attachment(b"%PDF-1.4 inner", maintype="application", subtype="pdf",
                         filename="innen.pdf")

    def b(m):
        m.add_attachment(inner)  # message/rfc822
    res = archives.extract_email_to_structure(_mail(b))
    folders = [n for n in res if "children" in n and n["name"].endswith(".eml")]
    assert folders, [n["name"] for n in res]
    assert not any(n["name"].startswith("innen.pdf") for n in res)  # not flattened
    assert any(n["name"].startswith("innen.pdf") for n in _walk(folders[0]["children"]))


def test_eml_zero_byte_attachment_gets_stub():
    def b(m):
        m.add_attachment(b"", maintype="application", subtype="pdf", filename="leer.pdf")
    names = [n["name"] for n in archives.extract_email_to_structure(_mail(b))]
    assert any(n.startswith("leer.pdf – nicht importierbar") for n in names), names
