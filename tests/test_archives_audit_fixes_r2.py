# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests, audit round 2 (Z1-Z4 zip/tar budget, E1-E4 eml)."""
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


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _tar(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _pdf(n: int) -> bytes:
    return b"%PDF-1.4\n" + b"x" * (n - 9)


# ---- Z1 ----
def test_z1_tgz_and_plain_tar_same_content_both_accepted(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 40 * 1024)
    raw = _tar({"a.pdf": _pdf(25 * 1024)})
    for blob in (raw, gzip.compress(raw)):
        res = archives.extract_tar_to_structure(blob)
        assert [n["name"] for n in res] == ["a.pdf"]


def test_z1_nested_padded_tgz_is_rejected(monkeypatch):
    cap = 20 * 1024
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", cap)
    blob = _tar({"x.pdf": _pdf(2048)}) + b"\x00" * (12 * 1024)  # padded, inflates ~14 KB
    blob = gzip.compress(blob)
    for _ in range(4):
        blob = gzip.compress(_tar({"n.tgz": blob}) + b"\x00" * (12 * 1024))
    budget = archives._new_budget()
    try:
        archives.extract_tar_to_structure(blob, _budget=budget)
    except ValueError:
        pass
    assert budget.bytes <= cap


# ---- Z2 ----
def test_z2_forged_declared_size_does_not_drain_budget(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 100 * 1024)
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("g.bin", b"\x00" * (80 * 1024))
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("filler.bin", b"\x00" * (60 * 1024))
        z.writestr("inner.zip", inner.getvalue())
    budget = archives._new_budget()
    res = archives.extract_zip_to_structure(outer.getvalue(), _budget=budget)
    assert any(n.startswith("inner.zip – nicht importierbar") for n in _names(res))
    assert budget.bytes < 100 * 1024  # remainder not spent


def test_z2_tar_forged_declared_size_does_not_drain_budget(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 100 * 1024)
    inner = _tar({"g.bin": b"\x00" * (80 * 1024)})
    outer = _tar({"filler.bin": b"\x00" * (60 * 1024), "inner.tar": inner})
    budget = archives._new_budget()
    try:
        archives.extract_tar_to_structure(outer, _budget=budget)
    except ValueError:
        pass
    assert budget.bytes <= 100 * 1024
    # a plain direct check: rejecting a tar must not charge the remainder
    b2 = archives._new_budget()
    b2.take_bytes(30 * 1024)
    with pytest.raises(ValueError):
        archives.extract_tar_to_structure(inner, _budget=b2)
    assert b2.bytes == 30 * 1024


# ---- Z3 ----
def test_z3_budget_bytes_never_negative():
    # Arithmetic of the budget counter only (no archive involved): refunds never drive it below 0.
    b = archives._new_budget()
    b.take_bytes(-5)
    assert b.bytes == 0
    b.take_bytes(10)
    b.take_bytes(-4)
    assert b.bytes == 6


def test_z3_corrupt_stream_member_charges_only_inflated(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 100 * 1024)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("bad.bin", b"\x01\x02" * (20 * 1024))
    raw = bytearray(buf.getvalue())
    i = raw.index(b"bad.bin") + len(b"bad.bin")
    raw[i:i + 8] = b"\xff" * 8  # garbage deflate stream; declared size stays 40 KB
    budget = archives._new_budget()
    res = archives.extract_zip_to_structure(bytes(raw), _budget=budget)
    assert any("nicht importierbar" in n["name"] for n in res)
    assert budget.bytes < 40 * 1024


# ---- Z4 ----
def test_z4_tar_member_count_stops_early(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 3)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for i in range(50):  # non-file entries hit the walk guard (10 x max)
            d = tarfile.TarInfo(f"d{i}")
            d.type = tarfile.DIRTYPE
            tf.addfile(d)
    calls = []
    orig = tarfile.TarFile.next

    def spy(self):
        calls.append(1)
        return orig(self)

    monkeypatch.setattr(tarfile.TarFile, "next", spy)
    with pytest.raises(ValueError, match="zu viele"):
        archives.extract_tar_to_structure(buf.getvalue())
    assert len(calls) <= 10 * 3 + 5  # stops at the walk guard, not after all 50


# ---- EML ----
def _eml(msg: EmailMessage) -> bytes:
    return msg.as_bytes()


def test_e1_unknown_charset_keeps_body_and_attachment():
    raw = (b"From: a@b.de\r\nSubject: Test\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n"
           b"--XX\r\nContent-Type: text/plain; charset=unknown-8bit\r\n"
           b"Content-Transfer-Encoding: 8bit\r\n\r\nH\xe4llo\r\n"
           b"--XX\r\nContent-Type: application/pdf; name=a.pdf\r\n"
           b"Content-Disposition: attachment; filename=a.pdf\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\n"
           + __import__("base64").b64encode(_pdf(100)) + b"\r\n--XX--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert "Unbekannte E-Mail" not in names
    assert "a.pdf" in names
    assert any(n.startswith("Test") for n in names)


def _conv_pdf(content, name):
    if name.lower().endswith(".pdf"):
        return content
    return _pdf(50)


def test_e2_forwarded_mail_with_pdf_not_double_charged(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 160000)
    pdf = _pdf(40000)
    inner = EmailMessage()
    inner["Subject"] = "Innen"
    inner["From"] = "a@b.de"
    inner.set_content("x")
    inner.add_attachment(pdf, maintype="application", subtype="pdf", filename="r.pdf")
    outer = EmailMessage()
    outer["Subject"] = "Fwd"
    outer["From"] = "c@d.de"
    outer.set_content("y")
    outer.add_attachment(inner)
    res = archives.extract_email_to_structure(_eml(outer), convert_member=_conv_pdf)
    names = _names(res)
    assert "r.pdf" in names
    assert not any("zu groß" in n for n in names), names


def test_e3_forwarded_mail_with_only_subject_goes_to_eml_path():
    inner = EmailMessage()
    inner["Subject"] = "Nur Betreff"  # no From:/Content-Type: header at all
    inner.set_payload("Text")
    outer = EmailMessage()
    outer["From"] = "c@d.de"
    outer["Subject"] = "Fwd"
    outer.set_content("y")
    outer.add_attachment(inner)
    names = _names(archives.extract_email_to_structure(_eml(outer)))
    assert not any("Ungültige MSG" in n for n in names), names
    assert any(n.startswith("Nur Betreff") for n in names)
    with pytest.raises(ValueError):
        archives.extract_email_to_structure(b"\x00\x01 kein Mail")


def test_e4_part_without_filename_is_processed():
    # R8b: a nameless non-text part is an attachment named after its content type (was a 'kein Dateiname' stub)
    raw = (b"From: a@b.de\r\nSubject: S\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n"
           b"--XX\r\nContent-Type: text/plain\r\n\r\nBody\r\n"
           b"--XX\r\nContent-Type: application/pdf\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--XX--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in names and not any("kein Dateiname" in n for n in names), names
