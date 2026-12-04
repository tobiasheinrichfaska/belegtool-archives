# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests, audit round 3 (Z2 truncated/corrupt tgz charging, E2 MSG nestable double charge, E4 nameless parts)."""
import bz2
import gzip
import io
import os
import sys
import tarfile
import zipfile
from email.message import EmailMessage

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from msg_fixture import msg  # noqa: E402

from belegtool_archives import archives  # noqa: E402


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _tar(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("a.bin")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _truncated_tgz() -> bytes:
    raw = gzip.compress(_tar(b"A" * 200_000))
    return raw[: len(raw) - 40]


# ---- Z2 ----
def test_z2_truncated_tgz_charges_inflated_bytes():
    budget = archives._new_budget()
    with pytest.raises(ValueError, match="unvollständig komprimiert"):
        archives.extract_tar_to_structure(_truncated_tgz(), _budget=budget)
    assert budget.bytes > 50_000


def test_z2_corrupt_gzip_without_output_charges_no_bytes():
    bad = gzip.compress(_tar(b"B" * 300_000))
    bad = bad[:200] + b"\xff" * 20 + bad[220:]
    budget = archives._new_budget()
    with pytest.raises(ValueError):
        archives.extract_tar_to_structure(bad, _budget=budget)
    # Observed: the corruption hits before any output exists, so no bytes are charged. Only the
    # per-stream work cost is (_STREAM_WORK_COST = 1024).
    assert budget.bytes == 0
    assert budget.work == archives._STREAM_WORK_COST


def test_z2_corrupt_bz2_without_output_charges_no_bytes(monkeypatch):
    raw = bz2.compress(_tar(b"C" * 400_000))
    # corrupt the tail: the early blocks may inflate before the CRC/format error
    bad = raw[:-12] + b"\x00" * 12
    budget = archives._new_budget()
    with pytest.raises(ValueError):
        archives.extract_tar_to_structure(bad, _budget=budget)
    # Observed: no output was produced before the error, so no bytes are charged; only the
    # per-stream work cost is (_STREAM_WORK_COST = 1024).
    assert budget.bytes == 0
    assert budget.work == archives._STREAM_WORK_COST


def test_z2_many_truncated_tgz_in_zip_stop_at_cap(monkeypatch):
    cap = 600_000
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", cap)
    trunc = _truncated_tgz()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(20):
            z.writestr(f"t{i}.tgz", trunc)
    budget = archives._new_budget()
    try:
        archives.extract_zip_to_structure(buf.getvalue(), _budget=budget)
    except ValueError:
        pass
    assert budget.bytes <= cap
    assert budget.bytes > 3 * 150_000  # charged, not free: ~200 KB each


# ---- E2 ----
def _zip(payload=b"hello" * 20) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("inner.txt", payload)
    return buf.getvalue()


@pytest.mark.needs_msg
def test_e2_msg_and_eml_nested_zip_behave_identically(monkeypatch):
    z = _zip()
    cap = len(z) + 150 + 2 * 226  # + the 226-byte PDF the fake converter returns for body and inner.txt (converter output is charged since r11)
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", cap)
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_INPUT_BYTES_FACTOR", 10**6)  # these tests exercise the decoded-byte budget, not the input cap
    m = EmailMessage()
    m["Subject"] = "x"
    m.set_content("body")
    m.add_attachment(z, maintype="application", subtype="zip", filename="a.zip")
    eml = archives.extract_email_to_structure(m.as_bytes())
    ms = archives.extract_email_to_structure(msg("x", "body", [("a.zip", z)]))
    assert "inner.txt" in _names(eml)
    assert "inner.txt" in _names(ms)
    assert not any("zu groß" in str(n.get("reason", "")) for n in _walk(ms))


# ---- E4 ----
def test_e4_nameless_image_and_text_parts_not_dropped():
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nthe body\r\n"
           b"--B\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n\r\n/9j/4AAQSkZJRg==\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nloose text\r\n"
           b"--B--\r\n")
    res = archives.extract_email_to_structure(raw)
    names = _names(res)
    assert len(res) == 3, names
    assert "namenloser Anhang 2026-11-29 07-15-42.jpg" in names, names
    assert sum(1 for n in names if n.startswith("namenloser Anhang")) == 2, names


def test_e4_alternative_body_not_turned_into_extra_entries():
    m = EmailMessage()
    m["Subject"] = "x"
    m.set_content("plain body")
    m.add_alternative("<p>html body</p>", subtype="html")
    res = archives.extract_email_to_structure(m.as_bytes())
    assert len(res) == 1, _names(res)
