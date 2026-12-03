# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests, audit round 4 (E1 phantom text stub, E2 duplicate leaf names, E3 charset fallback,
Z1 nested container double charge, Z2 tar entry cap counts only files)."""
import gzip
import io
import random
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


PDF = b"%PDF-1.4\n%x\n"


def _mail(build):
    m = EmailMessage()
    m["Subject"] = "x"
    build(m)
    return archives.extract_email_to_structure(m.as_bytes())


# ---- E1 ----
def test_e1_mixed_plain_html_pdf_has_no_phantom_stub():
    def b(m):
        m.set_content("plain")
        m.add_alternative("<p>html</p>", subtype="html")
        m.add_attachment(PDF, maintype="application", subtype="pdf", filename="beleg.pdf")
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nplain\r\n"
           b"--B\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n"
           b"--B\r\nContent-Type: application/pdf; name=beleg.pdf\r\n"
           b"Content-Disposition: attachment; filename=beleg.pdf\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJXgK\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert len(names) == 2, names
    assert names[0].endswith(".html") and names[1] == "beleg.pdf"
    assert not any("kein Dateiname" in n for n in names)


def test_e1_alternative_and_plain_only_unchanged():
    def alt(m):
        m.set_content("plain")
        m.add_alternative("<p>html</p>", subtype="html")
    assert len(_mail(alt)) == 1
    assert len(_mail(lambda m: m.set_content("plain only"))) == 1


# ---- E2 ----
def test_e2_duplicate_nameless_parts_get_unique_names():
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
           b"--B\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n"
           b"--B\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n"
           b"--B\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n"
           b"--B\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n"
           b"--B--\r\n")
    names = [n.split(" –")[0] for n in _names(archives.extract_email_to_structure(raw))]
    assert len(names) == len(set(names)), names
    assert "namenloser Anhang 2026-11-29 07-15-42.png" in names and "namenloser Anhang 2026-11-29 07-15-42 (2).png" in names
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in names and "namenloser Anhang 2026-11-29 07-15-42 (2).pdf" in names


def test_e2_real_duplicate_filenames_and_unique_names_untouched():
    def b(m):
        m.set_content("body")
        m.add_attachment(PDF, maintype="application", subtype="pdf", filename="a.pdf")
        m.add_attachment(PDF, maintype="application", subtype="pdf", filename="a.pdf")
        m.add_attachment(PDF, maintype="application", subtype="pdf", filename="b.pdf")
    names = _names(_mail(b))
    assert "a.pdf" in names and "a (2).pdf" in names and "b.pdf" in names


# ---- E3 ----
def _unknown_charset(payload: bytes) -> bytes:
    return (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=x-unknown\r\n"
            b"Content-Transfer-Encoding: 8bit\r\n\r\n" + payload)


def _body(raw):
    seen = []
    orig = archives._convert

    def spy(budget, content, name):
        seen.append(content)
        return orig(budget, content, name)
    archives._convert = spy
    try:
        archives.extract_email_to_structure(raw)
    finally:
        archives._convert = orig
    return seen[0].decode("utf-8")


def test_e3_unknown_charset_valid_utf8_and_cp1252():
    assert "Grüße" in _body(_unknown_charset("Grüße".encode("utf-8")))
    body = _body(_unknown_charset("Grüße".encode("cp1252")))
    assert "Grüße" in body and "�" not in body


# ---- Z1 ----
def _zip(members: dict, stored=True) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as z:
        for k, v in members.items():
            z.writestr(k, v)
    return buf.getvalue()


def _rand(n):
    # Seeded, so the member sizes and contents are the same on every run.
    return random.Random(1234).randbytes(n)


@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_z1_nested_zip_member_not_charged_twice(monkeypatch, kind):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 130_000)
    leaf = PDF + _rand(54_000)
    inner = _zip({"m.pdf": leaf})
    budget = archives._new_budget()
    if kind == "zip":
        out = archives.extract_zip_to_structure(_zip({"inner.zip": inner}), _budget=budget)
    else:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            ti = tarfile.TarInfo("inner.zip")
            ti.size = len(inner)
            tf.addfile(ti, io.BytesIO(inner))
        out = archives.extract_tar_to_structure(buf.getvalue(), _budget=budget)
    names = _names(out)
    assert "m.pdf" in names, names
    assert not any("nicht importierbar" in n for n in names)
    # The charge for inner.zip is refunded once it opens as a container; only the stored leaf
    # (len(leaf) bytes, observed 54012) stays charged.
    assert budget.bytes == len(leaf)


def test_z1_nested_zip_in_tgz_charged_once(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 130_000)
    leaf = PDF + _rand(54_000)
    inner = _zip({"m.pdf": leaf})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo("inner.zip")
        ti.size = len(inner)
        tf.addfile(ti, io.BytesIO(inner))
    tar = buf.getvalue()
    budget = archives._new_budget()
    names = _names(archives.extract_tar_to_structure(gzip.compress(tar), _budget=budget))
    assert "m.pdf" in names, names
    # The gzip stream is charged once at its inflated tar size (headers and padding included, observed
    # 61440). The inner zip member lies inside that charge and adds nothing; the stored leaf is charged
    # when it is read (observed 54012). Total observed: 115452.
    assert budget.bytes == len(tar) + len(leaf)


def test_z1_zip_chain_cannot_exceed_cap(monkeypatch):
    cap = 150_000
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", cap)
    leaf = PDF + _rand(40_000)
    inner = _zip({f"p{i}.pdf": leaf for i in range(3)})  # 120 KB per inner
    outer = _zip({f"i{i}.zip": inner for i in range(4)})  # 480 KB of leaves in total
    budget = archives._new_budget()
    try:
        out = archives.extract_zip_to_structure(outer, _budget=budget)
    except ValueError:
        out = []
    assert budget.bytes <= cap
    assert sum(1 for n in _walk(out) if "content" in n) < 12


# ---- Z2 ----
def _tar_with(files: int, dirs: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for i in range(files):
            ti = tarfile.TarInfo(f"f{i}.pdf")
            ti.size = len(PDF)
            tf.addfile(ti, io.BytesIO(PDF))
        for i in range(dirs):
            d = tarfile.TarInfo(f"d{i}")
            d.type = tarfile.DIRTYPE
            tf.addfile(d)
    return buf.getvalue()


def test_z2_directories_do_not_count_toward_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 500)
    out = archives.extract_tar_to_structure(_tar_with(300, 201))
    assert sum(1 for n in out if "content" in n) == 300


def test_z2_too_many_files_and_too_many_entries_rejected(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 50)
    with pytest.raises(ValueError, match="zu viele"):
        archives.extract_tar_to_structure(_tar_with(60, 0))
    with pytest.raises(ValueError, match="zu viele"):
        archives.extract_tar_to_structure(_tar_with(0, 5000))
