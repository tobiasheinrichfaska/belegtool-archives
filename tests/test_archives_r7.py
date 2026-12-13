# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""R7: byte-accurate input cap, bytes-like inputs, leaf-name sanitizer, per-folder de-dup."""
import io
import tarfile
import warnings
import zipfile
from email.message import EmailMessage

import pytest

from belegtool_archives import archives

PDF = b"%PDF-1.4\n%x\n"


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _zip(*names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in names:
            z.writestr(n, PDF)
    return buf.getvalue()


def _tar(*names):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for n in names:
            ti = tarfile.TarInfo(n)
            ti.size = len(PDF)
            tf.addfile(ti, io.BytesIO(PDF))
    return buf.getvalue()


def _eml():
    m = EmailMessage()
    m["Subject"] = "x"
    m["From"] = "a@b.de"
    m.set_content("hi")
    m.add_attachment(PDF, maintype="application", subtype="pdf", filename="a.pdf")
    return m.as_bytes()


def test_memoryview_cast_over_cap_rejected(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1000)
    cap = archives._input_cap()
    mv = memoryview(bytes(8 * cap)).cast("Q")
    assert len(mv) <= cap < mv.nbytes
    for fn in (archives.extract_zip_to_structure, archives.extract_tar_to_structure,
               archives.extract_email_to_structure):
        with pytest.raises(ValueError, match="Container zu groß"):
            fn(mv)


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
def test_bytes_like_inputs_work(wrap):
    assert "a.pdf" in _names(archives.extract_zip_to_structure(wrap(_zip("a.pdf"))))
    assert "a.pdf" in _names(archives.extract_tar_to_structure(wrap(_tar("a.pdf"))))
    assert "a.pdf" in _names(archives.extract_email_to_structure(wrap(_eml())))


@pytest.mark.parametrize("raw,expected", [
    (".zip", "Anhang.zip"), (".msg", "Anhang.msg"), (".pdf", "Anhang.pdf"),
    ("..", "Anhang"), ("...", "Anhang"), (".hidden", "Anhang.hidden"),
    ("a.", "a"), ("a. ", "a"), ("  a.pdf", "a.pdf"),
])
def test_leading_dot_names(raw, expected):
    assert archives._safe_leaf_name(raw, "Anhang") == expected


def test_format_and_separator_chars_stripped():
    bad = "a‮b‪⁦​﻿  \x85c.pdf"
    assert archives._safe_leaf_name(bad, "F") == "abc.pdf"


def test_reserved_device_names():
    f = archives._safe_leaf_name
    assert f("CON.pdf", "F") == "_CON.pdf"
    assert f("nul", "F") == "_nul"
    assert f("Com1.txt", "F") == "_Com1.txt"
    assert f("lpt9.a.b", "F") == "_lpt9.a.b"
    assert f("CONX.pdf", "F") == "CONX.pdf"
    assert f("COM0.pdf", "F") == "COM0.pdf"


def test_zip_tar_names_sanitized_and_capped():
    long = "x" * 300 + ".pdf"
    for res in (archives.extract_zip_to_structure(_zip("d‮x/e​vil.pdf", long)),
                archives.extract_tar_to_structure(_tar("d‮x/e​vil.pdf", long))):
        names = _names(res)
        assert "dx" in names and "evil.pdf" in names
        assert all(len(n) <= archives._MAX_LEAF_NAME for n in names)
        assert any(n.endswith(".pdf") and n.startswith("xxx") for n in names)


def test_split_overflow_leaf_has_no_slash():
    assert archives._split_member_path("x/y.pdf", 0) == ([], "x_y.pdf")


def test_zip_tar_dedup_per_folder():
    with warnings.catch_warnings():  # the duplicate 'a.pdf' is the point; zipfile warns about it (-W error fails)
        warnings.simplefilter("ignore", UserWarning)
        raw = _zip("../", "C:", "a.pdf", "A.PDF", "d/a.pdf", "a.pdf")
    z = archives.extract_zip_to_structure(raw)
    t = archives.extract_tar_to_structure(_tar("a.pdf", "A.PDF", "d/a.pdf", "a.pdf"))
    top = [n["name"] for n in z if "children" not in n]
    assert top.count("a.pdf") == 1 and "A (2).PDF" in top and "a (3).pdf" in top
    assert [n["name"] for n in z if "children" in n] == ["_ – nicht importierbar (Ordnereintrag mit Daten)", "d"]
    assert _names(t).count("a.pdf") == 2  # one top-level, one in d/
    assert "A (2).PDF" in _names(t) and "a (3).pdf" in _names(t)


def test_dotdot_members_all_underscore_dedup():
    res = archives.extract_zip_to_structure(_zip("..", "C:", "../.."))
    assert sorted(_names(res)) == ["_", "_ (2)", "_ (3)"]


def test_unicode_normalisation_in_dedup():
    nfc, nfd = "Café.pdf", "Café.pdf"
    uniq = archives._make_uniq()
    assert uniq(nfc) == nfc
    assert uniq(nfd) == nfd[:-4] + " (2).pdf"  # same NFC key: second arrival, keeps ITS own spelling
    res = archives.extract_zip_to_structure(_zip(nfc, nfd))
    names = _names(res)
    assert names[0] == nfc and len(names) == 2 and names[1] != nfd
