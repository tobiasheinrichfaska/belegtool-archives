# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""R8a: multi-stream gzip, tar recursion, zip EOCD pre-check, container/folder merge, names."""
import gzip
import io
import struct
import tarfile
import zipfile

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


# 1) multi-stream gzip -------------------------------------------------------------------
def test_many_empty_gzip_members_rejected(monkeypatch):
    # Counter-based: the stream cap must stop inflation after exactly _MAX_TAR_STREAMS streams,
    # so the 5000 trailing empty members are never decoded.
    calls = []
    orig = archives._inflate_one_stream

    def counting(*args, **kwargs):
        calls.append(1)
        return orig(*args, **kwargs)

    monkeypatch.setattr(archives, "_inflate_one_stream", counting)
    data = _tar("a.pdf")
    blob = gzip.compress(data) + gzip.compress(b"") * 5000
    with pytest.raises(ValueError, match="zu viele Datenströme"):
        archives.extract_tar_to_structure(blob)
    assert len(calls) == archives._MAX_TAR_STREAMS


def test_few_gzip_members_still_work():
    blob = gzip.compress(_tar("a.pdf")[:512 * 2]) + gzip.compress(_tar("a.pdf")[1024:])
    assert "a.pdf" in _names(archives.extract_tar_to_structure(blob))


def test_empty_gzip_streams_are_charged_work():
    budget = archives._new_budget()
    blob = gzip.compress(_tar("a.pdf")) + gzip.compress(b"") * 50
    archives._inflate_tar_stream(blob, budget)
    assert budget.work > len(_tar("a.pdf"))


# 2) tar recursion -----------------------------------------------------------------------
def _longlink_tar(n):
    buf = io.BytesIO()
    for _ in range(n):
        name = b"x" * 10 + b"\0"
        hdr = tarfile.TarInfo("././@LongLink")
        hdr.type = tarfile.GNUTYPE_LONGNAME
        hdr.size = len(name)
        buf.write(hdr.tobuf(tarfile.GNU_FORMAT))
        buf.write(name + b"\0" * (-len(name) % 512))
    ti = tarfile.TarInfo("a.pdf")
    ti.size = len(PDF)
    buf.write(ti.tobuf(tarfile.GNU_FORMAT))
    buf.write(PDF + b"\0" * (-len(PDF) % 512))
    buf.write(b"\0" * 1024)
    return buf.getvalue()


def test_hundreds_of_longlink_headers_degrade_to_valueerror():
    with pytest.raises(ValueError, match="Ungültiges TAR-Archiv"):
        archives.extract_tar_to_structure(_longlink_tar(1500))


def test_nested_tar_with_longlink_flood_degrades_to_stub():
    # A real tar whose member is itself a tar full of LongLink headers: the inner tar fails to
    # parse, so the member becomes a stub carrying the inner error's text.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        inner = _longlink_tar(1500)
        ti = tarfile.TarInfo("in.tar")
        ti.size = len(inner)
        tf.addfile(ti, io.BytesIO(inner))
    res = archives.extract_tar_to_structure(buf.getvalue())
    assert [n["name"] for n in res] == ["in.tar – nicht importierbar (Ungültiges TAR-Archiv)"]


# 3) zip EOCD ----------------------------------------------------------------------------
def _fake_eocd_zip(total, zip64=False):
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, min(total, 0xFFFF), min(total, 0xFFFF),
                                        0, 0, 0)
    if not zip64:
        return eocd
    rec = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, total, total, 0, 0)
    loc = b"PK\x06\x07" + struct.pack("<IQI", 0, 0, 1)
    return rec + loc + b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0, 0, 0)


def test_zip_declared_entry_count_rejected_before_infolist(monkeypatch):
    def boom(self):
        raise AssertionError("infolist must not run")
    monkeypatch.setattr(zipfile.ZipFile, "infolist", boom)
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(_fake_eocd_zip(500))


def test_zip64_declared_entry_count_rejected(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(_fake_eocd_zip(100000, zip64=True))


def test_zip_within_cap_still_works(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    assert "a.pdf" in _names(archives.extract_zip_to_structure(_zip("a.pdf")))


def test_zip_unsupported_version_is_valueerror():
    data = bytearray(_zip("a.pdf"))
    # "version needed" of the central directory entry -> 25.5: zipfile raises NotImplementedError
    # ("zip file version 25.5") while reading the directory, and the archive layer must turn it
    # into a ValueError.
    i = data.index(b"PK\x01\x02")
    data[i + 6:i + 8] = b"\xff\x00"
    bad = bytes(data)
    with pytest.raises(NotImplementedError, match="zip file version"):
        zipfile.ZipFile(io.BytesIO(bad))
    with pytest.raises(ValueError, match="Ungültiges ZIP-Archiv"):
        archives.extract_zip_to_structure(bad)


def test_zip_notimplemented_from_infolist_is_valueerror(monkeypatch):
    def boom(self):
        raise NotImplementedError("zip file version 25.5")
    monkeypatch.setattr(zipfile.ZipFile, "infolist", boom)
    with pytest.raises(ValueError, match="Ungültiges ZIP-Archiv"):
        archives.extract_zip_to_structure(_zip("a.pdf"))


# 4) folder vs container node --------------------------------------------------------------
@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_folder_is_not_merged_into_container_node(kind):
    inner = _zip("1.pdf")
    if kind == "zip":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x.zip", inner)
            z.writestr("x.zip/a.pdf", PDF)
        res = archives.extract_zip_to_structure(buf.getvalue())
    else:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for n, c in (("x.zip", inner), ("x.zip/a.pdf", PDF)):
                ti = tarfile.TarInfo(n)
                ti.size = len(c)
                tf.addfile(ti, io.BytesIO(c))
        res = archives.extract_tar_to_structure(buf.getvalue())
    containers = [n for n in res if n["name"] == "x.zip"]
    assert len(containers) == 1
    assert _names(containers[0]["children"]) == ["1.pdf"]
    other = [n for n in res if n is not containers[0]]
    assert len(other) == 1 and other[0]["name"] != "x.zip"
    assert _names(other[0]["children"]) == ["a.pdf"]


# 5) names -------------------------------------------------------------------------------
def test_lone_surrogates_replaced():
    assert archives._safe_leaf_name("a\udcffb.pdf", "_") == "a_b.pdf"
    assert archives._safe_leaf_name("\ud800.pdf", "_") == "_.pdf"


@pytest.mark.parametrize("n", ["COM¹", "LPT²", "com³.pdf", "COM1", "lpt9.txt"])
def test_superscript_device_names_prefixed(n):
    assert archives._safe_leaf_name(n, "_").startswith("_")


# 6) folder / leaf key consistency ---------------------------------------------------------
def test_namer_folders_merge_case_insensitively():
    namer = archives._MemberNamer()
    f1, l1 = namer.name("A/x.pdf", 24)
    f2, l2 = namer.name("a/x.pdf", 24)
    assert f1 == f2 == ["A"]
    assert l2 == "x (2).pdf"


def test_zip_case_variant_folders_share_one_node():
    res = archives.extract_zip_to_structure(_zip("A/x.pdf", "a/y.pdf"))
    folders = [n for n in res if "children" in n]
    assert len(folders) == 1 and sorted(_names(folders[0]["children"])) == ["x.pdf", "y.pdf"]
