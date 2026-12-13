# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3 of 0.2.1: quadratic read of sparse TAR members, ZIP entry pre-check fooled by the EOCD search."""

import gzip
import io
import struct
import tarfile
import zipfile

import pytest

from belegtool_archives import archives

CHUNK = 1 << 16


# -- TAR: sparse members are read in chunks (H1) ------------------------------------------------------------------

def _record(key, value):
    body = f" {key}={value}\n".encode()
    n = len(body) + 1
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return str(n).encode() + body


def _block(data):
    return data + b"\0" * (-len(data) % 512)


def _header(name, size, kind):
    info = tarfile.TarInfo(name)
    info.size, info.type = size, kind
    return info.tobuf(tarfile.USTAR_FORMAT)


def _sparse_tar_gz(segments, realsize, name="beleg.pdf"):
    """PAX sparse 1.0 member; ``segments`` is a list of (offset, size), no stored data behind the map."""
    numbers = [len(segments)] + [n for segment in segments for n in segment]
    sparse_map = _block(("\n".join(map(str, numbers)) + "\n").encode())
    pax = b"".join([_record("GNU.sparse.major", "1"), _record("GNU.sparse.minor", "0"),
                    _record("GNU.sparse.name", name), _record("GNU.sparse.realsize", str(realsize))])
    return gzip.compress(_header("x", len(pax), tarfile.XHDTYPE) + _block(pax)
                         + _header("GNUSparseFile.0/" + name, len(sparse_map), tarfile.REGTYPE) + sparse_map
                         + b"\0" * 1024)


def test_a_sparse_member_is_never_read_in_one_large_request(monkeypatch):
    # tarfile joins the segments of one request with ``buf +=``: the cost is segments x request size
    sizes = []
    original = tarfile._FileInFile.read

    def recording(self, size=None):
        sizes.append(size)
        return original(self, size)

    monkeypatch.setattr(tarfile._FileInFile, "read", recording)
    data = _sparse_tar_gz([(i * 4096, 0) for i in range(1, 501)], 500 * 4096 + 1)
    archives.extract_tar_to_structure(data)
    assert sizes, "tarfile no longer reads members through _FileInFile.read"
    assert all(size is not None and 0 <= size <= CHUNK for size in sizes)
    assert len(sizes) <= (500 * 4096 + 1) // CHUNK + 3


def test_a_sparse_member_keeps_its_content_when_read_in_chunks():
    seen = []

    def convert(content, name):
        seen.append(content)
        return b"%PDF-1.4\n%%EOF\n"

    archives.extract_tar_to_structure(_sparse_tar_gz([(300_000, 0)], 300_000), convert)
    assert seen == [b"\0" * 300_000]


def test_a_sparse_member_that_fails_late_still_costs_work():
    # 300 000 bytes of hole, then a data segment that reaches past the end of the tar
    data = _sparse_tar_gz([(300_000, 1 << 20)], 300_000 + (1 << 20))
    budget = archives._new_budget()
    nodes = archives.extract_tar_to_structure(data, _budget=budget)
    assert "nicht importierbar" in nodes[0]["name"]
    stream = len(gzip.decompress(data))
    assert budget.work >= stream + 4 * CHUNK


# -- ZIP: the EOCD record is located the way zipfile locates it (N1) ----------------------------------------------

def _zip(count, comment=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(count):
            z.writestr("%d" % i, b"")
        z.comment = comment
    return buf.getvalue()


def _never_parse(monkeypatch):
    def never(*a, **k):
        raise AssertionError("central directory was parsed")

    monkeypatch.setattr(zipfile, "ZipFile", never)


@pytest.mark.parametrize("field", [16, 12], ids=["offset", "size"])
def test_a_signature_inside_an_eocd_field_does_not_hide_the_entry_count(monkeypatch, field):
    data = bytearray(_zip(100))
    end = data.rfind(b"PK\x05\x06")
    data[end + field:end + field + 4] = b"PK\x05\x06"
    if field == 12:                                   # forged size: zipfile itself rejects, nothing to build
        with pytest.raises(zipfile.BadZipFile):
            zipfile.ZipFile(io.BytesIO(bytes(data)))
        return
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as z:
        assert len(z.infolist()) == 100               # zipfile still reads all of them
    assert archives._declared_zip_entries(bytes(data)) == 100
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    _never_parse(monkeypatch)
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(bytes(data))


def test_an_archive_with_a_comment_is_still_counted():
    assert archives._declared_zip_entries(_zip(7, comment=b"Beleg " * 100)) == 7


def _zip64_record(count, size, offset, extensible=b""):
    return struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44 + len(extensible), 45, 45, 0, 0,
                       count, count, size, offset) + extensible


def _eocd_parts(count):
    raw = _zip(count)
    end = raw.rfind(b"PK\x05\x06")
    size, offset = struct.unpack_from("<II", raw, end + 12)
    eocd = bytearray(raw[end:])
    struct.pack_into("<HH", eocd, 8, 1, 1)           # the classic count is forged, too
    return raw[:end], bytes(eocd), size, offset


def test_a_decoy_zip64_record_behind_the_real_one_does_not_hide_the_directory():
    # newer zipfile follows the locator's offset (record with extensible data), older looks 56 bytes before it
    body, eocd, size, offset = _eocd_parts(100)
    decoy = _zip64_record(1, 0, 0)
    record = _zip64_record(1, size, offset, extensible=decoy)
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, len(body), 1)
    assert archives._declared_zip_entries(body + record + locator + eocd) >= 100


def test_a_locator_pointing_at_a_decoy_record_does_not_hide_the_directory():
    # no record right before the locator: older zipfile falls back to the classic record
    body, eocd, _size, _offset = _eocd_parts(100)
    decoy = _zip64_record(1, 0, 0)
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, len(body), 1)
    gap = decoy + b"\0" * 8 + locator
    eocd = bytearray(eocd)
    struct.pack_into("<I", eocd, 12, _size + len(gap))       # so that zipfile still starts at the real directory
    assert archives._declared_zip_entries(body + gap + bytes(eocd)) >= 100
