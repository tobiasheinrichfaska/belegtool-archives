# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 of 0.2.1: whatever tarfile makes of a member's headers is bounded (global records, sparse maps in the
data area and in old GNU extension blocks, record floods), ordinary tars still import, RTF \\uN fallback words."""

import io
import tarfile
import tracemalloc

import pytest

from belegtool_archives import archives, rtf_deencap, tar_guard
from helpers import create_valid_pdf

PDF = create_valid_pdf()
MB = 1 << 20
#: Traced allocations one TAR import may reach on top of its input (the unbounded cases below need 100 MB and more).
PEAK = 64 * MB


def _hdr(name, size=0, typ=tarfile.REGTYPE):
    info = tarfile.TarInfo(name)
    info.size = size
    info.type = typ
    return info.tobuf(tarfile.USTAR_FORMAT)


def _pad(data):
    return data + b"\0" * (-len(data) % 512)


def _rec(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return str(n).encode() + body


def _pax(records, typ=tarfile.XHDTYPE):
    return _hdr("pax", len(records), typ) + _pad(records)


def _end(*parts):
    return b"".join(parts) + b"\0" * 1024


def _global_path():
    head = _pax(_rec(b"path", b"a" * 1_000_000 + b"/"), tarfile.XGLTYPE)
    return _end(head, _hdr("d", 0, tarfile.DIRTYPE) * 200)


def _global_sparse_map():
    head = _pax(_rec(b"GNU.sparse.map", b",".join([b"1"] * 500_000)), tarfile.XGLTYPE)
    return _end(head, *(_pax(_rec(b"comment", b"x")) + _hdr("d%d" % i, 0, tarfile.DIRTYPE) for i in range(20)))


def _sparse_10(fields=600_000):
    data = str(fields).encode() + b"\n" + b"1\n" * (2 * fields)
    head = _pax(_rec(b"GNU.sparse.major", b"1") + _rec(b"GNU.sparse.minor", b"0"))
    return _end(head, _hdr("f.pdf"), _pad(data))


def _old_sparse(blocks=20_000):
    head = bytearray(_hdr("f.pdf", 0, tarfile.GNUTYPE_SPARSE))
    head[257:265] = b"ustar  \0"
    head[482] = 1                                    # "extension blocks follow"
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    block = bytearray(b"00000000001\0" * 42 + b"\0" * 8)
    block[504] = 1
    last = block[:]
    last[504] = 0
    return _end(bytes(head), bytes(block) * (blocks - 1), bytes(last))


def _tiny_records(size):
    out, total, i = [], 0, 0
    while total < size:
        record = _rec(b"%x" % i, b"")
        out.append(record)
        total += len(record)
        i += 1
    return b"".join(out)


def _record_flood(members, size=200_000):
    head = _pax(_tiny_records(size))
    return _end(*(head + _hdr("d%d" % i, 0, tarfile.DIRTYPE) for i in range(members)))


def _chained_headers():
    return _end(_pax(_tiny_records(60_000)) * 200, _hdr("a.pdf"))


def _sparse_maps_on_every_member():
    record = _rec(b"GNU.sparse.map", b",".join([b"1"] * 100_000))
    return _end(*(_pax(record) + _hdr("d%d" % i, 0, tarfile.DIRTYPE) for i in range(60)))


def _traced(data):
    """(result or ValueError, traced peak in bytes) of one import; the input is allocated before tracing starts."""
    tracemalloc.start()
    try:
        try:
            result = archives.extract_tar_to_structure(data)
        except ValueError as e:
            result = e
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("build", [_global_path, _global_sparse_map, _sparse_10, _old_sparse,
                                   lambda: _record_flood(75), _chained_headers, _sparse_maps_on_every_member],
                         ids=["global-path", "global-sparse-map", "sparse-1.0-data-map", "old-gnu-sparse-chain",
                              "record-flood", "chained-headers", "sparse-map-per-member"])
def test_header_data_cannot_be_amplified(build):
    result, peak = _traced(build())
    assert peak < PEAK, f"{peak // MB} MB"
    assert isinstance(result, ValueError)
    assert "Kopfdaten" in str(result) or "Ungültiges TAR" in str(result)


def test_a_truncated_sparse_chain_is_an_invalid_archive():
    with pytest.raises(ValueError, match="Ungültiges TAR-Archiv"):
        archives.extract_tar_to_structure(_old_sparse(3)[:1024])


def test_header_parsing_cannot_read_past_the_meter():
    stream = tar_guard._MeteredStream(b"x" * 4096)
    stream.room = 100
    for call in (lambda: stream.read(), lambda: stream.read(101), lambda: stream.read1(1), lambda: stream.readline(),
                 lambda: stream.readinto(bytearray(1))):
        with pytest.raises(tar_guard.TarHeaderLimit):
            call()
    stream.room = None
    assert len(stream.read()) == 4096


# -- ordinary tars -------------------------------------------------------------------------------------------------

def _written(fmt, count, pax=None, name="ordner/{}.pdf", global_headers=None):
    buf = io.BytesIO()
    kw = {"pax_headers": global_headers} if global_headers else {}
    with tarfile.open(fileobj=buf, mode="w", format=fmt, **kw) as t:
        for i in range(count):
            info = tarfile.TarInfo(name.format(i))
            info.size = len(PDF)
            info.mtime = 1_700_000_000.123456
            info.pax_headers = dict(pax or {})
            t.addfile(info, io.BytesIO(PDF))
    return buf.getvalue()


def _files(nodes):
    return sum(_files(n["children"]) if "children" in n else 1 for n in nodes)


_MAC = {"atime": "1700000000.1", "ctime": "1700000000.2", "LIBARCHIVE.creationtime": "1700000000.3",
        "SCHILY.fflags": "hidden", "SCHILY.xattr.com.apple.quarantine": "0081;65000000;Safari;",
        "LIBARCHIVE.xattr.com.apple.metadata%3AkMDItemWhereFroms": "YnBsaXN0MDA" * 40}
_MANY_XATTRS = {"SCHILY.xattr.user.k%d" % i: "v" * 600 for i in range(100)}


@pytest.mark.parametrize("data", [
    lambda: _written(tarfile.PAX_FORMAT, 500, _MAC),
    lambda: _written(tarfile.PAX_FORMAT, 100, _MANY_XATTRS),
    lambda: _written(tarfile.PAX_FORMAT, 20, {"SCHILY.xattr.user.big": "v" * 150_000}),
    lambda: _written(tarfile.PAX_FORMAT, 100, name="a/" * 20 + "n" * 4000 + "{}.pdf"),
    lambda: _written(tarfile.GNU_FORMAT, 500, name="ordner/" + "n" * 4000 + "{}.pdf"),
    lambda: _written(tarfile.USTAR_FORMAT, 500),
    lambda: _written(tarfile.PAX_FORMAT, 500, global_headers={"comment": "0123456789" * 4}),
], ids=["macos-bsdtar", "many-xattrs", "one-large-xattr", "pax-long-paths", "gnu-long-paths", "ustar", "git-archive"])
def test_ordinary_tars_import_completely(data):
    assert _files(archives.extract_tar_to_structure(data())) in (20, 100, 500)


def _sparse_pdf(kind):
    """A sparse member holding the whole PDF as its one data segment, in the three PAX flavours and the old GNU one."""
    n = len(PDF)
    if kind == "0.0":
        head = _pax(_rec(b"GNU.sparse.size", b"%d" % n) + _rec(b"GNU.sparse.offset", b"0")
                    + _rec(b"GNU.sparse.numbytes", b"%d" % n))
        return _end(head, _hdr("s.pdf", n), _pad(PDF))
    if kind == "0.1":
        head = _pax(_rec(b"GNU.sparse.size", b"%d" % n) + _rec(b"GNU.sparse.map", b"0,%d" % n))
        return _end(head, _hdr("s.pdf", n), _pad(PDF))
    if kind == "1.0":
        head = _pax(_rec(b"GNU.sparse.major", b"1") + _rec(b"GNU.sparse.minor", b"0")
                    + _rec(b"GNU.sparse.name", b"s.pdf") + _rec(b"GNU.sparse.realsize", b"%d" % n))
        sparse_map = _pad(b"1\n0\n%d\n" % n)
        return _end(head, _hdr("x", len(sparse_map) + n), sparse_map, _pad(PDF))
    head = bytearray(_hdr("s.pdf", n, tarfile.GNUTYPE_SPARSE))
    head[257:265] = b"ustar  \0"
    head[386:410] = b"%011o\0%011o\0" % (0, n)
    head[483:495] = b"%011o\0" % n
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    return _end(bytes(head), _pad(PDF))


@pytest.mark.parametrize("kind", ["0.0", "0.1", "1.0", "old"])
def test_ordinary_sparse_members_still_import(kind):
    nodes = archives.extract_tar_to_structure(_sparse_pdf(kind))
    assert [n["name"] for n in nodes] == ["s.pdf"]
    assert nodes[0]["content"].getvalue() == PDF


def test_record_budget_is_shared_by_nested_tars(monkeypatch):
    monkeypatch.setattr(archives, "_TAR_MAX_RECORDS_TOTAL", 150)
    inner = _written(tarfile.PAX_FORMAT, 10, {"SCHILY.xattr.user.k%d" % i: "v" for i in range(9)})
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w") as t:
        for name in ("one.tar", "two.tar"):
            info = tarfile.TarInfo(name)
            info.size = len(inner)
            t.addfile(info, io.BytesIO(inner))
    nodes = archives.extract_tar_to_structure(outer.getvalue())
    assert nodes[0]["name"] == "one.tar"
    assert "two.tar – nicht importierbar" in nodes[1]["name"] and "Kopfdaten" in nodes[1]["name"]


# -- RTF: a control word as the \uN fallback -----------------------------------------------------------------------

@pytest.mark.parametrize("word, char", [(rb"\endash ", "–"), (rb"\bullet ", "•"), (rb"\~", "\xa0"),
                                        (rb"\{", "{"), (rb"\tab ", "\t")])
def test_a_control_word_after_u_is_its_fallback_and_is_skipped(word, char):
    code = rb"\u%d" % ord(char)
    rtf = rb"{\rtf1\ansi\fromtext \uc1 a" + code + word + rb"b}"
    assert rtf_deencap.deencapsulate(rtf) == ("text", "a" + char + "b")
    html = rb"{\rtf1\ansi\fromhtml1 \uc1 a" + code + word + rb"b}"
    assert rtf_deencap.deencapsulate(html) == ("html", b"a&#%d;b" % ord(char))


def test_a_state_word_after_u_still_takes_effect():
    rtf = rb"{\rtf1\ansi\fromhtml1 \htmlrtf \u%d\htmlrtf0 ?x}" % 8211
    assert rtf_deencap.deencapsulate(rtf) == ("html", b"x")
