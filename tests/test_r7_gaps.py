# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 7: tests for the survivors of a fresh operator-based mutation run (132 sampled of 1 402 mutants of the round-6 head).

115 mutants were killed by the existing suite, 12 survivors are killed here (each verified by re-applying its mutation to a
copy of the tree and running this file; the ids are the audit's mutant ids), 5 survivors are equivalent and deliberately NOT tested:
- R53 `data = b""` after the bounded inflate loop: `data` already equals the empty `unconsumed_tail` from the line before (dead line).
- R95 LZFu dictionary window 4096 -> 8193: only the padding length of the pre-filled dictionary; every index is masked `& 4095`,
  nothing beyond is ever read.
- R96 code page 65001 -> 130003: `cp65001` is a Python alias of utf-8, the entry is only a readability marker.
- R100 `i = n` -> `pass` before the `break` in the LZFu decoder: the outer loop then consumes the one trailing byte as a control
  byte without output, identical result.
- R125 `__slots__` in rtf_deencap: memory only, no behaviour.
Also covered: an injected `convert_member` REPLACES the `.pdf` pass-through (README), see the last test."""
import io
import tarfile
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from mail_support import Rec
from msg_fixture import msg
from test_msg_reader import run


def _tar(members, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for n, d in members:
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def test_R1_plain_tar_named_BZh0():
    out = archives.extract_tar_to_structure(_tar([("BZh01AY&SY.pdf", create_valid_pdf())]), convert_member=lambda c, n: io.BytesIO(c))
    assert [n["name"] for n in out] == ["BZh01AY&SY.pdf"]


def test_R10_no_converter_only_pdf_extension_passes(monkeypatch):
    import conftest
    monkeypatch.setattr(archives, "_default_convert_member", conftest.ORIGINAL_DEFAULT)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("x.bin", create_valid_pdf()); z.writestr("y.pdf", create_valid_pdf())
    out = archives.extract_zip_to_structure(buf.getvalue())
    assert out[0]["name"] == "x.bin – nicht importierbar (kein Konverter für dieses Format)" and "content" in out[1]


def test_R28_compressed_tar_limit_message(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1 << 20)
    data = _tar([("a.pdf", b"%PDF" + bytes(3 << 20))], "w:gz")
    with pytest.raises(ValueError, match=r"Limit von 1 MB"):
        archives.extract_tar_to_structure(data)


def test_R31_tar_declared_size_message(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1 << 20)
    with pytest.raises(ValueError, match=r"belegen \(Limit: 1 MB\)"):
        archives.extract_tar_to_structure(_tar([("a.pdf", b"%PDF" + bytes(3 << 20))]))


def test_R44_zip_declared_size_message(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1 << 20)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.pdf", b"%PDF" + bytes(3 << 20))
    with pytest.raises(ValueError, match=r"würde unkomprimiert 3 MB belegen \(Limit: 1 MB\)"):
        archives.extract_zip_to_structure(buf.getvalue())


def test_R46_tar_overread_charges_remaining_budget():
    b = archives._Budget(1 << 20, 500, 10); b.bytes = 600_000
    with pytest.raises(ValueError):
        archives.extract_tar_to_structure(_tar([("a.pdf", b"%PDF" + bytes(500_000))]), _budget=b)
    assert b.bytes == b.max_bytes


def test_R57_embedded_msg_total_folder_depth(monkeypatch):
    emb = {"name": "e.msg", "embedded": __import__("msg_fixture").message_tree("in", "ib", [], header=24)}
    data = msg("o", "x", [emb])
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 1)
    shape, _ = run(data)
    assert any("zu tief verschachtelt" in n for n, _c in shape), shape
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 2)
    shape, _ = run(data)
    assert not any("zu tief" in n for n, _c in shape), shape


def test_R63_tar_from_path(tmp_path):
    p = tmp_path / "a.tar"; p.write_bytes(_tar([("x.pdf", create_valid_pdf())]))
    out = archives.extract_tar_to_structure(str(p), convert_member=lambda c, n: io.BytesIO(c))
    assert [n["name"] for n in out] == ["x.pdf"]


BAD = "=?utf-8?b?QQ=?= =?utf-8?b?x?="
def _bad_mail():
    return ("From: a\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
            "--B\r\nContent-Type: application/pdf; name=\"%s\"\r\nContent-Disposition: attachment; filename=\"%s\"\r\n\r\n%%PDF-1\r\n--B--\r\n" % (BAD, BAD, BAD)).encode()

def test_R49_R69_malformed_rfc2047_subject_and_filename():
    out = [n["name"] for n in archives.extract_email_to_structure(_bad_mail(), convert_member=Rec())]
    assert out == ["E-Mail.txt", BAD + ".pdf"], out


def test_R104_codepage_table():
    assert msg_reader._codec_for(54936) == "gb18030"
    for cp, name in {65001: "utf-8", 1200: "utf-16-le", 20127: "ascii", 20866: "koi8-r", 21866: "koi8-u", 10000: "mac-roman",
                     51932: "euc-jp", 936: "gbk", 950: "big5"}.items():
        assert msg_reader._codec_for(cp) == name


def test_R106_open_msg_garbage_is_msgerror():
    with pytest.raises(msg_reader.MsgError):
        msg_reader.open_msg(b"garbage" * 300)


def test_injected_converter_replaces_the_pdf_pass_through():
    """README: with `convert_member` the converter must handle `.pdf` members itself; the library does not pass them through."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", b"hi"); z.writestr("b.pdf", create_valid_pdf())

    def conv(content, name):
        if not name.endswith(".txt"):
            raise ValueError("nope")
        return create_valid_pdf()

    out = [n["name"] for n in archives.extract_zip_to_structure(buf.getvalue(), convert_member=conv)]
    assert out == ["a.txt", "b.pdf – nicht importierbar (nope)"], out
