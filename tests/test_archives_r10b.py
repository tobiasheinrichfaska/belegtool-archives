# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 10b: hostile zip names, keyword-only API, multi-part tar extensions, EML CPU pre-scan, MSG RTF accounting."""
import gzip
import inspect
import io
import tarfile
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import lzfu_compressed, msg


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, c in files:
            z.writestr(n, c)
    return buf.getvalue()


def _tar(files, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for n, c in files:
            ti = tarfile.TarInfo(n)
            ti.size = len(c)
            t.addfile(ti, io.BytesIO(c))
    return buf.getvalue()


def _names(nodes):
    out = []
    for n in nodes:
        out.append(n["name"])
        out.extend(_names(n.get("children", [])))
    return out


# --- 1: invalid UTF-8 zip name -------------------------------------------------------------------------------------
def _bad_name_zip():
    return _zip([("é.pdf", create_valid_pdf())]).replace(b"\xc3\xa9", b"\xff\xff")


def test_zip_with_utf8_flag_and_invalid_name_bytes_is_a_value_error():
    with pytest.raises(ValueError, match="Ungültiges ZIP-Archiv"):
        archives.extract_zip_to_structure(_bad_name_zip())


def test_nested_zip_with_invalid_name_bytes_degrades_to_a_stub():
    res = archives.extract_zip_to_structure(_zip([("in.zip", _bad_name_zip())]))
    assert len(res) == 1 and "nicht importierbar" in res[0]["name"] and res[0]["name"].startswith("in.zip")


@pytest.mark.parametrize("exc", [UnicodeDecodeError("utf-8", b"\xff", 0, 1, "x"), OverflowError(), EOFError(),
                                 ValueError("x")])
def test_unexpected_zipfile_internal_errors_become_value_error(monkeypatch, exc):
    def boom(self):
        raise exc
    monkeypatch.setattr(zipfile.ZipFile, "infolist", boom)
    with pytest.raises(ValueError, match="Ungültiges ZIP-Archiv"):
        archives.extract_zip_to_structure(_zip([("a.pdf", create_valid_pdf())]))


# --- 2: convert_member positional, everything else keyword-only ------------------------------------------------------
@pytest.mark.parametrize("fn", [archives.extract_zip_to_structure, archives.extract_tar_to_structure,
                                archives.extract_email_to_structure])
def test_only_convert_member_may_be_positional(fn):
    params = list(inspect.signature(fn).parameters.values())
    assert params[1].name == "convert_member"
    assert params[1].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in params[2:])
    with pytest.raises(TypeError):
        fn(b"", lambda c, n: c, 0)  # a third positional (private _depth) stays impossible


_EML = (b"From: a@b.c\r\nTo: d@e.f\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        b"--XX\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=\"a.png\"\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\neA==\r\n--XX--\r\n")


@pytest.mark.parametrize("fn,data", [
    (archives.extract_zip_to_structure, _zip([("a.png", b"x")])),
    (archives.extract_tar_to_structure, _tar([("a.png", b"x")])),
    (archives.extract_email_to_structure, _EML),
], ids=["zip", "tar", "eml"])  # the default ids hold the whole container: too long for PYTEST_CURRENT_TEST on Windows
def test_positional_convert_member_is_called(fn, data):
    seen = []

    def conv(content, name):
        seen.append(name)
        return create_valid_pdf()
    fn(data, conv)
    assert "a.png" in seen


def test_convert_member_keyword_still_applies():
    seen = []

    def conv(content, name):
        seen.append(name)
        return create_valid_pdf()
    archives.extract_zip_to_structure(_zip([("a.png", b"x")]), convert_member=conv)
    assert seen == ["a.png"]


# --- 3: multi-part tar extensions -----------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["data.tar.gz", "DATA.TAR.GZ", "d.tar.bz2", "d.tar.xz", "d.tbz2", "d.tbz", "d.txz"])
def test_compressed_tar_members_are_recursed(name):
    import bz2
    import lzma
    inner = _tar([("beleg.pdf", create_valid_pdf())])
    low = name.lower()
    packed = (gzip.compress(inner) if low.endswith(".gz") else
              bz2.compress(inner) if low.endswith(("bz2", "tbz")) else lzma.compress(inner, format=lzma.FORMAT_XZ))
    res = archives.extract_zip_to_structure(_zip([(name, packed)]))
    assert res[0]["name"] == name and [c["name"] for c in res[0]["children"]] == ["beleg.pdf"]


def test_bare_gz_is_not_nestable():
    assert archives._is_nestable("a.tar.gz") and archives._is_nestable("A.TXZ")
    assert not archives._is_nestable("a.gz") and not archives._is_nestable("tar.gz.txt")


# --- 4: EML CPU pre-scan --------------------------------------------------------------------------------------------
HDR = b"From: a@b.de\r\nSubject: x\r\n"


def test_too_many_semicolons_in_one_line_rejected():
    raw = HDR + b"Content-Type: text/plain" + b";a=b" * 20000 + b"\r\n\r\nbody"
    with pytest.raises(ValueError, match="E-Mail"):
        archives.extract_email_to_structure(raw)


def test_long_folded_header_rejected():
    raw = HDR + b"Content-Disposition: s\r\n" + b" f\r\n" * 25000 + b"\r\nbody"
    with pytest.raises(ValueError, match="E-Mail"):
        archives.extract_email_to_structure(raw)


def test_whitespace_only_lines_rejected():
    raw = HDR + b"Content-Type: x\r\n" + b"  \r\n" * 30000 + b"\r\nbody"  # r11: whitespace-only continuation lines of a HEADER
    with pytest.raises(ValueError, match="E-Mail"):
        archives.extract_email_to_structure(raw)


def test_many_tiny_body_lines_pass():
    # r11: the short-lines rule is gone (it rejected legitimate CSV bodies); body lines are no header group
    assert archives._scan_eml_bytes(HDR + b"\r\n" + b"ab\n" * 250_000) is None  # accepted


def test_hostile_nested_eml_degrades_to_a_stub():
    raw = HDR + b"Content-Disposition: s\r\n" + b" f\r\n" * 25000 + b"\r\nbody"
    res = archives.extract_zip_to_structure(_zip([("m.eml", raw)]))
    assert "nicht importierbar" in res[0]["name"]


def test_normal_big_mail_is_not_rejected():
    b64 = (b"A" * 76 + b"\r\n") * 270_000  # ~20 MB attachment
    to = b"To: " + b",\r\n ".join(b"user%d@example.org, other%d@example.org" % (i, i) for i in range(1000)) + b"\r\n"
    raw = HDR + to + b"\r\n" + b64
    assert archives._scan_eml_bytes(raw) is None  # accepted


def test_adversarial_runs_just_below_limit_pass_without_quadratic_blowup():
    raw = (b"H: x\r\n" + b" cccccccccccccccccccc\r\n" * 2700) * 40
    assert archives._scan_eml_bytes(raw) is None
    raw = (b"X: a" + b";" * 999 + b"\r\n") * 400
    assert archives._scan_eml_bytes(raw) is None


def test_real_eml_still_imports():
    raw = (b"From: a@b.de\r\nSubject: Hallo\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nText\r\n")
    assert archives.extract_email_to_structure(raw)


# --- 5: MSG RTF decode accounting -----------------------------------------------------------------------------------
def _big_rtf_msg():
    return msg("S", None, rtf=lzfu_compressed(b"{\\rtf1 " + b"a" * 2000 + b"}"))


@pytest.mark.needs_msg
def test_oversized_rtf_is_decoded_once_across_accessors(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 1000)
    calls = []
    real = msg_reader._lzfu_decompress
    monkeypatch.setattr(msg_reader, "_lzfu_decompress", lambda d, cap: (calls.append(cap), real(d, cap))[1])
    m = msg_reader.open_msg(_big_rtf_msg())
    with pytest.raises(msg_reader.MsgTooLarge):
        m.main_body(cap=10**9)
    for acc in ("html_body", "text_body", "rtf_body"):
        with pytest.raises(msg_reader.MsgTooLarge):
            getattr(m, acc)
    assert len(calls) == 1


@pytest.mark.needs_msg
def test_oversized_rtf_is_charged_once_and_stubbed_as_too_large(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 1000)
    charges = []
    real = archives._Budget.take_work

    def spy(self, n):
        charges.append(n)
        real(self, n)
    monkeypatch.setattr(archives._Budget, "take_work", spy)
    res = archives.extract_email_to_structure(_big_rtf_msg())
    assert len(res) == 1 and "zu groß" in res[0]["name"]
    assert [c for c in charges if c > 0] == [archives._ARCHIVE_MAX_UNCOMPRESSED_BYTES]
