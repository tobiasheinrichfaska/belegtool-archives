# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 10: tests for the 11 non-equivalent survivors of a fresh mutation run (M-ids = the audit's mutant ids).

Equivalent mutants (14, deliberately NOT tested, no observable behaviour differs):
- M019/M154/M129/M178/M047/M089: ``[0]`` -> ``[-1]`` on the one-element counter lists ``_rtf_left``/``_read_left``/``produced``;
- M116: ``[0]`` -> ``[-1]`` on a one-tuple from ``struct.unpack``; M103: the same on the one-element payload list of a message/rfc822 part;
- M080: ``split('"')`` vs ``rsplit('"')`` without ``maxsplit`` give the same list;
- M102: ``bool(mask & f)`` vs ``int(mask & f)``: only the truthiness is used;
- M108: ``.strip()[:N].strip()`` vs ``.lstrip()[:N].strip()``: the trailing blanks are removed by the second strip;
- M052: the ``_clean_cte`` fallback is only compared with fixed tokens, which always pass the token regex first;
- M044: ``listdir(True, True)`` adds storages, none of which is named ``...001F``;
- M061: ``candidates[-1]`` differs only for the prefixed labels ``x-latin1``/``cp-819`` (pinned below for the plain labels).
"""
import gzip, io, tarfile
from belegtool_archives import archives, rtf_deencap
from helpers import create_valid_pdf
from msg_fixture import msg
from test_msg_reader import run

PDF = create_valid_pdf()
PDFC = lambda c, n: io.BytesIO(c)
HEAD = b"From: a@b\r\nSubject: S\r\nMIME-Version: 1.0\r\n"


def _tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for n, d in members:
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def _names(nodes):
    return [n["name"] for n in nodes]


def _mail(ctype_params, parts):
    s = HEAD + b"Content-Type: multipart/mixed; " + ctype_params + b"\r\n\r\n"
    for p in parts:
        s += b"--BND\r\n" + p + b"\r\n"
    return s + b"--BND--\r\n"


def _got(raw):
    seen = []
    def conv(c, n):
        seen.append(n); return io.BytesIO(b"%PDF-1")
    archives.extract_email_to_structure(raw, convert_member=conv)
    return seen


# M172: a multi-stream gzip (pigz / concatenated members) is inflated to the END, not only its first stream
def test_M172_multi_stream_gzip_tar_is_inflated_completely():
    raw = _tar([("a.pdf", PDF), ("b.pdf", PDF)])
    cut = 1024 + (len(PDF) + 511) // 512 * 512            # first member (header + padded data) | the rest
    data = gzip.compress(raw[:cut]) + gzip.compress(raw[cut:])
    assert _names(archives.extract_tar_to_structure(data, convert_member=PDFC)) == ["a.pdf", "b.pdf"]


# M159: RFC 2231 extended boundary parameter (boundary*0*=): it must come from the HEADER (the body has one opener only, no closer,
# so the sniffing fallback cannot find it)
def test_M159_rfc2231_extended_boundary_with_charset_splits_the_mail():
    raw = (HEAD + b"Content-Type: multipart/mixed; boundary*0*=us-ascii''BN; boundary*1*=\"D\" charset=utf-8\r\n\r\n--BND\r\n"
           b'Content-Type: application/pdf; name="a.pdf"\r\nContent-Disposition: attachment; filename=a.pdf\r\n'
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xCg==\r\n")
    assert "a.pdf" in _got(raw)
    raw = raw.replace(b"boundary*0*=us-ascii''BN; boundary*1*=\"D\"", b"boundary*0*=\"BND\"")
    assert "a.pdf" in _got(raw)


# M144: an image part is imported when it is inline OR has a Content-ID; a bare image (no disposition, no id) is not
def test_M144_image_branch_needs_inline_or_content_id():
    def img(extra):
        return b"Content-Type: image/png\r\n" + extra + b"Content-Transfer-Encoding: base64\r\n\r\niVBORw0K"
    body = b"Content-Type: text/plain\r\n\r\nhi"
    assert _got(_mail(b'boundary="BND"', [body, img(b"")])) == ["S.txt"] or "Bild_inline.png" not in _got(_mail(b'boundary="BND"', [body, img(b"")]))
    assert "Bild_inline.png" in _got(_mail(b'boundary="BND"', [body, img(b"Content-Disposition: inline\r\n")]))
    assert "Bild_x.png" in _got(_mail(b'boundary="BND"', [body, img(b"Content-ID: <x>\r\n")]))


# M045: a \u inside a skipped destination (font table) is not text
def test_M045_unicode_escape_in_a_skipped_destination_is_dropped():
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext {\\fonttbl{\\f0 \\u65?}}X}") == ("text", "X")
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromhtml1 {\\fonttbl\\u65?}{\\*\\htmltag1 <b>}}") == ("html", b"<b>")


# M010: blanks decoded out of an RFC 2231 file name are trimmed on both sides
def test_M010_file_name_blanks_are_trimmed_on_both_sides():
    for fn in (b"utf-8''a.pdf%20%20", b"utf-8''%20%20a.pdf"):
        pdf = (b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename*=" + fn +
               b"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xCg==")
        assert "a.pdf" in _got(_mail(b'boundary="BND"', [b"Content-Type: text/plain\r\n\r\nhi", pdf])), fn


# M134: a member path made only of dots/slashes keeps no trailing slash in its fallback name
def test_M134_fallback_name_has_no_trailing_slash():
    assert archives._split_member_path("../") == ([], "..")
    assert archives._split_member_path("./") == ([], ".")


# M061: the first candidate decides whether a label is a latin-1 mislabel (utf-8/cp1252 first)
def test_M061_latin1_label_tries_cp1252_before_latin1():
    for label in ("latin1", "iso-8859-1", "us-ascii"):
        assert archives._decode_text(b"\x80 \x93x\x94", label) == "\u20ac \u201cx\u201d", label


# M043: nested tar members count towards the TOTAL folder depth
def test_M043_nested_tar_counts_folder_depth():
    inner = _tar([("a.pdf", PDF)])
    for _ in range(3):
        inner = _tar([("n.tar", inner)])
    start = archives._MAX_TOTAL_FOLDER_DEPTH - 3
    out = archives.extract_tar_to_structure(inner, convert_member=PDFC, _folder_depth=start)
    flat = []
    def walk(ns):
        for n in ns:
            flat.append(n["name"]); walk(n.get("children", []))
    walk(out)
    assert any("zu tief verschachtelt" in n for n in flat), flat


# M017: an attachment whose 3701000D is a STREAM (not a storage) is "ohne Daten", not a custom attachment
def test_M017_stream_typed_embedded_property_is_no_storage():
    shape, _ = run(msg("R", "x", [{"name": "s.bin", "method": 1, "embedded": b"stream"}, ("ok.pdf", PDF)]))
    assert shape[1][0].startswith("s.bin – nicht importierbar") and "ohne Daten" in shape[1][0], shape


# M101: an undecodable encoded rfc822 part without a name is called "Weitergeleitete E-Mail.eml"; with a name, that name
def test_M101_undecodable_encoded_rfc822_keeps_its_own_name():
    inner = (b'From: a@b\r\nSubject: in\r\nContent-Type: multipart/mixed; boundary=3D"BND"\r\n\r\n-BND\r\n'
             b"Conten\xef\xbf\xbd-Type: text/plain\r\n\r\nx\r\n")
    def mail(extra):
        return (HEAD + b"Content-Type: multipart/mixed; boundary=OUT\r\n\r\n--OUT\r\nContent-Type: text/plain\r\n\r\nx\r\n"
                b"--OUT\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n" + extra + b"\r\n"
                + inner + b"\r\n--OUT--\r\n")
    names = [n["name"] for n in archives.extract_email_to_structure(mail(b""), convert_member=PDFC)]
    assert any(n.startswith("Weitergeleitete E-Mail.eml – nicht importierbar") for n in names), names
    names = [n["name"] for n in archives.extract_email_to_structure(
        mail(b'Content-Disposition: attachment; filename="fwd.eml"\r\n'), convert_member=PDFC)]
    assert any(n.startswith("fwd.eml – nicht importierbar") for n in names), names


# M031: the converter injected first wins for the whole import (nested calls never replace it)
def test_M031_first_injected_converter_wins():
    calls = []
    def first(c, n):
        calls.append("first"); return io.BytesIO(c)
    def other(c, n):
        calls.append("other"); return io.BytesIO(c)
    b = archives._new_budget(first)
    archives.extract_tar_to_structure(_tar([("a.pdf", PDF)]), _budget=b, convert_member=other)
    assert calls == ["first"], calls


# M093: only a COMPRESSED tar that exceeds the limit carries the "counts twice" hint
def test_M093_double_charge_hint_only_for_compressed_tar():
    import pytest
    big = _tar([("a.pdf", b"x" * 3000)])                      # 10240 bytes as a tar
    for data, spent, hint in ((big, 11000, False), (gzip.compress(big), 0, True)):
        b = archives._Budget(13000, 10, 10)                   # the declared size passes, the READ exceeds what is left
        b.take_bytes(spent)
        with pytest.raises(ValueError) as e:
            archives.extract_tar_to_structure(data, _budget=b, convert_member=PDFC)
        assert "beim Entpacken" in str(e.value) and ("zählt doppelt" in str(e.value)) is hint, str(e.value)
