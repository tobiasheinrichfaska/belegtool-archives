# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 5: tests for the mutants of the round-5 mutation run that survived the round-4 suite (they all PASS on the
audited head; each one fails against its mutant, see the PR description). Mutants judged equivalent are listed in the
module docstring of test_r5_findings.py."""
import struct

import pytest

from belegtool_archives import archives, msg_reader, rtf_deencap
from mail_support import Rec, flat, PDF
from msg_fixture import message_tree, msg, cfb, filetime
from r5_support import B64, Cap, eml, pdf_part, names


# ---- mutants N17 / X1 / X2: the tolerant Content-Transfer-Encoding must actually DECODE (not only keep the name) --------
@pytest.mark.parametrize("cte", ["base64;", "base64 ", '"base64"', "'base64'", "base64 (comment)", "BASE64", "base64 base64"])
def test_tolerant_cte_delivers_the_decoded_bytes(cte):
    cap = Cap()
    data = eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: text/plain\r\n\r\nx\r\n"
               + pdf_part("B").replace("Content-Transfer-Encoding: base64", f"Content-Transfer-Encoding: {cte}") + "--B--\r\n")
    archives.extract_email_to_structure(data, convert_member=cap)
    assert [c for n, c in cap.items if n == "a.pdf"] == [PDF]


# ---- N3 / N4 / N5 / N6: the candidate limits -----------------------------------------------------------------------------
def test_at_most_sixteen_boundary_candidates_are_verified(monkeypatch):
    calls = []
    real = archives._has_boundary_line
    monkeypatch.setattr(archives, "_has_boundary_line", lambda body, b: calls.append(b) or real(body, b))
    ct = "multipart/mixed; " + " ".join(f"boundary=w{i}" for i in range(5000)) + " charset=x"
    archives.extract_email_to_structure(eml(ct, "--zz\r\nContent-Type: text/plain\r\n\r\nx\r\n--zz--\r\n"), convert_member=Rec())
    assert len(calls) == 16


def test_only_the_first_sixty_four_boundary_words_are_read():
    raw = 'multipart/mixed; ' + " ".join(["boundary=a"] * 64 + ["boundary=late"])
    assert archives._boundary_candidates(raw) == ["a"]
    assert archives._boundary_candidates("multipart/mixed; " + " ".join(["boundary=a"] * 63 + ["boundary=b"])) == ["a", "b"]


def test_candidate_length_is_capped_at_200_characters():
    assert "x" * 200 in archives._boundary_candidates('multipart/mixed; boundary="%s"' % ("x" * 200))
    assert "x" * 201 not in archives._boundary_candidates('multipart/mixed; boundary="%s"' % ("x" * 201))
    assert "x" * 200 in archives._boundary_candidates("multipart/mixed; boundary=%s" % ("x" * 200))
    assert "x" * 201 not in archives._boundary_candidates("multipart/mixed; boundary=%s" % ("x" * 201))


# ---- N7 / N8 / N9 + R5-4: the body sniffer --------------------------------------------------------------------------------
@pytest.mark.parametrize("length", [1, 67])
def test_sniffer_accepts_short_and_long_boundaries(length):
    b = "b" * length
    body = f"--{b}\r\nContent-Type: text/plain\r\n\r\nx\r\n--{b}--\r\n"
    assert archives._sniff_boundary(body) == b


def test_sniffer_accepts_a_boundary_that_is_opened_twice_but_never_closed():
    assert archives._sniff_boundary("--T\r\nx\r\n--T\r\ny\r\n") == "T"
    assert archives._sniff_boundary("--T\r\nx\r\n") is None


def test_sniffer_looks_at_the_first_hundred_thousand_lines_only():
    head = "".join(f"--u{i}\r\n" for i in range(99_999))
    assert archives._sniff_boundary(head + "--T\r\n--T--\r\n") is None        # the closer is line 100 001
    assert archives._sniff_boundary("".join(f"--u{i}\r\n" for i in range(99_990)) + "--T\r\n--T--\r\n") == "T"


# ---- N23: every bidi/zero-width class is cut out of a name -----------------------------------------------------------------
@pytest.mark.parametrize("char", ["​", "‏", "‪", "‮", "⁠", "⁦", "⁩", "﻿", "\x1f", "\x9f"])
def test_edges_of_every_stripped_character_range(char):
    out = names(f"From: a@b\r\nSubject: ab{char}cd\r\nContent-Type: text/plain\r\n\r\nx\r\n".encode("utf-8"))
    assert out[0].startswith("ab cd") and char not in out[0]


# ---- N30 / N31 / N32 / N33 / R5-3: placeholders count against the member cap -----------------------------------------------
def _cap_mail(extra_parts, n_pdf):
    parts = "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + "".join(pdf_part("B", f"p{i}.pdf") for i in range(n_pdf)) + extra_parts
    return eml('multipart/mixed; boundary="B"', parts + "--B--\r\n")


PARTIAL = ('--B\r\nContent-Type: message/partial; id="x"; number=1\r\nContent-Disposition: attachment; filename="part.txt"\r\n\r\n'
           'Subject: y\r\n\r\nbody\r\n')
UNSPLIT = '--B\r\nContent-Type: multipart/mixed\r\n\r\nthere is no boundary in here at all\r\n'


def test_a_message_placeholder_counts_against_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)         # body + 2 pdf + placeholder = 4 -> one more fits
    out = names(_cap_mail(PARTIAL, 2) .replace(b"--B--\r\n", pdf_part("B", "late1.pdf").encode() + pdf_part("B", "late2.pdf").encode() + b"--B--\r\n"))
    assert "late1.pdf" in out and "late2.pdf" not in out and any("Weitere Teile" in n for n in out)


def test_an_unsplit_multipart_placeholder_counts_against_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    out = names(_cap_mail(UNSPLIT, 2).replace(b"--B--\r\n", pdf_part("B", "late1.pdf").encode() + pdf_part("B", "late2.pdf").encode() + b"--B--\r\n"))
    assert any("Anhänge" in n for n in out) and "late1.pdf" in out and "late2.pdf" not in out


def test_an_inner_attachment_of_a_message_placeholder_is_not_imported_twice():
    ext = ('--B\r\nContent-Type: message/external-body; access-type=local-file; name="x"\r\n'
           'Content-Disposition: attachment; filename="ext.msg"\r\n\r\n'
           'Content-Type: application/pdf; name="in.pdf"\r\nContent-Disposition: attachment; filename="in.pdf"\r\n'
           'Content-Transfer-Encoding: base64\r\n\r\n' + B64 + '\r\n')
    out = names(eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + ext + "--B--\r\n"))
    assert [n for n in out if "ext.msg" in n and "nicht importierbar" in n] and "in.pdf" not in out


# ---- R5-2 (guard): the outer attachments are never damaged by a nested multipart with the same raw header --------------
def _same_raw(ct):
    inner = f"Content-Type: {ct}\r\n\r\n" + pdf_part("IN", "inner.pdf") + "--IN--\r\n"
    return eml(ct, pdf_part("OUT", "outer.pdf") + f"--OUT\r\n{inner}--OUT--\r\n")


@pytest.mark.parametrize("ct", ["multipart/mixed", "multipart/mixed;"])
def test_the_outer_attachments_survive_a_nested_multipart_with_the_same_raw_header(ct):
    assert "outer.pdf" in names(_same_raw(ct))


# ---- N38 / N42 / N43 / N44 / N45 / N46: the candidate search -------------------------------------------------------------
def _repair(ct, boundary, closer=False):
    """ONE attachment part and (by default) no closing line: the body sniffer needs an opener seen twice or a closer, so
    only the candidates taken from the header can find this boundary."""
    return eml(ct, pdf_part(boundary) + (f"--{boundary}--\r\n" if closer else ""))


def test_a_boundary_with_consecutive_backslashes_survives_the_rewrite():
    assert "a.pdf" in names(_repair('multipart/mixed; boundary="x\\\\\\\\y" charset=utf-8', "x\\\\y"))


def test_a_boundary_with_a_quote_survives_the_rewrite():
    assert "a.pdf" in names(_repair('multipart/mixed; boundary="a\\"b" charset=utf-8', 'a"b'))


def test_an_unterminated_quote_is_a_candidate_without_the_sniffer():
    assert "a.pdf" in names(_repair('multipart/mixed; boundary="Bx', "Bx"))


def test_rfc2231_percent_escapes_in_a_sloppy_boundary_are_decoded():
    assert "a.pdf" in names(_repair("multipart/mixed; boundary*=utf-8''b%41r charset=x", "bAr"))


def test_rfc2231_segments_are_joined_in_numeric_order():
    assert "a.pdf" in names(_repair('multipart/mixed; boundary*1="rt"; boundary*0="Sta" charset=x', "Start"))


def test_a_folded_quoted_boundary_is_unfolded():
    assert "a.pdf" in names(_repair('multipart/mixed;\r\n boundary="ab\r\n cd" charset=x', "ab cd"))


@pytest.mark.parametrize("lead", [";", ",", ":", " "])
def test_leading_junk_before_multipart_is_still_a_multipart(lead):
    assert "a.pdf" in names(_repair(f'{lead}multipart/mixed; boundary="B"', "B", closer=True))


# ---- N58: the folder-depth cap of a forwarded mail -------------------------------------------------------------------------
@pytest.mark.parametrize("depth, folder", [(118, True), (119, False)])
def test_forwarded_mail_folder_depth_boundary(depth, folder):
    inner = ("From: i@x\r\nSubject: fw\r\nContent-Type: text/plain\r\n\r\nx\r\n").encode()
    data = eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner.decode() + "\r\n--B--\r\n")
    out = names(data, _folder_depth=depth)
    assert any(n == "fw.eml/" for n in out) is folder
    assert any("zu tief verschachtelt" in n for n in out) is (not folder)


# ---- P14 / P19 / P21 / P18 / D1 / D4 / D8: msg + rtf ------------------------------------------------------------------------
def test_an_embedded_message_reads_its_24_byte_property_header():
    from datetime import datetime, timezone
    inner = message_tree("Счёт", "b", header=24, ansi=True, codepage="cp1251", sent=datetime(2024, 5, 17, 8, 30, tzinfo=timezone.utc))
    out = list(flat(archives.extract_email_to_structure(msg("outer", "o", [{"name": "e.msg", "embedded": inner}]), convert_member=Rec())))
    assert any("Счёт 2024" in n for n in out), out


def test_codepage_20127_is_ascii_not_latin1():
    tree = message_tree("x", "b")
    del tree["__substg1.0_0037001F"]
    tree["__substg1.0_0037001E"] = b"x\xe4y"
    props = bytearray(tree["__properties_version1.0"])
    props += struct.pack("<IIQ", 0x3FFD0003, 0, 20127)
    tree["__properties_version1.0"] = bytes(props)
    out = list(flat(archives.extract_email_to_structure(cfb(tree), convert_member=Rec())))
    assert out[0].startswith("x\ufffdy"), out


def test_an_attachment_storage_that_cannot_be_read_is_reported(monkeypatch):
    def boom(self, owner, storage):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(msg_reader.MsgAttachment, "__init__", boom)
    out = list(flat(archives.extract_email_to_structure(msg("s", "b", [("a.pdf", PDF)]), convert_member=Rec())))
    assert any("Anhang nicht lesbar" in n for n in out), out


def test_text_rtf_without_a_code_page_is_windows_1252():
    out = rtf_deencap.deencapsulate(b"{\\rtf1\\fromtext \\'e4}")
    assert out == ("text", "\xe4")


def test_a_non_breaking_hyphen_symbol_becomes_a_hyphen():
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\fromtext a\\_b}") == ("text", "a-b")


def test_fromtext_must_be_a_whole_control_word():
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\fromtextual abc}") is None


# ---- X4 / X5 / X7 / X16 / X17 -----------------------------------------------------------------------------------------------
def test_a_named_text_body_without_disposition_is_not_imported_twice():
    out = names(b"From: a@b\r\nSubject: s\r\nContent-Type: text/plain; name=\"note.txt\"\r\n\r\nhello\r\n")
    assert out == ["s.txt"], out


def test_the_first_content_type_header_decides_the_repair():
    """ONE part and no closer: the sniffer cannot rescue it, only the boundary of the FIRST Content-Type can."""
    data = eml('multipart/mixed; boundary="B" charset=utf-8', pdf_part("B"))
    data = data.replace(b"\r\n\r\n--B", b"\r\nContent-Type: text/plain\r\n\r\n--B", 1)       # a second, ignored Content-Type
    assert "a.pdf" in names(data)


def test_an_unrepairable_lax_multipart_is_reported():
    out = names(eml(";multipart/mixed", "no boundary lines in here at all\r\n"))
    assert any("Anhänge" in n for n in out), out


def test_a_forwarded_mail_without_subject_gets_the_generic_name():
    inner = "From: i@x\r\nContent-Type: text/plain\r\n\r\nx\r\n"
    out = names(eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner + "\r\n--B--\r\n"))
    assert "Weitergeleitete E-Mail.eml/" in out, out


def test_an_undecodable_encoded_rfc822_placeholder_counts_against_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 4)
    enc = "--B\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJDR\r\n"
    out = names(eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n" + enc
                    + "".join(pdf_part("B", f"p{i}.pdf") for i in (1, 2, 3)) + "--B--\r\n"))
    assert "p2.pdf" in out and "p3.pdf" not in out, out



# ---- refutation extras that hold on the head (regression guards for the fixes) ----------------------------------------------
def _disp(disp):
    return eml('multipart/mixed; boundary="B"', "--B\r\nContent-Type: text/plain\r\n\r\nx\r\n" + pdf_part("B", disp=disp) + "--B--\r\n")


def test_an_empty_rfc2231_value_does_not_hide_a_usable_fallback():
    assert "real.pdf" in names(_disp("attachment; filename*=UTF-8''; filename=\"real.pdf\""))


@pytest.mark.parametrize("disp,expected", [
    ("attachment; filename=\"O'Brien.pdf\"", "O'Brien.pdf"),                 # a legitimate apostrophe stays
    ('attachment; filename=""quoted".pdf"', None),                          # inner quotes: whatever, but never a crash
    ("attachment; filename=x.pdf'", None),
])
def test_tidying_quotes_never_removes_a_legitimate_character(disp, expected):
    got = names(_disp(disp))
    if expected:
        assert expected in got
    assert got and all(isinstance(n, str) for n in got)


def test_a_valid_multipart_with_the_same_raw_header_as_a_repaired_one_is_not_touched():
    """The repair of one part must not leak onto a part whose strict parse already worked."""
    good = 'multipart/mixed; boundary="G"'
    bad = f"--OUT\r\nContent-Type: {good} x=y\r\n\r\n" + pdf_part("G", "g.pdf") + "--G--\r\n"
    ok = f"--OUT\r\nContent-Type: {good}\r\n\r\n" + pdf_part("G", "ok.pdf") + "--G--\r\n"
    got = names(eml('multipart/mixed; boundary="OUT"', bad + ok + "--OUT--\r\n"))
    assert {"g.pdf", "ok.pdf"} <= set(got), got


def test_a_quote_hazard_structural_header_is_reduced_at_fetch_time_on_every_python():
    """N20, deterministic: the timing guard of round 4 cannot fail on CPython versions whose ``_parseparam`` is linear."""
    value = 'multipart/mixed; boundary="B" x="' + ";" * 400
    assert len(value) < archives._MAX_HEADER_BYTES and archives._param_hazard(value)
    assert archives._MAIL_POLICY.header_fetch_parse("Content-Type", value) == 'multipart/mixed; boundary="B"'
    ok = 'multipart/mixed; boundary="B" x="y"'
    assert archives._MAIL_POLICY.header_fetch_parse("Content-Type", ok) == ok


# ---- M19 / P18 (round 4, NOT equivalent; the head is right, the mutant ``i + 2 >= n`` drops the last token) -----------------
def _lzfu(src, raw):
    return struct.pack("<II4sI", len(src) + 12, raw, b"LZFu", msg_reader._rtf_crc(src)) + src


def test_a_stream_that_ends_with_a_reference_token_and_no_end_marker_keeps_its_last_bytes():
    from compressed_rtf.compressed_rtf import INIT_DICT
    src = bytes([0b00000100, ord("a"), ord("b")]) + struct.pack(">H", len(INIT_DICT) << 4)
    assert msg_reader.decompress_rtf(_lzfu(src, 4), 1000) == b"abab"          # the reference library returns b"abab"


# ---- R4-6: one version (guards the release commit: pyproject and __version__ must not drift) ------------------------------
def test_the_module_version_is_the_pyproject_version():
    import pathlib
    import re
    import belegtool_archives
    text = (pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert belegtool_archives.__version__ == re.search(r'(?m)^version\s*=\s*"([^"]+)"', text).group(1)


# ---- N50 / P11 (never killed by a reliable test before: earlier "kills" were load-induced noise) ---------------------------
def test_rfc2231_segment_numbers_with_three_digits_are_read():
    assert "a.pdf" in names(eml('multipart/mixed; boundary*100="Sta"; boundary*101="rt" charset=x', pdf_part("Start")))


@pytest.mark.parametrize("method, reason", [(10, "Verknüpfung"), (15, "Web-Verweis")])
def test_only_the_low_three_bits_of_the_attachment_method_count(method, reason):
    out = list(flat(archives.extract_email_to_structure(msg("s", "b", [{"name": "ref.pdf", "method": method}]), convert_member=Rec())))
    assert any("ref.pdf – nicht importierbar" in n and reason in n for n in out), out
