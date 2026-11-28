# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3, R3-2: the charset ladder. A latin-1 label over Windows-1252 bytes ("120,00 € „Bar“" from Outlook and
most gateways) used to arrive as the C1 controls U+0080/U+0084/U+0093 because latin-1 never fails and was tried first;
UTF-16/32 text with a byte-order mark and a wrong or missing label arrived with NULs. ``iso-8859-15`` is deliberately NOT
treated like latin-1 (0xA4 is the euro sign there, cp1252 would give the currency sign)."""
import io

import pytest

from belegtool_archives import archives
from mail_support import Rec, flat


@pytest.mark.parametrize("label", ["iso-8859-1", "ISO-8859-1", "latin1", "l1", "cp819", "us-ascii", "windows-1252"])
def test_r32_windows_1252_text_under_a_latin1_label_keeps_its_punctuation(label):
    assert archives._decode_text(b"120,00 \x80 \x84Bar\x93", label) == "120,00 € „Bar“"


def test_r32_utf8_under_a_latin1_label_is_not_mojibake():
    assert archives._decode_text("Grüße €".encode("utf-8"), "iso-8859-1") == "Grüße €"


def test_r32_genuine_latin1_text_is_unchanged():
    assert archives._decode_text("Grüße".encode("latin-1"), "iso-8859-1") == "Grüße"


def test_r32_bytes_undefined_in_cp1252_still_decode_as_latin1():
    assert archives._decode_text(b"a\x81b\x8d", "iso-8859-1") == "a\x81b\x8d"


def test_r32_a_real_latin2_label_is_not_overridden_by_cp1252():
    assert archives._decode_text(b"\xf8", "iso-8859-2") == "ř"


def test_r32_iso_8859_15_stays_out_of_the_latin1_family():
    assert archives._decode_text(b"5 \xa4", "iso-8859-15") == "5 €"          # cp1252 would give the currency sign ¤
    assert "iso-8859-15" not in archives._LATIN1_FAMILY and "latin-9" not in archives._LATIN1_FAMILY


@pytest.mark.parametrize("enc", ["utf-16", "utf-32", "utf-8-sig"])
@pytest.mark.parametrize("label", [None, "utf-8", "iso-8859-1"])
def test_r32_a_byte_order_mark_beats_a_wrong_label(enc, label):
    assert archives._decode_text("Rück €".encode(enc), label) == "Rück €"


@pytest.mark.parametrize("enc", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_r32_a_broken_bom_text_falls_back_to_the_ladder_and_never_raises(enc):
    raw = "Rück".encode(enc)[:-1]                                           # odd length: not decodable as UTF-16/32
    assert isinstance(archives._decode_text(b"\xff\xfe" + raw, "utf-8"), str)


def test_r32_a_subject_word_in_latin1_with_a_euro_keeps_the_sign():
    d = b"From: a@b\r\nSubject: =?iso-8859-1?q?Preis_5=80?=\r\n\r\nx\r\n"
    out = archives.extract_email_to_structure(d, convert_member=Rec())
    assert "5€" in out[0]["name"]


def test_r32_a_filename_word_in_latin1_with_a_euro_keeps_the_sign():
    d = (b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n--BB\r\n"
         b"Content-Type: application/pdf; name=\"=?iso-8859-1?q?R=FC=80.pdf?=\"\r\n\r\nx\r\n--BB--\r\n")
    rec = Rec()
    archives.extract_email_to_structure(d, convert_member=rec)
    assert "Rü€.pdf" in rec.names, rec.names


def test_r32_a_windows_1252_body_labelled_latin1_reaches_the_converter_intact():
    d = (b"From: a@b\r\nSubject: s\r\nContent-Type: text/plain; charset=iso-8859-1\r\n"
         b"Content-Transfer-Encoding: 8bit\r\n\r\n120,00 \x80 \x84Bar\x93\r\n")
    seen = []
    archives.extract_email_to_structure(d, convert_member=lambda c, n: (seen.append(c), io.BytesIO(b"%PDF-1.4"))[1])
    assert seen and "120,00 € „Bar“".encode("utf-8") in seen[0], seen
