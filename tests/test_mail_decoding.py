# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-4, survivors M15/M20): text of a mail is decoded with a STRICT ladder - declared charset (and its
aliases), UTF-8, cp1252, latin-1 - and never with ``errors="replace"``: a mislabelled body ("us-ascii" / "utf-8"
over latin-1 bytes, the common real-world case) used to come out as U+FFFD, and so did file names and subjects with
an unknown charset."""
import base64
import io

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

PDF_B64 = base64.encodebytes(create_valid_pdf())


class Rec:
    def __init__(self):
        self.seen = {}

    def __call__(self, content, name):
        self.seen[name] = content
        return io.BytesIO(create_valid_pdf())


def _body_of(label: str, raw: bytes) -> str:
    rec = Rec()
    data = (b"From: a@b\r\nSubject: x\r\nContent-Type: text/plain; charset=" + label.encode() +
            b"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + raw)
    archives.extract_email_to_structure(data, convert_member=rec)
    return next(v for k, v in rec.seen.items() if k.endswith(".txt")).decode("utf-8")


@pytest.mark.parametrize("label", ["us-ascii", "utf-8", "ascii", "iso-8859-1"])
def test_latin1_bytes_under_a_wrong_label_are_recovered_not_replaced(label):
    assert "Grüße Müller" in _body_of(label, "Grüße Müller".encode("latin-1"))


@pytest.mark.parametrize("label", ["us-ascii", "ascii"])
def test_utf8_bytes_under_an_ascii_label_are_recovered(label):
    assert "Grüße €" in _body_of(label, "Grüße €".encode("utf-8"))


def test_cp1252_bytes_under_a_utf8_label_are_recovered():
    assert "€uro" in _body_of("utf-8", "€uro".encode("cp1252"))


def test_the_ladder_never_replaces():
    assert archives._decode_text(b"a\x81\x8d\xffb", "utf-8") == "a\x81\x8d\xffb"     # latin-1 is the last resort
    assert "�" not in archives._decode_text(bytes(range(256)), "ascii")


@pytest.mark.parametrize("label", ["unknown-8bit", "x-unknown", "default", "x-user-defined", "3d-ascii", "Unknown"])
def test_labels_without_a_meaning_are_never_looked_up_as_codecs(label):
    assert archives._charset_candidates(label) == []


def _mail_with_attachment(headers: bytes, subject: bytes = b"s") -> bytes:
    return (b"From: a@b\r\nSubject: " + subject + b"\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n" + headers +
            b"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + PDF_B64 + b"\r\n--B--\r\n")


def _names(data):
    return [n["name"] for n in archives.extract_email_to_structure(data, convert_member=Rec())]


@pytest.mark.parametrize("headers", [
    b'Content-Type: application/pdf; name="=?x-foo?q?r=FCch.pdf?="\r\nContent-Disposition: attachment; filename="=?x-foo?q?r=FCch.pdf?="',
    b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename*=foo''r%FCch.pdf",
    b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename*=us-ascii''r%C3%BCch.pdf",
    b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="r\xc3\xbcch.pdf"',
    b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="r\xfcch.pdf"',
    b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="=?utf-8?b?csO8Y2gucGRm?="',
])
def test_file_names_with_unknown_or_wrong_charsets_keep_their_letters(headers):
    names = _names(_mail_with_attachment(headers))
    assert "rüch.pdf" in names, names


def test_the_plain_file_name_still_works():
    assert "a.pdf" in _names(_mail_with_attachment(b"Content-Type: application/pdf; name=a.pdf"))
    assert "b.pdf" in _names(_mail_with_attachment(b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="b.pdf"'))


def test_a_subject_with_an_unknown_charset_keeps_its_letters():
    names = _names(_mail_with_attachment(b"Content-Type: application/pdf; name=a.pdf",
                                         subject=b"=?x-unknown?q?Rechnung_=FC?= =?iso-8859-99?q?=FC?="))
    assert any(n.startswith("Rechnung ü") for n in names), names
    assert not any("�" in n for n in names), names
