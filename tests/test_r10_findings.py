# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 10 findings: R10-1 (binary part without a name/disposition was dropped silently), R10-3 (a named attachment
whose payload decodes to nothing left no trace) and R10-2 (text parts lost silently). Mail shapes follow what real
mailers send (python ``MIMEApplication`` without ``add_header``, Apple Mail, iOS, Gmail invites, PGP/S-MIME, DSN)."""
import io

import pytest

from belegtool_archives import archives
from mail_support import flat

H = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: Test\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
PDF64 = b"JVBERi0xLjQKJSVFT0YK"                              # base64 of "%PDF-1.4\n%%EOF\n"


def part(ct, extra=b"", body=b"hello", cte=b"7bit"):
    return (b"Content-Type: " + ct + b"\r\n" + (extra + b"\r\n" if extra else b"")
            + (b"Content-Transfer-Encoding: " + cte + b"\r\n" if cte else b"") + b"\r\n" + body + b"\r\n")


def mp(sub, parts, extra=b"", b=b"BND"):
    s = H + b"Content-Type: multipart/" + sub + b'; boundary="' + b + b'"' + (b"; " + extra if extra else b"") + b"\r\n\r\n"
    for p in parts:
        s += b"--" + b + b"\r\n" + p
    return s + b"--" + b + b"--\r\n"


def pdfp(ct=b"application/pdf", extra=b""):
    return part(ct, extra, PDF64, b"base64")


BODY = part(b"text/plain", b"", b"Body")


def names(raw):
    return list(flat(archives.extract_email_to_structure(raw, convert_member=lambda c, n: io.BytesIO(b"%PDF-1"))))


def attachments(raw):
    return [n for n in names(raw) if not n.startswith("Test Mon")]


# ---------------------------------------------------------------- R10-1
@pytest.mark.parametrize("shape,expected", [
    ("pdf, no name, no disposition", mp(b"mixed", [BODY, pdfp()])),
    ("pdf, inline, no filename", mp(b"mixed", [BODY, pdfp(b"application/pdf", b"Content-Disposition: inline")])),
    ("inline pdf with Content-ID in multipart/related, no filename",
     mp(b"related", [part(b"text/html", b"", b'<a href="cid:a">x</a>'),
                     pdfp(b"application/pdf", b"Content-ID: <a>\r\nContent-Disposition: inline")])),
    ("octet-stream holding a PDF", mp(b"mixed", [BODY, pdfp(b"application/octet-stream")])),
])
def test_unnamed_binary_part_is_imported_as_anhang_pdf(shape, expected):
    assert attachments(expected) == ["Anhang.pdf"], shape


def test_name_only_in_content_description_is_used():
    raw = mp(b"mixed", [BODY, pdfp(b"application/pdf", b"Content-Description: Rechnung.pdf")])
    assert attachments(raw) == ["Rechnung.pdf"]
    raw = mp(b"mixed", [BODY, pdfp(b"application/pdf", b"Content-Description: A long sentence, not a file name")])
    assert attachments(raw) == ["Anhang.pdf"]


def test_single_part_pdf_mail_without_a_name_keeps_its_payload():
    raw = H + b"Content-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + PDF64 + b"\r\n"
    assert "Anhang.pdf" in names(raw)


def test_unnamed_attachments_are_numbered_not_duplicated():
    raw = mp(b"mixed", [BODY, pdfp(), pdfp(), pdfp(b"application/pdf", b"Content-Disposition: attachment")])
    assert attachments(raw) == ["Anhang.pdf", "Anhang 2.pdf", "Anhang 3.pdf"]


def test_unnamed_binary_of_unknown_type_is_a_visible_placeholder():
    raw = mp(b"mixed", [BODY, part(b"application/x-weird", b"", b"AAAA", b"base64")])
    got = attachments(raw)
    assert len(got) == 1 and got[0].startswith("Anhang"), got


@pytest.mark.parametrize("ctype", [b"application/pkcs7-signature", b"application/x-pkcs7-signature",
                                   b"application/pgp-signature", b"application/pgp-encrypted"])
def test_unnamed_signature_and_pgp_control_parts_stay_out(ctype):
    assert attachments(mp(b"signed", [BODY, pdfp(ctype)])) == []


def test_named_signature_is_still_visible_as_before():
    raw = mp(b"signed", [BODY, pdfp(b'application/pkcs7-signature; name="smime.p7s"', b'Content-Disposition: attachment; filename="smime.p7s"')])
    assert [n for n in attachments(raw) if n.startswith("smime.p7s")]


def test_empty_unnamed_part_is_not_a_placeholder():
    assert attachments(mp(b"mixed", [BODY, part(b"application/pdf", b"", b"", b"base64")])) == []


def test_alternatives_related_images_and_dsn_machinery_add_nothing():
    alt = mp(b"alternative", [part(b"text/plain", b"", b"p"), part(b"text/html", b"", b"<p>h</p>")])
    assert attachments(alt) == []
    rel = mp(b"related", [part(b"text/html", b"", b'<img src="cid:a">'),
                          part(b"image/png", b'Content-ID: <a>\r\nContent-Disposition: inline; filename="i.png"', b"iVBORw0K", b"base64")])
    assert attachments(rel) == ["i.png"]
    dsn = mp(b"report", [part(b"text/plain", b"", b"Undeliverable"),
                         part(b"message/delivery-status", b"", b"Reporting-MTA: dns; x\r\n\r\nFinal-Recipient: rfc822; y"),
                         part(b"text/rfc822-headers", b"", b"Subject: orig")], b"report-type=delivery-status")
    assert attachments(dsn) == []


def test_bare_image_without_disposition_name_or_content_id_is_kept():
    assert attachments(mp(b"mixed", [BODY, part(b"image/jpeg", b"", b"/9j/4AAQ", b"base64")])) == ["Anhang.jpg"]


# ---------------------------------------------------------------- R10-3
def test_named_attachment_that_decodes_to_nothing_leaves_a_placeholder():
    raw = mp(b"mixed", [BODY, part(b'application/pdf; name="e.pdf"', b'Content-Disposition: attachment; filename=e.pdf', b"@@@@!!!", b"base64")])
    got = attachments(raw)
    assert len(got) == 1 and got[0].startswith("e.pdf – nicht importierbar") and "dekodierbar" in got[0], got


def test_a_truly_empty_named_attachment_stays_silent():
    # deliberate (pinned since round 4): zero bytes sent is not a decoding failure
    raw = mp(b"mixed", [BODY, part(b'application/pdf; name="e.pdf"', b'Content-Disposition: attachment; filename=e.pdf', b"", b"base64")])
    assert attachments(raw) == []
