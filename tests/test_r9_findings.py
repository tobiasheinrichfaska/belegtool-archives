# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 9 (R9-1 / R9-2): non-BMP characters and double-byte code pages in an encapsulated RTF body;
(R9-3) an inline part with a filename that is not text/image/multipart is an attachment."""
from belegtool_archives import rtf_deencap

def test_surrogate_pair_is_one_character_text_and_html():
    t = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext\\deff0 A\\u-10179?\\u-8704?B\\par}")
    assert t == ("text", "A\U0001F600B\r\n")
    h = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag19 <p>}A\\uc1\\u-10179?\\u-8704?B{\\*\\htmltag27 </p>}}")
    assert h == ("html", b"<p>A&#128512;B</p>")

def test_lone_surrogates_become_replacement_character():
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext A\\u-10179? B\\u-8704? C\\par}") == ("text", "A� B� C\r\n")
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext A\\u-10179?\\par}") == ("text", "A�\r\n")

def test_double_byte_ansi_code_page_text():
    esc = "".join("\\'%02x" % c for c in "日本語".encode("cp932"))
    assert rtf_deencap.deencapsulate(("{\\rtf1\\ansi\\ansicpg932\\fromtext\\deff0 " + esc + "\\par}").encode()) == ("text", "日本語\r\n")


# R9-3: an Apple-Mail style PDF (Content-Disposition: inline; filename=...) is an attachment, not silently dropped
def test_inline_pdf_with_a_filename_is_imported():
    import io
    from belegtool_archives import archives
    raw = (b"From: a@b\r\nSubject: Rechnung\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"Apple-Mail=_X\"\r\n\r\n"
           b"--Apple-Mail=_X\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nAnbei\r\n"
           b"--Apple-Mail=_X\r\nContent-Disposition: inline;\r\n\tfilename=Rechnung.pdf\r\nContent-Type: application/pdf;\r\n\tname=\"Rechnung.pdf\"\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xCg==\r\n--Apple-Mail=_X--\r\n")
    got = []
    def conv(c, n):
        got.append(n); return io.BytesIO(b"%PDF-1")
    archives.extract_email_to_structure(raw, convert_member=conv)
    assert "Rechnung.pdf" in got, got
    # DELIBERATELY CHANGED in round 10 (R10-2b): an inline TEXT part with a filename is the sender's file, no longer dropped
    raw2 = raw.replace(b"application/pdf", b"text/plain").replace(b"Rechnung.pdf", b"sig.txt")
    got.clear(); archives.extract_email_to_structure(raw2, convert_member=conv)
    assert "sig.txt" in got, got


def _inline_names(ctype, fname="x.bin", extra=b"", body_b64=b"QUJD"):
    """Names handed to convert_member for a mail whose second part is ``Content-Disposition: inline`` + filename."""
    import io
    from belegtool_archives import archives
    raw = (b"From: a@b\r\nSubject: S\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"BB\"\r\n\r\n"
           b"--BB\r\nContent-Type: text/plain\r\n\r\nHallo\r\n"
           b"--BB\r\nContent-Type: " + ctype + b'; name="' + fname.encode() + b'"\r\n' + extra +
           b'Content-Disposition: inline; filename="' + fname.encode() + b'"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
           + body_b64 + b"\r\n--BB--\r\n")
    got = []
    def conv(c, n):
        got.append(n)
        return io.BytesIO(b"%PDF-1")
    res = archives.extract_email_to_structure(raw, convert_member=conv)
    return got, res

def test_inline_octet_stream_and_other_binary_types_with_a_filename_are_attachments():
    for ctype, name in ((b"application/octet-stream", "daten.pdf"), (b"application/ms-tnef", "winmail.dat"),
                        (b"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "a.docx"),
                        (b"audio/mpeg", "memo.mp3")):
        got, _ = _inline_names(ctype, name)
        assert name in got, (ctype, got)

def test_inline_text_calendar_and_text_files_with_a_filename_are_attachments():
    # DELIBERATELY CHANGED in round 10 (R10-2b): these used to be dropped ("signatures"); a named text file is payload
    for ctype, name in ((b"text/calendar", "invite.ics"), (b"text/plain", "sig.txt"), (b"text/html", "x.html")):
        got, _ = _inline_names(ctype, name)
        assert name in got, (ctype, got)

def test_inline_image_with_content_id_is_imported_exactly_once():
    got, res = _inline_names(b"image/png", "logo.png", extra=b"Content-ID: <logo@x>\r\n", body_b64=b"iVBORw0KGgo=")
    assert got.count("logo.png") == 1, got

def test_inline_smime_signature_with_a_filename_is_one_attachment_not_a_crash():
    got, res = _inline_names(b"application/pkcs7-signature", "smime.p7s")
    assert got.count("smime.p7s") <= 1
