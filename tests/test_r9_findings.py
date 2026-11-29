# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 9 (R9-1 / R9-2): non-BMP characters and double-byte code pages in an encapsulated RTF body."""
import pytest
from belegtool_archives import rtf_deencap

@pytest.mark.xfail(strict=True, reason="R9: fixed in the following commit")
def test_surrogate_pair_is_one_character_text_and_html():
    t = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext\\deff0 A\\u-10179?\\u-8704?B\\par}")
    assert t == ("text", "A\U0001F600B\r\n")
    h = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag19 <p>}A\\uc1\\u-10179?\\u-8704?B{\\*\\htmltag27 </p>}}")
    assert h == ("html", b"<p>A&#128512;B</p>")

@pytest.mark.xfail(strict=True, reason="R9: fixed in the following commit")
def test_lone_surrogates_become_replacement_character():
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext A\\u-10179? B\\u-8704? C\\par}") == ("text", "A� B� C\r\n")
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext A\\u-10179?\\par}") == ("text", "A�\r\n")

@pytest.mark.xfail(strict=True, reason="R9: fixed in the following commit")
def test_double_byte_ansi_code_page_text():
    esc = "".join("\\'%02x" % c for c in "日本語".encode("cp932"))
    assert rtf_deencap.deencapsulate(("{\\rtf1\\ansi\\ansicpg932\\fromtext\\deff0 " + esc + "\\par}").encode()) == ("text", "日本語\r\n")


# R9-3: an Apple-Mail style PDF (Content-Disposition: inline; filename=...) is an attachment, not silently dropped
@pytest.mark.xfail(strict=True, reason="R9: fixed in the following commit")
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
    # an inline TEXT part with a filename (a signature) stays out, as before
    raw2 = raw.replace(b"application/pdf", b"text/plain").replace(b"Rechnung.pdf", b"sig.txt")
    got.clear(); archives.extract_email_to_structure(raw2, convert_member=conv)
    assert "sig.txt" not in got, got
