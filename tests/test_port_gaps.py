# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Protections of the closed PR #2 branch (fix/mail-and-resource-hardening) that 0.2.1 did not cover, found by running that
branch's tests against main (2026-12-20): mail content that was lost, corrupted or hidden without a word."""
import base64
import io
import quopri

import pytest

from belegtool_archives import archives

PDF = b"%PDF-1.4\n" + bytes(range(256)) * 4 + b"\n%%EOF"      # every byte value: lone CR, lone LF, CRLF inside
B64 = base64.encodebytes(PDF)
H = b"From: a@b.c\r\nSubject: Test\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
BODY_NAME = "Test Mon, 01 Jan 2024 10-00-00 +0000"


class Rec:
    def __init__(self):
        self.seen = {}

    def __call__(self, content, name):
        self.seen[name] = bytes(content)
        return io.BytesIO(b"%PDF-1.4 ")


def _run(raw):
    rec = Rec()
    out = archives.extract_email_to_structure(raw, convert_member=rec)
    return out, rec.seen


def _flat(nodes, prefix=""):
    for n in nodes:
        if "children" in n:
            yield prefix + n["name"] + "/"
            yield from _flat(n["children"], prefix + n["name"] + "/")
        else:
            yield prefix + n["name"]


def _part(ct, extra=b"", body=b"hello", cte=b"7bit"):
    return (b"Content-Type: " + ct + b"\r\n" + (extra + b"\r\n" if extra else b"")
            + b"Content-Transfer-Encoding: " + cte + b"\r\n\r\n" + body + b"\r\n")


def _mp(sub, parts, b=b"BND"):
    s = H + b"Content-Type: multipart/" + sub + b"; boundary=" + b + b"\r\n\r\n"
    for p in parts:
        s += b"--" + b + b"\r\n" + p
    return s + b"--" + b + b"--\r\n"


def _pdf_part(name=b"a.pdf"):
    return _part(b"application/pdf", b"Content-Disposition: attachment; filename=" + name, B64, b"base64")


def _inner(cte=b"base64"):
    payload = PDF if cte == b"binary" else B64
    return (b"From: x@y\r\nSubject: inner\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n"
            b"--I\r\nContent-Type: text/plain\r\n\r\nhi\r\n--I\r\nContent-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: " + cte +
            b"\r\n\r\n" + payload + b"\r\n--I--\r\n")


def _forward(inner, headers=b"Content-Type: message/rfc822"):
    return _mp(b"mixed", [_part(b"text/plain", b"", b"outer"), headers + b"\r\n\r\n" + inner + b"\r\n"])


# --- a UTF-8 byte-order mark in front of an .eml: was "Ungültige MSG-Datei", the whole mail lost ----------------------------

def test_an_eml_with_a_utf8_byte_order_mark_is_read():
    out, seen = _run(b"\xef\xbb\xbf" + _mp(b"mixed", [_part(b"text/plain", b"", b"Body"), _pdf_part()]))
    assert [n["name"] for n in out] == [BODY_NAME + ".txt", "a.pdf"]
    assert seen["a.pdf"] == PDF


def test_a_byte_order_mark_alone_is_still_no_mail():
    with pytest.raises(ValueError):
        archives.extract_email_to_structure(b"\xef\xbb\xbf")


# --- a forwarded mail is re-serialized: its payload bytes must stay as they were -------------------------------------------

def test_a_binary_attachment_of_a_forwarded_mail_is_byte_identical():
    _, direct = _run(_inner(b"binary"))
    _, fwd = _run(_forward(_inner(b"binary")))
    assert direct["a.pdf"] == PDF
    assert fwd["a.pdf"] == PDF                       # a lone CR became LF, every CRLF LF


def test_a_binary_attachment_behind_a_recovered_boundary_is_byte_identical():
    raw = (H + b"Content-Type: multipart/mixed; boundary=B1X'\r\n\r\n--B1X'\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
           b"--B1X'\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n"
           b"Content-Transfer-Encoding: binary\r\n\r\n" + PDF + b"\r\n--B1X'--\r\n")
    out, seen = _run(raw)
    assert "a.pdf" in [n["name"] for n in out], list(_flat(out))
    assert seen["a.pdf"] == PDF


# --- an attached mail sent quoted-printable was handed over still encoded ('3Da.pdf', '=3D' in the data) ---------------------

def test_a_quoted_printable_attached_mail_is_decoded():
    inner = _inner()
    out, seen = _run(_forward(quopri.encodestring(inner),
                              b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable"))
    assert "inner.eml/a.pdf" in list(_flat(out)), list(_flat(out))
    assert seen["a.pdf"] == PDF


def test_a_plain_attached_mail_labelled_quoted_printable_without_escapes_is_unchanged():
    out, seen = _run(_forward(_inner(), b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable"))
    assert "inner.eml/a.pdf" in list(_flat(out)), list(_flat(out))
    assert seen["a.pdf"] == PDF


# --- a quoted transfer-encoding token: the base64 text reached the converter as the attachment ------------------------------

@pytest.mark.parametrize("cte", [b'"base64"', b"'base64'", b' "BASE64" '])
def test_a_quoted_base64_transfer_encoding_is_decoded(cte):
    out, seen = _run(_mp(b"mixed", [_part(b"text/plain", b"", b"Body"),
                                    _part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", B64, cte)]))
    assert seen["a.pdf"] == PDF


def test_a_quoted_quoted_printable_body_is_decoded():
    out, seen = _run(H + b'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: "quoted-printable"\r\n\r\n'
                     b"Gr=C3=BC=C3=9Fe\r\n")
    assert seen[BODY_NAME + ".txt"].rstrip() == "Grüße".encode("utf-8")


# --- an inline text file with a file name took the place of the body; the real body vanished -------------------------------

def test_an_inline_html_file_does_not_replace_the_plain_body():
    out, seen = _run(_mp(b"mixed", [_part(b"text/plain", b"", b"Short body"),
                                    _part(b'text/html; name="r.html"', b"Content-Disposition: inline; filename=r.html",
                                          b"<b>invoice</b>")]))
    assert [n["name"] for n in out] == [BODY_NAME + ".txt", "r.html"]
    assert seen[BODY_NAME + ".txt"] == b"Short body" and seen["r.html"] == b"<b>invoice</b>"


def test_a_named_text_part_alone_is_still_the_body_and_imported_once():
    out, seen = _run(H + b'Content-Type: text/html; name="r.html"\r\nContent-Disposition: inline; filename=r.html\r\n\r\n<b>x</b>\r\n')
    assert [n["name"] for n in out] == [BODY_NAME + ".html"]
    out, _ = _run(_mp(b"mixed", [_part(b'text/plain; name="note.txt"', b"", b"hello"), _pdf_part()]))
    assert [n["name"] for n in out] == [BODY_NAME + ".txt", "a.pdf"]


def test_the_body_inside_related_still_wins():
    rel = (b"Content-Type: multipart/related; boundary=R\r\n\r\n--R\r\n" + _part(b"text/html", b"", b"<p>body</p>")
           + b"--R\r\n" + _part(b"image/png", b"Content-ID: <logo>", base64.b64encode(b"\x89PNG\r\n\x1a\n"), b"base64")
           + b"--R--\r\n")
    out, seen = _run(_mp(b"mixed", [rel, _pdf_part()]))
    assert seen[BODY_NAME + ".html"] == b"<p>body</p>"
    assert "a.pdf" in seen


# --- a second multipart/alternative group (after an attachment) vanished without a stub ---------------------------------------

def _alt(tag, b):
    return (b"Content-Type: multipart/alternative; boundary=" + b + b"\r\n\r\n--" + b + b"\r\n"
            + _part(b"text/plain", b"", b"P" + tag) + b"--" + b + b"\r\n" + _part(b"text/html", b"", b"<p>H" + tag + b"</p>")
            + b"--" + b + b"--\r\n")


def test_a_second_alternative_group_is_not_dropped_silently():
    out, seen = _run(_mp(b"mixed", [_alt(b"1", b"A1"), _pdf_part(b"r.pdf"), _alt(b"2", b"A2")]))
    names = list(_flat(out))
    assert seen[BODY_NAME + ".html"] == b"<p>H1</p>"
    others = [n for n in names if not n.startswith(BODY_NAME) and n != "r.pdf"]
    # one entry for the group, not one per rendering; since the trailing-text change it is imported (was a stub)
    assert others == ["namenloser Anhang 2024-01-01 10-00-00.html"], names
    assert seen[others[0]] == b"<p>H2</p>"


def test_the_alternatives_of_the_body_still_add_nothing():
    out, _ = _run(_mp(b"mixed", [_alt(b"1", b"A1"), _pdf_part(b"r.pdf")]))
    assert [n["name"] for n in out] == [BODY_NAME + ".html", "r.pdf"]


# --- a sloppy multipart Content-Type: the attachment was buried in the body text --------------------------------------------

@pytest.mark.parametrize("ct", [b'multipart / mixed; boundary="B"', b'multipart; boundary="B"', b'; multipart/mixed; boundary="B"',
                                b', multipart/mixed; boundary="B"', b'multipart/ mixed; boundary="B"'])
def test_a_sloppy_multipart_content_type_keeps_the_attachment(ct):
    raw = (H + b"Content-Type: " + ct + b"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nBody\r\n--B\r\n" + _pdf_part()
           + b"--B--\r\n")
    out, seen = _run(raw)
    assert [n["name"] for n in out] == [BODY_NAME + ".txt", "a.pdf"], list(_flat(out))
    assert seen["a.pdf"] == PDF and seen[BODY_NAME + ".txt"] == b"Body"


def test_a_sloppy_nested_multipart_content_type_keeps_the_attachment():
    inner = (b'Content-Type: multipart / mixed; boundary="I"\r\n\r\n--I\r\n' + _pdf_part(b"in.pdf") + b"--I--\r\n")
    out, seen = _run(_mp(b"mixed", [_part(b"text/plain", b"", b"Body"), inner]))
    assert seen.get("in.pdf") == PDF, list(_flat(out))


@pytest.mark.parametrize("raw, expected", [
    ("multipart / mixed; boundary=B", "mixed"), ("multipart; boundary=B", "mixed"), ("; multipart/related, x", "related"),
    ("multipart" + " " * 50 + "; b=1", "mixed"), ("multipart" + " " * 50 + "x", None), ("multipartx; b", None),
    ("multipart/ " + " " * 50 + "x y", None), ("text/plain", None), ("", None),
])
def test_the_sloppy_multipart_reader(raw, expected):
    assert archives._sloppy_multipart_subtype(raw) == expected


def test_a_long_blank_run_in_a_sloppy_content_type_is_read_in_linear_time():
    """Audit 2026-12-20, F1: 'multipart' + 15 000 blanks + 'x' cost 3.3 s per part (two adjacent \\s* in one regex). Hang guard
    in a child process: 200 000 blanks take minutes when quadratic, milliseconds when linear."""
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(archives.__file__)))
    code = ("import sys; sys.path.insert(0, %r)\nfrom belegtool_archives import archives\n"
            "assert archives._sloppy_multipart_subtype('multipart' + ' ' * 200000 + 'x') is None\n"
            "assert archives._sloppy_multipart_subtype(';' * 200000 + 'x') is None\n"
            "assert archives._sloppy_multipart_subtype('multipart/' + ' ' * 200000 + 'x' * 200000 + ' y') is None\n") % (root,)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_a_multipart_label_without_any_boundary_line_keeps_the_text():
    """Audit F2: 'multipart; charset=utf-8' over plain text was turned into the 'MIME-Struktur nicht lesbar' stub."""
    out, seen = _run(_mp(b"mixed", [_part(b"text/plain", b"", b"Body"),
                                    b"Content-Type: multipart; charset=utf-8\r\n\r\nplain text here\r\n"]))
    assert not any("MIME-Struktur" in n for n in _flat(out)), list(_flat(out))
    top = archives.extract_email_to_structure(H + b"Content-Type: multipart; charset=utf-8\r\n\r\nplain text here\r\n",
                                              convert_member=Rec())
    assert [n["name"] for n in top] == [BODY_NAME + ".txt"]


def test_an_attached_mail_only_labelled_quoted_printable_is_not_decoded():
    """Audit F3: raw text under a quoted-printable label lost its '=3D' and '=41=42' ('a= b, AB')."""
    inner = b"From: x@y\r\nSubject: in\r\n\r\na=3D b, =41=42\r\n"
    out, seen = _run(_forward(inner, b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable"))
    assert seen["in.txt"].rstrip() == b"a=3D b, =41=42", seen
    inner = (b"From: x@y\r\nSubject: in\r\nContent-Type: text/plain; charset=utf-8\r\n\r\na=3D b\r\n")
    out, seen = _run(_forward(inner, b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable"))
    assert seen["in.txt"].rstrip() == b"a=3D b", seen                 # a raw '=' (charset=utf-8): not QP text


def test_a_text_part_mentioning_multipart_is_left_alone():
    out, seen = _run(H + b"Content-Type: text/plain\r\n\r\nmultipart; boundary=B\r\n--B\r\nnot a part\r\n")
    assert [n["name"] for n in out] == [BODY_NAME + ".txt"]
