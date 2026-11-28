# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 1 (AR-4/5/6/9): an .eml must never lose the mail because of one odd part.

* AR-4  an unknown / aliased charset label used to raise LookupError inside the single outer ``try`` -> the whole
        mail (attachments = the invoices) collapsed to "Unbekannte E-Mail".
* AR-5  eml-vs-msg routing: the CFB signature decides; lower-case / unusual headers are still an e-mail.
* AR-6  an attached ``message/rfc822`` (forwarded mail) is recursed into a folder like any nested container.
* AR-9  mail paths keep the failure reason and apply the same ``%PDF`` check as the zip path.
"""
import base64
import io

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

PDF_B64 = base64.encodebytes(create_valid_pdf()).decode().encode()


def _show(nodes):
    out = []
    for n in nodes:
        out.append((n["name"], _show(n["children"])) if "children" in n else n["name"])
    return out


def _flat(nodes):
    for n in nodes:
        yield n
        if "children" in n:
            yield from _flat(n["children"])


def _mail(text_part_headers: bytes, text: bytes, *, with_pdf=True) -> bytes:
    head = b"From: a@b\r\nSubject: Rechnung\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n"
    body = b"--XX\r\n" + text_part_headers + b"\r\n\r\n" + text + b"\r\n"
    if with_pdf:
        body += (b"--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n"
                 b"Content-Transfer-Encoding: base64\r\n\r\n" + PDF_B64 + b"\r\n")
    return head + body + b"--XX--\r\n"


class Recorder:
    """convert_member stand-in that remembers what it was given."""
    def __init__(self):
        self.seen = {}

    def __call__(self, content, name):
        self.seen[name] = content
        return io.BytesIO(create_valid_pdf())


# --- AR-4 ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("label,raw,expected", [
    ("iso-8859-8-i", b"\xe0", "א"),          # Outlook Hebrew
    ("cp-1252", b"\xfc", "ü"),
    ("x-mac-roman", b"\x9f", "ü"),
    ("x-sjis", b"\x82\xa0", "あ"),
    ("cp-850", b"\x81", "ü"),
    ("unknown-8bit", "ü".encode("utf-8"), "ü"),   # unknown label: utf-8 first
    ("x-unknown", b"\xfc", "ü"),                  # not valid utf-8: latin-1 fallback
    ("default", "ü".encode("utf-8"), "ü"),
    ("x-user-defined", b"abc", "abc"),
    ("3d-ascii", b"abc", "abc"),
])
def test_odd_charset_labels_keep_body_and_attachment(label, raw, expected):
    rec = Recorder()
    eml = _mail(b"Content-Type: text/plain; charset=" + label.encode() + b"\r\nContent-Transfer-Encoding: 8bit", raw)
    names = _show(archives.extract_email_to_structure(eml, convert_member=rec))
    assert "a.pdf" in names, f"{label}: attachment lost: {names}"
    assert not any("nicht importierbar" in str(n) for n in names), f"{label}: {names}"
    body = next(v for k, v in rec.seen.items() if k.endswith(".txt"))
    assert expected in body.decode("utf-8"), f"{label}: {body!r}"


def test_a_failing_body_does_not_take_the_attachments_with_it(monkeypatch):
    def boom(part):
        raise RuntimeError("kaputter Text")
    monkeypatch.setattr(archives, "_text_of", boom, raising=False)
    out = archives.extract_email_to_structure(_mail(b"Content-Type: text/plain", b"hallo"), convert_member=Recorder())
    names = _show(out)
    assert "a.pdf" in names
    assert any("nicht importierbar (kaputter Text)" in n["name"] for n in out), names


def test_one_bad_part_does_not_abort_the_other_parts(monkeypatch):
    eml = _mail(b"Content-Type: text/plain", b"hallo") .replace(b"--XX--", (
        b"--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=b.pdf\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + PDF_B64 + b"\r\n--XX--"))
    calls = {"n": 0}

    def conv(content, name):
        calls["n"] += 1
        if name == "a.pdf":
            raise ValueError("kaputt")
        return io.BytesIO(create_valid_pdf())
    out = archives.extract_email_to_structure(eml, convert_member=conv)
    names = [n["name"] for n in out]
    assert "b.pdf" in names and "a.pdf – nicht importierbar (kaputt)" in names, names


def test_unparsable_mail_names_its_reason():
    depth = 3000
    s = b"From: a@b\r\nSubject: deep\r\nMIME-Version: 1.0\r\n"
    for i in range(depth):
        s += b"Content-Type: multipart/mixed; boundary=B%d\r\n\r\n--B%d\r\n" % (i, i)
    s += b"Content-Type: text/plain\r\n\r\nx\r\n"
    for i in reversed(range(depth)):
        s += b"--B%d--\r\n" % i
    out = archives.extract_email_to_structure(s, convert_member=Recorder())
    assert len(out) == 1 and out[0]["name"].startswith("Unbekannte E-Mail – nicht importierbar ("), out


# --- AR-5 ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("eml", [
    b"from: a@b.de\r\nsubject: hi\r\ncontent-type: text/plain\r\n\r\nbody\r\n",
    b"Subject: hi\r\nTo: x@y\r\n\r\nbody\r\n",
    b"X-Unsent: 1\nsubject: nur Betreff\n\ntext\n",
    b"\xef\xbb\xbfFrom: a@b\r\nSubject: bom\r\n\r\nbody\r\n",
])
def test_eml_routing_does_not_depend_on_header_case(eml):
    out = archives.extract_email_to_structure(eml, convert_member=Recorder())
    assert out and "content" in out[0], out


def test_cfb_signature_still_routes_to_msg_and_garbage_still_fails():
    with pytest.raises(ValueError, match="Ungültige MSG-Datei"):
        archives.extract_email_to_structure(bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 600)
    with pytest.raises(ValueError):
        archives.extract_email_to_structure(b"\x00\x01\x02 weder eml noch msg")


# --- AR-6 ---------------------------------------------------------------------------------------------------------------

_n = [0]


def _forward(inner: bytes, part_headers: bytes) -> bytes:
    _n[0] += 1
    b = b"OUT%d" % _n[0]            # a unique boundary per level, or the inner mail would close the outer one
    return (b"From: a@b\r\nSubject: outer\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=" + b +
            b"\r\n\r\n--" + b + b"\r\nContent-Type: text/plain\r\n\r\nouter body\r\n--" + b + b"\r\n" + part_headers +
            b"\r\n\r\n" + inner + b"\r\n--" + b + b"--\r\n")


INNER = (b"From: i@i\r\nSubject: Weitergeleitet\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=YY\r\n\r\n"
         b"--YY\r\nContent-Type: text/html\r\n\r\n<p>Rechnungstext</p>\r\n--YY\r\n"
         b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=rechnung.pdf\r\n"
         b"Content-Transfer-Encoding: base64\r\n\r\n" + PDF_B64 + b"\r\n--YY--")


@pytest.mark.parametrize("hdr,folder", [
    (b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=fwd.eml", "fwd.eml"),
    (b"Content-Type: message/rfc822", "Weitergeleitet.eml"),
    (b"Content-Type: message/rfc822\r\nContent-Disposition: inline", "Weitergeleitet.eml"),
])
def test_attached_rfc822_becomes_a_folder_with_its_body_and_attachments(hdr, folder):
    rec = Recorder()
    out = archives.extract_email_to_structure(_forward(INNER, hdr), convert_member=rec)
    shape = _show(out)
    top = [n if isinstance(n, str) else n[0] for n in shape]
    assert folder in top and "rechnung.pdf" not in top, shape          # no longer flattened to top level
    inner = next(n for n in out if n["name"] == folder)["children"]
    inner_names = [c["name"] for c in inner]
    assert any(n.startswith("Weitergeleitet") and n.endswith(".html") for n in inner_names), inner_names
    assert "rechnung.pdf" in inner_names
    assert sum(1 for n in _flat(out) if n["name"] == "rechnung.pdf") == 1   # not emitted twice


def test_attached_rfc822_respects_depth_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_DEPTH", 0)
    out = archives.extract_email_to_structure(
        _forward(INNER, b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=fwd.eml"),
        convert_member=Recorder())
    assert any("fwd.eml" in n["name"] and "zu tief verschachtelt" in n["name"] for n in out), _show(out)


def test_attached_rfc822_is_charged_to_the_shared_member_budget(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 3)
    out = archives.extract_email_to_structure(
        _forward(INNER, b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=fwd.eml"),
        convert_member=Recorder())
    assert sum(1 for n in _flat(out) if "content" in n) <= 3, _show(out)


def test_nested_rfc822_chain_is_bounded():
    mail = b"From: a@b\r\nSubject: leaf\r\n\r\nende\r\n"
    for _ in range(archives._ARCHIVE_MAX_DEPTH + 5):
        mail = _forward(mail, b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=n.eml")
    out = archives.extract_email_to_structure(mail, convert_member=Recorder())
    assert any("zu tief verschachtelt" in n["name"] for n in _flat(out))


# --- AR-9 ---------------------------------------------------------------------------------------------------------------

def _junk(content, name):
    return io.BytesIO(b"JUNK")


def test_mail_paths_apply_the_pdf_check_and_show_the_reason():
    out = archives.extract_email_to_structure(_mail(b"Content-Type: text/plain", b"hallo"), convert_member=_junk)
    names = [n["name"] for n in out]
    assert not any("content" in n for n in out), out
    assert any(n.startswith("a.pdf – nicht importierbar") and "PDF-Inhalt ungültig" in n for n in names), names
    assert any(n.endswith(".txt – nicht importierbar (PDF-Inhalt ungültig)") for n in names), names


def test_body_conversion_failure_reason_is_kept():
    def conv(content, name):
        raise ValueError("Konverter kaputt")
    out = archives.extract_email_to_structure(_mail(b"Content-Type: text/plain", b"x", with_pdf=False), convert_member=conv)
    assert any("Konverter kaputt" in n["name"] for n in out), out
