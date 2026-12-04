# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Nameless mail attachments are called 'namenloser Anhang <Zeit>.<ext>' (owner decision 2026-11-29).

<Zeit> = the mail's Date header (as written, no zone conversion), else the system time at import;
format 'YYYY-MM-DD HH-MM-SS' (no colon: not a valid Windows file name character)."""
import base64
import datetime as dt
import importlib.util
import io
import re
import zipfile

import pytest

from belegtool_archives import archives
from msg_fixture import message_tree, msg

PDF = b"%PDF-1.4\n%x\n"
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 40
needs_msg = pytest.mark.skipif(not all(importlib.util.find_spec(m) for m in ("olefile", "compressed_rtf")),
                               reason="optional .msg extras not installed")
STAMP_RE = r"\d{4}-\d{2}-\d{2} \d{2}-\d{2}-\d{2}"


@pytest.fixture(autouse=True)
def _other_system_time(monkeypatch):
    """Differs from every mail date below (the conftest freeze equals it: a header test could not fail)."""
    monkeypatch.setattr(archives, "_system_now", lambda: dt.datetime(1999, 12, 31, 23, 59, 58))


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _part(headers: bytes, payload: bytes) -> bytes:
    return (b"--B\r\n" + headers + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            + base64.encodebytes(payload))


def _mail(*parts: bytes, date: bytes = b"Date: Sun, 29 Nov 2026 07:15:42 +0100\r\n") -> bytes:
    return (b"Subject: S\r\n" + date + b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nBody\r\n" + b"".join(parts) + b"--B--\r\n")


def test_nameless_pdf_uses_the_date_header_as_written():
    nodes = archives.extract_email_to_structure(_mail(_part(b"Content-Type: application/pdf", PDF)))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in _names(nodes), _names(nodes)


def test_nameless_attachment_with_disposition_and_cid_image_follow_the_same_rule():
    raw = _mail(_part(b"Content-Type: text/vcard\r\nContent-Disposition: attachment", b"BEGIN:VCARD\r\nEND:VCARD\r\n"),
                _part(b"Content-Type: image/png\r\nContent-ID: <logo@x>", JPEG))
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.vcf" in names, names
    assert "namenloser Anhang 2026-11-29 07-15-42.png" in names, names
    assert not any(n.startswith(("Anhang", "Bild")) for n in names), names


def test_two_nameless_in_one_mail_get_unique_names():
    raw = _mail(_part(b"Content-Type: application/pdf", PDF), _part(b"Content-Type: application/pdf", PDF + b"2"))
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in names
    assert "namenloser Anhang 2026-11-29 07-15-42 (2).pdf" in names, names


def test_different_extensions_do_not_collide():
    raw = _mail(_part(b"Content-Type: application/pdf", PDF), _part(b"Content-Type: image/png", JPEG))
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in names
    assert "namenloser Anhang 2026-11-29 07-15-42.png" in names


def test_unknown_type_keeps_bin():
    raw = _mail(_part(b"Content-Type: application/x-unknown-thing", b"data"))
    assert "namenloser Anhang 2026-11-29 07-15-42.bin" in _names(archives.extract_email_to_structure(raw))


def test_nameless_stub_uses_the_new_name_too():
    raw = _mail(b"--B\r\nContent-Type: application/pdf\r\n\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf – nicht importierbar (leer)" in names, names


def test_nameless_zip_is_still_recursed():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.pdf", PDF)
    nodes = archives.extract_email_to_structure(_mail(_part(b"Content-Type: application/zip", buf.getvalue())))
    z = [n for n in nodes if n["name"] == "namenloser Anhang 2026-11-29 07-15-42.zip"]
    assert z and [c["name"] for c in z[0]["children"]] == ["a.pdf"], _names(nodes)


def test_real_names_stay_unchanged():
    raw = _mail(_part(b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=Rechnung.pdf", PDF))
    names = _names(archives.extract_email_to_structure(raw))
    assert "Rechnung.pdf" in names and not any(n.startswith("namenloser") for n in names), names


def test_missing_date_header_falls_back_to_the_system_time(monkeypatch):
    monkeypatch.setattr(archives, "_system_now", lambda: dt.datetime(2026, 1, 2, 3, 4, 5))
    raw = _mail(_part(b"Content-Type: application/pdf", PDF), date=b"")
    assert "namenloser Anhang 2026-01-02 03-04-05.pdf" in _names(archives.extract_email_to_structure(raw))


def test_unparseable_date_header_falls_back_to_the_system_time(monkeypatch):
    monkeypatch.setattr(archives, "_system_now", lambda: dt.datetime(2026, 1, 2, 3, 4, 5))
    raw = _mail(_part(b"Content-Type: application/pdf", PDF), date=b"Date: gestern abend\r\n")
    assert "namenloser Anhang 2026-01-02 03-04-05.pdf" in _names(archives.extract_email_to_structure(raw))


REAL_NOW = archives._system_now  # captured at import, before the autouse fixture freezes it


def test_real_system_time_has_the_documented_format():
    now = REAL_NOW()
    assert abs((dt.datetime.now() - now).total_seconds()) < 60
    assert re.fullmatch(STAMP_RE, archives._mail_stamp(now)) and ":" not in archives._mail_stamp(now)


@needs_msg
def test_msg_nameless_attachment_uses_the_sent_time():
    sent = dt.datetime(2026, 11, 29, 7, 15, 42, tzinfo=dt.timezone.utc)
    raw = msg("R", "x", [{"name": None, "data": PDF}], sent=sent)
    nodes = archives.extract_email_to_structure(raw)
    assert "namenloser Anhang 2026-11-29 07-15-42.bin" in _names(nodes), _names(nodes)


@needs_msg
def test_msg_nameless_without_tag_and_without_date(monkeypatch):
    monkeypatch.setattr(archives, "_system_now", lambda: dt.datetime(2026, 1, 2, 3, 4, 5))
    nodes = archives.extract_email_to_structure(msg("R", "x", [{"name": None, "data": PDF}]))
    assert "namenloser Anhang 2026-01-02 03-04-05.bin" in _names(nodes), _names(nodes)


def test_long_subject_does_not_break_the_name():
    long_subject = ("Sehr lange Betreffzeile " * 30).encode()
    raw = _mail(_part(b"Content-Type: application/pdf", PDF)).replace(b"Subject: S", b"Subject: " + long_subject)
    names = _names(archives.extract_email_to_structure(raw))
    assert "namenloser Anhang 2026-11-29 07-15-42.pdf" in names


STEM = "namenloser Anhang 2026-11-29 07-15-42"
SENT = dt.datetime(2026, 11, 29, 7, 15, 42, tzinfo=dt.timezone.utc)


# a file name of which the sanitizer leaves nothing is no name
@pytest.mark.parametrize("fn", [b'"..."', b'"."', b'"=?utf-8?b?4oCL?="'])
@pytest.mark.parametrize("head, ext", [(b"Content-Type: application/pdf\r\nContent-Disposition: attachment", ".pdf"),
                                       (b"Content-Type: image/png\r\nContent-Disposition: inline", ".png")])
def test_unusable_eml_file_name_counts_as_nameless(fn, head, ext):
    names = _names(archives.extract_email_to_structure(_mail(_part(head + b"; filename=" + fn, PDF))))
    assert names[1:] == [STEM + ext], names


def test_attached_mail_without_file_name_and_subject_is_nameless():
    raw = _mail(b"--B\r\nContent-Type: message/rfc822\r\n\r\nFrom: a@b.test\r\n\r\nhi\r\n")
    nodes = archives.extract_email_to_structure(raw)
    assert nodes[1]["name"] == STEM + ".eml", _names(nodes)


@needs_msg
@pytest.mark.parametrize("name", ["   ", "...","\u200b"])
def test_unusable_msg_file_name_counts_as_nameless(name):
    nodes = archives.extract_email_to_structure(msg("R", "x", [{"name": name, "data": PDF}], sent=SENT))
    assert [n["name"] for n in nodes][1:] == [STEM + ".bin"], _names(nodes)


@needs_msg
def test_embedded_msg_without_any_name_is_nameless():
    inner = message_tree("I", "y", header=24)
    nodes = archives.extract_email_to_structure(msg("R", "x", [{"name": None, "embedded": inner}], sent=SENT))
    assert nodes[1]["name"] == STEM + ".msg" and nodes[1]["children"], _names(nodes)


@needs_msg
def test_embedded_msg_with_display_name_keeps_it():
    spec = {"name": None, "display": "Bericht", "embedded": message_tree("I", "y", header=24)}
    nodes = archives.extract_email_to_structure(msg("R", "x", [spec], sent=SENT))
    assert nodes[1]["name"] == "Bericht.msg", _names(nodes)


@pytest.mark.parametrize("nameless_first", [True, False])
def test_real_attachment_with_the_generated_name_loses_nothing(nameless_first):
    real = _part(b'Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="' + STEM.encode() + b'.pdf"',
                 PDF + b"real")
    anon = _part(b"Content-Type: application/pdf", PDF + b"anon")
    nodes = archives.extract_email_to_structure(_mail(*((anon, real) if nameless_first else (real, anon))))[1:]
    assert [n["name"] for n in nodes] == [STEM + ".pdf", STEM + " (2).pdf"]
    expected = [b"anon", b"real"] if nameless_first else [b"real", b"anon"]
    assert [n["content"].getvalue()[len(PDF):] for n in nodes] == expected


def test_date_header_is_fetched_only_once(monkeypatch):
    """Every fetch of a structured header is parsed again and charged to the import's parse budget."""
    fetched = []
    original = archives._GuardedHeaderRegistry.__call__

    def spy(self, name, value):
        fetched.append(name.lower())
        return original(self, name, value)

    monkeypatch.setattr(archives._GuardedHeaderRegistry, "__call__", spy)
    archives.extract_email_to_structure(_mail(_part(b"Content-Type: application/pdf", PDF)))
    assert fetched.count("date") == 1, fetched
