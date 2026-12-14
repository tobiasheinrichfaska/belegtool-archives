# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests, audit round 6 (W1 sibling refund reuse -> work counter, W2 tar overflow
must not fill the byte budget, W3 MSG stub attachments vs member cap, E1 embedded .msg
de-dup, E2 nameless calendar inside multipart/alternative)."""
import gzip
import io
import tarfile
import zipfile

import pytest

from belegtool_archives import archives

PDF = b"%PDF-1.4\n%x\n"
CAP = 200_000
CFB = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 8


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _zip(members: dict, deflate=False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as z:
        for k, v in members.items():
            z.writestr(k, v)
    return buf.getvalue()


def _tgz(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for k, v in members.items():
            ti = tarfile.TarInfo(k)
            ti.size = len(v)
            tf.addfile(ti, io.BytesIO(v))
    return buf.getvalue()


@pytest.fixture
def cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", CAP)
    return CAP


# ---- W1 ----
def test_w1_sibling_nested_zips_cannot_reuse_budget(cap):
    small = _zip({"a.pdf": PDF})
    big = b"\0" * int(0.95 * CAP) + small  # zipfile accepts prepended data
    sibling = _zip({"D.zip": big}, deflate=True)
    outer = _zip({f"c{i}.zip": sibling for i in range(40)}, deflate=True)
    budget = archives._new_budget()
    out = archives.extract_zip_to_structure(outer, _budget=budget)
    assert budget.work <= (archives._ARCHIVE_WORK_FACTOR + 1) * CAP
    assert budget.work >= archives._ARCHIVE_WORK_FACTOR * CAP * 0.9  # the limit really bit
    assert any("Gesamtmenge" in n for n in _names(out))


def test_w1_legit_depth3_nesting_still_imports(cap):
    inner = _zip({"a.pdf": PDF + b"x" * int(0.2 * CAP)})
    lvl = _zip({"b.zip": inner})
    lvl = _zip({"c.zip": lvl})
    budget = archives._new_budget()
    out = archives.extract_zip_to_structure(_zip({"d.zip": lvl}), _budget=budget)
    assert "a.pdf" in _names(out)
    assert not any("nicht importierbar" in n for n in _names(out))
    assert budget.work < archives._ARCHIVE_WORK_FACTOR * CAP


# ---- W2 ----
def test_w2_tar_overflow_does_not_fill_byte_budget(cap):
    big = _tgz({"z.bin": b"\0" * (CAP + 5000)})  # inflates past the cap
    tiny = _tgz({"a.pdf": PDF})
    members = {f"ok{i}.tgz": _tgz({"p.pdf": PDF + b"y" * 10000}) for i in range(12)}
    members["over.tgz"] = big
    members["tiny.tgz"] = tiny
    out = archives.extract_zip_to_structure(_zip(members))
    names = _names(out)
    assert "a.pdf" in names, names
    # the overflow one is degraded, the tiny one is not
    assert any("over.tgz" in n and "nicht importierbar" in n for n in names)


def test_w2_overflow_counts_into_work(cap):
    budget = archives._new_budget()
    with pytest.raises(archives._ArchiveTooLarge):
        archives._inflate_tar_stream(gzip.compress(b"\0" * (CAP + 5000)), budget)
    assert budget.bytes == 0 and budget.work > CAP


# ---- W3 ----
def test_w3_msg_stub_attachments_hit_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 50)

    class Att:
        kind = "data"
        size = 0
        name = "x"
        reason = ""

    class Msg:
        subject = "S"
        date = None

        def main_body(self, cap=None):
            return None

        def attachments(self):
            return [Att() for _ in range(200)]

    monkeypatch.setattr(archives.msg_reader, "open_msg", lambda data, meter=None: Msg())
    budget = archives._new_budget()
    out = archives.extract_email_to_structure(CFB, _budget=budget)
    assert budget.members <= 50
    assert len(out) <= 52
    assert any("Weitere Anhänge" in n["name"] and "Limit" in n["name"] for n in out)


# ---- E1 ----
def test_e1_embedded_messages_same_display_name_deduped(monkeypatch):
    class Inner:
        subject = "I"
        date = None

        def main_body(self, cap=None):
            return None

        def attachments(self):
            return []

    class Att:
        kind = "embedded"
        name = None
        display_name = "Re: Termin"
        size = 1
        reason = ""

        def message(self):
            return Inner()

    class Msg:
        subject = "S"
        date = None

        def main_body(self, cap=None):
            return None

        def attachments(self):
            return [Att(), Att()]

    monkeypatch.setattr(archives.msg_reader, "open_msg", lambda data, meter=None: Msg())
    out = archives.extract_email_to_structure(CFB)
    names = [n["name"] for n in out]
    assert "Re_ Termin.msg" in names and "Re_ Termin (2).msg" in names, names


# ---- E2 ----
def _alt(*parts: bytes) -> bytes:
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n")
    for p in parts:
        raw += b"--B\r\n" + p + b"\r\n"
    return raw + b"--B--\r\n"


def test_e2_alternative_plain_calendar_gets_stub():
    raw = _alt(b"Content-Type: text/plain\r\n\r\nhello",
               b"Content-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR")
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("namenloser Anhang 2026-11-29 07-15-42.ics") and "Kalendereintrag" in n for n in names), names


def test_e2_alternative_plain_html_calendar():
    raw = _alt(b"Content-Type: text/plain\r\n\r\nhello",
               b"Content-Type: text/html\r\n\r\n<p>hello</p>",
               b"Content-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR")
    names = _names(archives.extract_email_to_structure(raw))
    assert sum("Kalendereintrag" in n for n in names) == 1, names
    assert any(n.startswith("namenloser Anhang 2026-11-29 07-15-42.ics") for n in names), names
