# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-5, survivor M19): an attached ``message/rfc822`` was serialised (``policy.SMTP``: every LF became
CRLF, so a ``binary``/``8bit`` attachment was altered) and re-parsed, and its bytes were charged twice (the 1.33x
re-encoded mail, then the decoded attachment again). The parsed inner message is now walked in-process."""
import base64
import io

from belegtool_archives import archives

PDF = b"%PDF-1.4\n" + bytes(range(256)) * 20 + b"\n%%EOF"


class Rec:
    def __init__(self):
        self.seen = {}

    def __call__(self, content, name):
        self.seen[name] = content
        return io.BytesIO(b"%PDF-1.4 ")


def _inner(cte: str) -> bytes:
    payload = PDF if cte == "binary" else base64.encodebytes(PDF)
    return (b"From: x@y\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n"
            b"--I\r\nContent-Type: text/plain\r\n\r\nhi\r\n--I\r\nContent-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: " + cte.encode() +
            b"\r\n\r\n" + payload + b"\r\n--I--\r\n")


def _forward(inner: bytes) -> bytes:
    return (b"From: a@b\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nouter\r\n--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner +
            b"\r\n--B--\r\n")


def test_a_forwarded_binary_attachment_is_byte_identical_to_the_direct_one():
    direct, forwarded = Rec(), Rec()
    archives.extract_email_to_structure(_inner("binary"), convert_member=direct)
    archives.extract_email_to_structure(_forward(_inner("binary")), convert_member=forwarded)
    assert direct.seen["a.pdf"] == PDF                                   # LF stays LF
    assert forwarded.seen["a.pdf"] == direct.seen["a.pdf"]


def test_a_forwarded_attachment_is_charged_once(monkeypatch):
    # direct and forwarded cost the same budget; the forwarded one used to be "zu groß" at a third of the cap
    seen = {}
    for kind, data in (("direct", _inner("base64")), ("forwarded", _forward(_inner("base64")))):
        budget = archives._new_budget()
        archives.extract_email_to_structure(data, convert_member=Rec(), _budget=budget)
        seen[kind] = budget.bytes
    assert seen["forwarded"] == seen["direct"] + len(b"outer"), seen
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", len(PDF) * 2 + 200)
    out = archives.extract_email_to_structure(_forward(_inner("base64")), convert_member=Rec())
    inner = next(n for n in out if "children" in n)["children"]
    assert "a.pdf" in [n["name"] for n in inner], out


def test_the_forwarded_mail_is_still_a_folder_with_its_body_and_attachment():
    out = archives.extract_email_to_structure(_forward(_inner("base64")), convert_member=Rec())
    folder = next(n for n in out if "children" in n)
    assert folder["name"] == "s.eml"
    assert [c["name"] for c in folder["children"]][-1] == "a.pdf" and len(folder["children"]) == 2
    assert [n["name"] for n in out].count("a.pdf") == 0
