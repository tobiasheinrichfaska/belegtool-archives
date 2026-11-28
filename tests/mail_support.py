# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Shared helpers of the audit-round-3 tests (mail builders, a recording member converter)."""
import base64
import io

from belegtool_archives import archives
from helpers import create_valid_pdf

PDF = create_valid_pdf()


class Rec:
    def __init__(self):
        self.names = []

    def __call__(self, content, name):
        self.names.append(name)
        return io.BytesIO(content if name.lower().endswith(".pdf") else PDF)


def mail(part_headers: bytes, body: bytes = b"x", *, top: bytes = b"") -> bytes:
    return (b"From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\n" + top
            + b"Content-Type: multipart/mixed; boundary=BB\r\n\r\n--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
            b"--BB\r\n" + part_headers + b"\r\n\r\n" + body + b"\r\n--BB--\r\n")


def attachment_names(data: bytes):
    rec = Rec()
    archives.extract_email_to_structure(data, convert_member=rec)
    return rec.names


def flat(nodes, prefix=""):
    for n in nodes:
        if "children" in n:
            yield prefix + n["name"] + "/"
            yield from flat(n["children"], prefix + n["name"] + "/")
        else:
            yield prefix + n["name"]


def inner_mail() -> bytes:
    return (b"From: i@x\r\nSubject: inner\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=II\r\n\r\n"
            b"--II\r\nContent-Type: text/plain\r\n\r\nbody\r\n--II\r\nContent-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            + base64.b64encode(PDF) + b"\r\n--II--\r\n")
