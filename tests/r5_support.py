# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Shared builders of the audit-round-5 tests."""
import base64
import io

from belegtool_archives import archives
from mail_support import Rec, flat, PDF

B64 = base64.encodebytes(PDF).decode()
CRLF = "\r\n"


class Cap:
    """Converter that records (name, content)."""
    def __init__(self):
        self.items = []

    def __call__(self, content, name):
        self.items.append((name, content))
        return io.BytesIO(content if name.lower().endswith(".pdf") else PDF)


def eml(ct, parts, top=""):
    return (f"From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\n{top}Content-Type: {ct}\r\n\r\n" + parts).encode()


def pdf_part(b, name="a.pdf", disp=None, extra=""):
    disp = disp or f'attachment; filename="{name}"'
    return (f"--{b}\r\nContent-Type: application/pdf\r\nContent-Disposition: {disp}\r\n{extra}"
            f"Content-Transfer-Encoding: base64\r\n\r\n{B64}\r\n")


def names(data, **kw):
    rec = Rec()
    out = archives.extract_email_to_structure(data, convert_member=rec, **kw)
    return list(flat(out))


