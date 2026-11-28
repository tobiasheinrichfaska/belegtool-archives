# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 1 (AR-11 / AR-7): a compressed tar nested in another container, and the double-charge message."""
import io
import tarfile
import zipfile

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

PDF = create_valid_pdf()


def _tar(mode, payload=PDF, name="x.pdf"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        ti = tarfile.TarInfo(name)
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


def _zip_with(member_name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(member_name, data)
    return buf.getvalue()


@pytest.mark.parametrize("name,mode", [
    ("in.tar.gz", "w:gz"), ("in.tgz", "w:gz"), ("in.tar.bz2", "w:bz2"), ("in.tbz2", "w:bz2"),
    ("in.tar.xz", "w:xz"), ("in.txz", "w:xz"), ("IN.TAR.GZ", "w:gz"), ("in.tar", "w:"),
])
def test_a_compressed_tar_inside_a_zip_is_recursed(name, mode):
    out = archives.extract_zip_to_structure(_zip_with(name, _tar(mode)))
    assert out == [{"name": name, "children": [{"name": "x.pdf", "content": out[0]["children"][0]["content"]}]}], out


def test_a_tar_gz_attached_to_a_mail_is_recursed():
    import base64
    eml = (b"From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n"
           b"--XX\r\nContent-Type: text/plain\r\n\r\nhi\r\n--XX\r\nContent-Type: application/gzip\r\n"
           b"Content-Disposition: attachment; filename=belege.tar.gz\r\nContent-Transfer-Encoding: base64\r\n\r\n"
           + base64.encodebytes(_tar("w:gz")) + b"--XX--\r\n")
    out = archives.extract_email_to_structure(eml)
    folder = next(n for n in out if n["name"] == "belege.tar.gz")
    assert [c["name"] for c in folder["children"]] == ["x.pdf"]


def test_a_plain_gz_is_still_not_a_container():
    out = archives.extract_zip_to_structure(_zip_with("a.gz", b"\x1f\x8b" + b"\0" * 20))
    assert "content" in out[0] and "children" not in out[0]      # an ordinary member for the converter


def test_double_charged_compressed_tar_message_says_so(monkeypatch):
    # audit: a 300 MB .tar.gz of one 300 MB PDF failed under a 500 MB limit because the inflated stream AND the member
    # read are both charged. Accepted (conservative, loud) — but the message must not imply the limit is 500 MB flat.
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 6000)
    data = _tar("w:gz", PDF + b"\0" * 2900, "big.pdf")     # inflates to ~4.5 KB (tar blocks): fits ONCE, not twice
    with pytest.raises(ValueError) as e:
        archives.extract_tar_to_structure(data)
    assert "doppelt" in str(e.value) and "Limit" in str(e.value), str(e.value)
    # a plain tar of the same content is charged once and fits
    assert archives.extract_tar_to_structure(_tar("w:", PDF + b"\0" * 2900, "big.pdf"))
