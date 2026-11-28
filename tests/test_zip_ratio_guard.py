# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r20 S-5: a tiny zip declaring a huge, absurdly compressible member.

A 398 KB zip with a 400 MB zeros member is inside the 500 MB bomb cap but costs
~30 s and ~1.5 GiB RSS to inflate. A big member with an absurd compression ratio
is never a legitimate PDF/image/mail, so the whole archive is refused up front
(declared sizes only; nothing is inflated). Nested zips are covered because the
recursion re-enters ``extract_zip_to_structure``.
"""
import io
import json
import zipfile

import pytest

from belegtool_archives import archives, limits


def _bomb() -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.pdf", b"%PDF-1.4\n" + b"\0" * (3 * 1024 * 1024))
    return b.getvalue()


def test_defaults_are_the_documented_values():
    assert limits.ZIP_SUSPECT_MEMBER_BYTES == 100 * 1024 * 1024
    assert limits.ZIP_SUSPECT_RATIO == 200


def test_absurd_ratio_member_refuses_archive(monkeypatch):
    monkeypatch.setattr(archives, "ZIP_SUSPECT_MEMBER_BYTES", 1024 * 1024)
    with pytest.raises(ValueError, match="Kompressionsrate"):
        archives.extract_zip_to_structure(_bomb())


def test_small_member_with_high_ratio_is_fine():
    # 3 MB of zeros is far below the 100 MiB threshold -> still imported.
    res = archives.extract_zip_to_structure(_bomb())
    assert "big.pdf" in json.dumps(res, default=repr)


def test_big_member_with_plausible_ratio_is_fine(monkeypatch):
    import os
    monkeypatch.setattr(archives, "ZIP_SUSPECT_MEMBER_BYTES", 1024)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("rand.pdf", b"%PDF-1.4\n" + os.urandom(64 * 1024))
    res = archives.extract_zip_to_structure(b.getvalue())
    assert "rand.pdf" in json.dumps(res, default=repr)


def test_nested_zip_is_covered(monkeypatch):
    monkeypatch.setattr(archives, "ZIP_SUSPECT_MEMBER_BYTES", 1024 * 1024)
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("in.zip", _bomb())
    res = archives.extract_zip_to_structure(outer.getvalue())
    assert "big.pdf" not in json.dumps(res, default=repr)
