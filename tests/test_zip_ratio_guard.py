# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r20 S-5: ratio guard for zip members (per-member degrade).

A member declared far larger than a threshold at an absurd compression ratio is
degraded individually (like bzip2/LZMA members), siblings are still extracted. The
check uses the DECLARED header sizes only: it is a pre-filter, not a security
boundary (see the "accepted limits" tests); the real bound is the actual-read cap.

The tests build real bomb-like zips and lower the threshold with
``raising=False`` so that on the pre-guard code the attribute is simply ignored and
the member is IMPORTED (a behavioural failure, not an AttributeError).
"""
import io
import json
import struct
import zipfile

import pytest

from belegtool_archives import archives, limits

MB = 1024 * 1024
REASON = "unplausibler Kompressionsrate"  # literal on purpose: must not need the new attribute


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children") or [])


def _names(res):
    return [n["name"] for n in _walk(res)]


def _zip(members: dict, method=zipfile.ZIP_DEFLATED) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return b.getvalue()


def _bomb_member() -> bytes:
    return b"%PDF-1.4\n" + b"\0" * (3 * MB)


def _lower(monkeypatch, threshold=MB):
    monkeypatch.setattr(archives, "ZIP_SUSPECT_MEMBER_BYTES", threshold, raising=False)


def test_defaults_are_the_documented_values():
    assert limits.ZIP_RATIO_REFUSAL.endswith(REASON)
    assert limits.ZIP_SUSPECT_MEMBER_BYTES == 100 * MB
    assert limits.ZIP_SUSPECT_RATIO == 200


def test_absurd_ratio_member_is_degraded_with_reason_and_siblings_survive(monkeypatch):
    _lower(monkeypatch)
    res = archives.extract_zip_to_structure(
        _zip({"big.pdf": _bomb_member(), "gut.pdf": b"%PDF-1.4\nok"}))
    names = _names(res)
    assert "gut.pdf" in names, names
    assert any(n.startswith("big.pdf – nicht importierbar") and REASON in n for n in names), names
    assert "big.pdf" not in names


def test_small_member_with_high_ratio_is_fine():
    # 3 MB of zeros is far below the 100 MiB default threshold -> imported.
    assert "big.pdf" in _names(archives.extract_zip_to_structure(_zip({"big.pdf": _bomb_member()})))


def test_big_member_with_plausible_ratio_is_fine(monkeypatch):
    import os
    _lower(monkeypatch, 1024)
    blob = _zip({"rand.pdf": b"%PDF-1.4\n" + os.urandom(64 * 1024)}, zipfile.ZIP_STORED)
    assert "rand.pdf" in _names(archives.extract_zip_to_structure(blob))


def test_nested_zip_member_is_covered_and_degraded(monkeypatch):
    _lower(monkeypatch)
    outer = _zip({"in.zip": _zip({"big.pdf": _bomb_member(), "ok.pdf": b"%PDF-1.4\nok"}),
                  "side.pdf": b"%PDF-1.4\nside"}, zipfile.ZIP_STORED)
    names = _names(archives.extract_zip_to_structure(outer))
    assert "side.pdf" in names and "ok.pdf" in names, names
    assert any(n.startswith("big.pdf – nicht importierbar") and REASON in n for n in names), names


def test_zero_compress_size_does_not_divide_by_zero(monkeypatch):
    _lower(monkeypatch, 0)
    names = _names(archives.extract_zip_to_structure(_zip({"leer.pdf": b""}, zipfile.ZIP_STORED)))
    assert any(n.startswith("leer.pdf") for n in names), names


# --- Accepted limits (documented, deliberately NOT closed by this guard) ---------

def _lie_about_compress_size(blob: bytes, pad: int) -> bytes:
    """Single-member zip: append `pad` zero bytes after the deflate stream and
    declare compress_size = real + pad in BOTH headers (zipfile does not verify that
    the deflate stream ends at compress_size)."""
    assert blob[:4] == b"PK\x03\x04"
    real = struct.unpack_from("<I", blob, 18)[0]
    n, m = struct.unpack_from("<HH", blob, 26)
    data_end = 30 + n + m + real
    cd = blob.find(b"PK\x01\x02")
    eocd = blob.rfind(b"PK\x05\x06")
    assert cd == data_end
    b = bytearray(blob[:data_end] + b"\0" * pad + blob[data_end:])
    struct.pack_into("<I", b, 18, real + pad)
    struct.pack_into("<I", b, cd + pad + 20, real + pad)
    struct.pack_into("<I", b, eocd + pad + 16, cd + pad)
    return bytes(b)


def test_accepted_limit_lying_compress_size_bypasses_the_prefilter(monkeypatch):
    # The guard trusts the declared compress_size: padding it past the real deflate
    # stream dodges the ratio check. Documented: the pre-filter is NOT a boundary.
    _lower(monkeypatch)
    honest = _zip({"big.pdf": _bomb_member()})
    assert any(REASON in n for n in _names(archives.extract_zip_to_structure(honest)))
    lying = _lie_about_compress_size(honest, 2 * MB)
    names = _names(archives.extract_zip_to_structure(lying))
    assert "big.pdf" in names, names


def test_accepted_limit_many_medium_members_are_bounded_by_the_actual_read_cap(monkeypatch):
    # Each member stays under the per-member threshold, so the ratio guard lets them
    # all through; only the shared actual-read budget stops the total.
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 5 * MB)
    blob = _zip({f"m{i}.pdf": b"%PDF-1.4\n" + b"\0" * (2 * MB) for i in range(5)})
    # default per-member threshold (100 MiB): the guard does not fire; the shared
    # budget does (declared sum 10 MB > 5 MB cap).
    with pytest.raises(ValueError) as ei:
        archives.extract_zip_to_structure(blob)
    assert REASON not in str(ei.value)
    assert "unkomprimiert" in str(ei.value)
