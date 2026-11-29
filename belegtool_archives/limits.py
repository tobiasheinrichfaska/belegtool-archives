# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Shared bomb-guard caps for untrusted-container decoding.

Single source of truth for the decoded-size / entry-count caps. ``archives.py``
imports them (its per-import budget is built from them), and ``__init__`` exports
them so a host that decodes untrusted input itself can use the same numbers.
"""

BOMB_CAP_BYTES = 500 * 1024 * 1024  # 500 MB decoded
BOMB_CAP_ENTRIES = 500

# Zip members are only read with these compression methods. For ZIP_BZIP2/ZIP_LZMA,
# CPython's zipfile decompresses each chunk WITHOUT a max_length and truncates only
# afterwards (zipfile ZipExtFile._read1), so the usual read(remaining+1) caps the
# RESULT but not the memory allocated while inflating — a few-KB member with a
# forged small size can allocate GBs. Refuse those methods up front, wherever an
# untrusted zip is opened.
_SAFE_ZIP_COMPRESS_TYPES = (0, 8)  # ZIP_STORED, ZIP_DEFLATED


def unsupported_zip_member(info) -> str:
    """Reason (German, user-facing) when a zip member's compression method is unsafe
    to decompress from untrusted input; empty string when it is fine."""
    if info.compress_type not in _SAFE_ZIP_COMPRESS_TYPES:
        return f"nicht unterstütztes Komprimierverfahren ({info.compress_type})"
    return ""
