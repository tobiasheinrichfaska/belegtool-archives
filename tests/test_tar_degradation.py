# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-3 / survivor M1): a tar must never lose members silently. Link members get a visible
placeholder, a damaged header in the middle of the archive keeps what was read and says so (a truncated archive
raised for the whole file, a damaged header used to just end the listing), and the 500-file cap is exact."""
import io
import tarfile

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

PDF = create_valid_pdf()


def _convert(content, name):
    return io.BytesIO(PDF)


def _ti(name, size=0, type=tarfile.REGTYPE, link=""):
    t = tarfile.TarInfo(name)
    t.size, t.type, t.linkname = size, type, link
    return t


def _tar(items, fmt=tarfile.USTAR_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for ti, data in items:
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def _names(data):
    return [n["name"] for n in archives.extract_tar_to_structure(data, convert_member=_convert)]


def test_hardlinks_and_symlinks_get_a_placeholder_instead_of_vanishing():
    data = _tar([(_ti("a.pdf", len(PDF)), PDF), (_ti("b.pdf", 0, tarfile.LNKTYPE, "a.pdf"), None),
                 (_ti("c.pdf", 0, tarfile.SYMTYPE, "a.pdf"), None), (_ti("d.pdf", len(PDF)), PDF)])
    assert _names(data) == ["a.pdf", "b.pdf – nicht importierbar (Verknüpfung)",
                            "c.pdf – nicht importierbar (Verknüpfung)", "d.pdf"]


def test_links_count_against_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 3)
    data = _tar([(_ti("l%d" % i, 0, tarfile.SYMTYPE, "x"), None) for i in range(4)])
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_tar_to_structure(data, convert_member=_convert)


def _three():
    return bytearray(_tar([(_ti("%s.pdf" % c, len(PDF)), PDF) for c in "abc"]))


def test_an_intact_archive_has_no_damage_marker():
    assert _names(bytes(_three())) == ["a.pdf", "b.pdf", "c.pdf"]


def test_a_damaged_header_in_the_middle_is_reported_and_keeps_what_was_read():
    raw = _three()
    raw[1024 + 10] ^= 0xFF                      # header of the 2nd member: checksum no longer matches
    names = _names(bytes(raw))
    assert names[0] == "a.pdf" and "Archiv beschädigt" in names[-1] and len(names) == 2, names


def test_the_member_cap_is_exact(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    five = _tar([(_ti("f%d.pdf" % i, len(PDF)), PDF) for i in range(5)])
    six = _tar([(_ti("f%d.pdf" % i, len(PDF)), PDF) for i in range(6)])
    assert len(_names(five)) == 5               # exactly at the cap: fine
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_tar_to_structure(six, convert_member=_convert)
