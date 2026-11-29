# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""TAR symlinks / hardlinks become a visible stub; link targets are never opened or followed."""
import io
import tarfile

from belegtool_archives import archives
from helpers import create_valid_pdf


def _tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for kind, name, arg in entries:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                ti.size = len(arg)
                t.addfile(ti, io.BytesIO(arg))
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, arg
                t.addfile(ti)
            elif kind == "hard":
                ti.type, ti.linkname = tarfile.LNKTYPE, arg
                t.addfile(ti)
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE
                t.addfile(ti)
            elif kind == "chr":
                ti.type = tarfile.CHRTYPE
                t.addfile(ti)
    return buf.getvalue()


def _names(nodes):
    return [n["name"] for n in nodes]


def test_symlink_to_etc_passwd_becomes_stub_and_is_not_followed(monkeypatch):
    opened = []
    real_open = open
    monkeypatch.setattr("builtins.open", lambda *a, **k: (opened.append(a[0]), real_open(*a, **k))[1])
    tree = archives.extract_tar_to_structure(_tar([("sym", "passwd.pdf", "/etc/passwd")]))
    assert _names(tree) == ["passwd.pdf – nicht importierbar (Verknüpfung)"]
    assert tree[0]["children"] == []
    assert not any("passwd" in str(p) for p in opened)


def test_hardlink_to_parent_path_becomes_stub():
    tree = archives.extract_tar_to_structure(
        _tar([("file", "a.pdf", create_valid_pdf()), ("hard", "sub/b.pdf", "../x")]))
    names = _names(tree)
    assert "a.pdf" in names
    sub = next(n for n in tree if n["name"] == "sub")
    assert _names(sub["children"]) == ["b.pdf – nicht importierbar (Verknüpfung)"]


def test_hardlink_to_existing_member_is_a_stub_not_a_copy():
    tree = archives.extract_tar_to_structure(
        _tar([("file", "a.pdf", create_valid_pdf()), ("hard", "copy.pdf", "a.pdf")]))
    assert sorted(_names(tree)) == ["a.pdf", "copy.pdf – nicht importierbar (Verknüpfung)"]


def test_directory_fifo_and_device_entries_stay_silently_skipped():
    tree = archives.extract_tar_to_structure(
        _tar([("dir", "d", None), ("fifo", "f", None), ("chr", "c", None),
              ("file", "a.pdf", create_valid_pdf())]))
    assert _names(tree) == ["a.pdf"]


def test_link_stub_counts_as_a_member(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 2)
    data = _tar([("sym", "l1", "x"), ("sym", "l2", "x"), ("sym", "l3", "x")])
    import pytest
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_tar_to_structure(data)
