# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r4 R4-3 / R4-5c: ``olefile.listdir`` walks the WHOLE directory; ``attachments()`` called it once per message, so
N embedded messages in a file of M storages cost N x M (300 + 40 000: 5.7 s). The directory is walked once per file. And a
``.msg`` subject is read with the 64 KiB name cap, not the 64 MiB body cap (a 3 MB subject became a 3 000 005-character name)."""
import pytest

from belegtool_archives import archives, msg_reader
from mail_support import Rec, flat, PDF
from msg_fixture import cfb, message_tree, msg


def _embedded(i):
    return {"name": f"m{i}.msg", "embedded": message_tree(f"inner{i}", "b", [(f"in{i}.pdf", PDF)], header=24)}


def _count_listdir(monkeypatch):
    calls = []
    real = msg_reader.olefile.OleFileIO.listdir
    monkeypatch.setattr(msg_reader.olefile.OleFileIO, "listdir", lambda self, *a, **k: (calls.append(a), real(self, *a, **k))[1])
    return calls


def test_msg_directory_is_listed_once_per_file(monkeypatch):
    data = cfb(message_tree("s", "b", [_embedded(i) for i in range(30)]))
    calls = _count_listdir(monkeypatch)
    res = archives.extract_email_to_structure(data, convert_member=Rec())
    assert sum(1 for n in res if "children" in n) == 30
    assert len(calls) <= 2, calls


def test_the_index_keeps_attachment_order_and_belongs_to_the_right_message():
    """Same tree as before the index: every embedded message holds ITS attachment, in directory order."""
    data = cfb(message_tree("s", "b", [("first.pdf", PDF), _embedded(1), ("last.pdf", PDF), _embedded(2)]))
    rec = Rec()
    names = list(flat(archives.extract_email_to_structure(data, convert_member=rec)))
    assert [n for n in names if n.endswith(".pdf")] == ["first.pdf", "m1.msg/in1.pdf", "last.pdf", "m2.msg/in2.pdf"]


def test_many_embedded_messages_in_a_large_directory_are_not_quadratic(monkeypatch):
    """200 embedded messages + 20 000 junk storages: 1.1 s with a listdir per message (3.0 s at 30 000), well under a second now."""
    bare = lambda i: {"name": f"m{i}.msg", "embedded": message_tree(f"inner{i}", "b", header=24)}      # folder + body = 2 members each
    tree = message_tree("s", "b", [bare(i) for i in range(200)])
    for group in range(50):
        tree[f"g{group}"] = {f"j{j}": {} for j in range(400)}
    data = cfb(tree)
    calls = _count_listdir(monkeypatch)
    res = archives.extract_email_to_structure(data, convert_member=Rec())
    assert sum(1 for n in res if "children" in n) == 200
    assert len(calls) <= 2, len(calls)


def test_msg_subject_of_megabytes_is_not_a_file_name():
    data = msg("S" * 300_000, "body", [("a.pdf", PDF)])
    assert msg_reader.open_msg(data).subject is None                       # over the 64 KiB name cap
    name = archives.extract_email_to_structure(data, convert_member=Rec())[0]["name"]
    assert len(name) < 300, len(name)


def test_msg_subject_under_the_cap_is_still_read():
    assert msg_reader.open_msg(msg("Rechnung März", "body")).subject == "Rechnung März"
    assert msg_reader.open_msg(msg("S" * 30_000, "body")).subject == "S" * 30_000          # 60 KB of UTF-16, under 64 KiB
