# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 5 of 0.2.1: the fixed .msg cost budget took content from ordinary mail collections, partly silently."""
import io
import struct
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
import msg_fixture
from legit_corpus import literal_lzfu

pytestmark = pytest.mark.needs_msg

HTML = b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 <table>}" + b"Position offen. " * 4000 + b"}"


def _run_lzfu(head, refs):
    """LZFu: ``head`` as literals, then ``refs`` references that repeat its last byte 17 times each, then ``}``."""
    from compressed_rtf.crc32 import crc32
    items, write = [(0, bytes([c])) for c in head], 207 + len(head)
    for _ in range(refs):
        items.append((1, struct.pack(">H", (((write - 1) % 4096) << 4) | 0xF)))
        write += 17
    items.append((0, b"}"))
    body = bytearray()
    for i in range(0, len(items), 8):
        group = items[i:i + 8]
        body.append(sum(flag << bit for bit, (flag, _) in enumerate(group)))
        body += b"".join(data for _, data in group)
    size = len(head) + 17 * refs + 1
    return struct.pack("<II4sI", len(body) + 12, size, b"LZFu", crc32(bytes(body))) + bytes(body)


def _zip(*members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


def _walk(nodes):
    for node in nodes:
        yield node
        yield from _walk(node.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _bodies(nodes):
    got = []
    archives.extract_zip_to_structure(nodes, convert_member=lambda c, n: got.append(c) or b"%PDF-1.4 x")
    return got


def test_the_budget_grows_with_the_input(monkeypatch):
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", 100_000)       # one of these RTF bodies, not twenty
    one = msg_fixture.msg(body="Siehe unten.", rtf=literal_lzfu(HTML))
    bodies = _bodies(_zip(*(("m%d.msg" % i, one) for i in range(20))))
    assert len(bodies) == 20 and all(b"<table>" in b for b in bodies)


@pytest.mark.parametrize("body", ["Siehe unten.", None])
def test_formatting_skipped_for_the_budget_is_reported(monkeypatch, body):
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", 10_000)
    monkeypatch.setattr(archives, "_MSG_COST_PER_INPUT_BYTE", 0, raising=False)
    one = msg_fixture.msg(body=body, rtf=literal_lzfu(HTML), attachments=[("b.pdf", b"%PDF-1.4\n")])
    out = archives.extract_email_to_structure(one)
    names = _names(out)
    assert sum(msg_reader.COST_REASON in n for n in names) == 1
    assert "b.pdf" in names                                          # an RTF budget never takes attachments
    assert any(n.endswith(".html") for n in names) == (body is not None)


@pytest.mark.parametrize("rtf, reason", [
    (lambda: literal_lzfu(HTML)[:12] + b"\0\0\0\0" + literal_lzfu(HTML)[16:], "RTF beschädigt"),
    (lambda: msg_fixture.lzfu_uncompressed(b"{\\rtf1\\fromhtml1 " + b"{}" * 1_000_001 + b"}"), "RTF zu komplex"),
], ids=["crc", "complex"])          # built inside the test: collection must work without the msg extras
def test_formatting_lost_for_another_reason_is_reported(rtf, reason):
    rtf = rtf()
    names = _names(archives.extract_email_to_structure(msg_fixture.msg(body="Siehe unten.", rtf=rtf)))
    assert any(reason in n and "Formatierung" in n for n in names)
    assert any(n.endswith(".html") for n in names)


def test_rtf_over_the_cap_is_reported(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 1000)
    names = _names(archives.extract_email_to_structure(msg_fixture.msg(body="Siehe unten.", rtf=literal_lzfu(HTML))))
    assert any("zu groß" in n and "Formatierung" in n for n in names)


def test_rtf_up_to_32_mib_is_unwrapped_like_before():
    refs = 560_000                                                  # 9.5 MB of output from 1.2 MB
    out = archives.extract_email_to_structure(msg_fixture.msg(body="Text", rtf=_run_lzfu(b"{\\rtf1\\fromhtml1 x", refs)),
                                              convert_member=lambda c, n: b"%PDF-1.4 " + str(len(c)).encode())
    assert [n["content"].getvalue() for n in out] == [b"%PDF-1.4 " + str(1 + 17 * refs).encode()]


def test_long_names_are_shortened_not_dropped(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_NAME_BYTES", 200)
    name, subject = "Beleg " + "x" * 400 + ".pdf", "Betreff " + "y" * 400
    names = _names(archives.extract_email_to_structure(msg_fixture.msg(subject, attachments=[(name, b"%PDF-1.4\n")])))
    assert names[0].startswith("Betreff yyy") and names[1].startswith("Beleg xxx") and names[1].endswith(".pdf")


def test_the_unicode_probe_does_not_list_the_directory(monkeypatch):
    import olefile
    monkeypatch.setattr(olefile.OleFileIO, "listdir", lambda *a, **k: pytest.fail("listdir builds a path per entry"))
    out = archives.extract_email_to_structure(msg_fixture.msg("Gr\u00fc\u00dfe", "Hallo"))
    assert out[0]["name"].startswith("Gr\u00fc\u00dfe")
