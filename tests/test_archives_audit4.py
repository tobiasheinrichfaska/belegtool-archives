# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 4 of 0.2.1: CPU bombs in the .msg path (linear directory lookup, compressed RTF that was not charged,
huge directories, header fields that make olefile allocate without bound). No wall-clock assertions: the tests count
bytes, calls and verdicts."""

import io
import struct
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
import msg_fixture

pytestmark = pytest.mark.needs_msg

COST = "Rechenaufwand zu hoch"
ENTRIES = "zu viele Einträge im Verzeichnis"


def _zip(*members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


def _names(nodes):
    for node in nodes:
        yield node["name"]
        yield from _names(node.get("children", []))


def _rtf_bomb(out_bytes):
    """A valid LZFu stream of back references only: ``out_bytes`` of output from about an eighth of that."""
    body, write, produced = bytearray(), 207, 0
    while produced < out_bytes:
        body.append(0xFF)
        for _ in range(8):
            body += struct.pack(">H", (((write - 40) % 4096) << 4) | 0xF)
            write = (write + 17) % 4096
            produced += 17
    from compressed_rtf.crc32 import crc32
    return struct.pack("<II4sI", len(body) + 12, produced, b"LZFu", crc32(bytes(body))) + bytes(body)


def _bad_crc_rtf(size):
    return struct.pack("<II4sI", size - 4, size, b"LZFu", 1) + b"\0" * (size - 16)


def _share_sectors(data, name):
    """Point every directory entry called ``name`` at the sectors and size of the first one."""
    out = bytearray(data)
    key = name.encode("utf-16-le") + b"\0\0"
    first, i = None, out.find(key)
    while i >= 0:
        if i % 128 == 0:
            if first is None:
                first = bytes(out[i + 116:i + 124])
            else:
                out[i + 116:i + 124] = first
        i = out.find(key, i + 2)
    return bytes(out)


def _literal_rtf(rtf):
    """A valid LZFu stream of literals only (the library compressor takes minutes for megabytes)."""
    from compressed_rtf.crc32 import crc32
    body = b"".join(b"\0" + rtf[i:i + 8] for i in range(0, len(rtf), 8))
    return struct.pack("<II4sI", len(body) + 12, len(rtf), b"LZFu", crc32(body)) + body


class _Counter:
    """Counts the bytes that go through the two pure-Python RTF loops."""

    def __init__(self, monkeypatch):
        self.crc = self.decoded = 0
        crc, decompress = msg_reader._lzfu_crc32, msg_reader._lzfu_decompress

        def counting_crc(body):
            self.crc += len(body)
            return crc(body)

        def counting_decompress(data, cap):
            try:
                out = decompress(data, cap)
            except msg_reader._RtfOverflow as e:
                self.decoded += e.decoded
                raise
            self.decoded += len(out)
            return out

        monkeypatch.setattr(msg_reader, "_lzfu_crc32", counting_crc)
        monkeypatch.setattr(msg_reader, "_lzfu_decompress", counting_decompress)


# -- H1: directory lookups must not walk the whole directory --------------------------------------------------------

def test_lookups_do_not_scan_the_directory(monkeypatch):
    import olefile

    def linear(*_a, **_k):
        raise AssertionError("olefile's linear lookup was used")

    listed = []
    listdir = olefile.OleFileIO.listdir
    monkeypatch.setattr(olefile.OleFileIO, "_find", linear)
    monkeypatch.setattr(olefile.OleFileIO, "listdir", lambda self, *a, **k: listed.append(1) or listdir(self, *a, **k))
    inner = msg_fixture.message_tree(subject="x", body="y", header=24)
    tree = {f"0{i:05d}": {} for i in range(100)}
    tree.update(msg_fixture.message_tree(attachments=[{"name": f"m{i}", "embedded": inner} for i in range(20)]))
    out = archives.extract_email_to_structure(msg_fixture.cfb(tree))
    assert len(out) == 21
    assert not any("nicht importierbar" in n for n in _names(out))
    assert len(listed) <= 1                                  # the unicode probe of the root, never per message


# -- H2/H3: every RTF byte read and decoded is charged --------------------------------------------------------------

def test_bad_crc_rtf_on_shared_sectors_is_charged(monkeypatch):
    size, limit = 64 * 1024, 200_000
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", limit)
    counter = _Counter(monkeypatch)
    embs = [{"name": f"m{i}", "embedded": msg_fixture.message_tree(
        subject="x", body="y", header=24, rtf=_bad_crc_rtf(size) if i == 0 else b"z" * 5000)} for i in range(60)]
    data = _share_sectors(msg_fixture.cfb(msg_fixture.message_tree(attachments=embs)), "__substg1.0_10090102")
    archives.extract_email_to_structure(data)
    assert 0 < counter.crc <= limit * 5                      # 0.2 units per CRC byte; unbounded it is 60 x 64 KiB


def test_rtf_bombs_share_one_budget_and_the_text_body_survives(monkeypatch):
    limit = 200_000
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", limit)
    counter = _Counter(monkeypatch)
    one = msg_fixture.msg(body="Anbei.", rtf=_rtf_bomb(100_000))
    out = archives.extract_zip_to_structure(_zip(*((f"m{i}.msg", one) for i in range(20))))
    assert counter.decoded <= limit * 2                      # 0.5 units per decoded byte; unbounded it is 2 MB
    assert len(out) == 20
    names = list(_names(out))
    assert sum(n.endswith(".html") for n in names) == 20          # the text body, as minimal HTML
    assert not any("nicht importierbar" in n for n in names)


def test_rtf_only_mail_past_the_budget_names_the_reason(monkeypatch):
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", 100_000)
    one = msg_fixture.msg(body=None, rtf=_rtf_bomb(100_000))
    out = archives.extract_zip_to_structure(_zip(("a.msg", one), ("b.msg", one)))
    assert any(COST in n for n in _names(out))


def test_exhausted_budget_stops_the_attachments_with_the_reason(monkeypatch):
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", 15_000)
    data = msg_fixture.msg(attachments=[(f"beleg{i}.pdf", b"%PDF-1.4\n") for i in range(200)])
    out = archives.extract_email_to_structure(data)
    assert any(COST in n for n in _names(out))
    assert len(out) < 200


# -- M1 + structure: the container itself ----------------------------------------------------------------------------

def test_too_many_directory_entries_are_refused_early(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_DIR_ENTRIES", 50)
    import olefile
    loaded = []
    load = olefile.OleFileIO._load_direntry
    monkeypatch.setattr(olefile.OleFileIO, "_load_direntry", lambda self, sid: loaded.append(sid) or load(self, sid))
    tree = msg_fixture.message_tree()
    tree.update({f"z{i:04d}": b"x" for i in range(400)})
    data = msg_fixture.cfb(tree)
    with pytest.raises(ValueError, match=ENTRIES):
        archives.extract_email_to_structure(data)
    assert len(loaded) <= 50
    out = archives.extract_zip_to_structure(_zip(("mail.msg", data)))
    assert ENTRIES in out[0]["name"]


def test_opening_is_charged_per_entry(monkeypatch):
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", 20_000)
    tree = msg_fixture.message_tree()
    tree.update({f"z{i:04d}": {} for i in range(400)})
    data = msg_fixture.cfb(tree)
    out = archives.extract_zip_to_structure(_zip(*((f"m{i}.msg", data) for i in range(10))))
    stubs = [n["name"] for n in out if COST in n["name"]]
    assert len(out) == 10 and len(stubs) >= 5


@pytest.mark.parametrize("offset, fmt, value", [
    (30, "<H", 0),             # sector size 1
    (32, "<H", 0),             # mini sector size 1
    (44, "<I", 50_000_000),    # FAT sectors: olefile concatenates that many
    (64, "<I", 50_000_000),    # MiniFAT sectors
])
def test_lying_header_is_refused_before_olefile_parses(monkeypatch, offset, fmt, value):
    import olefile
    data = bytearray(msg_fixture.msg())
    struct.pack_into(fmt, data, offset, value)
    monkeypatch.setattr(olefile.OleFileIO, "open", lambda *a, **k: pytest.fail("olefile parsed a refused header"))
    with pytest.raises(msg_reader.MsgError):
        msg_reader.open_msg(bytes(data))


def test_ministream_larger_than_the_file_is_refused():
    data = bytearray(msg_fixture.msg())
    root = data.find("Root Entry".encode("utf-16-le"))
    struct.pack_into("<I", data, root + 120, 0x7FFFFFFF)
    with pytest.raises(msg_reader.MsgError):
        msg_reader.open_msg(bytes(data))


def test_stream_declared_larger_than_the_file_is_not_read(monkeypatch):
    import olefile
    data = bytearray(msg_fixture.msg(attachments=[("big.pdf", b"%PDF" + b"x" * 6000)]))
    entry = data.find("__substg1.0_37010102".encode("utf-16-le"))
    struct.pack_into("<I", data, entry + 120, 4_000_000)
    opened = []
    real = olefile.OleFileIO._open
    monkeypatch.setattr(olefile.OleFileIO, "_open",
                        lambda self, start, size=olefile.olefile.UNKNOWN_SIZE, force_FAT=False:
                        opened.append(size) or real(self, start, size, force_FAT))
    out = archives.extract_email_to_structure(bytes(data))
    assert any("nicht importierbar" in n for n in _names(out))
    assert 4_000_000 not in opened


def test_attachments_sharing_their_sectors_cannot_multiply_the_data():
    atts = [(f"b{i}.pdf", b"%PDF-1.4\n" + b"x" * (300_000 if i == 0 else 5_000)) for i in range(60)]
    data = _share_sectors(msg_fixture.msg(attachments=atts), "__substg1.0_37010102")
    out = archives.extract_email_to_structure(data)
    delivered = sum(len(n["content"].getvalue()) for n in out if "content" in n)
    assert delivered <= 2 * len(data) + 64 * 1024            # unbounded: 60 x 300 KB from a 0.6 MB file
    assert any(msg_reader.SHARED_REASON in n for n in _names(out))


def test_the_file_buffers_are_released_after_the_import(monkeypatch):
    opened = []
    real = msg_reader.open_msg

    def keeping(data, meter=None):
        opened.append(real(data, meter))
        return opened[-1]

    monkeypatch.setattr(msg_reader, "open_msg", keeping)
    archives.extract_email_to_structure(msg_fixture.msg(attachments=[("b.pdf", b"%PDF-1.4\n")]))
    assert opened[0]._ole.fp.closed


# -- counter-tests: large legitimate mails still import with the default limits --------------------------------------

def test_large_legitimate_mail_still_imports():
    html = b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 <p>}" + b"Beleg " * 300_000 + b"{\\*\\htmltag72 </p>}}"
    thread = msg_fixture.message_tree(subject="Antwort 0", body="Text", header=24)
    for level in range(1, 8):
        thread = msg_fixture.message_tree(subject=f"Antwort {level}", body="Text " * 2000, header=24,
                                          attachments=[{"name": "Vorherige", "embedded": thread}])
    atts = [(f"beleg{i:03d}.pdf", b"%PDF-1.4\n" + b"x" * 20_000) for i in range(200)]
    atts.append({"name": "Verlauf", "embedded": thread})
    data = msg_fixture.msg(body=None, rtf=_literal_rtf(html), attachments=atts)
    out = archives.extract_email_to_structure(data)
    names = list(_names(out))
    assert not any("nicht importierbar" in n for n in names)
    assert names[0].endswith(".html")
    assert sum(n.startswith("beleg") for n in names) == 200
    assert sum(n.startswith("Antwort") and n.endswith(".html") for n in names) == 8


def test_many_legitimate_mails_in_one_zip_still_import():
    rtf = msg_fixture.lzfu_compressed(b"{\\rtf1\\ansi\\fromhtml1 " + b"Text der Mail. " * 2000 + b"}")
    one = msg_fixture.msg(body=None, rtf=rtf, attachments=[("beleg.pdf", b"%PDF-1.4\n")])
    out = archives.extract_zip_to_structure(_zip(*((f"m{i}.msg", one) for i in range(150))))
    assert len(out) == 150
    assert not any("nicht importierbar" in n for n in _names(out))
