# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 1 (AR-1/2/3/8): CPU / memory caps against hostile input, with SMALL synthetic inputs and
monkeypatched low caps (no multi-GB tests). The measured numbers are from the audit on the real caps.

AR-1  tar header flood: a 1.3 MB .tar.gz of 600k empty-file headers (307 MB inflated, below the 500 MB cap) took
      13.8 s and 900 MB RSS because ``getmembers()`` built every TarInfo before the entry cap was looked at.
      Now the members are iterated lazily and the cap fires while iterating (0.012 s in the audit prototype).
AR-2  .msg RTF: the LZFu header ``raw_size`` was ignored (compressed_rtf), the cap was 32 MB *compressed* (≈ 8x
      expansion, ~5 s of pure-Python CPU per hostile MB, >160 s at the cap) and nothing was shared between embedded
      messages. Now raw_size is enforced up front, caps are conservative, and one RTF budget covers the whole file.
AR-3  a 61 MB property stream (2 M entries) cost 2.5 s / ~800 MB per message; real ones are a few KB.
AR-8  non-data attachments bypassed the member cap; name/cid streams were read up to 64 MB each.
"""
import io
import struct
import tarfile
import time

import pytest

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import cfb, lzfu_compressed, lzfu_uncompressed, message_tree, msg

PDF = create_valid_pdf()


def _convert(content, name):
    return io.BytesIO(PDF)


def _flat(nodes):
    for n in nodes:
        yield n
        if "children" in n:
            yield from _flat(n["children"])


# --- AR-1 ---------------------------------------------------------------------------------------------------------------

def _tar_of_empty_files(n, kind=tarfile.REGTYPE):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for i in range(n):
            ti = tarfile.TarInfo("f%d.pdf" % i)
            ti.type = kind
            tf.addfile(ti)
    return buf.getvalue()


def test_tar_entry_cap_fires_while_iterating_not_after_reading_every_header(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 20)
    data = _tar_of_empty_files(3000)
    headers = {"n": 0}
    real_next = tarfile.TarFile.next

    def counting_next(self):
        headers["n"] += 1
        return real_next(self)
    monkeypatch.setattr(tarfile.TarFile, "next", counting_next)
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_tar_to_structure(data, convert_member=_convert)
    # before: 3001 (getmembers read ALL headers = the 600k-header flood: 13.8 s / 900 MB); now: cap + 1 (+ terminator)
    assert headers["n"] <= 25, headers


def test_tar_non_file_header_flood_is_bounded_too(monkeypatch):
    monkeypatch.setattr(archives, "_MAX_TAR_HEADERS", 100)
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 2)
    data = _tar_of_empty_files(3000, tarfile.DIRTYPE)       # directories do not count as files, but cost headers
    headers = {"n": 0}
    real_next = tarfile.TarFile.next

    def counting_next(self):
        headers["n"] += 1
        return real_next(self)
    monkeypatch.setattr(tarfile.TarFile, "next", counting_next)
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_tar_to_structure(data, convert_member=_convert)
    assert headers["n"] <= 110, headers


def test_a_normal_tar_still_imports():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for i in range(5):
            ti = tarfile.TarInfo("ordner/f%d.pdf" % i)
            ti.size = len(PDF)
            tf.addfile(ti, io.BytesIO(PDF))
        tf.addfile(tarfile.TarInfo("ordner"))
    out = archives.extract_tar_to_structure(buf.getvalue(), convert_member=_convert)
    assert [c["name"] for c in out[0]["children"]] == ["f%d.pdf" % i for i in range(5)]


# --- AR-2 ---------------------------------------------------------------------------------------------------------------

def _lzfu_refs(n_groups: int, declared_raw=None) -> bytes:
    """A valid LZFu stream that is almost only back-references: after 16 literals every 2-byte token replays the
    previous 16 bytes (8x expansion, 128 output bytes per 17 input bytes), then the end marker. CRC and size
    header are correct unless ``declared_raw`` lies."""
    from compressed_rtf.crc32 import crc32
    lit = b"{\\rtf1\\ansi\\mac\\d"[:16]
    body = b"\x00" + lit[:8] + b"\x00" + lit[8:]
    write = 207 + 16
    for _ in range(n_groups):
        body += b"\xff"
        for _ in range(8):
            body += struct.pack(">H", (((write - 16) & 4095) << 4) | 14)   # offset = 16 bytes back, length 16
            write = (write + 16) & 4095
    body += b"\x01" + struct.pack(">H", write << 4)                       # end marker: offset == write pointer
    raw = 16 + n_groups * 8 * 16
    return struct.pack("<II4sI", len(body) + 12, raw if declared_raw is None else declared_raw, b"LZFu",
                       crc32(body)) + body


def test_lzfu_reader_matches_the_library_on_honest_streams():
    import compressed_rtf
    for rtf in (rb"{\rtf1\ansi{\fonttbl{\f0 A;}}x}", b"{\\rtf1 " + bytes(range(32, 127)) * 300 + b"}",
                b"{\\rtf1\\ansi " + b"abcabcabcabc" * 2000 + b"}"):
        blob = compressed_rtf.compress(rtf)
        assert msg_reader.decompress_rtf(blob, 1 << 20) == compressed_rtf.decompress(blob) == rtf
    stream = _lzfu_refs(50)
    assert msg_reader.decompress_rtf(stream, 1 << 20) == compressed_rtf.decompress(stream)
    assert msg_reader.decompress_rtf(lzfu_uncompressed(b"{\\rtf1 x}"), 1 << 20) == b"{\\rtf1 x}"


@pytest.mark.parametrize("declared", [0, 100])
def test_a_lying_raw_size_cannot_make_the_reader_inflate_past_the_cap(declared, monkeypatch):
    # The stream really expands to 128 * 4000 = 512 KB; the header claims less. compressed_rtf ignored raw_size and
    # inflated everything (audit: 0.85 MB in -> 6.8 MB out in 1.5 s, ~5 s per hostile MB at the 32 MB cap). The work
    # is bounded by the ACTUAL output against the cap (r2: tolerant of the header, strict about the work).
    monkeypatch.setattr(msg_reader, "MAX_RTF_RAW_BYTES", 10_000)
    message = msg_reader.open_msg(msg("R", None, rtf=_lzfu_refs(4000, declared_raw=declared)))
    assert message.rtf_body is None
    with pytest.raises(msg_reader.MsgTooLarge):
        message.main_body()
    assert message._rtf_left[0] < msg_reader.MAX_RTF_TOTAL_BYTES      # the work that was done is charged


@pytest.mark.parametrize("declared", [0, 100])
def test_a_lying_raw_size_under_the_cap_decodes_and_charges_the_actual_size(declared):
    message = msg_reader.open_msg(msg("R", None, rtf=_lzfu_refs(4000, declared_raw=declared)))
    assert len(message.rtf_body) == 16 + 4000 * 8 * 16
    assert message._rtf_left[0] == msg_reader.MAX_RTF_TOTAL_BYTES - len(message.rtf_body)


def test_raw_size_above_the_cap_is_refused_before_decompressing(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_RAW_BYTES", 10_000)
    stream = _lzfu_refs(4000)                         # honest, but 512 KB > 10 KB
    called = []
    import compressed_rtf
    monkeypatch.setattr(compressed_rtf, "decompress", lambda *a: called.append(1))
    t = time.time()
    message = msg_reader.open_msg(msg("R", None, rtf=stream))
    assert message.rtf_body is None and not called
    with pytest.raises(msg_reader.MsgTooLarge):
        message.main_body()                           # nothing else to import: reported as "zu groß", mail not failed
    assert time.time() - t < 2


def test_an_oversized_rtf_never_fails_the_mail_and_other_bodies_win(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_RAW_BYTES", 10_000)
    names = [n["name"] for n in archives.extract_email_to_structure(
        msg("Betreff", "Klartext", rtf=_lzfu_refs(4000), attachments=[("a.pdf", PDF)]), convert_member=_convert)]
    assert any(n.startswith("Betreff") and n.endswith((".txt", ".html")) for n in names) and "a.pdf" in names, names


def test_oversized_rtf_without_other_body_is_reported_with_a_reason(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_RAW_BYTES", 10_000)
    names = [n["name"] for n in archives.extract_email_to_structure(
        msg("Betreff", None, rtf=_lzfu_refs(4000), attachments=[("a.pdf", PDF)]), convert_member=_convert)]
    assert "a.pdf" in names and any("zu groß" in n for n in names), names


def test_the_rtf_budget_is_shared_with_embedded_messages(monkeypatch):
    rtf = lzfu_compressed(b"{\\rtf1\\ansi{\\fonttbl{\\f0 A;}}" + b"x" * 400 + b"}")        # ~430 bytes raw each
    inner = message_tree("Innen", None, rtf=rtf, header=24)
    data = cfb(message_tree("Aussen", None, rtf=rtf, attachments=[{"name": "i.msg", "embedded": inner}]))
    monkeypatch.setattr(msg_reader, "MAX_RTF_TOTAL_BYTES", 600)       # room for ONE of the two bodies
    out = archives.extract_email_to_structure(data, convert_member=_convert)
    leaves = [n["name"] for n in _flat(out) if "content" in n]
    limited = [n["name"] for n in _flat(out) if "nicht importierbar" in n["name"]]
    assert len(leaves) == 1 and len(limited) == 1, (leaves, limited)
    # without the cap both bodies import
    monkeypatch.setattr(msg_reader, "MAX_RTF_TOTAL_BYTES", 10_000)
    out = archives.extract_email_to_structure(data, convert_member=_convert)
    assert len([n for n in _flat(out) if "content" in n]) == 2


def test_deencapsulation_is_skipped_above_its_cap_and_the_raw_rtf_is_handed_over(monkeypatch):
    html_rtf = (rb"{\rtf1\ansi\ansicpg1252\fromhtml1 \deff0{\fonttbl{\f0\fswiss Arial;}}"
                rb"{\*\htmltag19 <html>}\htmlrtf {\htmlrtf0 hallo}{\*\htmltag27 </html>}}")
    data = msg("Betreff", None, rtf=lzfu_compressed(html_rtf))
    assert msg_reader.open_msg(data).main_body()[0] == ".html"
    monkeypatch.setattr(msg_reader, "MAX_DEENCAP_BYTES", 50)
    ext, body = msg_reader.open_msg(data).main_body()
    assert ext == ".rtf" and body == html_rtf


def test_default_caps_are_conservative():
    assert msg_reader.MAX_RTF_RAW_BYTES <= 8 * 1024 * 1024
    assert msg_reader.MAX_RTF_BYTES <= 4 * 1024 * 1024
    assert msg_reader.MAX_RTF_TOTAL_BYTES <= 16 * 1024 * 1024


# --- AR-3 ---------------------------------------------------------------------------------------------------------------

def test_a_huge_property_stream_is_refused(monkeypatch):
    tree = message_tree("R", "x")
    tree["__properties_version1.0"] = b"\0" * 32 + struct.pack("<IIQ", 0x00010003, 6, 1) * 5000   # 80 KB table
    data = cfb(tree)
    assert msg_reader.open_msg(data) is not None                       # fine under the default cap
    monkeypatch.setattr(msg_reader, "MAX_PROPS_BYTES", 4096)
    with pytest.raises(ValueError, match="Ungültige MSG-Datei"):       # audit: 61 MB / 4 M entries = 2.4 s, ~790 MB
        archives.extract_email_to_structure(data, convert_member=_convert)


def test_default_property_cap_is_small():
    assert msg_reader.MAX_PROPS_BYTES <= 4 * 1024 * 1024


# --- AR-8 ---------------------------------------------------------------------------------------------------------------

def test_link_attachments_count_against_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 20)
    links = [{"name": "l%d.lnk" % i, "method": 2, "data": None} for i in range(80)]
    out = archives.extract_email_to_structure(msg("R", "x", links), convert_member=_convert)
    # audit: 800 link attachments -> 801 nodes with a cap of 500
    assert len(out) <= 20 + 2, len(out)
    assert any("Weitere Anhänge" in n["name"] for n in out)


def test_oversized_name_streams_are_ignored_not_read(monkeypatch):
    long_name = "A" * 40_000                                     # 80 KB as UTF-16
    monkeypatch.setattr(msg_reader, "MAX_NAME_BYTES", 1024)
    data = msg("R", "x", [{"name": long_name + ".pdf", "short": "kurz.pdf", "data": PDF}])
    message = msg_reader.open_msg(data)
    att = next(iter(message.attachments()))
    assert att.name == "kurz.pdf"
    assert att.kind == "data"
