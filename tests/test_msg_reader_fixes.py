# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests for three .msg reader bugs: an attachment storage that is not a stream (D), a truncated FAT
chain silently returning a short stream (E), and unbounded RTF decompression (F). Synthetic files only."""
import random
import struct

import compressed_rtf
import olefile
import pytest

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import cfb, lzfu_compressed, lzfu_uncompressed, message_tree

PDF = create_valid_pdf()
ATT0 = "__attach_version1.0_#00000000"
DATA = "__substg1.0_37010102"


def run(data):
    handed = []

    def convert(content, name):
        handed.append((name, content))
        return create_valid_pdf()

    nodes = archives.extract_email_to_structure(data, convert_member=convert)
    return [(n["name"], n.get("children") is not None) for n in nodes], handed


# --- D: an attachment whose data entry is a storage (not a stream) -------------------------------------------------------

def test_attachment_with_a_storage_named_like_its_data_is_unsupported_and_the_mail_survives():
    tree = message_tree("R", "Text", [{"name": "bad.bin", "method": 1}, ("ok.pdf", PDF)])
    tree["__attach_version1.0_#00000000"][DATA] = {}                # empty storage where a stream belongs
    data = cfb(tree)
    message = msg_reader.open_msg(data)
    first = next(message.attachments())
    assert first.kind == "unsupported" and first.size == 0
    shape, _ = run(data)                                             # no "Ungültige MSG-Datei"
    assert shape[0] == ("R.html", False)
    assert shape[1][0].startswith("bad.bin – nicht importierbar")
    assert shape[2] == ("ok.pdf", False)


def test_one_unreadable_attachment_storage_yields_a_placeholder_and_the_others_are_kept(monkeypatch):
    original = msg_reader.MsgAttachment.__init__

    def broken(self, owner, storage):
        if storage.endswith("#00000001"):
            raise msg_reader.MsgError("Eigenschaften kaputt")
        original(self, owner, storage)

    monkeypatch.setattr(msg_reader.MsgAttachment, "__init__", broken)
    data = cfb(message_tree("R", "Text", [("a.pdf", PDF), ("b.pdf", PDF), ("c.pdf", PDF)]))
    atts = list(msg_reader.open_msg(data).attachments())
    assert [a.kind for a in atts] == ["data", "unsupported", "data"]
    assert atts[1].reason == "Anhang nicht lesbar"
    shape, _ = run(data)
    assert shape[1] == ("a.pdf", False) and shape[-1] == ("c.pdf", False)
    assert shape[2][0].startswith("Anhang – nicht importierbar") and "Anhang nicht lesbar" in shape[2][0]


# --- E: a truncated FAT chain must not yield a short attachment ----------------------------------------------------------

def _truncated_attachment(size: int = 20000, cut_after: int = 3):
    """A .msg whose big attachment has its FAT chain cut after `cut_after` sectors (the declared size stays)."""
    payload = bytes(range(256)) * (size // 256 + 1)
    payload = payload[:size]
    data = cfb(message_tree("R", "Text", [("big.bin", payload), ("ok.pdf", PDF)]))
    ole = olefile.OleFileIO(data)
    start = next(e for e in ole.direntries if e is not None and e.name == DATA).isectStart
    ole.close()
    fat_start = struct.unpack_from("<I", data, 76)[0]              # first DIFAT entry = first FAT sector
    broken = bytearray(data)
    struct.pack_into("<I", broken, 512 * (fat_start + 1) + 4 * (start + cut_after - 1), 0xFFFFFFFE)  # ENDOFCHAIN
    return bytes(broken), payload


def test_a_truncated_attachment_is_refused_not_imported_as_a_short_file():
    data, payload = _truncated_attachment()
    att = next(msg_reader.open_msg(data).attachments())
    assert att.kind == "data" and att.size == len(payload)           # declared size is still 20000 …
    with pytest.raises(msg_reader.MsgError, match="abgeschnitten"):  # … and the read does not silently return less
        att.read()
    shape, handed = run(data)
    assert shape[1][0].startswith("big.bin – nicht importierbar")
    assert all(len(content) != 1536 for _, content in handed)       # the 3-sector prefix is never handed over
    assert shape[2] == ("ok.pdf", False) and ("ok.pdf", PDF) in handed


def test_an_intact_attachment_of_the_same_size_is_still_read_in_full():
    payload = bytes(range(256)) * 79
    data = cfb(message_tree("R", "Text", [("big.bin", payload)]))
    assert next(msg_reader.open_msg(data).attachments()).read() == payload


# --- F: compressed RTF output is bounded -----------------------------------------------------------------------------------

def test_rtf_container_whose_output_exceeds_the_cap_is_refused_while_decoding():
    body = b"{\\rtf1 " + b"a" * 2000 + b"}"
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader._lzfu_decompress(lzfu_compressed(body), cap=100)
    assert msg_reader._lzfu_decompress(lzfu_compressed(body), cap=len(body)) == body


def test_a_lying_raw_size_header_cannot_bypass_the_output_cap():
    body = b"{\\rtf1 " + b"a" * 2000 + b"}"
    bad = bytearray(lzfu_compressed(body))
    struct.pack_into("<I", bad, 4, 10)                              # raw_size claims 10 bytes
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader._lzfu_decompress(bytes(bad), cap=100)


def test_an_oversized_rtf_body_is_skipped_and_the_plain_text_is_used(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 100)
    rtf = lzfu_compressed(b"{\\rtf1 " + b"a" * 2000 + b"}")
    shape, handed = run(cfb(message_tree("R", "plain", rtf=rtf)))
    assert shape == [("R.html", False)] and b"plain" in handed[0][1]
    assert b"aaaa" not in handed[0][1]


def test_the_cap_applies_to_a_bomb_built_from_references_only(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 1000)
    bomb = lzfu_compressed(b"{\\rtf1 " + b"ab" * 5000 + b"}")       # tiny input, big output
    assert len(bomb) < 2000
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader._lzfu_decompress(bomb, msg_reader.MAX_RTF_OUTPUT_BYTES)


@pytest.mark.parametrize("seed", range(5))
def test_valid_rtf_is_decoded_exactly_like_the_library(seed):
    rnd = random.Random(seed)
    alphabet = b"{}\\rtf1 abc\\par\n\x00\xff"
    for _ in range(8):
        body = bytes(rnd.choice(alphabet) for _ in range(rnd.randint(0, 1200)))
        packed = lzfu_compressed(body)
        assert msg_reader._lzfu_decompress(packed, cap=10**9) == compressed_rtf.decompress(packed) == body
        stored = lzfu_uncompressed(body)
        assert msg_reader._lzfu_decompress(stored, cap=10**9) == body
