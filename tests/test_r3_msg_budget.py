# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3, R3-3: the CPU of a .msg is bounded by what is READ, not only by what is produced.

* the RTF checksum was a pure-Python CRC over up to 4 MiB (0.7 s) that ran BEFORE any budget was charged; in a CFB several
  embedded messages may point at the SAME sector chain, so one 4 MB file cost 0.7 s per embedded message;
* every body/property/name stream read is now charged against one per-file budget (``MAX_READ_BYTES``), the same stream
  twice counts twice; attachment payloads are charged by the importer's own budget and exempt here.
"""
import os
import random
import zlib

import pytest

from belegtool_archives import archives, msg_reader
from mail_support import Rec, flat
from msg_fixture import message_tree, msg

crc32_reference = pytest.importorskip("compressed_rtf.crc32").crc32


def test_r33_rtf_crc_equals_the_reference_on_10000_random_inputs():
    rnd = random.Random(20261128)                                       # seeded: the same inputs on every run
    lengths = [0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 255, 256, 4095, 4096, 4097]
    lengths += [rnd.choice((rnd.randrange(0, 40), rnd.randrange(0, 600), rnd.randrange(0, 9000))) for _ in range(9984)]
    assert len(lengths) == 10000 and 0 in lengths and 1 in lengths
    for n in lengths:
        d = rnd.randbytes(n)
        assert msg_reader._rtf_crc(d) == crc32_reference(d), n


@pytest.mark.parametrize("n", [(1 << 20) - 1, 1 << 20, (1 << 20) + 1, (2 << 20) + 12345, 3 << 20])
def test_r33_rtf_crc_equals_the_reference_across_the_1_mib_chunks(n):
    d = os.urandom(n)
    assert msg_reader._rtf_crc(d) == crc32_reference(d)


def test_r33_rtf_crc_of_structured_inputs():
    for d in (b"", b"\x00", b"\x00" * 5000, b"\xff" * 5000, bytes(range(256)) * 20, b"{\\rtf1 hello}" * 400):
        assert msg_reader._rtf_crc(d) == crc32_reference(d)


def test_r33_the_crc_check_is_still_strict():
    import struct
    src = b"\x00abcdefgh"
    good = struct.pack("<II4sI", len(src) + 12, 8, b"LZFu", crc32_reference(src)) + src
    assert msg_reader.decompress_rtf(good, 100) == b"abcdefgh"
    bad = struct.pack("<II4sI", len(src) + 12, 8, b"LZFu", crc32_reference(src) ^ 1) + src
    with pytest.raises(msg_reader.MsgError):
        msg_reader.decompress_rtf(bad, 100)


def test_r33_aliased_streams_are_charged_every_time(monkeypatch):
    """Embedded messages may point at the SAME sector chain: reading it per message must be charged per read."""
    body = "x" * 3000                                                    # 6000 bytes UTF-16
    atts = [{"name": "m%d.msg" % i, "embedded": message_tree("e", body, header=24)} for i in range(6)]
    data = msg("top", body, atts)
    unlimited = list(flat(archives.extract_email_to_structure(data, convert_member=Rec())))
    assert not any("zu groß" in n for n in unlimited), unlimited         # control: everything imports under the real cap
    monkeypatch.setattr(msg_reader, "MAX_READ_BYTES", 10_000)
    limited = list(flat(archives.extract_email_to_structure(data, convert_member=Rec())))
    assert any("zu groß" in n for n in limited), limited                 # visible, never silent


def test_r33_attachment_payloads_are_not_charged_by_the_read_budget(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_READ_BYTES", 10_000)
    payload = b"%PDF-1.4 " + b"A" * 50_000                              # five times the budget
    out = archives.extract_email_to_structure(msg("top", "hi", [{"name": "big.pdf", "data": payload}]),
                                              convert_member=Rec())
    assert "big.pdf" in list(flat(out)), list(flat(out))
