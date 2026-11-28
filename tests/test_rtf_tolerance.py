# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-2): the compressed-RTF header ``raw_size`` is informational for every reader that exists
(compressed_rtf, extract-msg, RTFDE), so an off-by-one must not silently cost an RTF-only body. The WORK is bounded by
the actual output against the cap and the remaining budget instead; the CRC stays strict, and a body that cannot be
read says why instead of leaving an empty folder."""
import io
import struct

import pytest

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import lzfu_compressed, msg

RTF = b"{\\rtf1\\ansi\\fromtext Hallo Welt, das ist ein Text.\\par}"


def _convert(content, name):
    return io.BytesIO(create_valid_pdf())


def _patched(blob: bytes, raw_delta=0, crc=None) -> bytes:
    comp, raw, kind, c = struct.unpack("<II4sI", blob[:16])
    return struct.pack("<II4sI", comp, raw + raw_delta, kind, c if crc is None else crc) + blob[16:]


def _names(data):
    return [n["name"] for n in archives.extract_email_to_structure(data, convert_member=_convert)]


@pytest.mark.parametrize("delta", [0, 1, -1])
def test_an_off_by_one_raw_size_still_yields_the_complete_body(delta):
    message = msg_reader.open_msg(msg("R", None, rtf=_patched(lzfu_compressed(RTF), delta)))
    assert message.rtf_body == RTF                        # neither truncated to raw_size nor dropped
    assert message.main_body()[0] in (".txt", ".html", ".rtf")


def test_a_bad_checksum_is_refused_with_a_visible_reason():
    blob = lzfu_compressed(RTF)
    names = _names(msg("Betreff", None, rtf=_patched(blob, crc=0x12345678)))
    assert len(names) == 1 and "nicht importierbar" in names[0] and "RTF" in names[0] and "beschädigt" in names[0], names


def test_a_truncated_container_is_refused_with_a_visible_reason():
    blob = lzfu_compressed(RTF)
    names = _names(msg("Betreff", None, rtf=blob[:20]))
    assert len(names) == 1 and "nicht importierbar" in names[0] and "RTF" in names[0], names


def test_a_damaged_rtf_never_costs_the_attachments():
    names = _names(msg("Betreff", None, rtf=_patched(lzfu_compressed(RTF), crc=1), attachments=[("a.pdf", create_valid_pdf())]))
    assert "a.pdf" in names, names
