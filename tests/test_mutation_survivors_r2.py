# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-8): tests for the mutants that survived the full suite (a deliberate break of the code that
no test noticed). Each test names the mutation it kills. M1 (member cap boundary) lives in test_tar_degradation,
M5 (``_plain_name`` separators) in test_reasons_and_names, M15/M20 in test_mail_decoding, M19 in
test_forwarded_in_process. M3 (CFB routing) is an EQUIVALENT mutant: the header regex can never match the CFB
signature, so no test can tell the two routes apart."""
import gzip
import io
import struct
import tarfile
import time

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import lzfu_compressed, lzfu_uncompressed, msg

PDF = create_valid_pdf()


def _convert(content, name):
    return io.BytesIO(PDF)


def _patch_header(blob: bytes, raw_delta=0, crc=None) -> bytes:
    comp, raw, kind, c = struct.unpack("<II4sI", blob[:16])
    return struct.pack("<II4sI", comp, raw + raw_delta, kind, c if crc is None else crc) + blob[16:]


# M7: the final size comparison must stay gone - the header is informational, a short or long claim never drops the body
def test_m7_a_raw_size_that_is_far_off_still_yields_the_body():
    rtf = b"{\\rtf1\\ansi " + b"Beleg " * 50 + b"}"
    for delta in (-100, 100, 5000):
        message = msg_reader.open_msg(msg("R", None, rtf=_patch_header(lzfu_compressed(rtf), delta)))
        assert message.rtf_body == rtf, delta


# M8: the mid-loop overshoot check - without it the decoder runs the whole hostile stream before the final check
def test_m8_the_decode_stops_near_the_cap_not_after_the_whole_stream(monkeypatch):
    from test_resource_caps import _lzfu_refs
    monkeypatch.setattr(msg_reader, "MAX_RTF_RAW_BYTES", 10_000)
    message = msg_reader.open_msg(msg("R", None, rtf=_lzfu_refs(4000, declared_raw=100)))   # really 512 KB
    assert message.rtf_body is None
    charged = msg_reader.MAX_RTF_TOTAL_BYTES - message._rtf_left[0]
    assert 10_000 < charged < 11_000, charged                     # cap + at most one control group (128 bytes)


# M23: a stored (MELA) container has a zero CRC field
def test_m23_a_stored_container_with_a_nonzero_crc_is_refused():
    blob = lzfu_uncompressed(b"{\\rtf1 x}")
    assert blob[8:12] == b"MELA"
    message = msg_reader.open_msg(msg("R", None, rtf=_patch_header(blob, crc=1)))
    assert message.rtf_body is None
    try:
        message.main_body()
    except msg_reader.MsgError as e:
        assert "beschädigt" in str(e)
    else:
        raise AssertionError("expected a visible reason")
    assert msg_reader.open_msg(msg("R", None, rtf=blob)).rtf_body == b"{\\rtf1 x}"      # the honest one still works


# M18: a RecursionError while parsing is reported as "zu tief verschachtelt"
def test_m18_absurd_mime_nesting_says_zu_tief_verschachtelt():
    depth = 3000
    s = b"From: a@b\r\nSubject: deep\r\nMIME-Version: 1.0\r\n"
    for i in range(depth):
        s += b"Content-Type: multipart/mixed; boundary=B%d\r\n\r\n--B%d\r\n" % (i, i)
    s += b"Content-Type: text/plain\r\n\r\nx\r\n"
    for i in reversed(range(depth)):
        s += b"--B%d--\r\n" % i
    out = archives.extract_email_to_structure(s, convert_member=_convert)
    assert len(out) == 1 and "zu tief verschachtelt" in out[0]["name"], out


# M22: a compressed tar charges its inflated stream AND each member, a plain tar only the members
def _tar_bytes():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo("a.pdf")
        ti.size = len(PDF)
        tf.addfile(ti, io.BytesIO(PDF))
    return buf.getvalue()


def test_m22_the_inflated_stream_of_a_compressed_tar_is_charged_to_the_budget():
    plain = _tar_bytes()
    budgets = {}
    for kind, data in (("plain", plain), ("gz", gzip.compress(plain))):
        budgets[kind] = archives._new_budget()
        archives.extract_tar_to_structure(data, convert_member=_convert, _budget=budgets[kind])
    assert budgets["plain"].bytes == len(PDF)
    assert budgets["gz"].bytes == len(plain) + len(PDF)
