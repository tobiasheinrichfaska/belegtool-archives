# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6 preparation: tests for the mutants of the re-run mutation pass (round-5 head) that no test killed and
that are not equivalent: N50 (RFC 2231 segment index width), X5 (first Content-Type wins), P11 (attachment method mask),
N7 (sniffed boundary length). Mutants judged equivalent stay listed in the docstring of test_r5_findings.py."""
from email.parser import BytesParser

import pytest

from belegtool_archives import archives
from mail_support import PDF
from msg_fixture import msg
from test_msg_reader import run


# ---- N50: an RFC 2231 segment index may have up to three digits, four are ignored -----------------------------------------
def test_rfc2231_segment_index_accepts_three_digits_but_not_four():
    got = archives._boundary_candidates("multipart/mixed; boundary*0=A; boundary*10=B; boundary*100=C; boundary*1000=D")
    assert got[0] == "ABC"
    assert not any("D" in c for c in got)


# ---- X5: with two Content-Type headers the FIRST one is the one the structure follows -----------------------------------
def test_first_content_type_header_is_used():
    part = BytesParser(policy=archives._MAIL_POLICY).parsebytes(b"Content-Type: text/plain\r\nContent-Type: image/png\r\n\r\nx")
    assert archives._first_content_type(part) == "text/plain"


# ---- P11: only the low three bits of PR_ATTACH_METHOD select the kind (values 0..7) ----------------------------------------
def test_attachment_method_uses_the_low_three_bits():
    shape, _ = run(msg("R", "x", [{"name": "ref.pdf", "method": 0x0A}]))        # 0x0A & 7 == 2: a link, not "no data"
    assert "Verknüpfung" in shape[1][0], shape


# ---- N7: a sniffed boundary of 70 characters (the RFC 2046 maximum) is found through its closer line, 71 are not ----------
def test_sniffed_boundary_length_limit():
    ok, too_long = "a" * 70, "b" * 71
    assert archives._sniff_boundary("--%s\r\nx\r\n--%s--\r\n" % (ok, ok)) == ok
    assert archives._sniff_boundary("--%s\r\nx\r\n--%s--\r\n" % (too_long, too_long)) is None
