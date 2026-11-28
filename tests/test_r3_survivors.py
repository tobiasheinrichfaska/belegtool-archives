# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3: tests for the mutants that survived the round-3 mutation run (M1, M2, M11, M12, M13, M18, M19, M24,
M36; each test names its mutant). The cheapest deterministic form that kills each one."""
import struct

import pytest

from belegtool_archives import archives, msg_reader
from mail_support import Rec, attachment_names, flat, inner_mail, mail
from msg_fixture import _props, cfb, message_tree

pytest.importorskip("compressed_rtf")

# --- survivors of round 3 ----------------------------------------------------------------------------------------------

def test_m1_m2_the_header_cap_is_16_kib_and_exclusive():                       # M1 (64K), M2 (>=)
    assert archives._MAX_HEADER_BYTES == 16 * 1024
    for n, kept in ((archives._MAX_HEADER_BYTES, True), (archives._MAX_HEADER_BYTES + 1, False)):
        d = ("From: a@b\r\nSubject: " + "x" * n + "\r\n\r\nHallo\r\n").encode()
        name = archives.extract_email_to_structure(d, convert_member=Rec())[0]["name"]
        assert name.startswith("xxxx") is kept, (n, name[:20])


def test_m11_a_folded_filename_is_unfolded():                                  # M11
    names = attachment_names(mail(b"Content-Type: application/pdf\r\n"
                                    b"Content-Disposition: attachment; filename=\"abc\r\n def.pdf\""))
    assert "abc def.pdf" in names, names


def test_m12_an_rfc2231_filename_uses_its_own_charset():                       # M12 (latin-2 is not what the ladder guesses)
    names = attachment_names(mail(b"Content-Type: application/pdf\r\n"
                                    b"Content-Disposition: attachment; filename*=iso-8859-2''%F8ada.pdf"))
    assert "řada.pdf" in names, names


def test_m13_the_content_disposition_filename_wins_over_the_content_type_name():   # M13
    names = attachment_names(mail(b"Content-Type: application/pdf; name=\"ct.pdf\"\r\n"
                                  b"Content-Disposition: attachment; filename=\"cd.pdf\""))
    assert "cd.pdf" in names and "ct.pdf" not in names, names


@pytest.mark.parametrize("fname, expected", [("weiter", "weiter.eml"), ("weiter.pdf", "weiter.pdf.eml"),
                                             ("weiter.eml", "weiter.eml")])
def test_m19_the_forwarded_folder_name_ends_in_eml(fname, expected):         # M19
    data = mail(b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"%s\"" % fname.encode(),
                inner_mail())
    out = archives.extract_email_to_structure(data, convert_member=Rec())
    assert expected in [n["name"] for n in out if "children" in n], list(flat(out))


def test_m18_a_forwarded_mail_costs_its_container_member(monkeypatch):          # M18
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)
    empty = b"From: i@x\r\nSubject: e\r\n\r\n"
    parts = b"".join(b"--BB\r\nContent-Type: message/rfc822\r\n\r\n" + empty + b"\r\n" for _ in range(6))
    data = b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n" + parts + b"--BB--\r\n"
    out = archives.extract_email_to_structure(data, convert_member=Rec())
    assert sum(1 for n in out if n["name"].endswith(".eml")) == 2, list(flat(out))   # body + 2 x (container + body) = 5


def test_m24_an_rtf_run_that_overshoots_the_cap_is_refused():                 # M24
    from compressed_rtf.crc32 import crc32
    src = b"\x00" + b"abcdefgh"                                                 # one control byte, 8 literals, no marker
    blob = struct.pack("<II4sI", len(src) + 12, 0, b"LZFu", crc32(src)) + src
    assert msg_reader.decompress_rtf(blob, 8) == b"abcdefgh"
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader.decompress_rtf(blob, 4)


def test_m36_an_oversized_attachment_property_table_is_ignored():             # M36
    tree = message_tree("R", "x", [{"name": "ref.pdf", "method": 7}])
    key = "__attach_version1.0_#00000000"
    assert msg_reader.MAX_ATTACH_PROPS_BYTES == 1024 * 1024
    pad = [(0x0E210003, 0)] * (1024 * 1024 // 16 + 100)       # fixed size: a raised cap must not make the test itself huge
    tree[key]["__properties_version1.0"] = _props([(0x37050003, 7)] + pad, 8)
    out = archives.extract_email_to_structure(cfb(tree), convert_member=Rec())
    names = [n["name"] for n in out]
    assert any("ohne Daten" in n for n in names) and not any("Web-Verweis" in n for n in names), names
