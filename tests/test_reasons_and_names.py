# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 2 (R2-7, survivor M5): reasons that tell the truth and names without control / bidi characters."""
import io
import tarfile

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf
from msg_fixture import msg


def _convert(content, name):
    return io.BytesIO(create_valid_pdf())


@pytest.mark.parametrize("data", [
    b"\x00\x01\x02 weder eml noch msg",
    b"\r\nnur ein Rumpf ohne Kopfzeilen",
    "From: a@b\r\nSubject: x\r\n\r\nhi".encode("utf-16"),
    b"%PDF-1.4 ....",
    b"",
])
def test_data_that_is_no_mail_at_all_is_not_called_an_invalid_msg(data):
    with pytest.raises(ValueError) as e:
        archives.extract_email_to_structure(data, convert_member=_convert)
    assert "Keine gültige E-Mail" in str(e.value) and "MSG" in str(e.value), str(e.value)
    assert "Ungültige MSG-Datei" not in str(e.value)


def test_a_broken_cfb_container_is_still_an_invalid_msg():
    with pytest.raises(ValueError, match="Ungültige MSG-Datei"):
        archives.extract_email_to_structure(bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 600)
    good = msg(attachments=[("a.pdf", create_valid_pdf())])
    with pytest.raises(ValueError, match="Ungültige MSG-Datei"):
        archives.extract_email_to_structure(good[:len(good) // 2], convert_member=_convert)


def test_the_header_flood_reason_does_not_claim_too_many_files(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 1)        # the header cap is max(50, 40 * members)
    monkeypatch.setattr(archives, "_MAX_TAR_HEADERS", 60)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for i in range(200):
            ti = tarfile.TarInfo("d%d" % i)
            ti.type = tarfile.DIRTYPE
            tf.addfile(ti)
    with pytest.raises(ValueError) as e:
        archives.extract_tar_to_structure(buf.getvalue(), convert_member=_convert)
    text = str(e.value)
    assert "(> 500)" not in text and "Kopfblöcke" in text and "60" in text, text


@pytest.mark.parametrize("subject", [
    "‮gnp.exe\x00x\x07",
    "Rechnung-2024\\x",
    "tab\tund\nzeilenumbruch",
    "a​b⁦c﻿d",
])
def test_body_names_carry_no_control_or_bidi_characters(subject):
    data = b"From: a@b\r\nSubject: " + subject.encode("utf-8").replace(b"\n", b" ").replace(b"\x00", b"") \
        + b"\r\n\r\nhi\r\n"
    name = archives.extract_email_to_structure(data, convert_member=_convert)[0]["name"]
    bad = "\\\t\x07\x00‮​⁦﻿"
    assert not any(c in name for c in bad), repr(name)
    assert name.endswith(".txt") and len(name) > 5


def test_msg_subjects_are_cleaned_too():
    out = archives.extract_email_to_structure(msg("a‮b\\c", "Text"), convert_member=_convert)
    assert not any(c in out[0]["name"] for c in "\\‮"), repr(out[0]["name"])


def test_plain_name_strips_separators_controls_and_bidi():
    assert archives._plain_name("a/b\\c:d") == "a b c d"
    assert archives._plain_name("x‮y\x00z") == "x y z"
    assert archives._plain_name("   ") == ""


def test_colons_and_slashes_in_a_subject_still_become_dashes():
    data = b"From: a@b\r\nSubject: Re: a/b\r\n\r\nhi\r\n"
    assert archives.extract_email_to_structure(data, convert_member=_convert)[0]["name"] == "Re- a-b.txt"
