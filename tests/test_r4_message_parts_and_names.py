# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r4 R4-4 (``message/*`` attachments other than rfc822 vanished without a trace) and R4-5a/b (the mail's DATE reached
the leaf name unsanitised and unbounded; C1 controls were never tested)."""
import base64

import pytest

from belegtool_archives import archives
from mail_support import Rec, flat, PDF

B64 = base64.encodebytes(PDF).decode()


def _mail(part_headers: str, body: str = "x") -> bytes:
    return ('From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="B"\r\n\r\n'
            '--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n' + part_headers + '\r\n\r\n' + body + '\r\n--B--\r\n').encode()


def _tree(data):
    return list(flat(archives.extract_email_to_structure(data, convert_member=Rec())))


# --- R4-4 -------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("ctype,name", [("message/delivery-status", "status.txt"), ("message/disposition-notification", "mdn.txt"),
                                        ("message/partial; id=x; number=1; total=2", "p.eml"),
                                        ('message/external-body; access-type=URL; URL="http://x"', "ext.eml")])
def test_other_message_parts_leave_a_placeholder(ctype, name):
    tree = _tree(_mail(f'Content-Type: {ctype}\r\nContent-Disposition: attachment; filename="{name}"\r\nContent-Transfer-Encoding: 7bit',
                       "Reporting-MTA: dns; x\r\n"))
    assert any(t.startswith(name + " – nicht importierbar") and "Nachrichtenteil nicht unterstützt" in t for t in tree), tree
    assert not any(t.endswith("Reporting-MTA: dns; x") or t.startswith("Anhang") for t in tree), tree        # no flattened inner leaves


def test_an_unnamed_delivery_status_of_a_bounce_stays_silent():
    """A bounce carries an unnamed message/delivery-status part: no placeholder per bounce."""
    tree = _tree(_mail("Content-Type: message/delivery-status", "Reporting-MTA: dns; x\r\n"))
    assert not any("nicht importierbar" in t for t in tree), tree


def test_an_empty_ordinary_attachment_stays_silent():
    tree = _tree(_mail('Content-Type: application/pdf\r\nContent-Disposition: attachment; filename="leer.pdf"\r\nContent-Transfer-Encoding: base64', ""))
    assert not any("nicht importierbar" in t for t in tree), tree


def test_message_global_is_a_forwarded_mail_like_rfc822():
    inner = "From: a@b\r\nSubject: gültig\r\n\r\ninner text\r\n"
    tree = _tree(_mail("Content-Type: message/global", inner))
    assert any(t.endswith(".eml/") for t in tree), tree


# --- R4-5 -------------------------------------------------------------------------------------------------------------------
def test_the_name_limits_are_pinned():
    assert (archives._MAX_SUBJECT_CHARS, archives._MAX_DATE_CHARS) == (200, 64)


def test_date_and_subject_of_the_body_name_are_sanitised_and_capped():
    data = ("From: a@b\r\nSubject: " + "x" * 5000 + "\r\nDate: Mon, 02 Jan\x07\x1b[31m 2023\t\x85‮10:00\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
            ).encode("utf-8", "surrogateescape")
    name = archives.extract_email_to_structure(data, convert_member=Rec())[0]["name"]
    assert len(name) <= 200 + 1 + 64 + 4
    assert not any(c in name for c in "\x07\x1b\t\x85‮"), repr(name)


def test_a_sixteen_kilobyte_date_does_not_become_a_sixteen_thousand_character_name():
    data = ("From: a@b\r\nSubject: s\r\nDate: " + "D" * 16000 + "\r\nContent-Type: text/plain\r\n\r\nhi\r\n").encode()
    name = archives.extract_email_to_structure(data, convert_member=Rec())[0]["name"]
    assert len(name) <= 1 + 1 + 64 + 4, len(name)
    assert name.startswith("s ")


@pytest.mark.parametrize("char", ["\x80", "\x85", "\x9f", "\x7f", "\x00", "​", "‮", "﻿"])
def test_every_control_class_is_stripped_from_the_subject(char):
    data = f"From: a@b\r\nSubject: A{char}B\r\nContent-Type: text/plain\r\n\r\nx\r\n".encode("utf-8")
    name = archives.extract_email_to_structure(data, convert_member=Rec())[0]["name"]
    assert char not in name, repr(name)
    assert name.startswith("A B") or name.startswith("A"), repr(name)


def test_a_subject_of_exactly_the_cap_is_kept_and_one_more_is_cut():
    def name_for(n):
        data = ("From: a@b\r\nSubject: " + "s" * n + "\r\nContent-Type: text/plain\r\n\r\nx\r\n").encode()
        return archives.extract_email_to_structure(data, convert_member=Rec())[0]["name"]
    assert name_for(200).count("s") == 200
    assert name_for(201).count("s") == 200
