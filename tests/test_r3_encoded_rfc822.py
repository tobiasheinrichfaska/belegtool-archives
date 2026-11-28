# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3, R3-4: a ``message/rfc822`` part with a base64 / quoted-printable Content-Transfer-Encoding (RFC 2046
forbids it, some gateways produce it). The stdlib parsed the still-ENCODED text as a message: the forwarded mail turned
into one "E-Mail.txt" of base64 and its attachments were gone without a reason."""
import base64
import quopri

import pytest

from belegtool_archives import archives
from mail_support import Rec, flat, inner_mail, mail


def _forward(cte: str, payload: bytes) -> bytes:
    return mail(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: " + cte.encode(), payload)


@pytest.mark.parametrize("cte, encode", [("base64", base64.encodebytes), ("quoted-printable", quopri.encodestring),
                                        ("BASE64", base64.encodebytes), ("7bit", lambda b: b),
                                        ("quoted-printable", lambda b: b)])        # readable structure, still a QP part
def test_r34_an_encoded_rfc822_part_yields_the_same_tree_as_a_plain_forward(cte, encode):
    plain = Rec()
    plain_tree = archives.extract_email_to_structure(_forward("8bit", inner_mail()), convert_member=plain)
    rec = Rec()
    tree = archives.extract_email_to_structure(_forward(cte, encode(inner_mail())), convert_member=rec)
    assert "a.pdf" in rec.names, list(flat(tree))
    assert list(flat(tree)) == list(flat(plain_tree))


@pytest.mark.parametrize("cte, encode", [("base64", base64.encodebytes), ("quoted-printable", lambda b: b)])
def test_r34_the_encoded_inner_mail_is_not_walked_a_second_time_at_the_outer_level(cte, encode):
    """A raw quoted-printable payload is parsed by the stdlib with its real structure (only the content is wrong): the
    attachments of that misparsed sub-tree must not ALSO be imported at the outer level (a.pdf twice)."""
    rec = Rec()
    archives.extract_email_to_structure(_forward(cte, encode(inner_mail())), convert_member=rec)
    assert rec.names.count("a.pdf") == 1, rec.names


def test_r34_quoted_printable_with_a_long_header_line_keeps_the_subject_unfolded():
    inner = inner_mail().replace(b"Subject: inner", b"Subject: " + b"wort " * 18 + b"ende")
    out = archives.extract_email_to_structure(_forward("quoted-printable", inner), convert_member=Rec())
    names = [n["name"] for n in out]
    assert any(n.startswith("wort wort") and n.endswith("ende.eml") for n in names), names


@pytest.mark.parametrize("cte", ["base64", "quoted-printable"])
def test_r34_an_undecodable_encoded_rfc822_part_is_not_a_crash(cte):
    archives.extract_email_to_structure(_forward(cte, b"!!!! not a mail =ZZ =\r\n!!!!"), convert_member=Rec())


def test_r34_a_plain_forward_is_unchanged():
    rec = Rec()
    out = archives.extract_email_to_structure(_forward("7bit", inner_mail()), convert_member=rec)
    assert "a.pdf" in rec.names and any(n.endswith(".eml/") for n in flat(out))
