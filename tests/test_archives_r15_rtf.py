# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Final audit round 2 (R4): CPU bound on the number of RTF specials ('{', '}', '\\') before tokenizing."""
import pytest

pytest.importorskip("compressed_rtf")
pytest.importorskip("olefile")

from belegtool_archives import msg_reader, rtf_deencap
from msg_fixture import cfb, lzfu_compressed, message_tree


def test_rtf_specials_cap_rejects_cap_plus_one(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 100)
    ok = b"{\\rtf1\\fromtext " + b"{a}" * 48 + b"}"          # 2 outer braces + 1 control word + 96 = 99 specials
    assert rtf_deencap.deencapsulate(ok)[0] == "text"
    over = b"{\\rtf1\\fromtext " + b"{a}" * 50 + b"}"       # 103 > 100
    with pytest.raises(rtf_deencap.RtfTooComplex):
        rtf_deencap.deencapsulate(over)
    assert issubclass(rtf_deencap.RtfTooComplex, ValueError)


def test_rtf_specials_cap_exact_boundary(monkeypatch):
    body = b"{\\rtf1\\fromtext " + b"{a}" * 10 + b"}"
    specials = body.count(b"{") + body.count(b"}") + body.count(b"\\")
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", specials)
    assert rtf_deencap.deencapsulate(body) is not None
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", specials - 1)
    with pytest.raises(rtf_deencap.RtfTooComplex):
        rtf_deencap.deencapsulate(body)


def test_rtf_specials_real_cap_and_legit_newsletter_decode():
    assert rtf_deencap._MAX_RTF_SPECIALS == 2_000_000
    chunk = b"{\\*\\htmltag64 <b>}Hello newsletter text \\'e4 more plain words here{\\*\\htmltag72 </b>}\\par \r\n"
    body = b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 \\deff0 " + chunk * (2**20 // len(chunk)) + b"}"
    per_kb = (body.count(b"{") + body.count(b"}") + body.count(b"\\")) / (len(body) / 1024)
    assert 40 < per_kb < 400 and len(body) > 2**20 - 200
    kind, html = rtf_deencap.deencapsulate(body)
    assert kind == "html" and html.count(b"<b>") == body.count(b"htmltag64")


def _complex_rtf(n_groups: int) -> bytes:
    return b"{\\rtf1\\fromtext " + b"{a}" * n_groups + b"}"


def test_msg_with_overcomplex_rtf_falls_back_to_text_body(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 50)
    tree = message_tree("R", "plain text body", rtf=lzfu_compressed(_complex_rtf(100)))
    msg = msg_reader.open_msg(cfb(tree))
    assert msg._deencapsulated is None
    ext, body = msg.main_body()
    assert ext == ".html" and b"plain text body" in body


def test_msg_with_only_an_overcomplex_rtf_hands_over_the_raw_rtf(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 50)
    rtf = _complex_rtf(100)
    msg = msg_reader.open_msg(cfb(message_tree("R", None, rtf=lzfu_compressed(rtf))))
    assert msg.main_body() == (".rtf", rtf)
