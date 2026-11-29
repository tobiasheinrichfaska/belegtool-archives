# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests for three fixes in belegtool_archives/rtf_deencap.py:
A) consecutive \\'hh bytes are decoded together (multibyte codepages),
B) \\u UTF-16 surrogate pairs are joined, lone surrogates become U+FFFD,
C) \\uc is clamped to 0..32."""

from belegtool_archives.rtf_deencap import deencapsulate

B = b"\x5c"  # one backslash; keeps the RTF byte strings below readable and unambiguous


def rtf(header: bytes, body: bytes) -> bytes:
    return b"{" + B + b"rtf1" + header + body + b"}"


def test_multibyte_codepage_hex_escapes_decode_together():
    data = rtf(B + b"ansi" + B + b"ansicpg932" + B + b"fromtext ", B + b"'82" + B + b"'a0")
    assert deencapsulate(data) == ("text", "あ")


def test_hex_bytes_split_by_plain_text_still_decode_separately():
    # A plain text token between two escapes ends the run; each escape is then decoded on its own.
    data = rtf(B + b"ansicpg932" + B + b"fromtext ", B + b"'82x" + B + b"'a0")
    kind, text = deencapsulate(data)
    assert kind == "text"
    assert text.startswith(b"\x82".decode("cp932", "replace") + "x")


def test_surrogate_pair_joins_to_one_code_point():
    data = rtf(B + b"fromtext ", B + b"u-10179" + B + b"u-8704 ?")
    kind, text = deencapsulate(data)
    assert kind == "text"
    assert text == "\U0001F600"
    assert text.encode("utf-8") == "😀".encode("utf-8")


def test_surrogate_pair_in_html_mode_is_one_reference():
    data = rtf(B + b"fromhtml1 ", B + b"u-10179" + B + b"u-8704 ?")
    kind, html = deencapsulate(data)
    assert kind == "html"
    assert html == b"&#128512;"


def test_lone_high_surrogate_becomes_replacement_char():
    data = rtf(B + b"fromtext ", B + b"u-10179 x" + B + b"uc0 y")
    kind, text = deencapsulate(data)
    assert kind == "text"
    assert text == "�y"


def test_lone_low_surrogate_becomes_replacement_char():
    data = rtf(B + b"fromtext ", B + b"u-8704 ?z")
    kind, text = deencapsulate(data)
    assert kind == "text"
    assert text == "�z"


def test_huge_uc_is_clamped_and_does_not_blank_more_than_uc_32():
    # Before the fix a huge \uc made the fallback skip swallow the whole body; the clamp caps it at 32,
    # so the result equals the explicit \uc32 case.
    huge = deencapsulate(rtf(B + b"fromtext ", B + b"uc9999999 " + B + b"u233 Hello world"))
    capped = deencapsulate(rtf(B + b"fromtext ", B + b"uc32 " + B + b"u233 Hello world"))
    assert huge == capped
    assert huge[1].startswith("é")


def test_uc_zero_keeps_following_text():
    data = rtf(B + b"fromtext ", B + b"uc0 " + B + b"u233 Hello world")
    assert deencapsulate(data) == ("text", "éHello world")


def test_surrogate_pair_with_fallback_chars_between_halves_text():
    # Word's standard form: \uc1 fallback "?" after each half must not split the pair.
    data = b"{\\rtf1\\ansicpg1252\\fromtext \\u-10179?\\u-8704?}"
    assert deencapsulate(data) == ("text", "\U0001F600")


def test_surrogate_pair_with_fallback_chars_between_halves_html():
    data = b"{\\rtf1\\ansicpg1252\\fromhtml1 \\u-10179?\\u-8704?}"
    assert deencapsulate(data) == ("html", b"&#128512;")


def test_lone_high_surrogate_is_emitted_before_following_hex_byte():
    data = b"{\\rtf1\\ansicpg1252\\fromtext\\uc0\\u-10179\\'e4x}"
    assert deencapsulate(data) == ("text", "�äx")
