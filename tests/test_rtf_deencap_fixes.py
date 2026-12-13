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
    # A plain text token between two escapes ends the run. "!" (0x21) is not a cp932 trail byte, so the lone
    # lead byte 0x82 stays U+FFFD. (With "x" it would be a valid trail byte and form one character.)
    data = rtf(B + b"ansicpg932" + B + b"fromtext ", B + b"'82!" + B + b"'a0")
    kind, text = deencapsulate(data)
    assert kind == "text"
    assert text.startswith(b"\x82".decode("cp932", "replace") + "!")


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


# --- R1: the \uc fallback counter is part of the group state ----------------------------------------------------

def test_fallback_skip_does_not_leak_out_of_its_group():
    # The 舗 sits in an inner group; its fallback must not eat the 'H' after the group closes.
    data = b"{\\rtf1\\fromtext\\uc1 {\\u8217}Hello}"
    assert deencapsulate(data) == ("text", "’Hello")


def test_fallback_skip_does_not_leak_into_a_new_group():
    data = b"{\\rtf1\\fromtext\\uc1 \\u8217{Hello}}"
    # Pinned behaviour: the fallback belongs to the \u in the parent; the group that follows starts clean.
    assert deencapsulate(data) == ("text", "’Hello")


# --- R2: braces do not end a surrogate pair --------------------------------------------------------------------

def test_surrogate_pair_split_across_groups_joins():
    data = b"{\\rtf1\\fromtext\\uc1 {\\u55357?}{\\u56832?}}"
    assert deencapsulate(data) == ("text", "\U0001F600")


def test_surrogate_pair_split_across_groups_html():
    data = b"{\\rtf1\\fromhtml1\\uc1 {\\u-10179?}{\\u-8704?}}"
    assert deencapsulate(data) == ("html", b"&#128512;")


def test_lone_high_surrogate_before_closing_brace_still_precedes_following_text():
    # The brace no longer flushes, but the following text does, so the order is FFFD then 'x'.
    data = b"{\\rtf1\\fromtext\\uc0 {\\u-10179}x}"
    assert deencapsulate(data) == ("text", "�x")


# --- R3: shared code page mapping ------------------------------------------------------------------------------

def test_ansicpg20866_decodes_as_koi8_r():
    data = b"{\\rtf1\\ansicpg20866\\fromtext \\'e1\\'e2}"
    assert deencapsulate(data) == ("text", b"\xe1\xe2".decode("koi8-r"))
    assert deencapsulate(data) == ("text", "\u0410\u0411")


def test_codepages_codec_for_special_and_fallback():
    from belegtool_archives import codepages
    assert codepages.codec_for(20866) == "koi8-r"
    assert codepages.codec_for(10000) == "mac-roman"
    assert codepages.codec_for(28595) == "iso-8859-5"
    assert codepages.codec_for(1252) == "cp1252"
    assert codepages.codec_for(99999) == "latin-1"
    assert codepages.codec_for(99999, fallback="cp1252") == "cp1252"


# --- S1: \binN carries N raw bytes that are skipped verbatim -----------------------------------------------------------

def test_bin_payload_is_skipped_verbatim_and_not_read_as_braces():
    # The one delimiter space after \bin3 belongs to the control word; the next 3 bytes "}}}" are data.
    data = b"{\\rtf1\\ansi\\fromtext A\\bin3 }}}B}"
    assert deencapsulate(data) == ("text", "AB")


def test_bin_consumes_exactly_one_delimiter_space():
    # \bin2 + one space, then the two bytes " A" are payload; only the "B" is text.
    assert deencapsulate(b"{\\rtf1\\fromtext X\\bin2  AB}") == ("text", "XB")


def test_bin0_skips_nothing():
    assert deencapsulate(b"{\\rtf1\\fromtext A\\bin0 B}") == ("text", "AB")


def test_truncated_bin_payload_is_clamped_to_the_input_end():
    # Claims 99 bytes, only 3 remain: no exception, the text before it is kept.
    assert deencapsulate(b"{\\rtf1\\fromtext A\\bin99 }}}") == ("text", "A")


def test_bin_inside_a_skipped_pict_destination_ends_with_the_group():
    # Payload = "}{}}" (4 bytes). The next "}" closes \pict, so "<p>y</p>" sits in the body group again and is kept.
    data = b"{\\rtf1\\fromhtml1 <p>x</p>{\\pict\\bin4 }{}}}<p>y</p>}"
    assert deencapsulate(data) == ("html", b"<p>x</p><p>y</p>")


def test_bin_payload_inside_pict_is_not_interpreted_as_text():
    # Payload "<p>" plus a fake closing brace: the bytes stay skipped and the real text after the group survives.
    data = b"{\\rtf1\\fromhtml1 {\\pict\\bin5 <p>}}}<p>k</p>}"
    assert deencapsulate(data) == ("html", b"<p>k</p>")


# --- S2: a starred destination applies only to the next token --------------------------------------------------------

def test_star_flag_does_not_leak_past_plain_text():
    data = b"{\\rtf1\\ansi\\fromtext first \\* second\\par third}"
    assert deencapsulate(data) == ("text", "first  second\r\nthird")


def test_starred_destination_is_still_dropped():
    assert deencapsulate(b"{\\rtf1\\fromtext a{\\*\\foo x}b}") == ("text", "ab")


def test_star_before_a_brace_does_not_leak_into_the_group():
    assert deencapsulate(b"{\\rtf1\\fromtext a\\*{\\par}b}") == ("text", "a\r\nb")


# --- S3: a pending high surrogate is flushed before a BMP \u escape ---------------------------------------------------

def test_lone_high_surrogate_is_flushed_before_a_bmp_escape():
    data = b"{\\rtf1\\ansi\\uc0\\fromtext \\u-10179\\u65\\u-10179}"
    assert deencapsulate(data) == ("text", "�A�")


def test_lone_high_surrogate_is_flushed_before_a_bmp_escape_in_html():
    data = b"{\\rtf1\\fromhtml1 \\u-10179\\u65 }"
    assert deencapsulate(data) == ("html", b"&#65533;&#65;")


# --- S5: additional Windows code pages ----------------------------------------------------------------------------------

def test_new_codepage_ids_map_to_codecs():
    from belegtool_archives import codepages
    assert codepages.codec_for(50220) == "iso2022_jp"
    assert codepages.codec_for(20932) == "euc_jp"
    assert codepages.codec_for(1200) == "utf-16-le"
    assert codepages.codec_for(1201) == "utf-16-be"
    assert codepages.codec_for(12000) == "utf-32-le"
    assert codepages.codec_for(12001) == "utf-32-be"


def test_new_codepage_ids_decode_their_text():
    from belegtool_archives import codepages
    assert b"\xa4\xa2".decode(codepages.codec_for(20932)) == "あ"
    assert "A".encode("utf-16-be").decode(codepages.codec_for(1201)) == "A"
    assert "A".encode("utf-32-le").decode(codepages.codec_for(12000)) == "A"
    assert "A".encode("utf-32-be").decode(codepages.codec_for(12001)) == "A"
    assert "あ".encode("iso2022_jp").decode(codepages.codec_for(50220)) == "あ"


def test_unknown_codepage_ids_still_use_the_given_fallback():
    from belegtool_archives import codepages
    assert codepages.codec_for(99998, fallback="cp1252") == "cp1252"
    assert codepages.codec_for(99998) == "latin-1"


# --- R1: stateful codecs across runs, and \~ in text mode -----------------------------------------------------------

def test_iso2022_jp_state_spans_hex_runs():
    data = b"{\\rtf1\\ansicpg50220\\fromtext \\'1b\\'24\\'42\\b0 \\'24\\'22}"
    assert deencapsulate(data) == ("text", "\u3042")


def test_cp50220_state_spans_runs_split_by_control_word():
    # The shift to JIS X 0208 happens before a \b; the following run must still be read as double-byte.
    data = b"{\\rtf1\\ansicpg50220\\fromtext \\'1b\\'24\\'42\\b0 \\'24\\'22\\par \\'24\\'22}"
    assert deencapsulate(data) == ("text", "\u3042\r\n\u3042")


def test_lead_byte_before_control_word_is_replacement_in_place():
    # An unfinished cp932 lead byte before \par becomes U+FFFD before the line break, not after it.
    data = b"{\\rtf1\\ansicpg932\\fromtext \\'82\\par x}"
    assert deencapsulate(data) == ("text", "\ufffd\r\nx")


def test_tilde_is_nbsp_in_text_mode_for_every_codepage():
    for cp in (50220, 65001, 932, 1252):
        data = b"{\\rtf1\\ansicpg%d\\fromtext a\\~b}" % cp
        assert deencapsulate(data) == ("text", "a\xa0b"), cp


def test_tilde_stays_raw_byte_in_html_mode():
    data = b"{\\rtf1\\ansicpg1252\\fromhtml1 a\\~b}"
    assert deencapsulate(data) == ("html", b"a\xa0b")


# --- R2: bare CR/LF between the halves of a surrogate pair does not split it -----------------------------------------

def test_surrogate_pair_split_by_bare_crlf_with_fallback_char():
    data = b"{\\rtf1\\fromtext\\uc1\\u55357\\'3f\r\n\\u56832?}"
    assert deencapsulate(data) == ("text", "\U0001F600")


def test_surrogate_pair_split_by_bare_crlf_without_fallback():
    data = b"{\\rtf1\\fromtext\\uc0\\u55357\r\n\\u56832}"
    assert deencapsulate(data) == ("text", "\U0001F600")


# --- R3: \*\htmltag inside a skipped destination stays skipped -----------------------------------------------------

def test_htmltag_inside_info_does_not_leak():
    data = b"{\\rtf1\\fromhtml1 {\\info{\\*\\htmltag64 <p>leak</p>}}}"
    assert deencapsulate(data) is None


def test_htmltag_inside_pict_does_not_leak():
    data = b"{\\rtf1\\fromhtml1 {\\pict{\\*\\htmltag64 <p>leak</p>}}}"
    assert deencapsulate(data) is None


def test_htmltag_at_top_level_still_emits():
    data = b"{\\rtf1\\fromhtml1 {\\*\\htmltag64 <p>ok</p>}}"
    assert deencapsulate(data) == ("html", b"<p>ok</p>")


# --- R4: a backslash before a line break is \par ----------------------------------------------------------------------

def test_backslash_newline_is_par_in_text_mode():
    assert deencapsulate(b"{\\rtf1\\fromtext A\\\nB}") == ("text", "A\r\nB")


def test_backslash_crlf_is_par_in_text_mode():
    assert deencapsulate(b"{\\rtf1\\fromtext A\\\r\nB}") == ("text", "A\r\nB")


def test_backslash_bare_cr_is_par_in_text_mode():
    assert deencapsulate(b"{\\rtf1\\fromtext A\\\rB}") == ("text", "A\r\nB")


def test_backslash_newline_in_html_mode_behaves_like_par():
    newline = deencapsulate(b"{\\rtf1\\fromhtml1 <p>A\\\nB</p>}")
    par = deencapsulate(b"{\\rtf1\\fromhtml1 <p>A\\par B</p>}")
    assert newline == ("html", b"<p>A\r\nB</p>")
    assert par == ("html", b"<p>A\r\nB</p>")


# --- R5: the message code page applies when the RTF has no \ansicpg ----------------------------------------------------

def test_default_cp_decodes_ansi_escape_when_header_has_no_ansicpg():
    assert deencapsulate(b"{\\rtf1\\fromtext \\'e8}", default_cp=1250) == ("text", "č")


def test_no_default_cp_keeps_cp1252():
    assert deencapsulate(b"{\\rtf1\\fromtext \\'e8}") == ("text", "è")


def test_explicit_ansicpg_beats_default_cp():
    assert deencapsulate(b"{\\rtf1\\ansicpg1252\\fromtext \\'e8}", default_cp=1250) == ("text", "è")
