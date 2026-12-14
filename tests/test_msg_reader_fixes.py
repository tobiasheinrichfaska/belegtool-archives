# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests for three .msg reader bugs: an attachment storage that is not a stream (D), a truncated FAT
chain silently returning a short stream (E), and unbounded RTF decompression (F). Synthetic files only."""
import random
import struct

import pytest

compressed_rtf = pytest.importorskip("compressed_rtf")
olefile = pytest.importorskip("olefile")

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import cfb, lzfu_compressed, lzfu_uncompressed, message_tree

PDF = create_valid_pdf()
ATT0 = "__attach_version1.0_#00000000"
DATA = "__substg1.0_37010102"


def run(data):
    handed = []

    def convert(content, name):
        handed.append((name, content))
        return create_valid_pdf()

    nodes = archives.extract_email_to_structure(data, convert_member=convert)
    return [(n["name"], n.get("children") is not None) for n in nodes], handed


# --- D: an attachment whose data entry is a storage (not a stream) -------------------------------------------------------

def test_attachment_with_a_storage_named_like_its_data_is_unsupported_and_the_mail_survives():
    tree = message_tree("R", "Text", [{"name": "bad.bin", "method": 1}, ("ok.pdf", PDF)])
    tree["__attach_version1.0_#00000000"][DATA] = {}                # empty storage where a stream belongs
    data = cfb(tree)
    message = msg_reader.open_msg(data)
    first = next(message.attachments())
    assert first.kind == "unsupported" and first.size == 0
    shape, _ = run(data)                                             # no "Ungültige MSG-Datei"
    assert shape[0] == ("R.html", False)
    assert shape[1][0].startswith("bad.bin – nicht importierbar")
    assert shape[2] == ("ok.pdf", False)


def test_one_unreadable_attachment_storage_yields_a_placeholder_and_the_others_are_kept(monkeypatch):
    original = msg_reader.MsgAttachment.__init__

    def broken(self, owner, storage):
        if storage.endswith("#00000001"):
            raise msg_reader.MsgError("Eigenschaften kaputt")
        original(self, owner, storage)

    monkeypatch.setattr(msg_reader.MsgAttachment, "__init__", broken)
    data = cfb(message_tree("R", "Text", [("a.pdf", PDF), ("b.pdf", PDF), ("c.pdf", PDF)]))
    atts = list(msg_reader.open_msg(data).attachments())
    assert [a.kind for a in atts] == ["data", "unsupported", "data"]
    assert atts[1].reason == "Anhang nicht lesbar"
    shape, _ = run(data)
    assert shape[1] == ("a.pdf", False) and shape[-1] == ("c.pdf", False)
    assert shape[2][0].startswith("Anhang – nicht importierbar") and "Anhang nicht lesbar" in shape[2][0]


# --- E: a truncated FAT chain must not yield a short attachment ----------------------------------------------------------

def _truncated_attachment(size: int = 20000, cut_after: int = 3):
    """A .msg whose big attachment has its FAT chain cut after `cut_after` sectors (the declared size stays)."""
    payload = bytes(range(256)) * (size // 256 + 1)
    payload = payload[:size]
    data = cfb(message_tree("R", "Text", [("big.bin", payload), ("ok.pdf", PDF)]))
    ole = olefile.OleFileIO(data)
    start = next(e for e in ole.direntries if e is not None and e.name == DATA).isectStart
    ole.close()
    fat_start = struct.unpack_from("<I", data, 76)[0]              # first DIFAT entry = first FAT sector
    broken = bytearray(data)
    struct.pack_into("<I", broken, 512 * (fat_start + 1) + 4 * (start + cut_after - 1), 0xFFFFFFFE)  # ENDOFCHAIN
    return bytes(broken), payload


def test_a_truncated_attachment_is_refused_not_imported_as_a_short_file():
    data, payload = _truncated_attachment()
    att = next(msg_reader.open_msg(data).attachments())
    assert att.kind == "data" and att.size == len(payload)           # declared size is still 20000 …
    with pytest.raises(msg_reader.MsgError, match="abgeschnitten"):  # … and the read does not silently return less
        att.read()
    shape, handed = run(data)
    assert shape[1][0].startswith("big.bin – nicht importierbar")
    assert all(len(content) != 1536 for _, content in handed)       # the 3-sector prefix is never handed over
    assert shape[2] == ("ok.pdf", False) and ("ok.pdf", PDF) in handed


def test_an_intact_attachment_of_the_same_size_is_still_read_in_full():
    payload = bytes(range(256)) * 79
    data = cfb(message_tree("R", "Text", [("big.bin", payload)]))
    assert next(msg_reader.open_msg(data).attachments()).read() == payload


# --- F: compressed RTF output is bounded -----------------------------------------------------------------------------------

def test_rtf_container_whose_output_exceeds_the_cap_is_refused_while_decoding():
    body = b"{\\rtf1 " + b"a" * 2000 + b"}"
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader._lzfu_decompress(lzfu_compressed(body), cap=100)
    assert msg_reader._lzfu_decompress(lzfu_compressed(body), cap=len(body)) == body


def test_a_lying_raw_size_header_cannot_bypass_the_output_cap():
    body = b"{\\rtf1 " + b"a" * 2000 + b"}"
    bad = bytearray(lzfu_compressed(body))
    struct.pack_into("<I", bad, 4, 10)                              # raw_size claims 10 bytes
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader._lzfu_decompress(bytes(bad), cap=100)


def test_an_oversized_rtf_body_is_skipped_and_the_plain_text_is_used(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 100)
    rtf = lzfu_compressed(b"{\\rtf1 " + b"a" * 2000 + b"}")
    shape, handed = run(cfb(message_tree("R", "plain", rtf=rtf)))
    assert shape == [("R.html", False), ("R (Formatierung) – nicht importierbar (zu groß)", True)]
    assert b"plain" in handed[0][1] and b"aaaa" not in handed[0][1]


def test_the_cap_applies_to_a_bomb_built_from_references_only(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 1000)
    bomb = lzfu_compressed(b"{\\rtf1 " + b"ab" * 5000 + b"}")       # tiny input, big output
    assert len(bomb) < 2000
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader._lzfu_decompress(bomb, msg_reader.MAX_RTF_OUTPUT_BYTES)


@pytest.mark.parametrize("seed", range(5))
def test_valid_rtf_is_decoded_exactly_like_the_library(seed):
    rnd = random.Random(seed)
    alphabet = b"{}\\rtf1 abc\\par\n\x00\xff"
    for _ in range(8):
        body = bytes(rnd.choice(alphabet) for _ in range(rnd.randint(0, 1200)))
        packed = lzfu_compressed(body)
        assert msg_reader._lzfu_decompress(packed, cap=10**9) == compressed_rtf.decompress(packed) == body
        stored = lzfu_uncompressed(body)
        assert msg_reader._lzfu_decompress(stored, cap=10**9) == body


# --- G: a broken attachment property stream must not sink the attachment's data ----------------------------------------

def test_attachment_with_a_truncated_props_stream_keeps_its_intact_data_stream():
    payload = bytes(range(256)) * 20                                # 5120 bytes: a FAT (not mini) stream
    tree = message_tree("R", "Text", [("big.bin", payload)])
    props = b"\0" * 8 + b"".join(struct.pack("<IIQ", 0x37050003, 6, 1) for _ in range(300))   # 4808 bytes
    tree[ATT0]["__properties_version1.0"] = props
    raw = bytearray(cfb(tree))
    ole = olefile.OleFileIO(bytes(raw))
    start = ole.direntries[ole._find([ATT0, "__properties_version1.0"])].isectStart
    ole.close()
    fat_start = struct.unpack_from("<I", raw, 76)[0]
    struct.pack_into("<I", raw, 512 * (fat_start + 1) + 4 * start, 0xFFFFFFFE)  # chain ends after the first sector
    data = bytes(raw)
    att = next(msg_reader.open_msg(data).attachments())
    assert att.kind == "data" and att.size == len(payload)           # not "Anhang nicht lesbar"
    assert att.long_name == "big.bin" and att.read() == payload
    shape, handed = run(data)
    assert shape[1][0] == "big.bin" and "nicht importierbar" not in shape[1][0]
    assert ("big.bin", payload) in handed


# --- H: a name-like string above the size cap is None, not a failed message -------------------------------------------

def test_subject_above_the_cap_is_none_and_the_message_still_imports(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 1000)
    data = cfb(message_tree("S" * 600, "Text"))                      # 1200 bytes of UTF-16 > cap
    message = msg_reader.open_msg(data)
    assert message.subject is None
    assert message.text_body == "Text"
    shape, _ = run(data)
    assert shape[0] == ("E-Mail.html", False)


def test_long_attachment_name_above_the_cap_is_none_and_the_data_is_kept(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 1000)
    payload = b"hello attachment"
    data = cfb(message_tree("R", "Text", [{"name": "n" * 600 + ".bin", "short": "short.bin", "data": payload}]))
    att = next(msg_reader.open_msg(data).attachments())
    assert att.long_name is None and att.short_name == "short.bin"
    assert att.kind == "data" and att.read() == payload


def test_html_body_above_the_cap_still_raises_too_large(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 1000)
    message = msg_reader.open_msg(cfb(message_tree("R", "Text", html=b"x" * 2000)))
    with pytest.raises(msg_reader.MsgTooLarge):
        message.html_body


# --- M1: an oversized Unicode string must not hide a usable ANSI variant of the same property ------------------------

def test_oversized_unicode_subject_falls_back_to_the_small_ansi_subject(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 1000)
    tree = message_tree("S", "Text")
    tree["__substg1.0_0037001F"] = ("X" * 600).encode("utf-16-le")    # 1200 bytes > cap
    tree["__substg1.0_0037001E"] = "Kurz".encode("cp1252")            # small ANSI variant
    message = msg_reader.open_msg(cfb(tree))
    assert message.subject == "Kurz"
    assert message.text_body == "Text"


def test_oversized_unicode_body_falls_back_to_the_small_ansi_body(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 1000)
    tree = message_tree("S", None)
    tree["__substg1.0_1000001F"] = ("Y" * 600).encode("utf-16-le")    # oversized UTF-16 body
    tree["__substg1.0_1000001E"] = "Ansi-Text".encode("cp1252")       # small ANSI body
    data = cfb(tree)
    assert msg_reader.open_msg(data).text_body == "Ansi-Text"
    shape, handed = run(data)
    assert shape == [("S.html", False)] and b"Ansi-Text" in handed[0][1]


def test_only_oversized_variants_still_raise_for_the_body_and_give_none_for_the_subject(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_BODY_BYTES", 1000)
    tree = message_tree("S", None)
    tree["__substg1.0_0037001F"] = ("X" * 600).encode("utf-16-le")
    tree["__substg1.0_0037001E"] = ("X" * 2000).encode("cp1252")     # oversized ANSI too
    tree["__substg1.0_1000001F"] = ("Y" * 600).encode("utf-16-le")
    message = msg_reader.open_msg(cfb(tree))
    assert message.subject is None
    with pytest.raises(msg_reader.MsgTooLarge):
        message.text_body


# --- U: an empty Unicode string stream must not shadow a non-empty ANSI stream --------------------------------------------

def test_empty_unicode_subject_does_not_shadow_the_ansi_subject():
    tree = message_tree(None, "Text")
    tree["__substg1.0_0037001F"] = b""                              # 0-byte UTF-16 stream
    tree["__substg1.0_0037001E"] = "Kurz".encode("cp1252")
    message = msg_reader.open_msg(cfb(tree))
    assert message.subject == "Kurz"


def test_empty_unicode_body_does_not_shadow_the_ansi_body(monkeypatch):
    tree = message_tree(None, None)
    tree["__substg1.0_1000001F"] = b""
    tree["__substg1.0_1000001E"] = "Ansi-Text".encode("cp1252")
    data = cfb(tree)
    assert msg_reader.open_msg(data).text_body == "Ansi-Text"
    shape, handed = run(data)
    assert b"Ansi-Text" in handed[0][1]


def test_empty_ansi_subject_does_not_shadow_the_unicode_subject():
    tree = message_tree(None, "Text")
    tree["__substg1.0_0037001F"] = "Uni".encode("utf-16-le")
    tree["__substg1.0_0037001E"] = b""
    assert msg_reader.open_msg(cfb(tree)).subject == "Uni"


def test_non_empty_unicode_still_wins_over_ansi():
    tree = message_tree(None, "Text")
    tree["__substg1.0_0037001F"] = "Uni".encode("utf-16-le")
    tree["__substg1.0_0037001E"] = "Ansi".encode("cp1252")
    assert msg_reader.open_msg(cfb(tree)).subject == "Uni"


def test_all_candidates_empty_gives_empty_string_and_absent_gives_none():
    tree = message_tree(None, "Text")
    tree["__substg1.0_0037001F"] = b""
    tree["__substg1.0_0037001E"] = b""
    assert msg_reader.open_msg(cfb(tree)).subject == ""
    assert msg_reader.open_msg(cfb(message_tree(None, "Text"))).subject is None


# --- ANSI default codepage: Windows-1252 when PidTagMessageCodepage (0x3FFD) is absent ------------------------------

def _ansi_body_without_codepage(body: bytes) -> bytes:
    tree = message_tree("S", "x", ansi=True, codepage="cp1252", extra_props=[])
    tree["__properties_version1.0"] = tree["__properties_version1.0"][:32]   # drop the 0x3FFD entry
    tree["__substg1.0_1000001E"] = body
    return cfb(tree)


@pytest.mark.parametrize("raw, text", [
    (b"\x93Angebot\x94", "“Angebot”"),   # curly quotes, not C1 controls U+0093 / U+0094
    (b"\x80", "€"),                           # euro sign
])
def test_ansi_without_codepage_property_decodes_as_windows_1252(raw, text):
    message = msg_reader.open_msg(_ansi_body_without_codepage(raw))
    assert message.text_body == text


def test_undefined_cp1252_bytes_do_not_crash_and_become_replacement_characters():
    message = msg_reader.open_msg(_ansi_body_without_codepage(b"a\x81\x8d\x8f\x90\x9db"))
    assert message.text_body == "a�����b"


def test_unmapped_codepage_id_falls_back_to_windows_1252():
    from belegtool_archives import codepages
    from msg_fixture import _props
    assert msg_reader._codec_for(99999) == "cp1252"
    assert msg_reader._codec_for(1252) == "cp1252"
    assert codepages.codec_for(99999, fallback=msg_reader._FALLBACK_CODEC) == "cp1252"
    # a PidTagMessageCodepage that Python knows no codec for: the ANSI body must decode as cp1252, not latin-1
    tree = message_tree("S", "x", ansi=True, codepage="cp1252", extra_props=[])
    tree["__properties_version1.0"] = tree["__properties_version1.0"][:32] + _props([(0x3FFD0003, 99999)], 0)
    tree["__substg1.0_1000001E"] = b"\x93Angebot\x94"
    assert msg_reader.open_msg(cfb(tree)).text_body == "\u201cAngebot\u201d"


# --- R5: an RTF-only body takes the message code page (PidTagMessageCodepage) when the RTF has no \ansicpg ----------

def _rtf_only_message(rtf: bytes, codepage=None):
    extra = [] if codepage is None else [(0x3FFD0003, codepage)]
    tree = message_tree("S", None, rtf=lzfu_compressed(rtf), extra_props=extra)
    return msg_reader.open_msg(cfb(tree))


def test_rtf_only_message_decodes_with_message_codepage():
    message = _rtf_only_message(b"{\\rtf1\\fromtext \\'e8}", 1250)
    assert message.text_body == "č"


def test_rtf_only_message_without_codepage_property_stays_cp1252():
    assert _rtf_only_message(b"{\\rtf1\\fromtext \\'e8}", None).text_body == "è"


def test_explicit_ansicpg_in_rtf_beats_message_codepage():
    message = _rtf_only_message(b"{\\rtf1\\ansicpg1252\\fromtext \\'e8}", 1250)
    assert message.text_body == "è"


# --- codepages: new ids resolve to the intended codec; unknown ids keep the caller's fallback -----------------------

import codecs  # noqa: E402

from belegtool_archives import codepages  # noqa: E402


@pytest.mark.parametrize("cp, expected", [
    (20936, "gb2312"), (51936, "gb2312"), (51949, "euc_kr"), (20949, "euc_kr"), (52936, "hz"),
    (50221, "iso2022_jp"), (50222, "iso2022_jp"), (37, "cp037"), (65000, "utf_7"),
    (10004, "mac_arabic"), (10006, "mac_greek"), (10007, "mac_cyrillic"), (10010, "mac_romanian"),
    (10029, "mac_latin2"), (10079, "mac_iceland"), (10081, "mac_turkish"), (10082, "mac_croatian"),
])
def test_new_codepage_ids_resolve_to_intended_codec(cp, expected):
    name = codepages.codec_for(cp, fallback="latin-1")
    assert name != "latin-1"
    assert codecs.lookup(name).name == codecs.lookup(expected).name


def test_existing_codepage_mappings_unchanged():
    assert codepages.codec_for(936, fallback="latin-1") == "gbk"
    assert codepages.codec_for(950, fallback="latin-1") == "big5"
    assert codepages.codec_for(50220, fallback="latin-1") == "iso2022_jp"
    assert codepages.codec_for(1250, fallback="latin-1") == "cp1250"


@pytest.mark.parametrize("fallback", ["cp1252", "latin-1"])
def test_unknown_codepage_id_uses_given_fallback(fallback):
    assert codepages.codec_for(99999, fallback=fallback) == fallback
    assert codepages.codec_for(99998, fallback=fallback) == fallback


# --- I: the property streams of messages are capped at MAX_PROPS_BYTES and parsed at most MAX_PROPS_RECORDS ----------

def test_root_props_stream_above_max_props_bytes_is_refused(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_PROPS_BYTES", 1000)        # scaled down; MAX_BODY_BYTES stays 64 MB
    tree = message_tree("R", "Text")
    tree["__properties_version1.0"] = bytes(32 + 2000)
    with pytest.raises(msg_reader.MsgTooLarge):
        msg_reader.open_msg(cfb(tree))


def test_embedded_props_stream_above_max_props_bytes_is_not_importable_and_root_survives(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_PROPS_BYTES", 1000)
    inner = message_tree("E", "Inner", header=24)
    inner["__properties_version1.0"] = bytes(24 + 2000)
    data = cfb(message_tree("R", "Text", [{"name": "inner.msg", "embedded": inner}]))
    att = next(msg_reader.open_msg(data).attachments())
    assert att.kind == "embedded"
    with pytest.raises(msg_reader.MsgTooLarge):
        att.message()
    shape, _ = run(data)                                            # root message still imported
    assert shape[0] == ("R.html", False)
    assert shape[1][0].startswith("inner.msg – nicht importierbar") and "Stream größer" in shape[1][0]


def test_attachment_props_keep_their_own_one_mib_cap(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_PROPS_BYTES", 1000)        # must not apply to attachment props
    payload = b"small"
    tree = message_tree("R", "Text", [("a.bin", payload)])
    tree[ATT0]["__properties_version1.0"] = b"\0" * 8 + bytes(2000)
    att = next(msg_reader.open_msg(cfb(tree)).attachments())
    assert att.kind == "data" and att.read() == payload


def test_props_parsing_stops_at_max_props_records(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_PROPS_RECORDS", 5)         # scaled down from 100_000
    stream = b"\0" * 8 + b"".join(struct.pack("<IIQ", (0x3000 + i) << 16 | 0x0003, 6, i) for i in range(10))
    props = msg_reader._parse_props(stream, 8)
    assert len(props) == 5
    assert props[(0x3000, 0x0003)] == struct.pack("<Q", 0)[:8] and (0x3009, 0x0003) not in props
