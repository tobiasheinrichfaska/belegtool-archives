# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 8: tests for the survivors of a fresh operator-based mutation run (141 run of 619 compilable mutants of the round-7 head).

94 mutants were killed by the existing suite, 31 non-equivalent survivors are killed here (each verified by re-applying its
mutation to a copy of the tree and running this file; the ids in the test names are the audit's mutant ids), 16 survivors are
equivalent and deliberately NOT tested:
- S1 `(flags or 0) & _UNSENT` -> `or 1`: `_UNSENT = 0x8`, `1 & 8 == 0`.
- S5 `_State.star` default True: only the initial state before the first `{` uses the default; `open` pushes an explicit copy.
- S7 `(method or 0) & 7` -> `or 1`: methods 0 and 1 reach the same "Anhang ohne Daten" branch.
- S14 `index["built"] = False`: the guard tests key presence, the value is never read.
- S17 `value.strip()` in `_clean_cte`: only reached for a value without a leading token, never a known transfer encoding either way.
- S30 `name[2:]` -> `[1:]` for "x-" charsets: the codec lookup ignores a leading "-" (identical result).
- S62 `continue` -> `break` after `extractfile(member) is None`: unreachable, non-regular members are skipped earlier.
- S95 stub `_method` 0 -> 1: kind/reason are set explicitly, `_method` is never read afterwards.
- S97 / S112 / S131 / S134 `// (1024*1024)` -> `// (1023*1024)` in message texts: equal for every cap below 1023 MB (cap is 500 MB).
- S106 / S117 `value[:200]` -> `[:199]`: differs only for a 199-200 character first token, which never equals an inspected type.
- S109 `_decode_rtf(data, max_raw, [0])` -> `[1]`: the `produced` list of the public `decompress_rtf` is discarded.
- S140 `break` -> `continue` after `i = n`: the next turn hits `if i >= n: break`, identical result.
Do NOT parametrise the skip-destination test over the module's own set: a mutated set would mutate the test."""
import io, struct, tarfile, zipfile, bz2
import pytest
from belegtool_archives import archives, msg_reader, rtf_deencap
from helpers import create_valid_pdf
from mail_support import Rec
from msg_fixture import msg, message_tree, cfb, _utf16
from test_msg_reader import run

PDFC = lambda c, n: io.BytesIO(c)


def _tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for n, d in members:
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def _names(nodes):
    return [n["name"] for n in nodes]


# S8: tar, budget spent exactly by an earlier member -> every later member degrades visibly (not silently dropped)
def test_S8_tar_spent_budget_degrades_each_later_member():
    b = archives._Budget(1000, 500, 10); b.bytes = 1000            # an earlier (nested) container spent it
    data = _tar([("a.pdf", b"%PDF-0"), ("b.pdf", b"%PDF-1"), ("c.pdf", b"%PDF-2")])
    out = archives.extract_tar_to_structure(data, _budget=b, _depth=1, convert_member=PDFC)
    assert _names(out) == ["a.pdf – nicht importierbar (Limit überschritten)", "b.pdf – nicht importierbar (Limit überschritten)", "c.pdf – nicht importierbar (Limit überschritten)"], _names(out)


# S107: tar, exactly 1 byte of budget left: a 1-byte member still fits
def test_S107_tar_one_byte_left_is_imported():
    b = archives._Budget(1000, 500, 10); b.bytes = 999
    out = archives.extract_tar_to_structure(_tar([("a.pdf", b"x")]), _budget=b, convert_member=lambda c, n: io.BytesIO(create_valid_pdf()))
    assert _names(out) == ["a.pdf"], _names(out)


# S114: same for zip
def test_S114_zip_one_byte_left_is_imported():
    b = archives._Budget(1000, 500, 10); b.bytes = 999
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z: z.writestr("a.pdf", b"x")
    out = archives.extract_zip_to_structure(buf.getvalue(), _budget=b, convert_member=lambda c, n: io.BytesIO(create_valid_pdf()))
    assert _names(out) == ["a.pdf"], _names(out)


# S67: a bzip2 zip member is refused, the members AFTER it are still imported
def test_S67_zip_refused_method_does_not_end_the_listing():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.pdf", b"%PDF-1", compress_type=zipfile.ZIP_BZIP2)
        z.writestr("b.pdf", b"%PDF-2")
    out = archives.extract_zip_to_structure(buf.getvalue(), convert_member=PDFC)
    assert len(out) == 2 and out[0]["name"].startswith("a.pdf – nicht importierbar") and out[1]["name"] == "b.pdf", _names(out)


# S26: a directory entry ("x/") is not a member: 501 of them do not trip the member cap; an absolute member path is a member
def test_S26_zip_directory_entries_are_not_members():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(520):
            z.writestr("d%d/" % i, b"")
        z.writestr("/abs/f.pdf", b"%PDF-1")
    out = archives.extract_zip_to_structure(buf.getvalue(), convert_member=PDFC)
    assert any(n["name"] == "abs" for n in out), _names(out)


# S57: a gzip stream with a 20 KB back-reference distance (needs a window > 16 KB)
def test_S57_gzip_tar_with_long_distance_matches():
    import gzip, os
    block = os.urandom(20000)
    payload = b"%PDF" + block + block            # second copy references 20 000 bytes back
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        ti = tarfile.TarInfo("a.pdf"); ti.size = len(payload); t.addfile(ti, io.BytesIO(payload))
    out = archives.extract_tar_to_structure(buf.getvalue(), convert_member=PDFC)
    assert out[0]["name"] == "a.pdf" and out[0]["content"].read() == payload


# S73 / S59: _split_member_path unit contracts (cap never below 1; a name that is only separators stays itself)
def test_S73_S59_split_member_path_contracts():
    assert archives._split_member_path("a/b/c.pdf", 0) == ([], "a/b/c.pdf")
    assert archives._split_member_path("/") == ([], "/")


# S15: the no-converter fallback accepts an UPPER-CASE .PDF extension
def test_S15_default_converter_pdf_extension_case(monkeypatch):
    import conftest
    monkeypatch.setattr(archives, "_default_convert_member", conftest.ORIGINAL_DEFAULT)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z: z.writestr("X.PDF", create_valid_pdf())
    out = archives.extract_zip_to_structure(buf.getvalue())
    assert _names(out) == ["X.PDF"], _names(out)


# S20: a mail whose first header name is 8191 characters long still routes as a mail
def test_S20_header_like_window_boundary():
    data = b"X" * 8191 + b": v\r\n\r\nbody"
    out = archives.extract_email_to_structure(data, convert_member=Rec())
    assert out and not any("Weder" in n["name"] for n in out), _names(out)


# S2 / S122: leading unsafe characters do not eat into the 200-character subject cap
def test_S2_S122_subject_cap_counts_after_stripping():
    subject = "​" * 10 + "A" * 300
    data = ("From: a\r\nSubject: =?utf-8?b?%s?=\r\nContent-Type: text/plain\r\n\r\nx" % __import__("base64").b64encode(subject.encode()).decode()).encode()
    out = archives.extract_email_to_structure(data, convert_member=Rec())
    assert _names(out) == ["A" * 200 + ".txt"] or _names(out) == ["A" * 200 + ".html"] or all(n.count("A") == 200 for n in _names(out)), _names(out)


# S81: the subject folder name of a forwarded mail is cut at 120 characters (default limit)
def test_S81_forwarded_mail_name_cap_120():
    inner = "Subject: " + "B" * 300 + "\r\nContent-Type: text/plain\r\n\r\nx"
    data = ("From: a\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n" + inner).encode()
    out = archives.extract_email_to_structure(data, convert_member=Rec())
    names = _names(out)
    assert any(n == "B" * 120 + ".eml" for n in names), names


# S110: an upper-case Content-Disposition token ("ATTACHMENT") still marks an attachment
def test_S110_disposition_case_insensitive():
    data = (b"From: a\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
            b"Content-Type: text/plain\r\nContent-Disposition: ATTACHMENT\r\n\r\nhi\r\n--B--\r\n")
    assert _names(archives.extract_email_to_structure(data, convert_member=Rec())) == ["s.txt", "Anhang.txt"]


# S115: a multipart whose body is only whitespace is NOT an unreadable structure
def test_S115_blank_multipart_body_is_not_unsplit():
    data = b"From: a\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n   \r\n"
    out = _names(archives.extract_email_to_structure(data, convert_member=Rec()))
    assert not any("MIME-Struktur" in n for n in out), out


# S124: text that starts with 0xFF but has no UTF-16 BOM is not UTF-16
def test_S124_ff_start_is_not_a_bom():
    assert archives._decode_text(b"\xffabc", "iso-8859-1") == "ÿabc"
    assert archives._decode_text("Ünï".encode("utf-16"), None) == "Ünï"


# S30 / S116: an "x-" charset label is read through its bare name
def test_S30_S116_x_prefixed_charset():
    raw = "한국어 텍스트".encode("euc_kr")
    assert archives._decode_text(raw, "x-euc-kr") == "한국어 텍스트"


# S100: ISO-8859-x code page ids
def test_S100_iso8859_codepages():
    for cp, name in {28591: "iso-8859-1", 28599: "iso-8859-9", 28603: "iso-8859-13", 28604: "iso-8859-14", 28605: "iso-8859-15"}.items():
        assert msg_reader._codec_for(cp) == name, cp


# S72 / S139 / S24: compressed-RTF container edges
def test_S72_S139_S24_rtf_container_edges():
    with pytest.raises(msg_reader.MsgError, match="zu kurz"):
        msg_reader.decompress_rtf(b"x" * 15, 100)
    with pytest.raises(msg_reader.MsgError, match="beschädigt"):
        msg_reader.decompress_rtf(struct.pack("<II4sI", 11, 0, b"MELA", 0), 100)
    src = bytes([0x01, 0x41])                      # control bit 0 = reference, but only ONE byte follows
    crc = msg_reader._rtf_crc(src)
    assert msg_reader.decompress_rtf(struct.pack("<II4sI", len(src) + 12, 0, b"LZFu", crc) + src, 100) == b""


# S136: the reason of an unreadable message is kept
def test_S136_open_msg_keeps_the_reason():
    with pytest.raises(msg_reader.MsgError) as e:
        msg_reader.open_msg(b"garbage" * 300)
    assert str(e.value) != "Nachricht nicht lesbar", str(e.value)


# S77: an embedded message inside an embedded message counts both folder levels
def test_S77_nested_embedded_msg_folder_depth(monkeypatch):
    inner = message_tree("in", "ib", [], header=24)
    mid = message_tree("mid", "mb", [{"name": "e2.msg", "embedded": inner}], header=24)
    data = msg("o", "x", [{"name": "e1.msg", "embedded": mid}])
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 2)
    shape, _ = run(data)
    flat = repr(shape)
    assert "zu tief verschachtelt" in flat, shape


# S135 / S78: no store-support mask: a message that carries BOTH string types uses the Unicode one when any ...001F stream exists
def test_S135_unicode_fallback_prefers_001F():
    tree = message_tree("U-Betreff", "body")
    tree["__substg1.0_0037001E"] = b"A-Betreff"            # a second (ANSI) subject stream next to the Unicode one
    m = msg_reader.open_msg(cfb(tree))
    assert m.subject == "U-Betreff"


def test_S78_S55_unicode_fallback_sees_attachment_streams():
    tree = message_tree("S", "b", [{"name": "Ansi.pdf", "data": b"%PDF-1"}], ansi=True)
    tree["__attach_version1.0_#00000000"]["__substg1.0_3707001F"] = _utf16("Uni.pdf")   # the only ...001F stream is inside the attachment
    assert [a.name for a in msg_reader.open_msg(cfb(tree)).attachments()] == ["Uni.pdf"]


# S42 / S50 / S61 / S80 / S56: RTF de-encapsulation details
def test_S42_fromhtml_without_digit():
    r = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromhtml {\\*\\htmltag64 <p>}x}")
    assert r is not None and r[0] == "html"


@pytest.mark.parametrize("word", ["fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "header", "footer", "listtable", "listoverridetable", "rsidtbl", "generator", "themedata", "datastore"])
def test_S50_S61_S80_every_skip_destination_is_skipped(word):
    r = rtf_deencap.deencapsulate(("{\\rtf1\\ansi\\fromhtml1 A{\\%s LEAK}B}" % word).encode())
    assert r is not None and b"LEAK" not in r[1] and b"A" in r[1] and b"B" in r[1]


def test_S56_symbol_inside_skipped_group_text_mode():
    r = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext x{\\fonttbl a\\~b}y}")
    assert r is not None and "\xa0" not in r[1], r


# S122: the cut at 200 characters may leave a blank at the end: no double space before the date
def test_S122_subject_cut_then_stripped():
    data = ("From: a\r\nSubject: %s\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nx" % ("A" * 199 + " B" * 5)).encode()
    name = _names(archives.extract_email_to_structure(data, convert_member=Rec()))[0]
    assert "  " not in name and name.startswith("A" * 199 + " Mon"), name


# S136: a non-MsgError failure while opening keeps its reason
def test_S136_open_failure_reason(monkeypatch):
    def boom(ole, path):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(msg_reader, "MsgMessage", boom)
    with pytest.raises(msg_reader.MsgError, match="kaputt"):
        msg_reader.open_msg(msg())
