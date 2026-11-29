# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 9: tests for the non-equivalent survivors of a fresh mutation run (T-ids = the audit's mutant ids).

161 mutants were run against the full suite (statement deletion, inverted conditions, comparison flips, int+1/halve,
break/continue -> pass, except-class changes, str/bytes + "x", swapped arguments, default changes, return -> None,
slice bounds): 120 killed, 41 survived = 21 non-equivalent (pinned here, each verified KILLED again after the round-9
fixes) + 20 equivalent (not testable, justified):
  T2/T17/T158  log text, a log call, and a content-type fallback whose ``.get(..., ".txt")`` yields the same name;
  T25          ``except ImportError`` -> ``Exception`` around an import (import-time only);
  T39          only OverflowError can occur in the FILETIME addition;
  T143         ``codecs.lookup("cp%d")`` with an int raises only LookupError;
  T41/T54/T67/T106  default ``convert_member=0`` (``... or _default_convert_member``: falsy exactly like None);
  T47          ``data[:11]`` (every magic is <= 10 bytes);
  T48          ``return None`` vs ``False`` (only truthiness is used);
  T62          ``count=2`` on a ``\\A``-anchored pattern;
  T73/T133     ``name[1:]`` (``-euc-kr`` resolves identically);
  T92          a trailing ``continue`` -> ``pass``;
  T94          no ``cpNNNN`` codec exists in 14295..28590 and the mutant name ``iso-8859--N`` is invalid;
  T95          an alias that is redundant with the ``x-`` strip;
  T99          ``value[:201]`` differs only for a >= 200-character first token;
  T131         ``extractfile is None`` is unreachable.
"""
import gzip, io, struct, tarfile, zipfile
import pytest
from belegtool_archives import archives, msg_reader, rtf_deencap
from helpers import create_valid_pdf
from msg_fixture import msg, message_tree, cfb, lzfu_compressed
from test_msg_reader import run

PDF = create_valid_pdf()
PDFC = lambda c, n: io.BytesIO(c)


def _tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for n, d in members:
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def _names(nodes):
    return [n["name"] for n in nodes]


# T11: an embedded message that fails with a NON-ValueError keeps its reason
def test_T11_embedded_message_failure_keeps_reason(monkeypatch):
    emb = message_tree("in", "ib", [], header=24)
    data = msg("o", "x", [{"name": "e.msg", "embedded": emb}])
    def boom(self):
        raise RuntimeError("boom")
    monkeypatch.setattr(msg_reader.MsgAttachment, "message", boom)
    shape, _ = run(data)
    assert ("e.msg – nicht importierbar (boom)", []) in [(n, c) for n, c in shape if c is not None], shape


# T12: tar member cap reached mid-listing: ONE placeholder, the rest is not walked
def test_T12_tar_member_cap_gives_one_placeholder():
    b = archives._Budget(10**6, 3, 10); b.members = 2
    out = archives.extract_tar_to_structure(_tar([("a.pdf", PDF), ("b.pdf", PDF), ("c.pdf", PDF)]), _budget=b, convert_member=PDFC)
    assert _names(out) == ["a.pdf", "Weitere Einträge – nicht importierbar (Limit überschritten)"], _names(out)


# T31 / T51: text between \htmlrtf and \htmlrtf0 is the RTF-only rendering and is dropped from the HTML
def test_T31_T51_htmlrtf_run_is_dropped():
    r = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag19 <p>}\\htmlrtf RTFONLY\\htmlrtf0 real{\\*\\htmltag27 </p>}}")
    assert r == ("html", b"<p>real</p>")
    r = rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag19 <p>}\\htmlrtf1 A\\htmlrtf0 B\\htmlrtf C\\htmlrtf0 D{\\*\\htmltag27 </p>}}")
    assert r == ("html", b"<p>BD</p>")


# T35: a missing/empty property stream is an empty dict, not None
def test_T35_empty_property_stream_is_an_empty_dict():
    assert msg_reader._parse_props(None, 8) == {}
    assert msg_reader._parse_props(b"", 8) == {}


# T55: 8..15 bytes of trailing garbage after the last 16-byte property entry are ignored
def test_T55_trailing_partial_property_entry_is_ignored():
    stream = b"\0" * 8 + struct.pack("<II8s", 0x0037001F, 6, b"x" * 8)
    assert msg_reader._parse_props(stream + b"\xff" * 8, 8) == {(0x37, 0x1F): b"x" * 8}
    assert msg_reader._parse_props(stream + b"\xff" * 15, 8) == {(0x37, 0x1F): b"x" * 8}


# T42: a boundary that is literally "--" (the 4-dash line) is an opener, not a closer
def test_T42_four_dash_boundary_is_sniffed():
    assert archives._sniff_boundary("----\r\nx\r\n----\r\ny\r\n") == "--"
    assert archives._sniff_boundary("--b\r\nx\r\n--b--\r\n") == "b"


# T52: a non-MsgError failure while reading the body is NOT swallowed into a placeholder
def test_T52_unexpected_body_error_refuses_the_msg(monkeypatch):
    def boom(self):
        raise RuntimeError("x")
    monkeypatch.setattr(msg_reader.MsgMessage, "main_body", boom)
    with pytest.raises(ValueError, match="Ungültige MSG-Datei"):
        archives.extract_email_to_structure(msg("s", "b"), convert_member=PDFC)


# T75: three forwarded mails: the second still opens at total folder depth 3, the third does not
def _fwd_chain():
    s = b"Subject: L3\r\nContent-Type: text/plain\r\n\r\nleaf\r\n"
    for i, subj in ((2, b"L2"), (1, b"L1")):
        s = (b"Subject: " + subj + b"\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B%d\r\n\r\n--B%d\r\nContent-Type: text/plain\r\n\r\nb\r\n"
             b"--B%d\r\nContent-Type: message/rfc822\r\n\r\n" % (i, i, i)) + s + b"\r\n--B%d--\r\n" % i
    return (b"Subject: L0\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B0\r\n\r\n--B0\r\nContent-Type: text/plain\r\n\r\nb\r\n"
            b"--B0\r\nContent-Type: message/rfc822\r\n\r\n") + s + b"\r\n--B0--\r\n"


def test_T75_forwarded_mail_folder_depth(monkeypatch):
    monkeypatch.setattr(archives, "_MAX_TOTAL_FOLDER_DEPTH", 3)
    shape, _ = run(_fwd_chain())
    flat = repr(shape)
    assert "('L1.eml', [" in flat and "('L2.eml', [" in flat, shape
    assert "L3.eml – nicht importierbar (zu tief verschachtelt)" in flat, shape


# T78: a body lookup that fails (any exception) costs the body, never the attachments
def test_T78_body_lookup_failure_keeps_the_attachments(monkeypatch):
    def boom(self, *a, **k):
        raise RuntimeError("body lookup")
    monkeypatch.setattr(archives._MailPart, "get_body", boom)
    raw = (b"From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
           b"--B\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\n%PDF-1\r\n--B--\r\n")
    assert "a.pdf" in _names(archives.extract_email_to_structure(raw, convert_member=lambda c, n: io.BytesIO(PDF)))


# T78b: a forwarded mail whose Subject cannot be RFC-2047-decoded still gets the default name
def test_T78b_forwarded_mail_with_undecodable_subject_gets_the_default_name():
    inner = b"Subject: =?utf-8?b?A?=\r\nContent-Type: text/plain\r\n\r\nx\r\n"
    raw = (b"Subject: out\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nb\r\n"
           b"--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner + b"\r\n--B--\r\n")
    assert "Weitergeleitete E-Mail.eml" in _names(archives.extract_email_to_structure(raw, convert_member=PDFC))


# T82: a sloppy multipart whose boundary contains an 8-bit character cannot be repaired (the stdlib reads the header as
# U+FFFD): it must degrade to the visible "MIME-Struktur nicht lesbar" placeholder, not to "Unbekannte E-Mail"
def test_T82_8bit_boundary_degrades_visibly():
    raw = ("From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"Grenze-ä\" charset=utf-8\r\n\r\n"
           "--Grenze-ä\r\nContent-Type: text/plain\r\n\r\nhi\r\n--Grenze-ä\r\nContent-Type: application/pdf\r\n"
           "Content-Disposition: attachment; filename=a.pdf\r\n\r\n%PDF-1\r\n--Grenze-ä--\r\n").encode("utf-8")
    names = _names(archives.extract_email_to_structure(raw, convert_member=lambda c, n: io.BytesIO(PDF)))
    assert any(n.startswith("Anhänge – nicht importierbar (MIME-Struktur nicht lesbar") for n in names), names
    assert not any(n.startswith("Unbekannte E-Mail") for n in names), names


# T144: a byte-order mark that does not decode must not fall through to the NEXT mark
def test_T144_failed_utf32_bom_does_not_try_utf16():
    raw = b"\xff\xfe\x00\x00A\x00"
    assert archives._decode_text(raw, None) == raw.decode("cp1252")


# T97: an LZFu container whose comp_size is exactly 12 (header only, empty payload) is valid and empty
def test_T97_lzfu_comp_size_12_is_empty():
    assert msg_reader.decompress_rtf(struct.pack("<II4sI", 12, 0, b"LZFu", 0), 100) == b""


# T121: every label of the latin-1 family is tried as UTF-8 first
@pytest.mark.parametrize("label", ["iso-8859-1", "iso8859-1", "iso_8859-1", "latin-1", "latin1", "l1", "cp819", "ibm819",
                                   "us-ascii", "ascii", "ansi_x3.4-1968"])
def test_T121_latin1_family_label_prefers_utf8(label):
    assert archives._decode_text("€".encode("utf-8"), label) == "€"


# T123: an exhausted RTF budget (0 left) refuses even an empty RTF body, visibly
def test_T123_rtf_budget_zero_is_refused():
    container = struct.pack("<II4sI", 12, 0, b"LZFu", 0)
    m = msg_reader.open_msg(cfb(message_tree("s", None, [], rtf=container)))
    m._rtf_left[0] = 0
    with pytest.raises(msg_reader.MsgTooLarge):
        m.main_body()


# T132: MsgAttachment.read() without a cap reads everything
def test_T132_attachment_read_without_cap():
    m = msg_reader.open_msg(msg("s", "b", [("a.pdf", b"%PDF-1 data")]))
    assert list(m.attachments())[0].read() == b"%PDF-1 data"


# T117: only MsgTooLarge is ignored when a short attachment name is read; any other read error marks the attachment unreadable
def test_T117_name_read_error_marks_the_attachment_unreadable(monkeypatch):
    m = msg_reader.open_msg(msg("s", "b", [("a.pdf", b"%PDF-1")]))
    orig = msg_reader.MsgMessage._string
    def bad(self, tag, *a, **k):
        if tag == "3707":
            raise RuntimeError("read error")
        return orig(self, tag, *a, **k)
    monkeypatch.setattr(msg_reader.MsgMessage, "_string", bad)
    att = list(m.attachments())[0]
    assert (att.kind, att.reason) == ("unsupported", "Anhang nicht lesbar")


# T137: a file PATH works for zip, tar and mail
def test_T137_path_input(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("a.pdf", PDF)
    assert _names(archives.extract_zip_to_structure(str(z), convert_member=PDFC)) == ["a.pdf"]
    t = tmp_path / "a.tar"; t.write_bytes(_tar([("b.pdf", PDF)]))
    assert _names(archives.extract_tar_to_structure(str(t), convert_member=PDFC)) == ["b.pdf"]
    e = tmp_path / "a.eml"
    e.write_bytes(b"From: a@b\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\nhi\r\n")
    assert _names(archives.extract_email_to_structure(str(e), convert_member=lambda c, n: io.BytesIO(PDF))) == ["s.txt"]


# T147: a top-level .tar.gz that inflates past the cap is refused WITH the limit message
def test_T147_inflated_tar_over_the_cap_reports_the_limit():
    b = archives._Budget(1000, 500, 10)
    data = gzip.compress(_tar([("a.pdf", b"\0" * 5000)]))
    with pytest.raises(ValueError, match="überschreitet beim Entpacken das Limit"):
        archives.extract_tar_to_structure(data, _budget=b, convert_member=PDFC)


# T147b: ONE inflate call never materialises more than room + 1 bytes (zlib max_length 0 would mean "unlimited")
def test_T147b_inflate_one_stream_is_bounded_by_the_room():
    import zlib
    bomb = gzip.compress(b"\0" * (30 * 1024 * 1024), 9)
    out, truncated = archives._inflate_one_stream(zlib.decompressobj(wbits=47), bomb, 1000)
    assert (len(out), truncated) == (1001, False)


# T150: a header NAME of 8192 characters ends beyond the 8192-byte routing window: not a mail
def test_T150_header_name_of_8192_characters_is_not_a_mail():
    with pytest.raises(ValueError, match="Keine gültige E-Mail"):
        archives.extract_email_to_structure(b"X" * 8192 + b": v\r\n\r\nbody", convert_member=PDFC)
    assert archives.extract_email_to_structure(b"X" * 8191 + b": v\r\n\r\nbody", convert_member=PDFC)


# T157: a damaged tar header whose first 256 bytes are NUL is still recognised as damage
def test_T157_damage_beyond_the_first_256_bytes_is_reported():
    data = _tar([("a.pdf", PDF)])
    data = data[:512 + 512] if False else data
    block = bytearray(512); block[300] = 0x41
    # the member is 1 header + 1 data block (padded to 512) + 2 NUL end blocks; replace the first end block
    n = 512 + ((len(PDF) + 511) // 512) * 512
    data = data[:n] + bytes(block) + data[n + 512:]
    out = archives.extract_tar_to_structure(data, convert_member=PDFC)
    assert any("Archiv beschädigt" in x for x in _names(out)), _names(out)
