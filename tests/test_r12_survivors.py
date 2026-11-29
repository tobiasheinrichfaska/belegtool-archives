# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""R12 mutation survivors (fresh operator set, 215 mutants run, 28 survived): each test below is red against the
named mutant(s) ("survivor N" = index in the audit's mutant list).

Survivors that are equivalent / not worth pinning (reasons): listdir(True, True) (no storage name ends in U+001F);
PDF head window 1024 -> 512 (only observable with > 512 bytes of leading blanks); reversed iteration over independent
repairs / over a set (order-independent); an empty RFC 2231 boundary candidate (the re-parse yields no list, nothing is
grafted); two mutants that produced an identical tree; max(20000, 40 * 500) (dominated by the constant); the eml
folder-depth step +1 -> -1 (at most 10 nesting levels = 20 extra levels, far below the loader's 200); _MAX_TEXT_SCAN
halved (needs > 2500 unnamed leaves in front of the preferred one); two unreachable ``.get(..., ".txt")`` defaults;
``deep_text = False`` in the except branch (exception path of pure code); ``buf[:10]`` (only the head is read)."""
import bz2
import io
import lzma
import tarfile
import time
import zipfile

import pytest

from belegtool_archives import archives, extract_email_to_structure, extract_tar_to_structure, extract_zip_to_structure
from helpers import create_valid_pdf

PDF = create_valid_pdf(1)
conv = lambda content, name: io.BytesIO(b"%PDF-" + content[:8])  # noqa: E731


def _mail(*parts, subject="S"):
    s = (f"From: a@b\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n").encode()
    for head, body in parts:
        s += b"--B\r\n" + head.encode() + b"\r\n\r\n" + body + b"\r\n"
    return s + b"--B--\r\n"


def _names(data, **kw):
    return [c["name"] for c in extract_email_to_structure(data, convert_member=kw.get("conv", conv))]


def _tar(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in members.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return b.getvalue()


# --- _inflate_one_stream: bz2/xz decompress in max_length slices of 1 MiB (survivor 65: and->or) --------------------
@pytest.mark.parametrize("comp", [bz2.compress, lzma.compress], ids=["bz2", "xz"])
def test_bz2_and_xz_tar_larger_than_one_slice_extracts(comp):
    data = comp(_tar({"a.pdf": b"%PDF-1" + b"\0" * 3_000_000}))
    assert [c["name"] for c in extract_tar_to_structure(data, convert_member=conv)] == ["a.pdf"]


# --- tar member paths count against the TOTAL folder depth (survivor 25: len(folders) -> bool) -------------------------
def test_nested_tar_chain_with_deep_member_paths_stays_under_the_loader_limit():
    path = "/".join(f"f{i:02d}" for i in range(23))
    blob = _tar({f"{path}/doc.pdf": PDF})
    for _ in range(9):
        blob = _tar({f"{path}/inner.tar": blob})

    def depth(nodes, at=1):
        return max([at] + [depth(n["children"], at + 1) for n in nodes if n.get("children")])
    assert depth(extract_tar_to_structure(blob, convert_member=conv)) <= archives._MAX_TOTAL_FOLDER_DEPTH + 2


# --- BytesIO input of the zip reader (survivor 123) ------------------------------------------------------------------
def test_zip_accepts_bytes_and_bytesio():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.pdf", PDF)
    for src in (b.getvalue(), io.BytesIO(b.getvalue())):
        assert [c["name"] for c in extract_zip_to_structure(src, convert_member=conv)] == ["a.pdf"]


# --- generated extensions, exact names (survivors 85/156/164/192/208/209/130/7) ---------------------------------------
@pytest.mark.parametrize("ctype,ext", [
    ("text/csv", ".csv"), ("text/xml", ".xml"), ("text/markdown", ".md"), ("text/x-markdown", ".md"),
    ("text/vcard", ".vcf"), ("text/x-vcard", ".vcf"), ("text/tab-separated-values", ".tsv"),
])
def test_unnamed_data_text_extension(ctype, ext):
    assert _names(_mail(("Content-Type: text/plain", b"body"), (f"Content-Type: {ctype}", b"a,b"))) == ["S.txt", "Anhang" + ext]


@pytest.mark.parametrize("ctype,ext", [("text/plain", ".txt"), ("text/html", ".html")])
def test_unnamed_text_attachment_extension(ctype, ext):
    names = _names(_mail((f"Content-Type: {ctype}\r\nContent-Disposition: attachment", b"x")))
    assert names == ["S.txt", "Anhang" + ext]


def test_rtf_only_mail_body_is_named_rtf_and_extra_rtf_part_too():
    names = _names(_mail(("Content-Type: text/rtf", b"{\\rtf1 one}"), ("Content-Type: text/rtf", b"{\\rtf1 two}")))
    assert names == ["S.rtf", "S (Teil 2).rtf"]


def test_extra_html_part_is_named_html_and_plain_part_txt():
    names = _names(_mail(("Content-Type: text/html", b"<b>a</b>"), ("Content-Type: text/html", b"<i>b</i>"),
                         ("Content-Type: text/plain", b"c")))
    assert names == ["S.html", "S (Teil 2).html", "S (Teil 3).txt"]


def test_mail_without_any_text_is_named_txt():
    assert _names(_mail(("Content-Type: application/pdf", PDF))) [0] == "S.txt"


# --- _unnamed_body takes the FIRST preferred unnamed leaf (survivor 30) -----------------------------------------------
def test_body_is_the_first_unnamed_leaf_when_an_inline_html_file_hides_the_stdlib_choice():
    seen = []

    def rec(content, name):
        seen.append((name, content))
        return io.BytesIO(b"%PDF-1")
    data = _mail(("Content-Type: text/html; name=r.html\r\nContent-Disposition: inline; filename=r.html", b"<p>file</p>"),
                 ("Content-Type: text/plain", b"first"), ("Content-Type: text/plain", b"second"))
    extract_email_to_structure(data, convert_member=rec)
    assert dict(seen)["S.txt"] == b"first" and dict(seen)["S (Teil 2).txt"] == b"second"


# --- real names are reserved ONCE, not per generated name (survivor 71: reserved = True -> False) ----------------------
def test_generated_names_do_not_rescan_the_mail_each_time(monkeypatch):
    calls = [0]
    real = archives._filename_of

    def counting(part):
        calls[0] += 1
        return real(part)
    monkeypatch.setattr(archives, "_filename_of", counting)
    n = 3000
    s = b"From: a@b\r\nSubject: S\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nb\r\n"
    s += b"".join(b"--B\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xCg==\r\n" for _ in range(n))
    out = extract_email_to_structure(s + b"--B--\r\n", convert_member=conv)
    assert len(out) == 501
    assert calls[0] < 20 * n                  # ~5 lookups per part; a rescan per generated name is ~500 x n


# --- a later stream of a multi-stream tar is inflated with the room that is LEFT (survivor 160: limit - len -> +) --------
def test_second_gzip_stream_gets_the_remaining_room(monkeypatch):
    import gzip
    rooms = []
    real = archives._inflate_one_stream

    def spy(dec, buf, room):
        rooms.append(room)
        return real(dec, buf, room)
    monkeypatch.setattr(archives, "_inflate_one_stream", spy)
    raw = _tar({"a.pdf": b"%PDF-1" + b"\0" * 4000})
    half = len(raw) // 2 // 512 * 512
    data = gzip.compress(raw[:half]) + gzip.compress(raw[half:])
    assert [c["name"] for c in extract_tar_to_structure(data, convert_member=conv)] == ["a.pdf"]
    assert len(rooms) == 2 and rooms[1] == rooms[0] - half


# --- message text states the real sizes (survivor 26) -----------------------------------------------------------------
def test_tar_size_refusal_names_the_declared_size_and_the_limit(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1024 * 1024)
    with pytest.raises(ValueError, match=r"3 MB belegen \(Limit: 1 MB\)"):
        extract_tar_to_structure(_tar({"a.pdf": b"%PDF-1" + b"\0" * (3 * 1024 * 1024)}), convert_member=conv)


# --- an unreadable .msg attachment keeps its NAME in the placeholder (survivor 143: fname -> "Anhang") ------------------
def test_unreadable_msg_attachment_keeps_its_name(monkeypatch):
    from belegtool_archives import msg_reader
    from msg_fixture import msg

    def boom(self, cap=None):
        raise OSError("kaputt")
    monkeypatch.setattr(msg_reader.MsgAttachment, "read", boom)
    out = extract_email_to_structure(msg(attachments=[("Rechnung.pdf", PDF)]), convert_member=conv)
    assert any(c["name"].startswith("Rechnung.pdf") for c in out), [c["name"] for c in out]
