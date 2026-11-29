# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 11, R11-4: tests that kill the non-equivalent survivors of the round-11 mutation run over the round-10 mail code
(unnamed-part naming tables, text search depth/scan caps, extra-text limits, the forwarded-mail / byte-budget accounting, the
tar header cap, the charset aliases).

Mutants that were judged EQUIVALENT (no observable behaviour; deliberately not pinned):
  * ``'text/plainx'`` in ``_CTYPE_EXT``: an unknown type falls back to ``.txt`` through ``.get(..., ".txt")`` anyway.
  * ``("image", "multipart")`` tuple element of ``explicit``: an inline image with a filename yields the identical entry through
    either branch, and multiparts never reach ``_one_part``.
  * ``bool(...)`` removed around ``fname and (...)``: truthiness only.
  * ``_MAX_TEXT_SCAN`` off by one: observable only for a body at position 5001 of an alternative group, which the ``_contains``
    backstop covers identically; ``_contains`` depth start/limit: needs a body beyond ``_text_leaves`` reach inside a 40-deep alternative.
  * ``break``->``continue`` / ``continue``->``break`` in the 4-pass multipart repair loop (an extra idempotent pass, or an
    unrepairable first sibling that stops the loop only when a SECOND unsplit sub-multipart exists - not constructible cheaply).
  * ``continue`` of the LZFu decoder at ``i >= n`` (re-hits the bound and breaks), ``_method`` of an unsupported attachment stub
    (never read), the ``except`` branch of ``_latin1_view`` (header values are always surrogate-escaped ASCII from the bytes API),
    the alias ``x-sjis`` (Python resolves ``x_sjis`` itself), tar ``extractfile() is None`` after the ``isfile()`` filter, log text.
  * zip ``continue``->``break`` after a spent budget and the zip member cap ``break``->``continue``: reachable only through a nested
    shared budget (top-level over-cap zips are refused earlier); no cheap input found.
"""
import io

import pytest

from belegtool_archives import archives
from mail_support import flat

H = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: Test\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
PDF64 = b"JVBERi0xLjQKJSVFT0YK"


def part(ct, extra=b"", body=b"hello", cte=b"7bit"):
    return (b"Content-Type: " + ct + b"\r\n" + (extra + b"\r\n" if extra else b"")
            + (b"Content-Transfer-Encoding: " + cte + b"\r\n" if cte else b"") + b"\r\n" + body + b"\r\n")


def mp(sub, parts, extra=b"", b=b"BND", head=H):
    s = head + b"Content-Type: multipart/" + sub + b'; boundary="' + b + b'"' + (b"; " + extra if extra else b"") + b"\r\n\r\n"
    for p in parts:
        s += b"--" + b + b"\r\n" + p
    return s + b"--" + b + b"--\r\n"


BODY = part(b"text/plain", b"", b"Body")


def names(raw):
    return list(flat(archives.extract_email_to_structure(raw, convert_member=lambda c, n: io.BytesIO(b"%PDF-1"))))


def atts(raw):
    return [n.split(" – ")[0] for n in names(raw) if n.split(" – ")[0] not in BODYNAMES]


BODYNAMES = ("Test Mon, 1 Jan 2024 10-00-00 +0000.txt", "Test Mon, 1 Jan 2024 10-00-00 +0000.html")


# ------------------------------------------------------------------ R11-4 survivors
@pytest.mark.parametrize("ctype,ext", [
    ("application/pdf", ".pdf"), ("image/jpeg", ".jpg"), ("image/jpg", ".jpg"), ("image/png", ".png"), ("image/gif", ".gif"),
    ("image/tiff", ".tif"), ("image/webp", ".webp"), ("image/heic", ".heic"), ("image/bmp", ".bmp"), ("application/msword", ".doc"),
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"), ("application/zip", ".zip"),
    ("audio/mpeg", ".mp3"),
])
def test_every_content_type_extension_of_an_unnamed_attachment(ctype, ext):
    raw = mp(b"mixed", [BODY, part(ctype.encode(), b"Content-Disposition: attachment", b"QUJD", b"base64")])
    assert atts(raw) == ["Anhang" + ext]


@pytest.mark.parametrize("b64,ext", [(b"JVBERi0xLjQK", ".pdf"), (b"/9j/4AAQSkZJRg==", ".jpg"), (b"iVBORw0KGgoAAAA=", ".png"), (b"QUJDRA==", "")])
def test_extension_from_the_first_bytes(b64, ext):
    raw = mp(b"mixed", [BODY, part(b"application/octet-stream", b"", b64, b"base64")])
    assert atts(raw) == ["Anhang" + ext]


def _chain(levels, leaf, prefix=b"", suffix=b""):
    """multipart/mixed nested ``levels`` deep below the root; ``leaf`` sits at tree depth ``levels + 1``."""
    inner = leaf
    for i in range(levels, 0, -1):
        b = b"N%d" % i
        inner = (b"Content-Type: multipart/mixed; boundary=" + b + b"\r\n\r\n--" + b + b"\r\n" + inner + b"--" + b + b"--\r\n")
    return inner


def _deep_mail(levels, leaf_ct=b"text/plain", extra_first=b""):
    leaf = part(leaf_ct, b"", b"DEEP")
    return mp(b"mixed", [BODY, _chain(levels, leaf)])


def test_text_part_at_the_depth_limit_is_found_one_deeper_is_not():
    k = archives._MAX_TEXT_DEPTH
    assert any("(Teil 2)" in n for n in atts(_deep_mail(k - 1)))      # leaf at depth k
    assert not any("(Teil 2)" in n for n in atts(_deep_mail(k)))      # leaf at depth k+1: beyond the search depth


def test_text_part_halfway_down_is_found():
    assert any("(Teil 2)" in n for n in atts(_deep_mail(25)))


def test_named_inline_html_does_not_win_over_an_unnamed_text_at_the_depth_limit():
    k = archives._MAX_TEXT_DEPTH
    named = part(b'text/html; name="r.html"', b"Content-Disposition: inline; filename=r.html", b"<b>x</b>")
    raw = mp(b"mixed", [named, _chain(k - 1, part(b"text/plain", b"", b"DEEP"))])
    got = atts(raw)
    assert "r.html" in got and not any("(Teil" in n for n in got), got       # the deep plain text is THE body


def test_exactly_fifty_extra_text_parts_are_all_imported():
    n = archives._MAX_EXTRA_TEXTS
    raw = mp(b"mixed", [BODY] + [part(b"text/plain", b"", b"t%d" % i) for i in range(n)])
    got = atts(raw)
    assert len(got) == n and not any("Weitere" in x for x in got)


def test_alternative_group_with_more_leaves_than_the_scan_cap_adds_no_duplicate():
    cap = archives._MAX_TEXT_SCAN
    plains = [part(b"text/plain", b"", b"p")] * (cap + 2)
    alt = (b"Content-Type: multipart/alternative; boundary=ALT\r\n\r\n"
           + b"".join(b"--ALT\r\n" + p for p in plains) + b"--ALT\r\n" + part(b"text/html", b"", b"<p>h</p>") + b"--ALT--\r\n")
    raw = mp(b"mixed", [alt, part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", PDF64, b"base64")])
    assert atts(raw) == ["a.pdf"]


def test_forwarded_mail_with_an_unsplittable_multipart_reports_it_once():
    inner = (b"Subject: Inner\r\nContent-Type: multipart/mixed; boundary=\r\n\r\ndata\r\n")
    raw = mp(b"mixed", [BODY, part(b"message/rfc822", b"Content-Disposition: attachment; filename=fwd.eml", inner)])
    got = names(raw)
    assert sum("MIME-Struktur" in n for n in got) <= 1, got


# ---- more survivors of the round-11 mutation run (new operators; see archives_full_r11.md)
def test_mail_attachments_and_body_are_charged_to_the_shared_byte_budget(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1000)
    import base64
    big = base64.b64encode(b"%PDF" + b"x" * 596)
    raw = mp(b"mixed", [BODY, part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", big, b"base64"),
                        part(b"application/pdf", b"Content-Disposition: attachment; filename=b.pdf", big, b"base64")])
    got = [n for n in names(raw) if not n.startswith("Test Mon")]
    assert got[0] == "a.pdf" and got[1].startswith("b.pdf") and got[1] != "b.pdf", got           # second one: "zu groß"
    long_body = part(b"text/plain", b"", b"y" * 700)
    raw = mp(b"mixed", [long_body, part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", big, b"base64")])
    got = [n for n in names(raw) if not n.startswith("Test Mon")]
    assert got and got[0].startswith("a.pdf") and got[0] != "a.pdf", got                          # the body used up the budget


def test_a_failing_part_leaves_a_placeholder(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(archives, "_is_nestable", boom)
    raw = mp(b"mixed", [BODY, part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", PDF64, b"base64")])
    assert any(n.startswith("a.pdf") for n in atts(raw)), atts(raw)


def test_footer_after_an_alternative_body_is_part_two():
    alt = (b"Content-Type: multipart/alternative; boundary=ALT\r\n\r\n--ALT\r\n" + part(b"text/plain", b"", b"p")
           + b"--ALT\r\n" + part(b"text/html", b"", b"<p>h</p>") + b"--ALT--\r\n")
    raw = mp(b"mixed", [alt, part(b"text/plain", b"Content-Disposition: inline", b"-- footer")])
    assert atts(raw) == ["Test Mon, 1 Jan 2024 10-00-00 +0000 (Teil 2).txt"]


def test_a_text_part_beyond_the_depth_limit_does_not_cost_the_shallow_extras():
    k = archives._MAX_TEXT_DEPTH
    deep = _chain(k + 2, part(b"text/plain", b"", b"DEEP"))
    raw = mp(b"mixed", [BODY, part(b"text/plain", b"", b"footer"), deep])
    assert "Test Mon, 1 Jan 2024 10-00-00 +0000 (Teil 2).txt" in atts(raw)


def test_an_unsplittable_multipart_does_not_cost_the_text_extras():
    raw = mp(b"mixed", [BODY, part(b"text/plain", b"", b"footer"),
                        b"Content-Type: multipart/mixed\r\n\r\nno boundary here\r\n"])
    got = atts(raw)
    assert "Test Mon, 1 Jan 2024 10-00-00 +0000 (Teil 2).txt" in got, got


def test_forwarded_mail_with_an_unsplittable_inner_multipart_reports_it_once():
    inner = b"Subject: Inner\r\nContent-Type: multipart/mixed\r\n\r\nno boundary here, " + b"x" * 50 + b"\r\n"
    raw = mp(b"mixed", [BODY, part(b"message/rfc822", b"Content-Disposition: attachment; filename=fwd.eml", inner)])
    got = names(raw)
    assert sum("MIME-Struktur" in n for n in got) == 1, got


def _forward_chain(levels):
    msg = b"Subject: L0\r\nContent-Type: text/plain\r\n\r\ninnermost\r\n"
    for i in range(1, levels + 1):
        b = b"F%d" % i
        msg = (b"Subject: L%d\r\nContent-Type: multipart/mixed; boundary=" % i + b + b"\r\n\r\n--" + b + b"\r\n"
               + part(b"text/plain", b"", b"t%d" % i) + b"--" + b + b"\r\n"
               + b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=f%d.eml\r\n\r\n" % i + msg + b"\r\n--" + b + b"--\r\n")
    return msg


def _folder_levels(tree, d=0):
    deepest = d
    for n in tree:
        if "children" in n and " – " not in n["name"]:
            deepest = max(deepest, _folder_levels(n["children"], d + 1))
    return deepest


def test_forwarded_chain_stops_at_the_nesting_limit():
    limit = archives._ARCHIVE_MAX_DEPTH
    ok = archives.extract_email_to_structure(_forward_chain(limit), convert_member=lambda c, n: io.BytesIO(b"%PDF-1"))
    over = archives.extract_email_to_structure(_forward_chain(limit + 1), convert_member=lambda c, n: io.BytesIO(b"%PDF-1"))
    assert _folder_levels(ok) == limit
    assert _folder_levels(over) == limit and "zu tief" in str(over)


def test_non_bytes_input_is_a_type_error():
    with pytest.raises(TypeError):
        archives.extract_email_to_structure(12345)


def test_alternative_group_with_more_leaves_than_the_cap_does_not_duplicate_the_preferred_part():
    cap = archives._MAX_TEXT_SCAN
    p = part(b"text/plain", b"", b"p")
    alt = (b"Content-Type: multipart/alternative; boundary=ALT\r\n\r\n" + b"".join(b"--ALT\r\n" + p for _ in range(cap + 2))
           + b"--ALT\r\n" + part(b"text/html", b"", b"<p>h</p>") + b"--ALT--\r\n")
    raw = mp(b"mixed", [alt, part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", PDF64, b"base64")])
    assert atts(raw) == ["a.pdf"]


def test_an_unnamed_body_chosen_by_the_stdlib_is_not_replaced_by_a_later_html_in_a_related_part():
    related = (b"Content-Type: multipart/related; boundary=REL\r\n\r\n--REL\r\n" + part(b"text/plain", b"", b"root")
               + b"--REL\r\n" + part(b"text/html", b"", b"<p>second</p>") + b"--REL--\r\n")
    raw = mp(b"mixed", [BODY, related])
    got = names(raw)
    assert got[0] == "Test Mon, 1 Jan 2024 10-00-00 +0000.txt", got                      # body stays the first plain text


def test_msg_body_is_charged_to_the_byte_budget(monkeypatch):
    from msg_fixture import msg
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1000)
    data = msg("s", "x" * 700, [("a.pdf", b"%PDF" + b"y" * 596)])
    got = list(flat(archives.extract_email_to_structure(data, convert_member=lambda c, n: io.BytesIO(b"%PDF-1"))))
    assert any(n.startswith("a.pdf") and n != "a.pdf" for n in got), got


def _zip(members):
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in members:
            z.writestr(n, d)
    return b.getvalue()


def _conv_pdf(c, n):
    return io.BytesIO(b"%PDF-1")


def test_tar_header_cap_counts_each_header_once():
    import tarfile
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for i in range(11000):
            ti = tarfile.TarInfo("d%d" % i)
            ti.type = tarfile.DIRTYPE
            t.addfile(ti)
        ti = tarfile.TarInfo("a.pdf")
        ti.size = 6
        t.addfile(ti, io.BytesIO(b"%PDF-x"))
    got = list(flat(archives.extract_tar_to_structure(b.getvalue(), convert_member=_conv_pdf)))
    assert "a.pdf" in got, got[-3:]


@pytest.mark.parametrize("label,target", list(archives._CHARSET_ALIASES.items()))
def test_every_charset_alias_decodes_like_its_target(label, target):
    text = {"shift_jis": "日本語", "euc_jp": "日本語", "gbk": "中文", "big5": "中文", "cp949": "한국어", "mac_roman": "äöü",
            "iso-8859-8": "אב", "iso-8859-6": "اب", "utf-8": "äöü", "ascii": "abc"}[target]
    assert archives._decode_text(text.encode(target), label) == text
