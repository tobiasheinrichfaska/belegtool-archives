# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Charset labels of mail text (browser rule for the latin-1 family, a table of labels Python does not know, a visible
replacement instead of garbage) and nameless text parts after the first attachment (Apple Mail splits the body around
attachments): imported as 'namenloser Anhang <Zeit>.txt/.html' unless they repeat the body."""
import base64
import io

import pytest

from belegtool_archives import archives

try:
    from belegtool_archives import charsets
except ImportError:      # red on a tree without the module (test-first), not a collection error
    charsets = None

PDF = b"%PDF-1.4\n" + b"x" * 64 + b"\n%%EOF"
H = b"From: a@b.c\r\nSubject: Test\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
BODY = "Test Mon, 01 Jan 2024 10-00-00 +0000"
STAMP = "namenloser Anhang 2024-01-01 10-00-00"


class Rec:
    def __init__(self):
        self.seen = {}

    def __call__(self, content, name):
        self.seen[name] = bytes(content)
        return io.BytesIO(b"%PDF-1.4 ")


def _run(raw):
    rec = Rec()
    out = archives.extract_email_to_structure(raw, convert_member=rec)
    return [n["name"] for n in out], rec.seen


def _single(label: bytes, payload: bytes) -> bytes:
    return (H + b"Content-Type: text/plain; charset=" + label + b"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            + payload + b"\r\n")


def _body_text(label: bytes, payload: bytes) -> str:
    _, seen = _run(_single(label, payload))
    return seen[BODY + ".txt"].decode("utf-8")


def _part(ct, body, extra=b"", cte=b"8bit"):
    return (b"Content-Type: " + ct + b"\r\n" + (extra + b"\r\n" if extra else b"")
            + b"Content-Transfer-Encoding: " + cte + b"\r\n\r\n" + body + b"\r\n")


def _pdf_part(name=b"a.pdf"):
    return _part(b"application/pdf", base64.encodebytes(PDF), b"Content-Disposition: attachment; filename=" + name,
                 b"base64")


def _mp(sub, parts, b=b"BND"):
    s = b"Content-Type: multipart/" + sub + b"; boundary=" + b + b"\r\n\r\n"
    for p in parts:
        s += b"--" + b + b"\r\n" + p
    return s + b"--" + b + b"--\r\n"


def _mail(parts):
    return H + _mp(b"mixed", parts)


# ---- (a) charset labels -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("label", [b"iso-8859-1", b"ISO_8859-1", b"latin1", b"l1", b"cp819", b'"iso-8859-1"'])
def test_latin1_family_decodes_like_windows_1252(label):
    # browsers (WHATWG) read every latin-1 label as windows-1252: the euro sign and typographic quotes survive
    text = _body_text(label, "Betrag 5 \u20ac \u201eok\u201c".encode("cp1252"))
    assert "5 \u20ac \u201eok\u201c" in text
    assert not any("\x80" <= c <= "\x9f" for c in text), ascii(text)


def test_latin1_label_keeps_bytes_windows_1252_leaves_undefined():
    # 0x81 is undefined in windows-1252: the browser rule maps it to U+0081, the rest of the text stays intact
    text = _body_text(b"iso-8859-1", b"\x80 \x81 \xe4")
    assert text.startswith("\u20ac \x81 \xe4")


@pytest.mark.parametrize("label", [b"us-ascii", b"ascii", b"ANSI_X3.4-1968"])
def test_ascii_family_takes_utf8_then_windows_1252(label):
    assert "Gr\xfc\xdfe" in _body_text(label, "Gr\xfc\xdfe".encode("utf-8"))
    assert "5 \u20ac" in _body_text(label, "5 \u20ac".encode("cp1252"))


@pytest.mark.parametrize("label,text,codec", [
    (b"x-mac-roman", "Gr\xfc\xdfe", "mac_roman"),
    (b"x-mac-cyrillic", "\u041f\u0440\u0438\u0432\u0435\u0442", "mac_cyrillic"),
    (b"iso-8859-8-i", "\u05e9\u05dc\u05d5\u05dd", "iso8859_8"),
    (b"iso-8859-6-i", "\u0645\u0631\u062d\u0628\u0627", "iso8859_6"),
    (b"x-sjis", "\u65e5\u672c", "shift_jis"),
    (b"shift_jis", "\u2460 \uff5e", "cp932"),           # NEC/IBM extensions every Japanese mailer sends under this label
    (b"gb2312", "\u9555\u73a5", "gbk"),                  # gbk-only characters under the common gb2312 label
    (b"x-gbk", "\u4e2d\u6587", "gbk"),
    (b"ks_c_5601-1987", "\uac02", "cp949"),              # cp949-only syllable
    (b"windows-874", "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35", "cp874"),
    (b"x-cp1250", "\u017e\u0161\u010d", "cp1250"),
    (b"cp-1252", "5 \u20ac", "cp1252"),
    (b"x-cp1252", "5 \u20ac", "cp1252"),
])
def test_labels_python_does_not_know_use_the_equivalent_codec(label, text, codec):
    assert text in _body_text(label, text.encode(codec))


@pytest.mark.parametrize("label", [b"x-user-defined", b"x-no-such-charset", b"unknown-8bit-x"])
def test_an_unresolvable_label_shows_a_visible_replacement_not_garbage(label):
    got = _body_text(label, b"Preis \x81\x8d")
    assert "Preis" in got and "\ufffd" in got
    assert not any("\x80" <= c <= "\x9f" or "\ue000" <= c <= "\uf8ff" for c in got), ascii(got)


def test_an_unresolvable_label_still_reads_utf8_and_windows_1252():
    assert "Gr\xfc\xdfe" in _body_text(b"x-no-such-charset", "Gr\xfc\xdfe".encode("utf-8"))
    got = _body_text(b"x-no-such-charset", "Gr\xfc\xdfe".encode("cp1252"))
    assert "Gr\xfc\xdfe" in got and "\ufffd" not in got


@pytest.mark.parametrize("label", [b"unicode_escape", b"raw_unicode_escape", b"punycode", b"idna", b"undefined",
                                   b"rot13", b"base64"])
def test_codecs_that_are_no_mail_charset_are_not_applied(label):
    # 'unicode_escape' would turn the text '\\u0041' into 'A': mail text is never run through an escape decoder
    got = _body_text(label, b"Pfad C:\\u0041\\x42 ok")
    assert "C:\\u0041\\x42 ok" in got


def test_a_declared_codec_that_fails_falls_back_visibly():
    # declared euc-jp, the bytes are neither euc-jp nor utf-8 nor complete windows-1252 -> replacement, never C1 controls
    got = _body_text(b"euc-jp", b"abc \x8e\x81\x8d")
    assert "abc" in got and "\ufffd" in got
    assert not any("\x80" <= c <= "\x9f" for c in got), ascii(got)


def test_resolve_table_is_data_and_every_target_is_a_text_codec():
    import codecs
    for label, target in charsets.ALIASES.items():
        assert label == label.lower().strip(), label
        info = codecs.lookup(target)
        assert getattr(info, "_is_text_encoding", True), target
        b"abc".decode(target)


@pytest.mark.parametrize("label", ["a" * 200_000, "x-" * 100_000, "-" * 200_000, " " * 200_000 + "latin1",
                                   "\"'" * 100_000])
def test_hostile_labels_resolve_in_linear_time(label):
    assert isinstance(charsets.decode_text(b"Hallo \xe4", label), str)


def test_hostile_text_decodes_and_keys_in_linear_time():
    for raw in (b"\x81" * 200_000, b"\xe4" * 200_000, b"\xc3" * 200_000):
        for label in (None, "latin1", "x-unknown", "euc-jp", "utf-8"):
            assert len(charsets.decode_text(raw, label)) >= 100_000
    for s in ("<" * 200_000, "<a" * 100_000, ">" * 200_000, "&#" + "9" * 200_000, "&" * 200_000,
              " \t\n" * 70_000, "&amp;" * 40_000, "<" + "x" * 200_000):
        for ctype in ("text/html", "text/plain"):
            assert isinstance(archives._text_key(s, ctype), str)


# ---- (b) nameless text after the first attachment -----------------------------------------------------------------

def test_text_after_an_attachment_is_imported_with_the_nameless_scheme():
    names, seen = _run(_mail([_part(b"text/plain", b"Teil eins"), _pdf_part(), _part(b"text/plain", b"Teil zwei")]))
    assert f"{STAMP}.txt" in names, names
    assert seen[f"{STAMP}.txt"].decode("utf-8").strip() == "Teil zwei"
    assert not any("kein Dateiname" in n for n in names), names


def test_html_after_an_attachment_is_imported_as_html():
    names, seen = _run(_mail([_part(b"text/html", b"<p>Teil eins</p>"), _pdf_part(),
                              _part(b"text/html", b"<p>Teil zwei</p>")]))
    assert f"{STAMP}.html" in names, names
    assert b"Teil zwei" in seen[f"{STAMP}.html"]


def test_apple_mail_split_body_keeps_every_piece():
    names, seen = _run(_mail([_part(b"text/plain", b"Teil eins"), _pdf_part(b"a.pdf"), _part(b"text/plain", b"Teil zwei"),
                              _pdf_part(b"b.pdf"), _part(b"text/plain", b"Teil drei")]))
    assert {"a.pdf", "b.pdf", f"{STAMP}.txt", f"{STAMP} (2).txt"} <= set(names), names
    assert seen[f"{STAMP}.txt"].strip() == b"Teil zwei" and seen[f"{STAMP} (2).txt"].strip() == b"Teil drei"


def test_trailing_text_is_decoded_by_its_own_charset():
    names, seen = _run(_mail([_part(b"text/plain", b"eins"), _pdf_part(),
                              _part(b"text/plain; charset=iso-8859-1", "5 \u20ac f\xfcr".encode("cp1252"))]))
    assert seen[f"{STAMP}.txt"].decode("utf-8").strip() == "5 \u20ac f\xfcr"


def test_a_repeat_of_the_body_is_not_imported_twice():
    names, seen = _run(_mail([_part(b"text/plain", b"Hallo Welt,\r\nbis bald"), _pdf_part(),
                              _part(b"text/plain", b"Hallo  Welt,\r\n\r\nbis bald\r\n")]))
    assert names == [BODY + ".txt", "a.pdf"], names


def test_a_repeat_of_another_rendering_of_the_body_is_not_imported():
    alt = _mp(b"alternative", [_part(b"text/plain", b"Hallo Welt"), _part(b"text/html", b"<p>Hallo <b>Welt</b></p>")],
              b"ALT")
    names, _ = _run(_mail([alt, _pdf_part(), _part(b"text/plain", b"Hallo Welt")]))
    assert names == [BODY + ".html", "a.pdf"], names


def test_a_plain_repeat_of_an_html_body_is_not_imported():
    names, _ = _run(_mail([_part(b"text/html", b"<html><body><p>Hallo&nbsp;Welt &amp; Co</p></body></html>"),
                           _pdf_part(), _part(b"text/plain", b"Hallo Welt & Co")]))
    assert names == [BODY + ".html", "a.pdf"], names


def test_a_different_text_that_merely_contains_the_body_is_imported():
    names, _ = _run(_mail([_part(b"text/plain", b"Hallo"), _pdf_part(), _part(b"text/plain", b"Hallo und Tschuess")]))
    assert f"{STAMP}.txt" in names, names


def test_two_equal_trailing_texts_are_imported_once():
    names, _ = _run(_mail([_part(b"text/plain", b"eins"), _pdf_part(b"a.pdf"), _part(b"text/plain", b"Gruss"),
                           _pdf_part(b"b.pdf"), _part(b"text/plain", b"Gruss")]))
    assert names.count(f"{STAMP}.txt") == 1 and f"{STAMP} (2).txt" not in names, names


def test_a_blank_trailing_text_is_no_node_and_no_stub():
    names, _ = _run(_mail([_part(b"text/plain", b"eins"), _pdf_part(), _part(b"text/plain", b"\r\n  \r\n")]))
    assert names == [BODY + ".txt", "a.pdf"], names
    names, _ = _run(_mail([_part(b"text/html", b"<p>eins</p>"), _pdf_part(), _part(b"text/html", b"<br>\r\n<div> </div>")]))
    assert names == [BODY + ".html", "a.pdf"], names


def test_an_unclosed_tag_is_text_not_blank():
    names, _ = _run(_mail([_part(b"text/html", b"<p>eins</p>"), _pdf_part(), _part(b"text/html", b"<IBAN DE00 1234")]))
    assert f"{STAMP}.html" in names, names


def test_a_text_before_the_first_attachment_of_the_body_type_is_imported_too():
    # mailing-list footers: a second text/plain beside a text/plain body (formerly the stub 'kein Dateiname')
    names, seen = _run(_mail([_part(b"text/plain", b"Inhalt"), _part(b"text/plain", b"-- Fusszeile der Liste")]))
    assert f"{STAMP}.txt" in names, names


def test_other_type_before_the_first_attachment_stays_a_silent_rendering():
    # audit finding B4 (deliberate): nameless plain + html before any attachment are renderings of one body (html wins)
    names, _ = _run(_mail([_part(b"text/plain", b"Inhalt"), _part(b"text/html", b"<p>Anders</p>"), _pdf_part()]))
    assert names == [BODY + ".html", "a.pdf"], names


def test_a_too_large_trailing_text_is_a_stub_with_its_reason(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 4000)
    names, _ = _run(_mail([_part(b"text/plain", b"eins"), _pdf_part(), _part(b"text/plain", b"y" * 6000)]))
    assert f"{STAMP}.txt \u2013 nicht importierbar (zu gro\xdf)" in names, names


def test_trailing_texts_count_against_the_member_limit(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 4)
    parts = [_part(b"text/plain", b"eins"), _pdf_part()] + [_part(b"text/plain", b"T%d" % i) for i in range(10)]
    names, _ = _run(_mail(parts))
    assert len(names) <= 5 and any("Limit \xfcberschritten" in n for n in names), names


@pytest.mark.parametrize("ctype,reason", [(b"text/csv", "kein Dateiname"), (b"text/calendar", "Kalendereintrag"),
                                          (b"text/vcard", "Kontakt (vCard)"), (b"text/rtf", "kein Dateiname")])
def test_other_nameless_text_types_keep_their_stub(ctype, reason):
    names, _ = _run(_mail([_part(b"text/plain", b"eins"), _pdf_part(), _part(ctype, b"BEGIN:X")]))
    assert any(n.startswith(STAMP) and reason in n for n in names), names


def test_hostile_trailing_html_is_compared_in_linear_time():
    hostile = b"<" * 200_000 + b"&#" + b"9" * 200_000 + b"&" * 50_000
    names, _ = _run(_mail([_part(b"text/html", hostile), _pdf_part(), _part(b"text/html", hostile + b"x")]))
    assert f"{STAMP}.html" in names, names
