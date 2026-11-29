# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 11, R11-1: generated attachment names ("Anhang.pdf", "Anhang 2.pdf", ...) must cost O(1) each, an empty or
undecodable unnamed part leaves no entry and must not use up a name, and a generated name never collides (case-insensitively)
with the name of a real attachment of the same mail. Also R11-2 (unnamed payloads never vanish silently) and R11-3 (Bild_<cid>
extension).

Equivalent mutant, deliberately not pinned: dropping the per-extension counter store (``counters[ext] = n``) only changes the
cost of name allocation, and every generated name takes one of at most ``_ARCHIVE_MAX_MEMBERS`` (500) member slots, so the rescan
would be bounded by 500 names; the O(1) property itself is pinned through the 20 000-part timing tests above."""
import io
import time

from belegtool_archives import archives
from mail_support import flat

H = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: Test\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
PDF64 = b"JVBERi0xLjQKJSVFT0YK"
BODYNAMES = ("Test Mon, 1 Jan 2024 10-00-00 +0000.txt", "Test Mon, 1 Jan 2024 10-00-00 +0000.html")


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


def _count_lookups(monkeypatch):
    """Timing-independent cost guard (CI runners vary 2x): the number of file-name lookups. Linear code needs a few per
    part; a rescan of the mail per part (the quadratic regression) needs n*n/2."""
    calls = [0]
    real = archives._filename_of

    def counting(part):
        calls[0] += 1
        return real(part)
    monkeypatch.setattr(archives, "_filename_of", counting)
    return calls


def test_empty_unnamed_parts_are_linear_and_do_not_use_up_generated_names(monkeypatch):
    raw = mp(b"mixed", [BODY, part(b"application/pdf", b"", b"", b"base64"), part(b"application/pdf", b"", PDF64, b"base64")])
    assert atts(raw) == ["Anhang.pdf"]                 # the empty part left no entry, so it must not take the first name
    n = 20000
    raw = mp(b"mixed", [BODY] + [part(b"application/octet-stream", b"", b"", b"7bit")] * n)
    calls = _count_lookups(monkeypatch)
    assert atts(raw) == []
    assert calls[0] < 20 * n                           # quadratic (head 1ad8c94): ~n*n/2 lookups


def test_undecodable_unnamed_base64_parts_are_linear_too(monkeypatch):
    raw = mp(b"mixed", [BODY] + [part(b"application/pdf", b"", b"@@@@", b"base64")] * 20000)
    calls = _count_lookups(monkeypatch)
    assert atts(raw) == []
    assert calls[0] < 20 * 20000


def test_generated_names_are_numbered_without_gaps():
    raw = mp(b"mixed", [BODY] + [part(b"application/pdf", b"", PDF64, b"base64") for _ in range(4)])
    assert atts(raw) == ["Anhang.pdf", "Anhang 2.pdf", "Anhang 3.pdf", "Anhang 4.pdf"]


def test_every_extension_has_its_own_counter():
    raw = mp(b"mixed", [BODY, part(b"application/pdf", b"", PDF64, b"base64"), part(b"image/jpeg", b"", b"/9j/4AAQ", b"base64"),
                        part(b"application/pdf", b"", PDF64, b"base64"), part(b"image/jpeg", b"", b"/9j/4AAQ", b"base64")])
    assert atts(raw) == ["Anhang.pdf", "Anhang.jpg", "Anhang 2.pdf", "Anhang 2.jpg"]


def test_generated_names_avoid_real_attachment_names_case_insensitively():
    real = part(b"application/pdf", b"Content-Disposition: attachment; filename=anhang.PDF", PDF64, b"base64")
    for order in ((real, "gen"), ("gen", real)):                           # the real one before AND after the generated one
        parts = [BODY] + [real if p is real else part(b"application/pdf", b"", PDF64, b"base64") for p in order]
        got = atts(mp(b"mixed", parts))
        assert sorted(g.lower() for g in got) == ["anhang 2.pdf", "anhang.pdf"], got
        assert len({g.lower() for g in got}) == 2


def test_a_real_attachment_named_like_the_second_generated_name_is_skipped_over():
    real = part(b"application/pdf", b"Content-Disposition: attachment; filename=Anhang 2.pdf", PDF64, b"base64")
    raw = mp(b"mixed", [BODY] + [part(b"application/pdf", b"", PDF64, b"base64") for _ in range(3)] + [real])
    got = atts(raw)
    assert got.count("Anhang 2.pdf") == 1 and sorted(got) == ["Anhang 2.pdf", "Anhang 3.pdf", "Anhang 4.pdf", "Anhang.pdf"], got


def test_many_generated_names_next_to_many_real_ones_stay_unique_and_fast():
    reals = [part(b"application/pdf", b"Content-Disposition: attachment; filename=Anhang %d.pdf" % i, PDF64, b"base64") for i in range(2, 152)]
    gens = [part(b"application/pdf", b"", PDF64, b"base64") for _ in range(150)]
    t = time.perf_counter()
    got = atts(mp(b"mixed", [BODY] + gens + reals))
    assert time.perf_counter() - t < 10
    assert len(got) == 300 and len({g.lower() for g in got}) == 300, len(got)


# ------------------------------------------------------------------ R11-2: unnamed payloads never vanish silently
import pytest


@pytest.mark.parametrize("ctype,ext", [
    (b"text/csv", ".csv"), (b"text/xml", ".xml"), (b"text/markdown", ".md"), (b"text/x-vcard", ".vcf"), (b"text/vcard", ".vcf"),
    (b"text/tab-separated-values", ".tsv"),
])
def test_unnamed_data_text_becomes_an_attachment(ctype, ext):
    raw = mp(b"mixed", [BODY, part(ctype, b"", b"a,b\r\n1,2")])
    assert atts(raw) == ["Anhang" + ext]


def test_single_part_csv_mail_keeps_its_payload():
    raw = H + b"Content-Type: text/csv\r\n\r\na,b\r\n1,2\r\n"
    assert "Anhang.csv" in [n.split(" – ")[0] for n in names(raw)]


@pytest.mark.parametrize("ctype", [b"text/calendar", b"text/rfc822-headers", b"text/x-unknown-machine"])
def test_machine_text_stays_out(ctype):
    assert atts(mp(b"mixed", [BODY, part(ctype, b"", b"BEGIN:VCALENDAR")])) == []


def test_empty_unnamed_csv_leaves_no_entry():
    assert atts(mp(b"mixed", [BODY, part(b"text/csv", b"", b"")])) == []


def test_unnamed_csv_numbers_per_extension_next_to_other_generated_names():
    raw = mp(b"mixed", [BODY, part(b"text/csv", b"", b"a"), part(b"application/pdf", b"", PDF64, b"base64"), part(b"text/csv", b"", b"b")])
    assert atts(raw) == ["Anhang.csv", "Anhang.pdf", "Anhang 2.csv"]


def _deep(levels, leaf):
    inner = leaf
    for i in range(levels, 0, -1):
        b = b"N%d" % i
        inner = b"Content-Type: multipart/mixed; boundary=" + b + b"\r\n\r\n--" + b + b"\r\n" + inner + b"--" + b + b"--\r\n"
    return inner


def test_a_text_leaf_beyond_the_depth_limit_leaves_a_placeholder():
    k = archives._MAX_TEXT_DEPTH
    raw = mp(b"mixed", [BODY, _deep(k + 5, part(b"text/plain", b"", b"DEEP"))])
    got = atts(raw)
    assert got and "zu tief verschachtelt" in " ".join(n for n in names(raw)), names(raw)
    assert len(got) == 1


def test_deep_attachments_without_text_cause_no_placeholder():
    k = archives._MAX_TEXT_DEPTH
    raw = mp(b"mixed", [BODY, _deep(k + 5, part(b"application/pdf", b"Content-Disposition: attachment; filename=a.pdf", PDF64, b"base64"))])
    assert atts(raw) == ["a.pdf"]


def test_blank_deep_text_leaves_no_placeholder():
    k = archives._MAX_TEXT_DEPTH
    assert atts(mp(b"mixed", [BODY, _deep(k + 5, part(b"text/plain", b"", b"  "))])) == []


def test_many_deep_text_leaves_give_one_placeholder_and_stay_fast():
    k = archives._MAX_TEXT_DEPTH
    deep = _deep(k + 2, part(b"text/plain", b"", b"DEEP"))
    t = time.perf_counter()
    got = atts(mp(b"mixed", [BODY] + [deep] * 300))
    assert time.perf_counter() - t < 10
    assert len(got) == 1, got


@pytest.mark.parametrize("ctype", [b"message/partial", b"message/external-body"])
def test_unnamed_message_parts_leave_a_visible_placeholder(ctype):
    got = names(mp(b"mixed", [BODY, part(ctype, b"", b"Content-Type: text/plain\r\n\r\nx")]))
    assert any("nicht importierbar" in n and "Nachrichtenteil" in n for n in got), got


def test_delivery_status_machinery_stays_out():
    got = atts(mp(b"mixed", [BODY, part(b"message/delivery-status", b"", b"Reporting-MTA: dns; x")]))
    assert got == []


# ------------------------------------------------------------------ R11-3: Bild_<cid> takes its extension from the content
JPEG64 = b"/9j/4AAQSkZJRg=="
PNG64 = b"iVBORw0KGgoAAAA="


def _cid_image(ctype, b64):
    return part(ctype, b"Content-ID: <logo>\r\nContent-Disposition: inline", b64, b"base64")


@pytest.mark.parametrize("ctype,b64,expected", [
    (b"image/jpeg", JPEG64, "Bild_logo.jpg"), (b"image/png", PNG64, "Bild_logo.png"), (b"image/gif", b"R0lGODlhAQABAA==", "Bild_logo.gif"),
    (b"image/png", JPEG64, "Bild_logo.jpg"),                               # mislabelled: the bytes decide (the host gate checks them)
    (b"image/x-unknown", b"QUJD", "Bild_logo.png"),                         # nothing known: the former default
])
def test_inline_cid_image_without_a_name_gets_the_extension_of_its_content(ctype, b64, expected):
    assert atts(mp(b"related", [BODY, _cid_image(ctype, b64)])) == [expected]


def test_inline_image_without_cid_and_name_is_named_bild_inline_with_its_extension():
    raw = mp(b"related", [BODY, part(b"image/jpeg", b"Content-Disposition: inline", JPEG64, b"base64")])
    assert atts(raw) == ["Bild_inline.jpg"]


def test_empty_nameless_attachments_are_linear_and_use_up_no_name(monkeypatch):
    empty = part(b"application/pdf", b"Content-Disposition: attachment", b"", b"7bit")
    raw = mp(b"mixed", [BODY, empty, part(b"application/pdf", b"", PDF64, b"base64")])
    assert atts(raw) == ["Anhang.pdf"]                 # the silent empty attachment must not take the first name
    calls = _count_lookups(monkeypatch)
    assert atts(mp(b"mixed", [BODY] + [empty] * 20000)) == []
    assert calls[0] < 20 * 20000


def test_a_description_name_never_equals_a_real_attachment_name_case_insensitively():
    real = part(b"application/pdf", b"Content-Disposition: attachment; filename=rechnung.PDF", PDF64, b"base64")
    described = part(b"application/pdf", b"Content-Description: Rechnung.pdf", PDF64, b"base64")
    got = atts(mp(b"mixed", [BODY, described, real]))
    assert sorted(g.lower() for g in got) == ["anhang.pdf", "rechnung.pdf"], got


def test_a_description_name_is_used_once_then_numbered():
    described = part(b"application/pdf", b"Content-Description: Rechnung.pdf", PDF64, b"base64")
    assert atts(mp(b"mixed", [BODY, described, described])) == ["Rechnung.pdf", "Anhang.pdf"]


def _deep_text_attachment(extra):
    k = archives._MAX_TEXT_DEPTH
    return mp(b"mixed", [BODY, _deep(k + 3, part(b"text/plain", extra, b"named deep text"))])


def test_deep_named_text_is_an_attachment_not_hidden_text():
    assert atts(_deep_text_attachment(b"Content-Disposition: attachment; filename=x.txt")) == ["x.txt"]
    assert atts(_deep_text_attachment(b"Content-Disposition: attachment")) == ["Anhang.txt"]
    assert atts(_deep_text_attachment(b"Content-Disposition: inline; filename=y.txt")) == ["y.txt"]


def test_the_hidden_text_placeholder_counts_against_the_member_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 3)
    k = archives._MAX_TEXT_DEPTH
    pdf = lambda n: part(b"application/pdf", b"Content-Disposition: attachment; filename=%s.pdf" % n, PDF64, b"base64")   # noqa: E731
    got = names(mp(b"mixed", [BODY, _deep(k + 3, part(b"text/plain", b"", b"DEEP")), pdf(b"a"), pdf(b"b")]))
    assert any("Weitere Teile" in n for n in got), got                    # body + placeholder + a.pdf = 3 members: b.pdf is over the cap
