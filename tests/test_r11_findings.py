# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 11, R11-1: generated attachment names ("Anhang.pdf", "Anhang 2.pdf", ...) must cost O(1) each, an empty or
undecodable unnamed part leaves no entry and must not use up a name, and a generated name never collides (case-insensitively)
with the name of a real attachment of the same mail."""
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


def test_empty_unnamed_parts_are_linear_and_do_not_use_up_generated_names():
    raw = mp(b"mixed", [BODY, part(b"application/pdf", b"", b"", b"base64"), part(b"application/pdf", b"", PDF64, b"base64")])
    assert atts(raw) == ["Anhang.pdf"]                 # the empty part left no entry, so it must not take the first name
    n = 20000
    raw = mp(b"mixed", [BODY] + [part(b"application/octet-stream", b"", b"", b"7bit")] * n)
    t = time.perf_counter()
    assert atts(raw) == []
    assert time.perf_counter() - t < 10                # quadratic: ~40 s for 20 000 (head 1ad8c94); linear: ~1 s


def test_undecodable_unnamed_base64_parts_are_linear_too():
    raw = mp(b"mixed", [BODY] + [part(b"application/pdf", b"", b"@@@@", b"base64")] * 20000)
    t = time.perf_counter()
    assert atts(raw) == []
    assert time.perf_counter() - t < 10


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
