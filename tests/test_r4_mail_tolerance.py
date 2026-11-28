# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r4 R4-1 / R4-1b / R4-1c / R4-9: a sloppy multipart Content-Type must not cost the attachments (compat32 splits the
parameters on ';' only, ``policy.default`` tokenised tolerantly), a multipart that cannot be split says so, an encoded
``message/rfc822`` that cannot be decoded says so, and the repair search stays bounded on hostile input."""
import base64
import random
import re
import time

import pytest

from belegtool_archives import archives
from cost_support import measure
from mail_support import Rec, flat, mail, PDF

B64 = base64.encodebytes(PDF).decode()


def build(content_type, boundary="B", disposition='attachment; filename="a.pdf"', cte="base64"):
    return (f"From: a@b\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: {content_type}\r\n\r\n"
            f"--{boundary}\r\nContent-Type: text/plain\r\n\r\nbody\r\n--{boundary}\r\nContent-Type: application/pdf\r\n"
            f"Content-Disposition: {disposition}\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{B64}\r\n--{boundary}--\r\n").encode()


def names_of(data):
    rec = Rec()
    nodes = archives.extract_email_to_structure(data, convert_member=rec)
    return rec.names, list(flat(nodes))


SLOPPY = [
    'multipart/mixed; boundary="B" charset=utf-8',          # missing ';'
    'multipart/mixed; boundary="B"junk',
    'multipart/mixed; boundary=B charset=utf-8',
    'multipart/mixed; boundary="B" (comment)',
    'multipart/mixed; boundary="B',                         # unterminated quote
    'multipart/mixed; boundary="B; charset=utf-8',
    'multipart/mixed; boundary=B"',
    'multipart/mixed; boundary="B"=',
    "multipart/mixed; boundary='B'",
    'multipart/mixed; boundary = "B"',
    'MULTIPART/MIXED; BOUNDARY="B"',
    'multipart/mixed; boundary="X"; boundary="B"',           # the second one is the real one
    'multipart/mixed; x-a="see boundary=ZZ"; boundary="B"',   # decoy inside a quoted value
    "multipart/mixed; boundary*=us-ascii''B",                # RFC 2231
    'multipart/mixed; boundary*0="B"',
    'multipart / mixed; boundary="B"',
    'multipart; boundary="B"',
    'multipart/mixed,boundary="B"',
    'multipart/mixed\r\n\t; boundary="B" x',
]


@pytest.mark.parametrize("ct", SLOPPY)
def test_sloppy_multipart_header_keeps_the_attachment(ct):
    names, tree = names_of(build(ct, boundary="'B'" if ct.endswith("'B'") else "B"))
    assert "a.pdf" in names, tree


def test_boundary_with_escaped_quote_and_long_boundary_still_work():
    assert "a.pdf" in names_of(build('multipart/mixed; boundary="B\\"x"', boundary='B"x'))[0]
    long = "-" * 10 + "=_Part_1234_5678.9" * 3
    assert "a.pdf" in names_of(build(f'multipart/mixed; boundary="{long}" x', boundary=long))[0]


def test_oversized_header_with_a_decoy_boundary_keeps_the_attachment():
    ct = 'multipart/mixed; x-a="see boundary=ZZ"; ' + "p=q; " * 4000 + 'boundary="B"'
    assert len(ct) > archives._MAX_HEADER_BYTES
    assert "a.pdf" in names_of(build(ct))[0]
    ct2 = "multipart/mixed; " + "p=q; " * 4000 + "boundary*0=B"
    assert "a.pdf" in names_of(build(ct2))[0]


def test_gateway_wrapped_boundary_line_is_sniffed_from_the_body():
    data = build('multipart/mixed;\r\nboundary="B"').replace(b'multipart/mixed;\r\nboundary="B"', b'multipart/mixed;', 1)
    data = data.replace(b'Content-Type: multipart/mixed;\r\n', b'Content-Type: multipart/mixed;\r\nboundary="B"\r\n', 1)
    assert "a.pdf" in names_of(data)[0]


def test_nested_sloppy_multipart_is_repaired_level_by_level():
    inner = ('--O\r\nContent-Type: multipart/mixed; boundary="I" charset=x\r\n\r\n--I\r\nContent-Type: application/pdf\r\n'
             'Content-Disposition: attachment; filename="in.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + B64 + '\r\n--I--\r\n--O--\r\n')
    data = ('From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary="O" x=y\r\n\r\n' + inner).encode()
    assert "in.pdf" in names_of(data)[0]


def test_cr_only_line_ends_are_found():
    data = build('multipart/mixed; boundary="B" x=y').replace(b"\r\n", b"\r")
    assert "a.pdf" in names_of(data)[0]


def test_unsplittable_multipart_is_reported_not_silently_dropped():
    data = (b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=\"Z\" x\r\n\r\nthere is no boundary line here\r\n")
    names, tree = names_of(data)
    assert any(t.startswith("Anhänge – nicht importierbar (MIME-Struktur") for t in tree), tree


def test_a_legitimately_empty_multipart_gets_no_notice():
    data = b"From: a@b\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=\"Z\"\r\n\r\n--Z--\r\n"
    assert not any("Anhänge" in t for t in names_of(data)[1])


@pytest.mark.parametrize("cte", ["base64;", "base64 ", '"base64"', "base64 (comment)", "BASE64", "base64 base64"])
def test_tolerant_content_transfer_encoding(cte):
    assert "a.pdf" in names_of(build('multipart/mixed; boundary="B"', cte=cte))[0]


def test_hostile_boundary_spam_stays_cheap():
    data = ("From: a@b\r\nContent-Type: multipart/mixed; " + "boundary= ;" * 60000 + "\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n").encode()
    t0 = time.perf_counter()
    archives.extract_email_to_structure(data, convert_member=Rec())
    assert time.perf_counter() - t0 < 2.0



# --- the search is bounded (hostile input; each case runs in a fresh interpreter: wall time + peak-RSS growth) -------------
MAIL_HEAD = 'From: a@b\r\nMIME-Version: 1.0\r\n'
HOSTILE_HEADERS = {
    "boundary words": '"multipart/mixed; " + "boundary=x " * 100000',
    "unterminated quote": '"multipart/mixed; boundary=\\"" + "a" * 1000000',
    "escaped quotes": '"multipart/mixed; boundary=\\"" + chr(92) + chr(34) * 500000',
    "rfc2231 words": '"multipart/mixed; " + "boundary*0*=a\'b\'c " * 60000',
    "quotes and semicolons": '"multipart/mixed; boundary=\\"B\\" x=\\"" + ";" * 1000000',
}


@pytest.mark.parametrize("name", sorted(HOSTILE_HEADERS))
def test_a_one_megabyte_header_costs_little_time_and_memory(name):
    seconds, rss_mb = measure(f"data = (MAIL_HEAD + 'Content-Type: ' + ({HOSTILE_HEADERS[name]}) + '\\r\\n\\r\\n--B\\r\\n\\r\\nx\\r\\n--B--\\r\\n').encode()",
                              MAIL_HEAD=MAIL_HEAD)
    assert seconds < 5, (name, seconds)
    assert rss_mb is None or rss_mb < 150, (name, rss_mb)


def test_five_thousand_candidate_boundaries_are_bounded():
    """Only the first 64 ``boundary`` words count and at most 16 candidates are verified: 5000 of them cost next to nothing.
    The real one comes last, so the header cannot name it - the body sniff still finds a boundary that opens AND closes
    the body; a lone opener line is not trusted (the notice appears instead)."""
    code = ("cands = ' '.join('boundary=\"C%d\"' % i for i in range(5000))\n"
            "body = ''.join('--C%dx\\r\\nfoo\\r\\n' % i for i in range(5000)) + '--C4999\\r\\nfoo\\r\\n--C4999--\\r\\n'\n"
            "data = (MAIL_HEAD + 'Content-Type: multipart/mixed; ' + cands + ' x\\r\\n\\r\\n' + body).encode()")
    seconds, rss_mb = measure(code, MAIL_HEAD=MAIL_HEAD)
    assert seconds < 5 and (rss_mb is None or rss_mb < 150), (seconds, rss_mb)
    cands = " ".join('boundary="C%d"' % i for i in range(5000))
    part = "--C4999\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + B64
    head = MAIL_HEAD + "Content-Type: multipart/mixed; " + cands + " x\r\n\r\n"
    assert "a.pdf" in names_of((head + part + "\r\n--C4999--\r\n").encode())[0]             # sniffed: opener + closer
    assert any("MIME-Struktur" in t for t in names_of((head + part + "\r\n").encode())[1])    # lone opener: reported


def test_thousands_of_sloppy_child_multiparts_do_not_thrash_the_regex_cache():
    """Every candidate is checked with ``str.find`` — a regex compiled per candidate cost 35 s for 5000 parts x 20 candidates
    (the ``re`` cache holds 512 patterns): about 6x the time of the SAME mail with one candidate per part, 2x with ``str.find``."""
    def mail_with(candidates):
        return ("kids = ''.join('--B\\r\\nContent-Type: multipart/mixed; ' + ' '.join('boundary=\"K%d_%d\"' % (k, i) for i in range(" + str(candidates) +
                ")) + ' x\\r\\n\\r\\nno boundary line here\\r\\n' for k in range(2000))\n"
                "data = (MAIL_HEAD + 'Content-Type: multipart/mixed; boundary=\"B\"\\r\\n\\r\\n' + kids + '--B--\\r\\n').encode()")
    control = min(measure(mail_with(1), MAIL_HEAD=MAIL_HEAD)[0] for _ in range(3))      # best of three: a loaded CI box
    hostile = min(measure(mail_with(20), MAIL_HEAD=MAIL_HEAD)[0] for _ in range(3))     # slows both, a regex per candidate x6
    assert hostile < 4 * control + 0.3, (control, hostile)


def test_a_large_body_without_a_boundary_line_is_scanned_not_copied():
    seconds, rss_mb = measure("data = (MAIL_HEAD + 'Content-Type: multipart/mixed; boundary=\"B\" x=y\\r\\n\\r\\n' + ('x' * 79 + '\\r\\n') * 250000).encode()",
                              MAIL_HEAD=MAIL_HEAD)
    assert seconds < 10 and (rss_mb is None or rss_mb < 500), (seconds, rss_mb)


def test_a_well_formed_mail_is_parsed_exactly_once(monkeypatch):
    calls = []
    real = archives.BytesParser

    class Counting(real):
        def parsebytes(self, text, headersonly=False):
            calls.append(1)
            return super().parsebytes(text, headersonly)

    monkeypatch.setattr(archives, "BytesParser", Counting)
    assert "a.pdf" in names_of(build('multipart/mixed; boundary="B"'))[0]
    assert len(calls) == 1


def test_repair_passes_are_bounded_and_the_rest_is_reported():
    """Sloppy inside sloppy: each pass repairs one nesting level; after ``_MAX_REPAIR_PASSES`` the parser stops and the
    still-unsplit level shows the notice (never a loop, never a silent loss)."""
    depth = 12
    inner = "--L%d\r\nContent-Type: text/plain\r\n\r\ndeepest\r\n--L%d--\r\n" % (depth, depth)
    for level in range(depth - 1, -1, -1):
        inner = ('--L%d\r\nContent-Type: multipart/mixed; boundary="L%d" x=y\r\n\r\n%s\r\n--L%d--\r\n' % (level, level + 1, inner, level))
    data = ('From: a@b\r\nContent-Type: multipart/mixed; boundary="L0" x=y\r\n\r\n' + inner).encode()
    calls = []
    real = archives.BytesParser

    class Counting(real):
        def parsebytes(self, text, headersonly=False):
            calls.append(1)
            return super().parsebytes(text, headersonly)

    archives.BytesParser = Counting
    try:
        tree = names_of(data)[1]
    finally:
        archives.BytesParser = real
    assert len(calls) == archives._MAX_REPAIR_PASSES + 1, len(calls)
    assert any("MIME-Struktur" in t for t in tree), tree


_FEEDPARSER_LINE = r"(?<![^\r\n])--%s(?:--)?[ \t]*(?:\r\n|\r|\n|\Z)"


def test_boundary_line_test_agrees_with_the_regular_expression_it_replaced():
    """``_has_boundary_line`` uses ``str.find`` (no per-candidate regex compile); it must say the same as the regex form of
    the feedparser test on every kind of line ending, trailing blank, dash run and near miss."""
    rnd = random.Random(4)
    pieces = ["--", "-", "B", "BB", "x", " ", "\t", "\r\n", "\r", "\n", "--B", "--B--", "--B ", "--B\t\r", "\x0b", "é"]
    for _ in range(3000):
        body = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 14)))
        for boundary in ("B", "BB", "B-", "x"):
            want = re.search(_FEEDPARSER_LINE % re.escape(boundary), body) is not None
            assert archives._has_boundary_line(body, boundary) == want, (body, boundary)


# --- R4-9: an encoded message/rfc822 that cannot be re-serialised ------------------------------------------------------
def test_an_undecodable_encoded_rfc822_part_leaves_a_placeholder_not_a_hole():
    inner = (b'From: a@b\r\nSubject: in\r\nContent-Type: multipart/mixed; boundary=3D"BND"\r\n\r\n-BND\r\n'
             b"Conten\xef\xbf\xbd-Type: text/plain\r\n\r\nx\r\n")
    data = mail(b"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable", inner)
    tree = names_of(data)[1]
    assert any("kodierte E-Mail nicht lesbar" in t for t in tree), tree
