# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Final audit round 2 (group 2): line-count cap (R1), header-block-only budgets (R2), unusable multipart
boundary (R3). All limits are scaled through the module constants; nothing asserts wall-clock time."""

import io
import zipfile

import pytest

from belegtool_archives import archives

HDR = b"From: a@b.c\r\nSubject: s\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, c in members:
            zf.writestr(n, c)
    return buf.getvalue()


def _names(tree):
    out = []
    for n in tree:
        out.append(n["name"])
        out.extend(_names(n.get("children") or []))
    return out


# ---------------------------------------------------------------- R1: total line count

N = 100


def _lines_mail(line: bytes, n: int) -> bytes:
    """A mail with exactly n line terminators: 3 header lines (LF) plus n-3 body lines of `line`."""
    return b"From: a@b.c\nSubject: s\n\n" + line * (n - 3)


@pytest.mark.parametrize("line", [b"\n", b"\r\n", b" \r\n", b"\r", b"ab\n"])
def test_line_cap_boundary(monkeypatch, line):
    monkeypatch.setattr(archives, "_EML_MAX_LINES", N)
    assert isinstance(archives.extract_email_to_structure(_lines_mail(line, N)), list)  # exactly N: accepted
    with pytest.raises(ValueError, match="zu viele Zeilen"):
        archives.extract_email_to_structure(_lines_mail(line, N + 1))


def test_line_cap_message_names_the_limit(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_LINES", N)
    with pytest.raises(ValueError, match=r"E-Mail hat zu viele Zeilen \(> 100\)"):
        archives.extract_email_to_structure(_lines_mail(b"\n", N + 1))


def test_line_cap_real_constant():
    assert archives._EML_MAX_LINES == 12_000_000


def test_line_cap_nested_eml_degrades_to_a_stub(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_LINES", N)
    res = archives.extract_zip_to_structure(_zip([("m.eml", _lines_mail(b"\n", N + 1))]))
    assert "nicht importierbar" in res[0]["name"] and "m.eml" in res[0]["name"]


def test_million_short_lines_attachment_is_accepted():
    csv = b"a,b\r\n" * 1_000_000
    raw = (HDR + b"Content-Type: multipart/mixed; boundary=BB\r\n\r\n--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
           b"--BB\r\nContent-Type: text/csv; name=x.csv\r\nContent-Disposition: attachment; filename=x.csv\r\n\r\n"
           + csv + b"--BB--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("x.csv") for n in names)


# ---------------------------------------------------------------- R2: header budgets only inside header blocks

DATE_LINES = b"".join(b"Date: 2024-01-01 entry %d\r\n" % i for i in range(200))  # ~5.6 KB of 'Date:' lines
MBOX = b"".join(b"From a@b.c Mon Jan  1 00:00:00 2024\r\nSubject: m%d\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\n"
                b"Content-Type: text/plain\r\n\r\nbody\r\n" % i for i in range(100))
MP = HDR + b"Content-Type: multipart/mixed; boundary=BB\r\n\r\n--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n"


def _cases(cases):
    return [pytest.param(label, raw, id=label) for label, raw in cases]


def _att(body: bytes) -> bytes:
    return (MP + b"--BB\r\nContent-Type: text/plain; name=log.txt\r\nContent-Disposition: attachment; filename=log.txt"
            b"\r\n\r\n" + body + b"\r\n--BB--\r\n")


@pytest.fixture
def small(monkeypatch):
    """Scaled limits (ADAPTED, cost model): 4 ms of model parse cost per mail, 1 KiB / 4 KiB group caps."""
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 4000)
    monkeypatch.setattr(archives, "_EML_MAX_HEADER_GROUP", 1024)
    monkeypatch.setattr(archives, "_EML_MAX_OTHER_HEADER_GROUP", 4096)


def _rejected(raw: bytes) -> bool:
    try:
        archives.extract_email_to_structure(raw)
    except ValueError as e:
        assert str(e).startswith("E-Mail"), e
        return True
    return False


@pytest.mark.parametrize("label,raw", _cases([
    ("plain body", HDR + b"Content-Type: text/plain\r\n\r\n" + DATE_LINES),
    ("text attachment", _att(DATE_LINES)),
    ("forwarded rfc822 body", MP + b"--BB\r\nContent-Type: message/rfc822\r\n\r\nFrom: x@y.z\r\nSubject: fwd\r\n\r\n"
     + DATE_LINES + b"\r\n--BB--\r\n"),
    ("mbox in body", HDR + b"Content-Type: text/plain\r\n\r\n" + MBOX),
    ("mbox as attachment", _att(MBOX)),
    ("mbox in forwarded rfc822", MP + b"--BB\r\nContent-Type: message/rfc822\r\n\r\nSubject: fwd\r\n\r\n" + MBOX
     + b"\r\n--BB--\r\n"),
]))
def test_body_lines_are_not_header_budget(small, label, raw):
    assert not _rejected(raw), label


def _params(n, glue=b";a=bcdefgh"):
    return glue * n


LONG = b"Date: 2024-01-01 entry\r\n" * 200


# ADAPTED (cost model): the two Subject cases use Content-Disposition: a Subject is truncated before it is parsed, not refused.
@pytest.mark.parametrize("label,raw", _cases([
    ("long single header line", HDR + b"Content-Disposition: " + b"a" * 2000 + b"\r\n\r\nx"),
    ("folded lines", HDR + b"Content-Disposition: a\r\n" + b" b\r\n" * 600 + b"\r\nx"),
    ("whitespace continuations", HDR + b"Content-Type: text/plain;\r\n" + b" \r\n" * 600 + b"\r\nx"),
    ("many params", HDR + b"Content-Type: text/plain" + _params(30) + b"\r\n\r\nx"),
    ("many params folded", HDR + b"Content-Type: text/plain" + _params(30, b";\r\n a=bcdefgh") + b"\r\n\r\nx"),
    ("params in many parts", MP + b"".join(b"--BB\r\nContent-Type: text/plain" + _params(30) + b"\r\n\r\nx\r\n"
                                           for _ in range(40)) + b"--BB--\r\n"),
    ("sum over many parts", MP + b"".join(b"--BB\r\nContent-Type: text/plain" + _params(12) + b";i=%d\r\n\r\nx\r\n" % i
                                          for i in range(60)) + b"--BB--\r\n"),   # distinct values: each is parsed once
    ("delivery-status blocks", MP + b"--BB\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; x\r\n\r\n"
     + b"".join(b"Final-Recipient: rfc822; a\r\nContent-Type: x/y" + _params(15) + b";i=%d\r\n\r\n" % i for i in range(30))
     + b"--BB--\r\n"),
]))
def test_header_attacks_still_rejected(small, label, raw):
    assert _rejected(raw), label


# ADAPTED (audit pass 2, H1): these four were pinned as 'rejected' when a regex guessed which lines are header blocks. The
# guard now sits where the stdlib parses (the guarded header factory): a flood of header LINES nobody fetches (a part's
# 200 'Date:' lines, the inner headers of a message/rfc822 part) is never parsed, so it costs a linear scan only and is no
# header budget (the 12,000,000-line cap bounds its size). Header values that ARE fetched stay budgeted (test above).
@pytest.mark.parametrize("label,raw", _cases([
    ("part header block of Date lines", MP + b"--BB\r\nContent-Type: text/plain\r\n" + LONG + b"\r\nx\r\n--BB--\r\n"),
    ("rfc822 inner headers", MP + b"--BB\r\nContent-Type: message/rfc822\r\n\r\nSubject: x\r\n" + LONG
     + b"\r\nbody\r\n--BB--\r\n"),
    ("rfc822 twice nested", MP + b"--BB\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: message/rfc822\r\n\r\n"
     b"Subject: x\r\n" + LONG + b"\r\nbody\r\n--BB--\r\n"),
    ("CR-only part header", (HDR + b"Content-Type: multipart/mixed; boundary=BB\r\n\r\n--BB\r\nContent-Type: text/plain\r\n"
                            + LONG + b"\r\nx\r\n--BB--\r\n").replace(b"\r\n", b"\r")),
]))
def test_unfetched_header_floods_are_accepted_without_parsing(small, label, raw):
    assert not _rejected(raw), label


def test_header_groups_with_offsets():
    d = b"A: 1\r\n b\r\nB: 2\nC: 3\r"
    assert [(s, e) for s, e, _ in archives._header_groups(d)] == [(0, 8), (10, 14), (15, 19)]
    assert [n for _, _, n in archives._header_groups(d, 10)] == [b"B", b"C"]
    assert [n for _, _, n in archives._header_groups(d, 10, 15)] == [b"B"]


def test_many_boundary_lookalike_header_lines_are_linear_and_accepted():
    raw = HDR + b"X-A: 1\r\n" + b"--x: y\r\n" * 5000 + b"\r\nbody\r\n"
    assert not _rejected(raw)


# ---------------------------------------------------------------- R3: multipart without a usable boundary

RAW_BODY = b"Hello raw body\r\n"


def _broken(ctype: bytes, body: bytes = RAW_BODY) -> bytes:
    return HDR + ctype + b"\r\n\r\n" + body


BROKEN_VARIANTS = [
    pytest.param(b"Content-Type: multipart/mixed", RAW_BODY, id="missing boundary"),
    pytest.param(b"Content-Type: multipart/mixed; boundary=", RAW_BODY, id="empty boundary"),
    pytest.param(b'Content-Type: multipart/mixed; boundary=""', RAW_BODY, id="empty quoted boundary"),
    pytest.param(b"Content-Type: multipart/mixed; boundary=M(x)", RAW_BODY, id="unquoted special"),
    pytest.param(b"Content-Type: multipart/mixed; boundary=a:b", RAW_BODY, id="colon boundary"),
    pytest.param(b"Content-Type: multipart/mixed; boundary=BB", RAW_BODY, id="boundary not in body"),
    pytest.param(b"Content-Type: multipart/mixed; boundary=BB", b"text\r\n--BB--\r\n", id="only closing delimiter"),
    pytest.param(b"Content-Type: multipart/alternative", RAW_BODY, id="alternative"),
    pytest.param(b"Content-Type: multipart/related", RAW_BODY, id="related"),
]


@pytest.mark.parametrize("ctype,body", BROKEN_VARIANTS)
def test_unusable_boundary_delivers_raw_text_and_a_stub(ctype, body):
    res = archives.extract_email_to_structure(_broken(ctype, body))
    names = [n["name"] for n in res]
    assert len(res) == 2, names
    assert res[0]["name"].endswith(".txt") and "content" in res[0]
    assert res[1]["name"] == "MIME-Struktur – nicht importierbar (MIME-Struktur nicht lesbar)"


def test_unusable_boundary_body_text_is_the_raw_text():
    seen = []

    def convert(content, name):
        seen.append(content)
        return io.BytesIO(b"%PDF-1.4\n")

    res = archives.extract_email_to_structure(_broken(b"Content-Type: multipart/mixed"), convert)
    assert res[0]["name"].endswith(".txt")
    assert seen == [RAW_BODY]


def test_unusable_boundary_counts_as_member(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 1)
    res = archives.extract_email_to_structure(_broken(b"Content-Type: multipart/mixed"))
    assert len(res) == 1 and res[0]["name"].endswith(".txt")  # the body took the only member: no stub, no crash


def test_nested_multipart_without_boundary_gets_a_stub():
    raw = (MP + b"--BB\r\nContent-Type: multipart/mixed\r\n\r\nraw nested\r\n--BB--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert "Anhang – nicht importierbar (MIME-Struktur nicht lesbar)" in names


def test_attached_eml_with_the_defect_gives_text_leaf_plus_stub():
    inner = _broken(b"Content-Type: multipart/mixed")
    raw = (MP + b"--BB\r\nContent-Type: message/rfc822; name=in.eml\r\nContent-Disposition: attachment; filename=in.eml"
           b"\r\n\r\n" + inner + b"\r\n--BB--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("in.eml") for n in names)
    assert "MIME-Struktur – nicht importierbar (MIME-Struktur nicht lesbar)" in names
    assert sum(1 for n in names if n.endswith(".txt")) == 2  # outer body 'hi' and the inner raw text


def test_truncated_multipart_with_preamble_still_works():
    raw = HDR + (b"Content-Type: multipart/mixed; boundary=BB\r\n\r\npreamble\r\n--BB\r\nContent-Type: text/plain\r\n\r\n"
                 b"kept\r\n--BB\r\nContent-Type: text/plain; name=a.txt\r\nContent-Disposition: attachment; "
                 b"filename=a.txt\r\n\r\nattached\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("a.txt") for n in names)
    assert not any("MIME-Struktur" in n for n in names)
