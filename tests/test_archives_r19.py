# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit pass 5 (S1-S7): feedparser depth x lines work, cumulative line budget, delivery-status rule armed by a real
header, headerless parts (``is not None``), preamble/epilogue after boundary recovery, parse-cost model fixes, the set
of fetched header fields.
Deterministic: verdicts, exceptions and counters only (no wall clock, no RSS); sizes are scaled through the module
constants."""
import io
import zipfile
from email import policy
from email.parser import BytesFeedParser, BytesParser

import pytest

from belegtool_archives import archives
from belegtool_archives.budget import _Budget
from helpers import create_valid_pdf

HDR = b"From: a@b.c\r\nSubject: s\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
PDF = create_valid_pdf(1)


def conv(content, name):
    return io.BytesIO(content if name.lower().endswith(".pdf") else PDF)


def _recorder():
    seen = []

    def c(content, name):
        seen.append((name, content))
        return io.BytesIO(PDF)
    return seen, c


def _names(tree):
    out = []
    for n in tree:
        out.append(n["name"])
        out.extend(_names(n.get("children") or []))
    return out


def make_zip(members):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for name, data in members:
            z.writestr(name, data)
    return bio.getvalue()


def nested_multipart(depth, blank_lines, nl=b"\r\n"):
    """``depth`` nested multipart/mixed levels, then a text part followed by ``blank_lines`` empty lines."""
    s = b"From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n"
    for i in range(depth):
        s += b"--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n" % (i, i + 1)
    s += b"--b%d\r\nContent-Type: text/plain\r\n\r\n" % depth
    return s + nl * blank_lines


def _pol():
    return policy.default.clone(header_factory=archives._GuardedHeaderRegistry(archives._new_budget()))


# ============================================================ S1: depth x lines

def test_feedparser_private_attribute_still_exists():
    """The depth probe reads a private attribute of the stdlib parser: fail LOUDLY when a Python drops it."""
    fp = BytesFeedParser(policy=policy.default)
    assert hasattr(fp, "_input")
    assert hasattr(fp._input, "_eofstack")
    assert fp._input._eofstack == []


def test_constants_s1():
    assert archives._EML_MAX_DEPTH_LINES == 100_000_000
    assert archives._EML_MAX_MULTIPART_DEPTH == 100


@pytest.mark.parametrize("chunk", [1, 3, 7, 64, 1000, 1 << 16])
@pytest.mark.parametrize("nl", [b"\n", b"\r\n", b"\r"])
def test_chunked_parse_is_identical_to_parsebytes(monkeypatch, chunk, nl):
    monkeypatch.setattr(archives, "_EML_FEED_CHUNK", chunk)
    raw = (b"From: a@b" + nl + b"Subject: =?utf-8?q?h=C3=A4?=" + nl + b"MIME-Version: 1.0" + nl +
           b"Content-Type: multipart/mixed; boundary=B" + nl + nl + b"preamble" + nl +
           b"--B" + nl + b"Content-Type: text/plain" + nl + nl + b"hello" + nl + nl + nl +
           b"--B" + nl + b"Content-Type: multipart/alternative; boundary=C" + nl + nl +
           b"--C" + nl + nl + b"headerless" + nl + b"--C--" + nl +
           b"--B" + nl + b"Content-Type: message/delivery-status" + nl + nl + b"A: b" + nl + nl + b"C: d" + nl +
           b"--B--" + nl + b"epilogue" + nl)
    pol = policy.default
    want = BytesParser(policy=pol).parsebytes(raw).as_bytes(policy=archives._VERBATIM)
    got = archives._parse_eml(raw, _pol()).as_bytes(policy=archives._VERBATIM)
    assert got == want


def test_chunked_parse_never_splits_a_crlf(monkeypatch):
    monkeypatch.setattr(archives, "_EML_FEED_CHUNK", 5)
    fed = []
    orig = BytesFeedParser.feed
    monkeypatch.setattr(BytesFeedParser, "feed", lambda self, d: (fed.append(d), orig(self, d))[1])
    raw = b"Subject: a\r\n\r\nx\r\ny\r\n\r\nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\r\n"
    archives._parse_eml(raw, _pol())
    assert b"".join(fed) == raw
    assert all(not c.endswith(b"\r") or not nxt.startswith(b"\n") for c, nxt in zip(fed, fed[1:]))


def test_too_many_multipart_levels_are_refused():
    n = archives._EML_MAX_MULTIPART_DEPTH
    with pytest.raises(ValueError, match=r"^E-Mail zu tief verschachtelt \(> 100 Ebenen\)$"):
        archives.extract_email_to_structure(nested_multipart(n + 5, 0), conv)


def test_a_legit_depth_is_accepted():
    names = _names(archives.extract_email_to_structure(nested_multipart(15, 5), conv))
    assert names                                               # 15 levels: a legit mail needs <= ~15


def test_depth_times_lines_work_is_refused(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_DEPTH_LINES", 20_000)
    monkeypatch.setattr(archives, "_EML_FEED_CHUNK", 1024)
    with pytest.raises(ValueError, match=r"^E-Mail zu tief verschachtelt \(Zeilen x Ebenen > 20000\)$"):
        archives.extract_email_to_structure(nested_multipart(10, 3000), conv)
    # the same lines at depth 10 below the product are accepted (1000 x 10 = 10k)
    assert _names(archives.extract_email_to_structure(nested_multipart(10, 1000), conv))


def test_the_work_check_stops_the_feed_early(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_DEPTH_LINES", 20_000)
    monkeypatch.setattr(archives, "_EML_FEED_CHUNK", 1024)
    fed = []
    orig = BytesFeedParser.feed
    monkeypatch.setattr(BytesFeedParser, "feed", lambda self, d: (fed.append(len(d)), orig(self, d))[1])
    data = nested_multipart(10, 50_000)
    with pytest.raises(ValueError, match="Zeilen x Ebenen"):
        archives.extract_email_to_structure(data, conv)
    assert sum(fed) < len(data) // 10                           # refused after the first chunks that exceed the product


def test_depth_work_in_a_nested_mail_becomes_a_stub(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_DEPTH_LINES", 20_000)
    monkeypatch.setattr(archives, "_EML_FEED_CHUNK", 1024)
    tree = archives.extract_zip_to_structure(
        make_zip([("ok.eml", nested_multipart(2, 10)), ("bad.eml", nested_multipart(10, 3000))]), conv)
    by = {t["name"].split(" – ")[0]: t for t in tree}
    assert by["ok.eml"].get("children")
    assert not by["bad.eml"].get("children")
    assert "zu tief verschachtelt (Zeilen x Ebenen" in [t["name"] for t in tree if t["name"].startswith("bad")][0]


# ============================================================ S2: cumulative line budget

def test_budget_take_lines_is_monotone():
    b = _Budget(10, 10, 3, max_work=100, max_lines=5)
    b.take_lines(3)
    b.take_lines(-10)
    assert b.lines == 3 and not b.lines_exhausted
    b.take_lines(3)
    assert b.lines == 6 and b.lines_exhausted


def test_new_budget_reads_the_total_line_cap_at_call_time(monkeypatch):
    assert archives._EML_MAX_LINES_TOTAL == 16_000_000
    assert archives._EML_MAX_LINES == 12_000_000
    monkeypatch.setattr(archives, "_EML_MAX_LINES_TOTAL", 1234)
    assert archives._new_budget().max_lines == 1234


def _plain_mail(blank_lines):
    return HDR + b"Content-Type: text/plain\r\n\r\nx\r\n" + b"\r\n" * blank_lines


def test_a_zip_of_many_mails_shares_one_line_budget(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_LINES_TOTAL", 7000)
    tree = archives.extract_zip_to_structure(
        make_zip([("m%d.eml" % i, _plain_mail(3000)) for i in range(4)]), conv)
    ok = [t for t in tree if t.get("children")]
    stubs = [t["name"] for t in tree if not t.get("children")]
    assert len(ok) == 2 and len(stubs) == 2, _names(tree)
    assert all("zu viele Zeilen (> 7000 insgesamt)" in n for n in stubs), stubs


def test_the_top_level_mail_over_the_total_cap_raises(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_LINES_TOTAL", 1000)
    with pytest.raises(ValueError, match=r"^E-Mail hat zu viele Zeilen \(> 1000 insgesamt\)$"):
        archives.extract_email_to_structure(_plain_mail(1500), conv)


def test_per_mail_cap_message_is_unchanged(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_LINES", 1000)
    with pytest.raises(ValueError, match=r"^E-Mail hat zu viele Zeilen \(> 1000\)$"):
        archives.extract_email_to_structure(_plain_mail(1500), conv)


def _wrap(inner, i):
    return (HDR + b'Content-Type: multipart/mixed; boundary="W%d"\r\n\r\n--W%d\r\nContent-Type: text/plain\r\n\r\nlevel %d\r\n'
            b"--W%d\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"i.eml\"\r\n\r\n" % (i, i, i, i)
            + inner + b"\r\n--W%d--\r\n" % i)


def test_a_rfc822_chain_pays_for_every_reparse(monkeypatch):
    inner = _plain_mail(500)
    for i in range(10):
        inner = _wrap(inner, i)
    seen = []
    orig = archives._new_budget
    monkeypatch.setattr(archives, "_new_budget", lambda *a, **k: seen.append(orig(*a, **k)) or seen[-1])
    archives.extract_email_to_structure(inner, conv)
    b = seen[0]
    assert b.lines > 10 * 500                                   # the innermost mail's lines are charged on every level
    monkeypatch.setattr(archives, "_EML_MAX_LINES_TOTAL", 3000)
    tree = archives.extract_email_to_structure(inner, conv)
    assert any("zu viele Zeilen" in n and "insgesamt" in n for n in _names(tree)), _names(tree)


def test_recovery_reparse_is_charged(monkeypatch):
    raw = (HDR + b"Content-Type: multipart/mixed; boundary=X\r\n\r\n--foo\r\n\r\nbody\r\n--foo--\r\n")
    seen = []
    orig = archives._new_budget
    monkeypatch.setattr(archives, "_new_budget", lambda *a, **k: seen.append(orig(*a, **k)) or seen[-1])
    archives.extract_email_to_structure(raw, conv)
    plain = raw.count(b"\r\n")
    assert seen[0].lines > plain                                # the mail itself + the re-parse of the broken multipart


def test_legit_forward_chain_of_a_1mb_mail_and_a_many_mail_zip_pass_at_real_caps():
    import base64
    body = base64.encodebytes(bytes(range(256)) * 4000).replace(b"\n", b"\r\n")      # ~1.4 MB, ~18k lines
    inner = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: application/octet-stream; name="d.bin"\r\n'
             b"Content-Disposition: attachment; filename=\"d.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + body + b"--B--\r\n")
    for i in range(10):
        inner = _wrap(inner, i)
    names = _names(archives.extract_email_to_structure(inner, conv))
    assert not any("nicht importierbar" in n for n in names), names
    # 300 mails of 20k lines = 6M lines: scaled to 30 x 2000 against a cap of 10x
    tree = archives.extract_zip_to_structure(make_zip([("m%d.eml" % i, _plain_mail(2000)) for i in range(30)]), conv)
    assert len([t for t in tree if t.get("children")]) == 30


# ============================================================ S3: delivery-status rule armed by a real header

def dsn(blank, n, header=b"Content-Type: message/delivery-status", original=b""):
    return (HDR + b"Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n--DSN\r\n" + header +
            b"\r\n\r\n" + blank * n + b"Action: failed\r\n\r\n--DSN--\r\n" if not original else
            HDR + b"Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n--DSN\r\n" + header +
            b"\r\n\r\nReporting-MTA: dns; x\r\n\r\nAction: failed\r\n\r\n--DSN\r\nContent-Type: message/rfc822\r\n\r\n" + original +
            b"\r\n--DSN--\r\n")


def test_s3_constants():
    assert archives._EML_MAX_DSN_BLANK_LINES == 20_000


def test_dsn_with_an_attached_original_of_150k_blank_lines_is_accepted():
    orig = HDR + b"Content-Type: text/plain\r\n\r\nx\r\n" + b"\r\n" * 150_000
    names = _names(archives.extract_email_to_structure(dsn(b"", 0, original=orig), conv))
    assert names and not any("nicht importierbar" in n for n in names), names


def test_dsn_with_25k_blank_lines_in_the_status_part_is_refused():
    with pytest.raises(ValueError, match=r"^E-Mail enthält zu viele Leerzeilen in einem Zustellbericht \(> 20000\)$"):
        archives.extract_email_to_structure(dsn(b"\r\n", 25_000), conv)


@pytest.mark.parametrize("nl", [b"\n", b"\r"])
def test_dsn_blank_flood_with_other_line_endings_is_refused(monkeypatch, nl):
    monkeypatch.setattr(archives, "_EML_MAX_DSN_BLANK_LINES", 500)
    raw = dsn(nl, 3000).replace(b"\r\n", nl)
    with pytest.raises(ValueError, match="Leerzeilen"):
        archives.extract_email_to_structure(raw, conv)


@pytest.mark.parametrize("header", [
    b"content-type:message/delivery-status", b"CONTENT-TYPE:\tMESSAGE/Delivery-Status",
    b"Content-Type:\r\n message/delivery-status", b"Content-Type: message/delivery-status; x=y",
    b"Content-Type:" + b" " * 300 + b"message/delivery-status"])
def test_every_spelling_the_stdlib_treats_as_dsn_arms_the_rule(monkeypatch, header):
    monkeypatch.setattr(archives, "_EML_MAX_DSN_BLANK_LINES", 500)
    with pytest.raises(ValueError, match="Leerzeilen"):
        archives.extract_email_to_structure(dsn(b"\r\n", 3000, header=header), conv)


def test_the_token_in_body_text_or_a_filename_does_not_arm_the_rule():
    raw = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n'
           b"see message/delivery-status in RFC 3464\r\n" + b"\r\n" * 150_000 +
           b'--B\r\nContent-Type: application/pdf; name="message/delivery-status.pdf"\r\nContent-Disposition: attachment; '
           b'filename="message-delivery-status.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + b"JVBERi0xLjQK\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert names and not any("Leerzeilen" in n for n in names)


def test_many_dsn_headers_do_not_rescan_quadratically(monkeypatch):
    calls = []
    orig = archives._count_blank_lines
    monkeypatch.setattr(archives, "_count_blank_lines", lambda d, lim: calls.append(len(d)) or orig(d, lim))
    raw = HDR + b"Content-Type: text/plain\r\n\r\n" + b"Content-Type: message/delivery-status\r\n" * 2000
    archives._check_delivery_status(raw, archives._new_budget())
    assert sum(calls) <= 2 * len(raw)


def test_dsn_blank_lines_are_charged_to_the_shared_parse_cost():
    b = archives._new_budget()
    archives.extract_email_to_structure(dsn(b"\r\n", 1000), conv, _budget=b)
    assert b.parse_cost >= 1000 * archives._EML_DSN_BLANK_COST == 45_000


def test_nested_dsn_chain_exhausts_the_shared_cost(monkeypatch):
    body = lambda n: (b"--DSN\r\nContent-Type: message/delivery-status\r\n\r\n" + b"\r\n" * n + b"Action: failed\r\n\r\n")
    inner = HDR + b"Content-Type: text/plain\r\n\r\nx\r\n"
    for i in range(9):
        inner = (HDR + b"Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n" + body(1000) +
                 b"--DSN\r\nContent-Type: message/rfc822\r\n\r\n" + inner + b"\r\n--DSN--\r\n")
    ok = archives._new_budget()
    archives.extract_email_to_structure(inner, conv, _budget=ok)
    assert ok.parse_cost > 9 * 45_000                                          # every level pays its own part
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 600_000)
    with pytest.raises(ValueError, match="Parse-Aufwand"):
        archives.extract_email_to_structure(inner, conv)


# ============================================================ S4: headerless parts are parts

def test_headerless_body_part_is_converted():
    raw = b"Content-Type: multipart/mixed; boundary=B\n\n--B\n\nHello headerless body\n--B--\n"
    seen, c = _recorder()
    tree = archives.extract_email_to_structure(raw, c)
    assert [content for name, content in seen if name.endswith(".txt")] == [b"Hello headerless body"]
    assert any(n.endswith(".txt") for n in _names(tree))


def test_headerless_body_part_after_boundary_recovery_is_converted():
    raw = b"Content-Type: multipart/mixed; boundary=X\n\n--foo\n\nRecovered headerless text\n--foo--\n"
    seen, c = _recorder()
    archives.extract_email_to_structure(raw, c)
    assert [content for name, content in seen if name.endswith(".txt")] == [b"Recovered headerless text"]


def test_no_message_object_is_truth_tested_in_the_eml_path():
    import inspect
    src = inspect.getsource(archives.extract_email_to_structure)
    for pat in ("if body_part:", "if body_part else", "if part:", "if msg:", "not part:", "not body_part"):
        assert pat not in src, pat


# ============================================================ S5: preamble / epilogue after recovery

def _recovered(pre, epi, nl=b"\n"):
    return (b"Content-Type: multipart/mixed; boundary=X" + nl + nl + pre + b"--foo" + nl + nl + b"body text" + nl +
            b"--foo" + nl + b"Content-Type: text/plain; name=a.txt" + nl + b"Content-Disposition: attachment; filename=a.txt" + nl + nl +
            b"att" + nl + b"--foo--" + nl + epi)


def test_recovered_preamble_and_epilogue_become_text_leaves():
    seen, c = _recorder()
    tree = archives.extract_email_to_structure(
        _recovered(b"IMPORTANT: Amount 99\n", b"Epilogue: paid 5\n"), c)
    got = {n: d for n, d in seen}
    assert got["Vorspann.txt"] == b"IMPORTANT: Amount 99"
    assert got["Nachspann.txt"] == b"Epilogue: paid 5"
    assert "Vorspann.txt" in _names(tree) and "Nachspann.txt" in _names(tree)


def test_recovered_whitespace_only_preamble_and_epilogue_give_nothing():
    names = _names(archives.extract_email_to_structure(_recovered(b"\n  \n", b" \n\n"), conv))
    assert "Vorspann.txt" not in names and "Nachspann.txt" not in names


def test_a_sound_multiparts_preamble_stays_ignored():
    raw = (b"Content-Type: multipart/mixed; boundary=B\n\nThis is a multi-part message in MIME format.\n--B\n\nbody\n--B--\nepi\n")
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert "Vorspann.txt" not in names and "Nachspann.txt" not in names


def test_preamble_leaf_is_member_counted_and_charged(monkeypatch):
    b = archives._new_budget()
    base = archives._new_budget()
    archives.extract_email_to_structure(_recovered(b"", b""), conv, _budget=base)
    archives.extract_email_to_structure(_recovered(b"IMPORTANT: Amount 99\n", b"epi\n"), conv, _budget=b)
    assert b.members == base.members + 2
    assert b.bytes >= base.bytes + len(b"IMPORTANT: Amount 99") + len(b"epi")


def test_recovered_nested_part_preamble_is_imported_too():
    inner = (b"--L\r\nContent-Type: multipart/mixed; boundary=\"Y\"\r\n\r\nNESTED PRE\r\n--foo\r\n\r\ndeep\r\n--foo--\r\nNESTED EPI\r\n--L--\r\n")
    raw = HDR + b'Content-Type: multipart/mixed; boundary="L"\r\n\r\n' + inner
    seen, c = _recorder()
    archives.extract_email_to_structure(raw, c)
    got = dict(seen)
    assert got.get("Vorspann.txt") == b"NESTED PRE"


# ============================================================ S6: cost model

def test_content_id_is_truncated_to_255_chars_before_parsing_and_never_refuses():
    reg = archives._GuardedHeaderRegistry()
    assert len(str(reg("Content-ID", "<" + "a" * 100_000 + ">"))) <= 255
    raw = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: image/png\r\nContent-ID: <'
           + b"=?utf-8?q?ab?=" * 3000 + b">\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0K\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert names and not any("Kopfzeilen" in n for n in names)
    big = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: image/png\r\nContent-ID: <'
           + b"a" * 40_000 + b">\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0K\r\n--B--\r\n")
    assert _names(archives.extract_email_to_structure(big, conv))


def test_subject_is_truncated_to_1024():
    assert archives._EML_SUBJECT_PARSE_MAX == 1024
    reg = archives._GuardedHeaderRegistry()
    assert len(str(reg("Subject", "x" * 5000))) == 1024


def test_cost_coefficients():
    assert archives._EML_COST_QUAD_LIGHT == 18
    assert archives._EML_COST_QUAD_CTE == 60
    assert archives._EML_COST_QUAD_HEAVY == 60


def test_whitespace_runs_count_as_one_delimiter():
    one = archives._header_cost("content-type", "x; a")
    assert archives._header_cost("content-type", "x;" + " " * 6000 + "a") < 3000       # one run = one delimiter
    assert archives._header_cost("content-type", "x; \t\r\n a") - one < 20            # a mixed run is still one
    garbage = "@ " * 2000                                                           # alternating: 4000 delimiters
    assert archives._header_cost("content-transfer-encoding", garbage) == (
        archives._EML_COST_BASE + 4000 // 4 + 10 * 4000 + 60 * 4000 * 4000 // 1000)


def test_three_12kib_content_types_of_spaces_do_not_refuse_a_mail():
    ct = b"text/plain; x=" + b" " * 12_000
    raw = HDR + b"Content-Type: multipart/mixed; boundary=B\r\n\r\n" + b"".join(
        b"--B\r\nContent-Type: " + ct + b"\r\n\r\nhi\r\n" for _ in range(3)) + b"--B--\r\n"
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert names and not any("Kopfzeilen" in n for n in names), names


def _attachments_only(cte_values):
    parts = b"".join(b"--B\r\nContent-Type: application/octet-stream; name=p%d.bin\r\nContent-Transfer-Encoding: %s\r\n\r\nAAAA\r\n"
                     % (i, v) for i, v in enumerate(cte_values))
    return HDR + b"Content-Type: multipart/mixed; boundary=B\r\n\r\n" + parts + b"--B--\r\n"


@pytest.mark.parametrize("exc", [RecursionError, archives._EmlHeaderTooComplex])
def test_decoded_reraises_guard_refusals_so_other_parts_do_not_refetch(monkeypatch, exc):
    """A refused CTE fetch used to be swallowed per part: every further part fetched (and paid for) it again."""
    fetched = []
    orig = archives._GuardedHeaderRegistry.__call__

    def rec(self, name, value):
        if name.lower() == "content-transfer-encoding":
            fetched.append(value)
            raise exc("x")
        return orig(self, name, value)
    monkeypatch.setattr(archives._GuardedHeaderRegistry, "__call__", rec)
    raw = _attachments_only([b"x1", b"x2", b"x3"])
    if exc is RecursionError:
        names = _names(archives.extract_email_to_structure(raw, conv))
        assert any("zu tief verschachtelt" in n for n in names), names
    else:
        with pytest.raises(ValueError):
            archives.extract_email_to_structure(raw, conv)
    assert set(fetched) == {"x1"}, fetched


# ============================================================ S7: only the documented header fields are fetched

def test_only_the_documented_header_fields_are_fetched(monkeypatch):
    fetched = set()
    orig = archives._GuardedHeaderRegistry.__call__

    def rec(self, name, value):
        fetched.add(name.lower())
        return orig(self, name, value)
    monkeypatch.setattr(archives._GuardedHeaderRegistry, "__call__", rec)
    raw = (b"From: a@b.c\r\nTo: x@y.z\r\nSubject: rich\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
           b"Message-ID: <1@x>\r\nContent-Language: de\r\nContent-Location: http://x/\r\nContent-Description: d\r\n"
           b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
           b"--B\r\nContent-Type: multipart/alternative; boundary=C\r\n\r\n--C\r\nContent-Type: text/plain\r\nContent-Language: de\r\n\r\nhi\r\n"
           b"--C\r\nContent-Type: text/html\r\nContent-Location: x\r\n\r\n<b>hi</b>\r\n--C--\r\n"
           b"--B\r\nContent-Type: image/png\r\nContent-ID: <c1>\r\nContent-Disposition: inline\r\nContent-Description: d\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\niVBORw0K\r\n"
           b'--B\r\nContent-Type: application/pdf; name="a.pdf"\r\nContent-Disposition: attachment; filename="a.pdf"\r\n'
           b"Content-Transfer-Encoding: base64\r\nMessage-ID: <2@x>\r\n\r\nJVBERi0K\r\n"
           b"--B\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\n"
           b"Content-Type: text/plain\r\n\r\nin\r\n--B--\r\n")
    archives.extract_email_to_structure(raw, conv)
    assert fetched == {"content-type", "content-disposition", "content-transfer-encoding", "content-id", "subject", "date"}, fetched
