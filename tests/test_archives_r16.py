# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit pass 2: guarded header factory (H1), boundary recovery (H2), RTF refusal stub (H3), xz stream padding (H4),
work overshoot of the multi-stream loop (H5), empty first stream (H6), converter output normalisation (H7).
Every limit is scaled through the module constants; nothing asserts wall-clock time or memory."""

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

HDR = b"From: a@b.c\r\nSubject: s\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"


def _names(tree):
    out = []
    for n in tree:
        out.append(n["name"])
        out.extend(_names(n.get("children") or []))
    return out


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for n, c in members:
            zf.writestr(n, c)
    return buf.getvalue()


def _tar(names=("a.pdf",)) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for n in names:
            data = create_valid_pdf(1)
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _recorder():
    seen = []

    def conv(content, name):
        seen.append((name, content))
        return io.BytesIO(content if name.lower().endswith(".pdf") else create_valid_pdf(1))
    return seen, conv


# ======================================================================= H1: guarded header factory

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


def _heavy(n: int, tag: bytes = b"") -> bytes:
    """A Content-Type header with n ';k=1' parameters."""
    return b"Content-Type: multipart/mixed" + b";k%s=1" % tag * n + b'; boundary="zz"'


def _digest(parts, with_part_headers=False) -> bytes:
    """multipart/digest: a sub-part WITHOUT Content-Type defaults to message/rfc822, so the inner header block follows
    the sub-part's blank line (no 'message/' text anywhere in the part's own header block)."""
    raw = HDR + b'Content-Type: multipart/digest; boundary="d"\r\n\r\n'
    for p in parts:
        raw += b"--d\r\n" + (b"Subject: s\r\n" if with_part_headers else b"") + b"\r\n" + p + b"\r\n\r\nbody\r\n"
    return raw + b"--d--\r\n"


@pytest.mark.parametrize("with_part_headers", [False, True])
def test_digest_subparts_with_heavy_inner_headers_are_rejected_by_cost_budget(small, with_part_headers):
    # ADAPTED (cost model): 8 parts x 60 params against a scaled budget of 4 ms (the real attack: 8 x 15000, cap 16 KiB)
    assert _rejected(_digest([_heavy(60)] * 8, with_part_headers))


@pytest.mark.parametrize("with_part_headers", [False, True])
def test_digest_attack_at_real_constants(with_part_headers):
    assert _rejected(_digest([_heavy(2000)] * 8, with_part_headers))


def test_digest_subparts_are_rejected_by_the_summed_budget(small, monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_HEADER_GROUP", 100_000)
    # ADAPTED (shared import budget): the sum is the PER-MAIL cap now; the `small` fixture's shared budget (4 ms) is lifted, as the
    # nested mails of the digest re-parse and would charge it too
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 30_000_000)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET_PER_MAIL", 260_000)   # ADAPTED (pass 5): 130_000 before the q=30 -> 60 recalibration
    parts = [_heavy(120, b"%d" % i) for i in range(8)]       # distinct; each ~700 bytes, ~9 ms of model cost per fetch (3 parts ~134 ms, 8 parts ~350 ms in all)
    assert _rejected(_digest(parts))
    assert not _rejected(_digest(parts[:3]))                 # well below the budget


def test_digest_in_digest_is_guarded(small):
    inner = (b'Content-Type: multipart/digest; boundary="e"\r\n\r\n--e\r\n\r\n' + _heavy(60) + b"\r\n\r\nx\r\n--e--")
    assert _rejected(_digest([inner]))


@pytest.mark.parametrize("ctype", [b"message/rfc822", b"message/partial; id=1; number=1", b"message/global",
                                   b"message/news"])
def test_subpart_header_block_behind_a_blank_line_is_guarded(small, ctype):
    raw = (HDR + b'Content-Type: multipart/mixed; boundary="BB"\r\n\r\n--BB\r\nContent-Type: ' + ctype
           + b"\r\n\r\n" + _heavy(60) + b"\r\n\r\nbody\r\n--BB--\r\n")
    assert _rejected(raw)


def test_dsn_chain_with_an_empty_block_is_guarded(small):
    raw = (HDR + b'Content-Type: multipart/report; report-type=delivery-status; boundary="r"\r\n\r\n'
           + b"".join(b"--r\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; x\r\n\r\n\r\n"
                      + _heavy(60) + b"\r\n\r\n" for _ in range(8)) + b"--r--\r\n")
    assert _rejected(raw)


def test_heavy_header_inside_a_nested_eml_degrades_to_a_stub(small):
    res = archives.extract_zip_to_structure(_zip([("m.eml", _digest([_heavy(60)]))]))
    assert "m.eml" in res[0]["name"] and "nicht importierbar" in res[0]["name"]


def test_rejection_texts_are_kept(small):
    with pytest.raises(ValueError, match=r"zu viele Kopfzeilen mit strukturierten Feldern \(> 4 ms Parse-Aufwand\)"):
        archives.extract_email_to_structure(_digest([_heavy(60)]))
    with pytest.raises(ValueError, match=r"zu langen Kopfzeilenblock \(> 1 KiB\)"):
        archives.extract_email_to_structure(HDR + b"Content-Type: text/plain; a=" + b"x" * 1100 + b"\r\n\r\nx")


class TestRegistry:
    def test_class_exists_and_counts_per_instance(self, monkeypatch):
        # ADAPTED (cost model): the budget is a sum of model costs (integers), exact at the boundary.
        c1, c2 = archives._header_cost("subject", "a" * 60), archives._header_cost("date", "b" * 40)
        monkeypatch.setattr(archives, "_EML_COST_BUDGET", c1 + c2)
        reg = archives._GuardedHeaderRegistry()
        reg("Subject", "a" * 60)
        reg("Date", "b" * 40)                                   # exactly the budget: accepted
        with pytest.raises(archives._EmlHeaderTooComplex, match="strukturierten Feldern"):
            reg("Message-ID", "c")
        archives._GuardedHeaderRegistry()("Subject", "a" * 60)  # a second mail has its own counter

    def test_budget_is_ignored_for_other_names_and_every_fetch_of_a_value_is_charged(self, monkeypatch):
        # ADAPTED (cost model): a repeated (name, value) used to cost once (memo); the stdlib parses on every fetch, so
        # every fetch is charged now (and no parse tree is retained).
        reg = archives._GuardedHeaderRegistry()
        for _ in range(50):
            reg("X-Foo", "a" * 90)                               # never charged
        assert reg.fetches == 0 and reg.cost == 0
        one = archives._header_cost("subject", "same value")
        for _ in range(50):
            reg("Subject", "same value")
        assert reg.fetches == 50 and reg.cost == 50 * one
        monkeypatch.setattr(archives, "_EML_COST_BUDGET", 49 * one)
        reg = archives._GuardedHeaderRegistry()
        with pytest.raises(archives._EmlHeaderTooComplex):
            for _ in range(50):
                reg("Subject", "same value")
        assert reg.fetches == 50
        assert issubclass(archives._EmlHeaderTooComplex, ValueError)

    def test_other_header_cap_applies_to_any_name(self, monkeypatch):
        monkeypatch.setattr(archives, "_EML_MAX_OTHER_HEADER_GROUP", 1024)
        reg = archives._GuardedHeaderRegistry()
        reg("To", "a" * 1024)
        with pytest.raises(archives._EmlHeaderTooComplex, match=r"\(> 1 KiB\)"):
            reg("To", "a" * 1025)

    def test_header_objects_are_the_stdlib_ones(self):
        h = archives._GuardedHeaderRegistry()("Content-Type", "text/plain; charset=utf-8")
        assert h.maintype == "text" and h.params == {"charset": "utf-8"}


def test_legit_digest_and_report_mails_are_accepted():
    ok = _digest([b"Subject: fwd\r\nContent-Type: text/plain\r\n\r\nhello"] * 3)
    assert not _rejected(ok)


# ======================================================================= H2: boundary recovery

PDF_B64 = __import__("base64").encodebytes(create_valid_pdf(1)).decode()


def _mail(ctype: str, delim: str, preamble: str = "Anbei die Belege.") -> bytes:
    return (f"Subject: Belege\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n{ctype}\r\n\r\n"
            f"{preamble}\r\n--{delim}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHallo\r\n"
            f"--{delim}\r\nContent-Type: application/pdf; name=\"beleg.pdf\"\r\nContent-Transfer-Encoding: base64\r\n"
            f"Content-Disposition: attachment; filename=\"beleg.pdf\"\r\n\r\n{PDF_B64}\r\n--{delim}--\r\n").encode()


@pytest.mark.parametrize("ctype,delim", [
    ('Content-Type: multipart/mixed; boundary="WRONG"', "ACTUAL"),
    ("Content-Type: multipart/mixed; boundary=B1X'", "B1X'"),
    ("Content-Type: multipart/mixed; boundary=B=1", "B=1"),
    ("Content-Type: multipart/mixed; boundary=a:b", "a:b"),
    ("Content-Type: multipart/mixed", "ACTUAL"),
    ("Content-Type: multipart/mixed; boundary=", "ACTUAL"),
    ('Content-Type: multipart/mixed; boundary=""', "ACTUAL"),
    ("Content-Type: multipart/alternative", "ACTUAL"),
], ids=["wrong", "apostrophe", "equals", "colon", "missing param", "empty", "empty quoted", "alternative"])
def test_boundary_is_recovered_from_the_delimiters(ctype, delim):
    seen, conv = _recorder()
    tree = archives.extract_email_to_structure(_mail(ctype, delim), conv)
    names = _names(tree)
    assert "beleg.pdf" in names, names
    assert not any("MIME-Struktur" in n for n in names), names
    body = [c for n, c in seen if n.endswith(".txt") and n != "Vorspann.txt"]
    assert body == [b"Hallo"], body                      # the text part only, not the raw MIME dump
    assert [c for n, c in seen if n == "Vorspann.txt"] == [b"Anbei die Belege."]   # pass 5: a recovered preamble is data
    assert [n for n in names if n.endswith(".txt")] and len(names) == 3   # body, Vorspann.txt (pass 5), beleg.pdf


def test_recovery_with_lf_and_cr_line_endings():
    for nl in (b"\n", b"\r"):
        seen, conv = _recorder()
        raw = _mail('Content-Type: multipart/mixed; boundary="WRONG"', "ACTUAL").replace(b"\r\n", nl)
        names = _names(archives.extract_email_to_structure(raw, conv))
        assert "beleg.pdf" in names and not any("MIME-Struktur" in n for n in names), (nl, names)


def test_recovery_ignores_lines_that_are_no_delimiters():
    raw = _mail('Content-Type: multipart/mixed; boundary="WRONG"', "ACTUAL",
                preamble="-- \r\n-- not a delimiter\r\n--\r\nplain")
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert "beleg.pdf" in names and not any("MIME-Struktur" in n for n in names)


def test_recovery_failure_keeps_the_raw_text_and_the_stub():
    seen, conv = _recorder()
    raw = (HDR + b"Content-Type: multipart/mixed\r\n\r\nplain text, no delimiters at all\r\n")
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert names[-1] == "MIME-Struktur – nicht importierbar (MIME-Struktur nicht lesbar)"
    assert seen and seen[0][1].startswith(b"plain text")


def test_recovery_failure_when_the_first_line_candidate_yields_no_part():
    seen, conv = _recorder()
    raw = HDR + b"Content-Type: multipart/mixed\r\n\r\ntext\r\n--BB--\r\n"
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert any("MIME-Struktur nicht lesbar" in n for n in names)


def _nested(inner_ctype: str, inner_delim: str, outer_delim: str = "OUT") -> bytes:
    inner = _mail(inner_ctype, inner_delim).split(b"\r\n\r\n", 1)[1]
    return (f"Subject: Belege\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: multipart/mixed; boundary=\"{outer_delim}\"\r\n\r\n--{outer_delim}\r\n"
            f"Content-Type: text/plain\r\n\r\nOben\r\n--{outer_delim}\r\n{inner_ctype}\r\n\r\n").encode() + inner \
        + f"\r\n--{outer_delim}--\r\n".encode()


def test_nested_multipart_with_wrong_boundary_is_recovered():
    seen, conv = _recorder()
    names = _names(archives.extract_email_to_structure(
        _nested('Content-Type: multipart/mixed; boundary="WRONG"', "INNER"), conv))
    assert "beleg.pdf" in names and not any("MIME-Struktur" in n for n in names), names
    assert [c for n, c in seen if n.endswith(".txt")][0] == b"Oben"


def test_nested_multipart_without_any_delimiters_stays_a_stub():
    raw = _nested("Content-Type: multipart/mixed", "INNER").replace(b"--INNER", b"xxINNER")
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert any("MIME-Struktur nicht lesbar" in n for n in names)


def test_recovery_count_is_capped(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_RECOVERIES", 2)
    parts = b"".join(b'--OUT\r\nContent-Type: multipart/mixed; boundary="W"\r\n\r\n--I\r\nContent-Type: text/plain\r\n\r\n'
                     b"x\r\n--I--\r\n" for _ in range(4))
    raw = HDR + b'Content-Type: multipart/mixed; boundary="OUT"\r\n\r\n' + parts + b"--OUT--\r\n"
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert sum("MIME-Struktur nicht lesbar" in n for n in names) == 2    # 2 recovered, 2 left as stubs


def test_recovery_cost_is_bounded_by_the_reparse_factor(monkeypatch):
    # ADAPTED (audit pass 4): the allowance is 4x the mail size now (_EML_RECOVERY_REPARSE_FACTOR); the old figure (2x) is
    # patched in to keep this scenario, and giving up now falls back to raw text + stub instead of the stub alone.
    monkeypatch.setattr(archives, "_EML_RECOVERY_REPARSE_FACTOR", 2)
    def level(k, inner):
        return f'--A{k}\r\nContent-Type: multipart/mixed; boundary="W{k}"\r\n\r\n{inner}\r\n--A{k}--\r\n'
    innermost = "--A4\r\nContent-Type: text/plain\r\n\r\n" + "x" * 5000 + "\r\n--A4--"
    body = level(1, level(2, level(3, innermost)))
    raw = (HDR.decode() + 'Content-Type: multipart/mixed; boundary="W0"\r\n\r\n' + body).encode()
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    # top level and the first nested level are recovered (about 2 x the mail's size), the third is refused: raw text + stub
    assert sum("MIME-Struktur nicht lesbar" in n for n in names) == 1, names
    assert any(n.endswith(".txt") for n in names), names


def test_valid_multipart_is_untouched_by_recovery(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_RECOVERIES", 0)              # recovery would be impossible: not needed
    names = _names(archives.extract_email_to_structure(
        _mail('Content-Type: multipart/mixed; boundary="ACTUAL"', "ACTUAL"), _recorder()[1]))
    assert "beleg.pdf" in names


# ======================================================================= H3: RTF refused for complexity

try:
    import compressed_rtf  # noqa: F401
    import olefile  # noqa: F401
    _HAVE_MSG = True
except ImportError:                                      # optional extras
    _HAVE_MSG = False
needs_msg = pytest.mark.skipif(not _HAVE_MSG, reason="needs olefile + compressed-rtf")

from belegtool_archives import rtf_deencap  # noqa: E402
from msg_fixture import lzfu_compressed, msg  # noqa: E402


def _complex_rtf(n_groups: int) -> bytes:
    return b"{\\rtf1\\fromtext " + b"{a}" * n_groups + b"}"


@needs_msg
def test_rtf_only_msg_over_the_complexity_cap_becomes_a_reasoned_stub(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 50)
    seen, conv = _recorder()
    budget = archives._new_budget(conv)
    tree = archives.extract_email_to_structure(msg(body=None, rtf=lzfu_compressed(_complex_rtf(100))), conv,
                                               _budget=budget)
    assert _names(tree) == ["Belege.rtf – nicht importierbar (RTF zu komplex)"]
    assert seen == []                                    # the raw RTF never reaches the converter
    assert budget.members == 1                           # the stub counts as a member


@needs_msg
def test_default_converter_gets_no_raw_rtf_either(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 50)
    tree = archives.extract_email_to_structure(msg(body=None, rtf=lzfu_compressed(_complex_rtf(100))))
    assert _names(tree) == ["Belege.rtf – nicht importierbar (RTF zu komplex)"]


@needs_msg
def test_rtf_stub_respects_the_member_cap(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 50)
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 0)
    tree = archives.extract_email_to_structure(msg(body=None, rtf=lzfu_compressed(_complex_rtf(100))))
    assert _names(tree) == ["Belege.rtf – nicht importierbar (Limit überschritten)"]


@needs_msg
def test_a_text_body_still_wins_over_the_refused_rtf(monkeypatch):
    monkeypatch.setattr(rtf_deencap, "_MAX_RTF_SPECIALS", 50)
    seen, conv = _recorder()
    tree = archives.extract_email_to_structure(msg(body="plain text body", rtf=lzfu_compressed(_complex_rtf(100))), conv)
    assert _names(tree) == ["Belege.html", "Belege (Formatierung) – nicht importierbar (RTF zu komplex)"]
    assert b"plain text body" in seen[0][1]


@needs_msg
def test_a_plain_rtf_body_below_the_cap_is_still_converted():
    seen, conv = _recorder()
    archives.extract_email_to_structure(msg(body=None, rtf=lzfu_compressed(_complex_rtf(10))), conv)
    assert [n for n, _ in seen] == ["Belege.html"]


# ======================================================================= H4: xz stream padding

def _xz_parts(n=3):
    tar = _tar(["a%d.pdf" % i for i in range(n)])
    cut = [0] + [len(tar) * (i + 1) // n // 512 * 512 for i in range(n - 1)] + [len(tar)]
    return [lzma.compress(tar[cut[i]:cut[i + 1]]) for i in range(n)]


@pytest.mark.parametrize("pad", [4, 8, 12])
def test_xz_streams_separated_by_nul_padding_are_all_read(pad):
    p = _xz_parts()
    blob = p[0] + b"\0" * pad + p[1] + b"\0" * pad + p[2]
    names = _names(archives.extract_tar_to_structure(blob, _recorder()[1]))
    assert names == ["a0.pdf", "a1.pdf", "a2.pdf"]


def test_xz_padding_at_the_very_end_is_no_stub():
    p = _xz_parts(1)
    names = _names(archives.extract_tar_to_structure(p[0] + b"\0" * 8, _recorder()[1]))
    assert names == ["a0.pdf"]


def test_xz_padding_followed_by_garbage_is_reported():
    p = _xz_parts(1)
    names = _names(archives.extract_tar_to_structure(p[0] + b"\0" * 4 + b"garbage", _recorder()[1]))
    assert names[0] == "a0.pdf" and any("Weitere Daten nach Archivende" in n for n in names)


def test_xz_padding_that_is_no_multiple_of_four_keeps_todays_behaviour():
    p = _xz_parts(2)
    names = _names(archives.extract_tar_to_structure(p[0] + b"\0" * 3 + p[1], _recorder()[1]))
    assert any("Weitere Daten nach Archivende" in n for n in names)


def test_xz_padding_charges_the_same_work_as_unpadded_streams():
    p = _xz_parts()
    b1, b2 = archives._new_budget(), archives._new_budget()
    o1 = archives._inflate_tar_stream(p[0] + p[1] + p[2], b1)
    o2 = archives._inflate_tar_stream(p[0] + b"\0" * 4 + p[1] + b"\0" * 8 + p[2], b2)
    assert o1[0] == o2[0] and (b1.work, b1.bytes) == (b2.work, b2.bytes)


# ======================================================================= H5: work never exceeds max_work

def _small_budget(max_work):
    return archives._Budget(10 ** 9, 500, 10, None, max_work=max_work)


def test_multi_stream_loop_never_pushes_work_beyond_max_work():
    budget = _small_budget(10_000)
    blob = gzip.compress(b"A" * 4750) + gzip.compress(b"B" * 4750)
    with pytest.raises(archives._ArchiveTooLarge, match="Gesamtmenge"):
        archives._inflate_tar_stream(blob, budget)
    assert budget.work <= budget.max_work


def test_multi_stream_loop_just_below_the_limit_passes_and_is_exact():
    budget = _small_budget(10_000)
    blob = gzip.compress(b"A" * 3900) + gzip.compress(b"B" * 3900)
    out, _, _ = archives._inflate_tar_stream(blob, budget)
    assert len(out) == 7800 and budget.work == 2 * archives._STREAM_WORK_COST + 7800


@pytest.mark.parametrize("n", [1, 2, 3, 6])
def test_work_never_exceeds_max_work_for_any_stream_count(n):
    for size in (500, 2000, 3300):
        budget = _small_budget(10_000)
        blob = b"".join(gzip.compress(b"x" * size) for _ in range(n))
        try:
            archives._inflate_tar_stream(blob, budget)
        except archives._ArchiveTooLarge:
            pass
        assert budget.work <= budget.max_work, (n, size, budget.work)


# ======================================================================= H6: an empty FIRST stream

@pytest.mark.parametrize("comp", [gzip.compress, bz2.compress, lzma.compress], ids=["gz", "bz2", "xz"])
def test_empty_first_stream_is_accepted(comp):
    names = _names(archives.extract_tar_to_structure(comp(b"") + comp(_tar()), _recorder()[1]))
    assert names == ["a.pdf"]


def test_plain_tar_named_like_an_empty_bzip2_magic_is_still_garbage_not_a_crash():
    with pytest.raises(ValueError, match="Ungültiges TAR-Archiv"):
        archives.extract_tar_to_structure(b"BZh9\x17rE8P\x90" + b"junk" * 200)


# ======================================================================= H7: converter output normalisation

def _closed():
    b = io.BytesIO(b"%PDF-1.4")
    b.close()
    return b


@pytest.mark.parametrize("make", [_closed, lambda: object(), lambda: 12345], ids=["closed", "object", "int"])
def test_unusable_converter_output_gets_a_german_reason(make):
    tree = archives.extract_zip_to_structure(_zip([("x.jpg", b"jpg")]), lambda c, n: make())
    assert _names(tree) == ["x.jpg – nicht importierbar (Converter-Ausgabe ungültig)"]


def test_unusable_converter_output_of_a_mail_body_and_attachment():
    raw = (HDR.replace(b"Subject: s", b"Subject: Hi") + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
           b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n--B\r\nContent-Type: image/png; name=i.png\r\n"
           b"Content-Disposition: attachment; filename=i.png\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw, lambda c, n: _closed()))
    assert all(n.endswith("(Converter-Ausgabe ungültig)") for n in names) and len(names) == 2, names


def test_exceptions_raised_by_the_converter_itself_keep_their_reason():
    def conv(c, n):
        raise ValueError("boom")
    tree = archives.extract_zip_to_structure(_zip([("x.jpg", b"jpg")]), conv)
    assert _names(tree) == ["x.jpg – nicht importierbar (boom)"]
