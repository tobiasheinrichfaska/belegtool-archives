# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit pass 4: (Q1) the header parse-cost budget is shared by the whole import, (Q2) blank-line flood in a
delivery-status mail, (Q3) nested broken multiparts never lose both raw text and stub.
Deterministic: verdicts, exceptions and counters only (no wall clock, no RSS); sizes are scaled through the module
constants."""
import base64
import io
import zipfile

import pytest

from belegtool_archives import archives
from belegtool_archives.budget import _Budget
from helpers import create_valid_pdf

HDR = b"From: a@b.c\r\nSubject: s\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
PDF = create_valid_pdf(1)


def conv(content, name):
    return io.BytesIO(content if name.lower().endswith(".pdf") else PDF)


def _names(tree):
    out = []
    for n in tree:
        out.append(n["name"])
        out.extend(_names(n.get("children") or []))
    return out


def _b64(d):
    return base64.encodebytes(d).replace(b"\n", b"\r\n")


def _pdfpart(bd, name):
    return (b"--" + bd + b"\r\nContent-Type: application/pdf; name=\"" + name + b"\"\r\nContent-Disposition: attachment; "
            b"filename=\"" + name + b"\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + _b64(PDF))


def ordinary_mail(i=0, parts=1):
    body = b"".join(_pdfpart(b"B", b"doc_%d_%d.pdf" % (i, j)) for j in range(parts))
    return HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n' + body + b"--B--\r\n"


def garbage_mail(i=0, n=400, bd=b"B"):
    """A mail whose Content-Type value is made of garbage tokens (quadratic in the stdlib): costs ~c, well under the
    per-mail cap."""
    body = (b"--" + bd + b"\r\nContent-Type: application/pdf; x=" + b"@ " * n + b"\r\nContent-Disposition: attachment; "
            b'filename="g_%d.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n' % i + _b64(PDF))
    return HDR + b'Content-Type: multipart/mixed; boundary="' + bd + b'"\r\n\r\n' + body + b"--" + bd + b"--\r\n"


def make_zip(members):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for name, data in members:
            z.writestr(name, data)
    return bio.getvalue()


@pytest.fixture
def registries(monkeypatch):
    regs = []
    orig = archives._GuardedHeaderRegistry

    class Recording(orig):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            regs.append(self)
    monkeypatch.setattr(archives, "_GuardedHeaderRegistry", Recording)
    return regs


def _cost_of(raw, regs):
    regs.clear()
    archives.extract_email_to_structure(raw, conv)
    return regs[0].cost


# ============================================================ Q1: shared parse-cost budget

def test_budget_parse_cost_is_a_monotone_shared_counter():
    b = _Budget(1000, 10, 3, max_work=4000)
    assert b.parse_cost == 0
    b.take_parse_cost(100)
    b.take_parse_cost(-50)                       # never refunded
    assert b.parse_cost == 100
    b.take_parse_cost(0)
    assert b.parse_cost == 100


def test_constants_shared_and_per_mail():
    assert archives._EML_COST_BUDGET == 30_000_000
    assert archives._EML_COST_BUDGET_PER_MAIL == 9_000_000


def test_new_budget_takes_the_shared_limit_at_call_time(monkeypatch):
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 1234)
    assert archives._new_budget().max_parse_cost == 1234
    assert archives._new_budget().parse_room == 1234


def test_every_nested_mail_charges_the_one_import_budget(monkeypatch, registries):
    c = _cost_of(garbage_mail(), registries)
    assert c > 20_000
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 6 * c)         # the import may afford ~6 such mails
    n = 14
    members = [("m00.eml", ordinary_mail(0))] + [("g%02d.eml" % i, garbage_mail(i)) for i in range(n)] \
        + [("zz_last.eml", ordinary_mail(99))]
    tree = archives.extract_zip_to_structure(make_zip(members), conv)
    by_name = {t["name"]: t for t in tree}
    assert by_name["m00.eml"].get("children"), "an ordinary mail before the exhaustion is imported"
    flags = [bool(t.get("children")) for t in tree]                  # zip order
    ok = sum(flags)
    assert 3 <= ok <= 9, flags                                       # roughly the 6 affordable ones (+ the ordinary first)
    assert flags == sorted(flags, reverse=True), flags               # once it is exhausted it stays exhausted: all later ones are stubs
    stubs = [t for t in tree if not t.get("children")]
    assert len(stubs) >= n - 8
    assert all("Parse-Aufwand" in t["name"] for t in stubs), [t["name"] for t in stubs]
    assert not any(t.get("children") for t in tree if t["name"].startswith("zz_last")), "later mails degrade to stubs"


def test_one_garbage_mail_alone_is_not_refused_by_the_shared_budget_when_it_fits(monkeypatch, registries):
    c = _cost_of(garbage_mail(), registries)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 3 * c)
    tree = archives.extract_zip_to_structure(make_zip([("g.eml", garbage_mail())]), conv)
    assert tree[0].get("children")


def test_legit_multi_mail_zip_passes_with_10x_headroom(registries):
    members = [("m%03d.eml" % i, ordinary_mail(i, parts=8)) for i in range(40)]
    tree = archives.extract_zip_to_structure(make_zip(members), conv)
    assert len(tree) == 40 and all(t.get("children") and "nicht importierbar" not in t["name"] for t in tree)
    total = sum(r.cost for r in registries)
    assert len(registries) == 40
    assert total * 10 < archives._EML_COST_BUDGET, total


def test_per_mail_cap_keeps_one_mail_from_eating_the_import(monkeypatch, registries):
    c = _cost_of(garbage_mail(), registries)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET_PER_MAIL", c // 2)
    tree = archives.extract_zip_to_structure(
        make_zip([("a.eml", ordinary_mail(1)), ("g.eml", garbage_mail()), ("b.eml", ordinary_mail(2))]), conv)
    by = {t["name"]: t for t in tree}
    assert by["a.eml"].get("children") and by["b.eml"].get("children")
    assert any("Parse-Aufwand" in n and n.startswith("g.eml") for n in by)
    with pytest.raises(ValueError, match="Parse-Aufwand"):
        archives.extract_email_to_structure(garbage_mail(), conv)       # top level: ValueError


def test_top_level_mail_fails_closed_when_its_nested_mails_ate_the_shared_budget(monkeypatch, registries):
    c = _cost_of(garbage_mail(), registries)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 3 * c)
    z = make_zip([("g%02d.eml" % i, garbage_mail(i)) for i in range(10)])
    body = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n' + b"--B\r\nContent-Type: application/zip; name=\"n.zip\"\r\n"
            b"Content-Disposition: attachment; filename=\"n.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + _b64(z)
            + _pdfpart(b"B", b"last.pdf") + b"--B--\r\n")
    with pytest.raises(ValueError, match=r"Parse-Aufwand"):
        archives.extract_email_to_structure(body, conv)


# ============================================================ Q2: delivery-status blank-line flood

def dsn(blank: bytes, n: int, token: bytes = b"message/delivery-status") -> bytes:
    return (HDR + b"Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n--DSN\r\nContent-Type: "
            + token + b"\r\n\r\n" + blank * n + b"Action: failed\r\n\r\n--DSN--\r\n")


def test_constant():
    assert archives._EML_MAX_DSN_BLANK_LINES == 20_000


def test_count_blank_lines_is_exact_for_every_line_ending():
    assert archives._count_blank_lines(b"a\n\n\nb", 100) == 2
    assert archives._count_blank_lines(b"a\r\n\r\n\r\nb", 100) == 2
    assert archives._count_blank_lines(b"a\r\r\rb", 100) == 2
    assert archives._count_blank_lines(b"\n" * 11, 100) == 10
    assert archives._count_blank_lines(b"a\nb\r\nc", 100) == 0
    assert archives._count_blank_lines(b"\n" * 1000, 5) == 6          # stops counting just above the limit


@pytest.mark.parametrize("blank", [b"\n", b"\r\n", b"\r"])
def test_blank_line_flood_in_a_delivery_status_is_refused(monkeypatch, blank):
    monkeypatch.setattr(archives, "_EML_MAX_DSN_BLANK_LINES", 1000)
    with pytest.raises(ValueError, match=r"^E-Mail enthält zu viele Leerzeilen in einem Zustellbericht \(> 1000\)$"):
        archives.extract_email_to_structure(dsn(blank, 5000), conv)


def test_flood_is_refused_at_the_real_constant_before_any_parse(monkeypatch):
    parsed = []
    monkeypatch.setattr(archives, "BytesFeedParser", lambda *a, **k: parsed.append(1) or pytest.fail("parsed"))
    with pytest.raises(ValueError, match=r"Zustellbericht \(> 20000\)"):
        archives.extract_email_to_structure(dsn(b"\r\n", 150_000), conv)
    assert not parsed


def test_token_is_case_insensitive(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_DSN_BLANK_LINES", 1000)
    with pytest.raises(ValueError, match="Leerzeilen"):
        archives.extract_email_to_structure(dsn(b"\n", 5000, b"Message/Delivery-STATUS"), conv)


def test_nested_flood_becomes_a_stub(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_DSN_BLANK_LINES", 1000)
    tree = archives.extract_zip_to_structure(
        make_zip([("ok.eml", ordinary_mail(1)), ("bounce.eml", dsn(b"\n", 5000))]), conv)
    by = {t["name"].split(" – ")[0]: t for t in tree}
    assert by["ok.eml"].get("children")
    assert not by["bounce.eml"].get("children")
    assert "Leerzeilen in einem Zustellbericht" in [t["name"] for t in tree if t["name"].startswith("bounce")][0]


def test_normal_dsn_with_attached_original_is_accepted_at_the_real_constant():
    original = HDR + b"Content-Type: text/plain\r\n\r\n" + b"line\r\n\r\n" * 5000
    raw = (HDR + b"Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n"
           b"--DSN\r\nContent-Type: text/plain\r\n\r\nYour message could not be delivered.\r\n"
           b"--DSN\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.example\r\n\r\n"
           b"Final-Recipient: rfc822; x@y.z\r\nAction: failed\r\nStatus: 5.1.1\r\n"
           b"--DSN\r\nContent-Type: message/rfc822\r\n\r\n" + original + b"\r\n--DSN--\r\n")
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert names and not any("nicht importierbar" in n for n in names), names


def test_mails_that_do_not_mention_delivery_status_are_not_limited(monkeypatch):
    monkeypatch.setattr(archives, "_EML_MAX_DSN_BLANK_LINES", 1000)
    raw = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: text/plain; name=a.txt\r\n'
           b"Content-Disposition: attachment; filename=a.txt\r\n\r\n" + b"\n" * 5000 + b"x\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert not any("nicht importierbar" in n for n in names), names


# ============================================================ Q3: nested broken multiparts

def nest(n):
    """Mail whose top multipart and n nested multiparts all declare a boundary that is not the one used."""
    body = b"--L%d\r\nContent-Type: text/plain\r\n\r\ndeep\r\n" % n + _pdfpart(b"L%d" % n, b"Deep.pdf") + b"--L%d--\r\n" % n
    for i in range(n - 1, -1, -1):
        body = (b"--L%d\r\nContent-Type: multipart/mixed; boundary=\"X%d\"\r\n\r\n" % (i, i + 1) + body + b"--L%d--\r\n" % i)
    return HDR + b'Content-Type: multipart/mixed; boundary="X"\r\n\r\n' + body


@pytest.fixture
def recoveries(monkeypatch):
    calls = []
    orig = archives._recover_multipart

    def counting(part, pol):
        calls.append(1)
        return orig(part, pol)
    monkeypatch.setattr(archives, "_recover_multipart", counting)
    return calls


@pytest.mark.parametrize("levels", [1, 2, 3, 5])
def test_nested_broken_levels_recover_or_fall_back_with_raw_text_and_stub(levels, recoveries):
    names = _names(archives.extract_email_to_structure(nest(levels), conv))
    recovered = "Deep.pdf" in names and not any("MIME-Struktur" in n for n in names)
    fallback = any(n.endswith(".txt") for n in names) and any("MIME-Struktur nicht lesbar" in n for n in names)
    assert recovered or fallback, names


@pytest.mark.parametrize("levels", [2, 3])
def test_a_few_broken_levels_are_recovered_completely(levels, recoveries):
    names = _names(archives.extract_email_to_structure(nest(levels), conv))
    assert "Deep.pdf" in names and not any("MIME-Struktur" in n for n in names), names


@pytest.mark.parametrize("levels", [100, 400])
def test_deep_nesting_is_cheap_and_keeps_raw_text_plus_stub(levels, recoveries):
    names = _names(archives.extract_email_to_structure(nest(levels), conv))
    assert len(recoveries) <= archives._EML_MAX_RECOVERY_DEPTH + 1, len(recoveries)
    assert any(n.endswith(".txt") for n in names) and any("MIME-Struktur nicht lesbar" in n for n in names), names


def test_recovery_levels_are_capped():
    assert archives._EML_MAX_RECOVERY_DEPTH == 8


def test_nested_rfc822_part_with_a_broken_level_gives_up_gracefully(recoveries):
    inner = nest(300)
    raw = (HDR + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n'
           b"--B\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"i.eml\"\r\n\r\n" + inner
           + b"\r\n--B--\r\n")
    tree = archives.extract_email_to_structure(raw, conv)
    inner_node = [t for t in tree if t["name"].startswith("i.eml")][0]
    names = _names(inner_node["children"])
    assert any(n.endswith(".txt") for n in names) and any("MIME-Struktur nicht lesbar" in n for n in names), names


def test_delivery_status_header_is_found_across_window_borders_and_in_any_case():
    pad = b"x" * ((1 << 20) - 20)
    pos = lambda d: list(archives._dsn_header_positions(d))
    assert len(pos(pad + b"\r\nContent-Type: Message/Delivery-Status" + b"\r\n")) == 1   # token straddles the 1 MiB border
    assert len(pos(b"CONTENT-TYPE: MESSAGE/DELIVERY-STATUS")) == 1
    assert not pos(pad + b"message/delivery-statu" + pad)
    assert not pos(b"see message/delivery-status here")                      # the token alone arms nothing (pass 5)
    assert not pos(b"")
