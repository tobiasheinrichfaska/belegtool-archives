# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit pass 3 (B): header cost model (P1), no memo (P2), verbatim serialization (P3), boundary recovery by position (P4),
recovery failures fall back to the stub (P5), RTF decode charged to the work budget (P6).
Deterministic: verdicts, exceptions and counters only (no wall clock, no RSS); attack sizes are scaled through the module
constants so every test runs well under 2 s."""
import email._header_value_parser as hvp
import email.headerregistry as hreg
from email import policy
from email.parser import BytesParser

import pytest

from belegtool_archives import archives, rtf_deencap
from helpers import create_valid_pdf

HDR = b"From: a@b.c\r\nSubject: s\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
PDF = create_valid_pdf(1)
PDF_B64 = __import__("base64").encodebytes(PDF).decode()


def _names(tree):
    out = []
    for n in tree:
        out.append(n["name"])
        out.extend(_names(n.get("children") or []))
    return out


def _recorder():
    seen = []

    def conv(content, name):
        seen.append((name, content))
        import io
        return io.BytesIO(content if name.lower().endswith(".pdf") else PDF)
    return seen, conv


@pytest.fixture
def registries(monkeypatch):
    """Every per-mail registry created during a test (one per extract call) and the number of stdlib parses."""
    regs = []
    parses = []
    orig_cls = archives._GuardedHeaderRegistry

    class Recording(orig_cls):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            regs.append(self)
    monkeypatch.setattr(archives, "_GuardedHeaderRegistry", Recording)
    orig_call = hreg.HeaderRegistry.__call__

    def counting(self, name, value):
        parses.append((name, len(value)))
        return orig_call(self, name, value)
    monkeypatch.setattr(hreg.HeaderRegistry, "__call__", counting)
    return regs, parses


def _mixed(parts: bytes, ctype: bytes = b'Content-Type: multipart/mixed; boundary="B"') -> bytes:
    return HDR + ctype + b"\r\n\r\n" + parts + b"--B--\r\n"


# ================================================================== P1: cost model

GARBAGE = {"comma": ", ", "at": "@ ", "bracket": "[ ", "gt": "> ", "backslash": "\\ ", "comment": "(a)", "semicolon": ";"}


@pytest.mark.parametrize("kind", sorted(GARBAGE))
@pytest.mark.parametrize("field", ["Content-Type", "Content-Transfer-Encoding", "Content-Disposition"])
def test_garbage_values_are_refused_before_the_stdlib_parses_them(monkeypatch, registries, kind, field):
    # scaled: a 3 KiB value of garbage tokens (quadratic in the stdlib) against a budget of 100 ms of model cost
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 100_000)
    _, parses = registries
    value = (GARBAGE[kind] * 3000)[:3000].encode()
    raw = _mixed(b"--B\r\n" + field.encode() + b": " + value + b"\r\n\r\nx\r\n")
    with pytest.raises(ValueError, match="strukturierten Feldern"):
        archives.extract_email_to_structure(raw)
    assert [p for p in parses if p[1] >= 3000] == []        # the garbage value never reached the stdlib parser


def test_cost_grows_quadratically_for_garbage_and_stays_small_for_legit_values():
    legit = archives._header_cost("content-type", 'application/pdf; name="invoice_2024_01.pdf"')
    assert legit < 150                                       # measured parse time of this value: 46 us
    g1 = archives._header_cost("content-type", "@ " * 2048)
    g2 = archives._header_cost("content-type", "@ " * 4096)
    assert 3.5 < g2 / g1 < 4.2                               # ~ n^2
    assert archives._header_cost("content-transfer-encoding", "@ " * 8000) > archives._EML_COST_BUDGET_PER_MAIL // 3
    # light class (pass 5: Subject is cut at 1024 characters, so that is the size that matters; coefficient 18 instead of 2)
    assert archives._header_cost("subject", "=? " * 340) < archives._EML_COST_BUDGET_PER_MAIL // 20
    assert 2 * archives._header_cost("subject", "@ " * 500) < archives._header_cost("content-type", "@ " * 500)


def test_constants_state_the_calibration():
    assert archives._EML_MAX_HEADER_GROUP == 16 * 1024
    assert archives._EML_SUBJECT_PARSE_MAX == 1024
    assert archives._EML_COST_BUDGET_PER_MAIL == 9_000_000


def test_oversized_garbage_is_refused_by_the_value_cap_at_real_constants(registries):
    _, parses = registries
    for field in (b"Content-Type", b"Content-Transfer-Encoding"):
        raw = _mixed(b"--B\r\n" + field + b": " + b"@ " * 30_000 + b"\r\n\r\nx\r\n")          # 60 KB
        with pytest.raises(ValueError, match=r"zu langen Kopfzeilenblock \(> 16 KiB\)"):
            archives.extract_email_to_structure(raw)
    assert parses == []


def test_value_cap_is_exact_for_the_registry():
    reg = archives._GuardedHeaderRegistry()
    reg("Content-Language", "a" * archives._EML_MAX_HEADER_GROUP)
    with pytest.raises(archives._EmlHeaderTooComplex, match=r"\(> 16 KiB\)"):
        reg("Content-Language", "a" * (archives._EML_MAX_HEADER_GROUP + 1))


def test_every_fetch_is_charged_and_nothing_is_memoized():
    reg = archives._GuardedHeaderRegistry()
    one = archives._header_cost("content-type", "text/plain; charset=utf-8")
    for i in range(1, 8):
        reg("Content-Type", "text/plain; charset=utf-8")
        assert (reg.fetches, reg.cost) == (i, i * one)
    assert not hasattr(reg, "_memo")


def test_other_fields_are_not_charged():
    reg = archives._GuardedHeaderRegistry()
    for _ in range(10):
        reg("To", "a@b.c, " * 1000)
        reg("X-Anything", "q" * 5000)
    assert (reg.fetches, reg.cost) == (0, 0)


def test_budget_error_text_is_the_known_sentence(monkeypatch):
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 3000)
    with pytest.raises(archives._EmlHeaderTooComplex,
                       match=r"E-Mail enthält zu viele Kopfzeilen mit strukturierten Feldern \(> 3 ms Parse-Aufwand\)"):
        archives._GuardedHeaderRegistry()("Content-Type", "@ " * 300)


def test_the_budget_is_exact_for_several_fields(monkeypatch):
    c = [archives._header_cost("content-type", "text/plain"), archives._header_cost("date", "Mon, 1 Jan 2024"),
         archives._header_cost("message-id", "<a@b>")]
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", sum(c))
    reg = archives._GuardedHeaderRegistry()
    reg("Content-Type", "text/plain")
    reg("Date", "Mon, 1 Jan 2024")
    reg("Message-ID", "<a@b>")
    assert reg.cost == sum(c)
    with pytest.raises(archives._EmlHeaderTooComplex):
        reg("Content-ID", "<x>")


def _count_parts(n, ctype=b"application/pdf", extra=lambda i: b"", cd=lambda i: b'attachment; filename="invoice_%05d.pdf"' % i):
    parts = b"".join(b"--B\r\nContent-Type: " + ctype + b'; name="invoice_%05d.pdf"\r\n' % i
                     + b"Content-Disposition: " + cd(i) + b"\r\n" + extra(i) + b"\r\nx\r\n" for i in range(n))
    return _mixed(parts)


def test_legit_many_parts_stay_far_below_the_budget_at_real_constants(registries):
    regs, _ = registries
    n = 1000
    archives.extract_email_to_structure(_count_parts(n), _recorder()[1])
    per_part_cost = regs[0].cost / n
    assert regs[0].fetches / n < 14                          # measured: 14 fetches of CT+CD per part we handle, ~8 on average at 5000 parts
    # 5000 parts with Content-Type + Content-Disposition (~130 B each; measured end to end: 2.5M of 9M, 2.5 s) must pass:
    # extrapolated from 1000 parts (the per-part cost only falls with more parts: the member cap cuts our own accesses)
    assert 5000 * per_part_cost < 0.75 * archives._EML_COST_BUDGET_PER_MAIL, per_part_cost


def test_legit_rfc2231_attachment_names_stay_far_below_the_budget(registries):
    regs, _ = registries
    n = 40
    name = "ä" * 85                                                      # a 255-byte name: ~12 continuation params
    enc = "".join("%%%02X" % b for b in name.encode("utf-8"))
    cont = b"".join(b";\r\n filename*%d*=%s" % (i, (b"utf-8''" if i == 0 else b"") + enc[i * 42:(i + 1) * 42].encode())
                    for i in range(0, 13))
    assert cont.count(b"filename*") >= 12
    archives.extract_email_to_structure(
        _count_parts(n, cd=lambda i: b"attachment" + cont), _recorder()[1])
    assert 500 * regs[0].cost / n < 0.75 * archives._EML_COST_BUDGET_PER_MAIL, regs[0].cost / n


def test_a_300_cid_newsletter_and_a_20_param_content_type_pass(registries):
    regs, _ = registries
    imgs = b"".join(b"--B\r\nContent-Type: image/png; name=i%d.png\r\nContent-ID: <img%d@news.example>\r\n"
                    b"Content-Disposition: inline; filename=i%d.png\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n" % (i, i, i)
                    for i in range(300))
    ctype20 = b'Content-Type: multipart/mixed; boundary="B"' + b"".join(b'; x-param-%d="value %d"' % (i, i) for i in range(20))
    seen, conv = _recorder()
    archives.extract_email_to_structure(_mixed(imgs, ctype20), conv)
    assert regs[0].cost < 0.75 * archives._EML_COST_BUDGET_PER_MAIL


def test_a_60kb_subject_is_truncated_for_parsing_and_never_refuses_the_mail(registries):
    regs, parses = registries
    subject = ("=?utf-8?q?ab?= " * 4000)[:60_000]
    raw = b"From: a@b.c\r\nSubject: " + subject.encode() + b"\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
    seen, conv = _recorder()
    tree = archives.extract_email_to_structure(raw, conv)
    assert _names(tree) and "Unbekannte" not in _names(tree)[0] and seen
    assert max(n for name, n in parses if name.lower() == "subject") <= archives._EML_SUBJECT_PARSE_MAX
    reg = archives._GuardedHeaderRegistry()
    assert len(str(reg("Subject", "x" * 100_000))) <= archives._EML_SUBJECT_PARSE_MAX
    assert len(str(reg("Subject", "x" * 100))) == 100                    # short subjects are untouched


# ================================================================== P2: no retained parse trees

def test_registry_retains_nothing_between_fetches():
    reg = archives._GuardedHeaderRegistry()
    table = len(reg.registry)
    for i in range(50):
        reg("Content-Type", "text/plain; charset=utf-8; x=%d" % i)
        reg("Subject", "=?utf-8?q?ab?= " * 100)
    assert reg.fetches == 100
    assert set(vars(reg)) - {"registry", "base_class", "default_class", "use_default_map"} == {"cost", "fetches", "budget"}   # budget = the import's shared counter, not a memo
    assert len(reg.registry) == table                                    # the stdlib's own name -> class table, not our headers


def test_30_rfc822_parts_with_long_subjects_import_and_every_parse_is_bounded(registries):
    regs, parses = registries
    ew = "=?utf-8?q?ab?= "
    inner = lambda i: ("From: a@b\r\nSubject: %s\r\nContent-Type: text/plain\r\n\r\nhi\r\n" % ((ew * 5000)[:62000] + str(i)))
    parts = b"".join(b"--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner(i).encode() + b"\r\n" for i in range(30))
    seen, conv = _recorder()
    tree = archives.extract_email_to_structure(_mixed(parts), conv)
    assert len([n for n in tree if n["name"].endswith(".eml")]) == 30
    assert max(n for name, n in parses if name.lower() == "subject") <= archives._EML_SUBJECT_PARSE_MAX
    assert len(regs) == 31                                               # the mail and each nested mail count on their own


def test_many_cte_garbage_parts_are_cut_off_after_a_bounded_number_of_parses(monkeypatch, registries):
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 1_000_000)
    regs, parses = registries
    cost = archives._header_cost("content-transfer-encoding", "7 " * 1000 + "0")
    parts = b"".join(b"--B\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: " + b"7 " * 1000
                     + b"%d\r\n\r\nx\r\n" % i for i in range(60))
    with pytest.raises(ValueError, match="strukturierten Feldern"):
        archives.extract_email_to_structure(_mixed(parts), _recorder()[1])
    cte = [p for p in parses if p[0].lower() == "content-transfer-encoding"]
    assert len(cte) <= 1_000_000 // cost                                # the budget bounds the number of garbage parses


# ================================================================== P3: serialization does not refold

def _raise(*a, **k):
    raise AssertionError("stdlib address parser invoked")


@pytest.fixture
def no_address_parser(monkeypatch):
    for name in ("get_address_list", "parse_address_list", "get_address", "get_mailbox_list"):
        if hasattr(hvp, name):
            monkeypatch.setattr(hvp, name, _raise)


def _unfolded_to(n_chars: int = 1_000_000) -> bytes:
    items, size, i = [], 4, 0
    while size < n_chars:
        items.append(b"a%d@example.org" % i)
        size += len(items[-1]) + 2
        i += 1
    return b"To: " + b", ".join(items)


def test_rfc822_part_with_a_1mib_unfolded_to_is_not_refolded(no_address_parser):
    inner = b"From: a@b\r\nSubject: Inner\r\n" + _unfolded_to() + b"\r\nContent-Type: text/plain\r\n\r\nhi inner\r\n"
    assert len(inner) > 900_000
    raw = _mixed(b"--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner + b"\r\n")
    seen, conv = _recorder()
    tree = archives.extract_email_to_structure(raw, conv)
    eml = [n for n in tree if n["name"].endswith(".eml")]
    assert eml and [c["name"] for c in eml[0].get("children") or []], tree
    assert seen and seen[0][1].strip() == b"hi inner"


def test_boundary_recovery_does_not_refold_a_1mib_to(no_address_parser):
    body = (b"--X\r\nContent-Type: text/plain\r\n\r\nhello\r\n--X\r\nContent-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\n"
            + PDF_B64.encode() + b"\r\n--X--\r\n")
    raw = _mixed(b"--B\r\nContent-Type: multipart/mixed\r\n" + _unfolded_to() + b"\r\n\r\n" + body + b"\r\n")
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert "a.pdf" in names and not any("MIME-Struktur" in n for n in names), names


def test_verbatim_serialization_round_trips_headers_and_bodies():
    inner = (b"From: =?utf-8?q?M=C3=BCller?= <m@x.org>\r\nSubject: odd   spacing\r\n and a fold\r\n\tand a tab fold\r\n"
             b"X-Eight: caf\xe9 \xff\r\nX-Long: " + b"word " * 60 + b"\r\nTo: " + b"a@b.c, " * 40 + b"z@b.c\r\n"
             b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"I\"\r\n\r\n"
             b"--I\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
             b"gr=C3=BC=C3=9Fe =\r\nzeile\r\n--I\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
             b"caf\xe9 \x80\xfe\xff\r\nraw\r\n--I\r\nContent-Type: application/octet-stream\r\n"
             b"Content-Transfer-Encoding: base64\r\n\r\n" + PDF_B64.encode() + b"\r\n--I--\r\n")
    raw = _mixed(b"--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner + b"\r\n")
    pol = policy.default.clone(header_factory=archives._GuardedHeaderRegistry())
    outer = BytesParser(policy=pol).parsebytes(raw)
    inner_msg = outer.get_payload(0).get_payload(0)
    out = inner_msg.as_bytes(policy=archives._VERBATIM)
    again = BytesParser(policy=pol).parsebytes(out)
    assert [(k, str(v)) for k, v in inner_msg.raw_items()] == [(k, str(v)) for k, v in again.raw_items()]
    a, b = list(inner_msg.walk()), list(again.walk())
    assert len(a) == len(b) == 4
    # bodies: equal but for the line separator ('\n', as with the stdlib's own serialization)
    assert [(p.get_payload(decode=True) or b"").replace(b"\r\n", b"\n") for p in a[1:]] == \
        [(p.get_payload(decode=True) or b"").replace(b"\r\n", b"\n") for p in b[1:]]
    assert b"X-Long: " + b"word " * 60 in out                          # not re-wrapped at 78 columns


def test_nested_extraction_matches_the_stdlib_default_serialization_for_short_headers():
    inner = (b"From: a@b\r\nSubject: Inner\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"I\"\r\n\r\n"
             b"--I\r\nContent-Type: text/plain\r\n\r\nhi\r\n--I\r\nContent-Type: application/pdf; name=n.pdf\r\n"
             b"Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=n.pdf\r\n\r\n"
             + PDF_B64.encode() + b"\r\n--I--\r\n")
    raw = _mixed(b"--B\r\nContent-Type: message/rfc822\r\n\r\n" + inner + b"\r\n")
    got = archives.extract_email_to_structure(raw, _recorder()[1])
    pol = policy.default.clone(header_factory=archives._GuardedHeaderRegistry())
    inner_msg = BytesParser(policy=pol).parsebytes(raw).get_payload(0).get_payload(0)
    legacy = inner_msg.as_bytes()                                       # the stdlib's own (re-folding) serialization
    verbatim = inner_msg.as_bytes(policy=archives._VERBATIM)
    assert _names(archives.extract_email_to_structure(legacy, _recorder()[1])) == \
        _names(archives.extract_email_to_structure(verbatim, _recorder()[1]))
    assert any(n.endswith(".eml") for n in _names(got))


# ================================================================== P4: boundary recovery by position

def _alt_pdf(outer: str, ctype: bytes) -> bytes:
    body = (f"--{outer}\r\nContent-Type: multipart/alternative; boundary=alt\r\n\r\n--alt\r\nContent-Type: text/plain\r\n\r\n"
            f"hello\r\n--alt\r\nContent-Type: text/html\r\n\r\n<b>hello</b>\r\n--alt--\r\n\r\n--{outer}\r\n"
            f"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=invoice.pdf\r\n"
            f"Content-Transfer-Encoding: base64\r\n\r\n{PDF_B64}\r\n--{outer}--\r\n")
    return HDR + ctype + b"\r\n\r\n" + body.encode()


@pytest.mark.parametrize("ctype,outer", [
    (b"Content-Type: multipart/mixed; boundary=B/@X", "B/@X"),
    (b"Content-Type: multipart/mixed", "=_Part$1"),
    (b"Content-Type: multipart/mixed; boundary=WRONG", "!x#%&*;<>[]^{|}~`"),
], ids=["unquoted @", "missing, $", "wrong, punctuation"])
def test_boundary_with_characters_the_stdlib_refuses_is_found_even_behind_a_nested_alternative(ctype, outer):
    seen, conv = _recorder()
    names = _names(archives.extract_email_to_structure(_alt_pdf(outer, ctype), conv))
    assert "invoice.pdf" in names, names
    assert not any("MIME-Struktur" in n for n in names), names
    assert any(c == b"<b>hello</b>" for _, c in seen)                   # the body of the inner alternative


def test_signature_separators_before_the_first_delimiter_are_skipped():
    raw = _alt_pdf("OUT", b"Content-Type: multipart/mixed").replace(
        b"\r\n--OUT\r\nContent-Type: multipart/alternative", b"\r\ntext\r\n-- \r\nSig\r\n--\r\n--OUT\r\nContent-Type: multipart/alternative", 1)
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert "invoice.pdf" in names and not any("MIME-Struktur" in n for n in names), names


def test_dash_lines_inside_quoted_printable_text_do_not_matter():
    raw = (HDR + b"Content-Type: multipart/mixed\r\n\r\n--ACT\r\nContent-Type: text/plain\r\n"
           b"Content-Transfer-Encoding: quoted-printable\r\n\r\nline\r\n--\r\n-- \r\n--- not a boundary\r\n--ACT-x\r\n"
           b"end\r\n--ACT\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n"
           + PDF_B64.encode() + b"\r\n--ACT--\r\n")
    seen, conv = _recorder()
    names = _names(archives.extract_email_to_structure(raw, conv))
    assert "a.pdf" in names and not any("MIME-Struktur" in n for n in names), names
    assert b"--- not a boundary" in seen[0][1]


def test_an_inconsistent_candidate_aborts_the_recovery_into_a_stub():
    for body in (b"--ONLY\r\nContent-Type: text/plain\r\n\r\nx\r\n",                       # one delimiter, no closing
                 b"--- forwarded ---\r\ntext\r\n--B\r\n--B\r\n",                               # first candidate has spaces
                 b"--" + b"t" * 71 + b"\r\nx\r\n--" + b"t" * 71 + b"\r\n",                   # token too long
                 b"intro\r\n--A\r\ny\r\n--B\r\nz\r\n--B--\r\n"):                              # first token appears once
        raw = HDR + b"Content-Type: multipart/mixed\r\n\r\n" + body
        names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
        assert names[-1] == "MIME-Struktur – nicht importierbar (MIME-Struktur nicht lesbar)", (body, names)


@pytest.mark.parametrize("payload,expected", [
    ("--B\r\nx\r\n--B\r\ny\r\n", "B"),
    ("--B/@X\r\nx\r\n--B/@X--\r\n", "B/@X"),
    ("--only--\r\n", "only"),                                           # closing form once
    ("pre\n-- \nsig\n--\n--a$!\nx\n--a$!--", "a$!"),
    ("--tok  \r\nx\r\n--tok\t\r\n", "tok"),                             # trailing whitespace on delimiter lines
    ("--A\r\n--B\r\n--B--\r\n", None),
    ("--" + "t" * 70 + "\r\n--" + "t" * 70 + "\r\n", "t" * 70),
    ("--" + "t" * 71 + "\r\n--" + "t" * 71 + "\r\n", None),
    ("--a b\r\n--a b\r\n", None),
    ("no dashes at all", None),
    ("--\r\n-- \r\n", None),
])
def test_find_boundary(payload, expected):
    assert archives._find_boundary(payload) == expected


# ================================================================== P5: recovery failures degrade to the stub

@pytest.mark.parametrize("ctype", [
    b"Content-Type: multipart/mixed; name*=utf-8''a%0Cb",                    # form feed (splitlines character)
    b"Content-Type: multipart/mixed; name*=utf-8''a%C2%85b",                 # U+0085
    b"Content-Type: multipart/mixed; name*=utf-8''a%E2%80%A8b",              # U+2028
    b"Content-Type: multipart/mixed; name*=utf-8''a%E2%80%A9b",              # U+2029
    b'Content-Type: multipart/mixed; name="a\x0cb"',
], ids=["FF rfc2231", "NEL", "LS", "PS", "FF literal"])
def test_line_breaking_characters_in_a_parameter_do_not_lose_the_mail(ctype):
    raw = HDR + ctype + b"\r\n\r\n" + (b"--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n--x\r\nContent-Type: application/pdf\r\n"
                                       b"Content-Disposition: attachment; filename=a.pdf\r\n\r\n" + PDF + b"\r\n--x--\r\n")
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert "Unbekannte E-Mail" not in " ".join(names)
    assert "a.pdf" in names, names


def test_an_unexpected_error_in_recovery_falls_back_to_the_stub(monkeypatch):
    def boom(payload):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(archives, "_find_boundary", boom)
    raw = HDR + b"Content-Type: multipart/mixed\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n"
    names = _names(archives.extract_email_to_structure(raw, _recorder()[1]))
    assert names[-1] == "MIME-Struktur – nicht importierbar (MIME-Struktur nicht lesbar)", names
    assert not any("Unbekannte" in n for n in names)


def test_header_guard_refusals_still_propagate_out_of_recovery(monkeypatch):
    def refuse(payload):
        raise archives._EmlHeaderTooComplex("E-Mail enthält einen zu langen Kopfzeilenblock (> 16 KiB)")
    monkeypatch.setattr(archives, "_find_boundary", refuse)
    raw = HDR + b"Content-Type: multipart/mixed\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n"
    with pytest.raises(ValueError, match="zu langen Kopfzeilenblock"):
        archives.extract_email_to_structure(raw, _recorder()[1])


# ================================================================== P6: RTF decode is charged to the work budget

try:
    import compressed_rtf  # noqa: F401
    import olefile  # noqa: F401
    _HAVE_MSG = True
except ImportError:                                      # optional extras
    _HAVE_MSG = False
needs_msg = pytest.mark.skipif(not _HAVE_MSG, reason="needs olefile + compressed-rtf")


def _html_rtf(groups: int) -> bytes:
    return b"{\\rtf1\\ansi\\fromhtml1 " + b"{\\*\\htmltag64 <b>}x{\\*\\htmltag72 </b>}" * groups + b"}"


def test_count_specials_and_the_charge_hook():
    rtf = _html_rtf(5)
    assert rtf_deencap.count_specials(rtf) == rtf.count(b"{") + rtf.count(b"}") + rtf.count(b"\\")
    asked = []
    assert rtf_deencap.deencapsulate(rtf, charge=lambda n: asked.append(n) or True)[0] == "html"
    assert asked == [rtf_deencap.count_specials(rtf)]
    with pytest.raises(rtf_deencap.RtfTooComplex):
        rtf_deencap.deencapsulate(rtf, charge=lambda n: False)
    asked.clear()
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi plain}", charge=lambda n: asked.append(n) or True) is None
    assert asked == []                                                  # not encapsulated: nothing is decoded, nothing charged


def test_rtf_work_constant():
    assert archives._RTF_WORK_PER_SPECIAL == 256
    # 1.9M specials ~486 MB of the 2000 MB work cap
    assert 1_900_000 * archives._RTF_WORK_PER_SPECIAL < archives._ARCHIVE_WORK_FACTOR * archives.BOMB_CAP_BYTES // 4


def _work_for(rtf: bytes, per_special: int, monkeypatch) -> int:
    from msg_fixture import lzfu_compressed, msg
    monkeypatch.setattr(archives, "_RTF_WORK_PER_SPECIAL", per_special)
    budget = archives._new_budget(_recorder()[1])
    archives.extract_email_to_structure(msg(body=None, rtf=lzfu_compressed(rtf)), _recorder()[1], _budget=budget)
    return budget.work


@needs_msg
def test_the_rtf_decode_is_charged_specials_times_the_constant(monkeypatch):
    rtf = _html_rtf(40)
    specials = rtf_deencap.count_specials(rtf)
    assert _work_for(rtf, 1000, monkeypatch) - _work_for(rtf, 0, monkeypatch) == 1000 * specials


@needs_msg
def test_a_decode_the_work_budget_cannot_pay_is_refused_as_too_complex(monkeypatch):
    from msg_fixture import lzfu_compressed, msg
    rtf = _html_rtf(40)
    monkeypatch.setattr(archives, "_RTF_WORK_PER_SPECIAL", 10_000_000)
    seen, conv = _recorder()
    budget = archives._new_budget(conv)
    tree = archives.extract_email_to_structure(msg(body=None, rtf=lzfu_compressed(rtf)), conv, _budget=budget)
    assert _names(tree) == ["Belege.rtf – nicht importierbar (RTF zu komplex)"]
    assert seen == [] and budget.work < budget.max_work                 # nothing charged for the refused decode
    # a plain text body still wins over the refused RTF
    seen, conv = _recorder()
    tree = archives.extract_email_to_structure(msg(body="plain text body", rtf=lzfu_compressed(rtf)), conv)
    assert _names(tree) == ["Belege.html", "Belege (Formatierung) – nicht importierbar (RTF zu komplex)"]
    assert b"plain text body" in seen[0][1]


@needs_msg
def test_embedded_messages_with_big_rtf_are_limited_by_the_work_budget(monkeypatch):
    from msg_fixture import lzfu_compressed, message_tree, msg
    rtf = _html_rtf(40)
    specials = rtf_deencap.count_specials(rtf)
    c = lzfu_compressed(rtf)
    per = 100_000
    monkeypatch.setattr(archives, "_RTF_WORK_PER_SPECIAL", per)
    atts = [dict(name="m%d.msg" % i, embedded=message_tree(subject="e%d" % i, body=None, rtf=c, header=24)) for i in range(8)]
    seen, conv = _recorder()
    budget = archives._new_budget(conv)
    budget.max_work = 3 * specials * per + 10_000_000                    # pays for 3 decodes (+ the small reads), not 8
    tree = archives.extract_email_to_structure(msg(subject="top", body="hi", attachments=atts), conv, _budget=budget)
    names = _names(tree)
    assert sum("RTF zu komplex" in n for n in names) == 5, names
    assert budget.work <= budget.max_work
