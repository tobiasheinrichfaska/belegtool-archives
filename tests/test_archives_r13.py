# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 13: EML parameter-count / total-parsed-header budget, sibling starvation by dropped converter output,
race-free input open. Deterministic: verdicts and counters only, no timing."""
import io
import os
import zipfile

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

PDF = create_valid_pdf(1)


def _mail(parts):
    return (b"From: a@b.de\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
            + b"".join(b"--B\r\n" + p + b"\r\n\r\nxx\r\n" for p in parts) + b"--B--\r\n")


def test_many_parts_with_thousands_of_params_are_rejected():
    ctype = b"Content-Type: text/plain" + b";a=b" * 13000
    assert len(ctype) < 64 * 1024  # under the per-group cap on its own
    with pytest.raises(ValueError):
        archives.extract_email_to_structure(_mail([ctype] * 40))
    with pytest.raises(ValueError):
        archives.extract_email_to_structure(_mail([ctype]))  # a single one is over the parameter cap already


def test_total_parsed_header_budget_rejects_many_moderate_groups(monkeypatch):
    # each group: 150 params (legal), ~1 KiB; enough DISTINCT parts to pass 2 MiB in total (the guarded factory parses,
    # and counts, a value once: identical values are not summed up again, see test_archives_r16)
    monkeypatch.setattr(archives, "_EML_MAX_PARSED_TOTAL", 32 * 1024)  # scaled: 2 MiB would be ~2000 parts of parse time

    def ctype(i):
        return b"Content-Type: text/plain" + b";a=b" * 150 + b";i=%d" % i
    n = archives._EML_MAX_PARSED_TOTAL // len(ctype(0)) + 10   # more than enough: each ';' counts 32 extra
    with pytest.raises(ValueError, match="strukturierten Feldern"):
        archives.extract_email_to_structure(_mail([ctype(i) for i in range(n)]))
    archives.extract_email_to_structure(_mail([ctype(i) for i in range(3)]))  # well below the budget (a ';' costs 32 bytes extra)


def test_rfc2231_continuations_and_long_encoded_filename_pass():
    cont = b"Content-Disposition: attachment" + b"".join(b";\r\n filename*%d=abcdefgh" % i for i in range(31))
    assert cont.count(b";") == 31
    archives._scan_eml_bytes(_mail([cont]))
    name = b"Content-Disposition: attachment; filename*=UTF-8''" + b"%C3%A4" * 50 + b".pdf"
    archives._scan_eml_bytes(_mail([name]))


def test_four_thousand_to_addresses_still_pass():
    to = b"To: " + b", ".join(b"u%d@example.org" % i for i in range(4000))
    raw = b"From: a@b.de\r\n" + to + b"\r\nSubject: s\r\n\r\nbody\r\n"
    assert archives._scan_eml_bytes(raw) is None  # accepted
    # semicolons in an unparsed field never count
    assert archives._scan_eml_bytes(b"X-Foo: " + b";a=b" * 13000 + b"\r\n\r\nbody\r\n") is None


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, c in files:
            z.writestr(n, c)
    return buf.getvalue()


def test_dropped_outputs_do_not_starve_later_members(monkeypatch):
    cap = 2 * 1024 * 1024
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", cap)

    def conv(content, name):
        if name.startswith("big"):
            return b"%PDF" + b"0" * (3 * 1024 * 1024)
        if name.endswith(".docx"):
            return PDF + b"0" * 1000
        return PDF
    files = [(f"big{i}.png", b"x" * 1024) for i in range(4)] + [("ok.pdf", PDF), ("doc.docx", b"y" * 1024)]
    res = archives.extract_zip_to_structure(_zip(files), convert_member=conv)
    assert sorted(n["name"] for n in res if "content" in n) == ["doc.docx", "ok.pdf"]
    reasons = [n["name"] for n in res if n["name"].startswith("big")]
    assert len(reasons) == 4 and all("zu groß" in r for r in reasons)  # the byte cap is binding here


def test_dropped_output_charges_at_most_the_remaining_bytes():
    budget = archives._new_budget(lambda c, n: b"%PDF" + b"0" * 5000)
    budget.max_bytes = 3000
    budget.take_bytes(2000)  # 1000 left
    with pytest.raises(archives._OutputTooLarge):
        archives._convert(budget, b"abc", "a.png")
    assert budget.work == 1000


def test_work_bound_refusal_names_the_work_limit():
    budget = archives._new_budget(lambda c, n: b"%PDF" + b"0" * 5000)
    budget.max_bytes = 10_000
    budget.max_work = 10_000
    budget.take_work(8000)  # bytes plentiful, only 2000 work left
    with pytest.raises(archives._OutputTooLarge, match="Gesamtmenge"):
        archives._convert(budget, b"abc", "a.png")
    assert budget.work == 10_000
    budget2 = archives._new_budget(lambda c, n: b"%PDF" + b"0" * 5000)
    budget2.max_bytes = 1000
    with pytest.raises(archives._OutputTooLarge, match="zu groß"):
        archives._convert(budget2, b"abc", "a.png")


def test_read_input_regular_file_empty_and_cap(tmp_path):
    p = tmp_path / "f.bin"
    p.write_bytes(b"abc")
    assert archives._read_input(str(p), True) == b"abc"
    assert archives._read_input(str(p), False) == b"abc"
    with pytest.raises(ValueError, match="keine reguläre Datei"):
        archives._read_input(str(tmp_path), True)
    with pytest.raises(ValueError, match="nicht gefunden"):
        archives._read_input(str(tmp_path / "missing"), True)


def test_read_input_directory_message_is_platform_neutral(tmp_path, monkeypatch):
    """Windows: os.open on a directory raises PermissionError instead of succeeding."""
    real_open = os.open

    def win_open(path, flags, *a, **k):
        if os.path.isdir(path):
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *a, **k)
    monkeypatch.setattr(os, "open", win_open)
    with pytest.raises(ValueError, match="keine reguläre Datei"):
        archives._read_input(str(tmp_path), True)
    with pytest.raises(ValueError, match="nicht gefunden"):
        archives._read_input(str(tmp_path / "missing"), True)


def test_read_input_closes_descriptor_on_refusal(tmp_path, monkeypatch):
    closed = []
    opened = []
    real_close, real_open = os.close, os.open

    def spy_open(*a, **k):
        fd = real_open(*a, **k)
        opened.append(fd)
        return fd
    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "close", lambda fd: (closed.append(fd), real_close(fd))[1])
    with pytest.raises(ValueError):
        archives._read_input(str(tmp_path), True)
    # POSIX opens the directory (then must close it once); Windows refuses the open (nothing to close).
    assert closed == opened and len(closed) <= 1
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1)
    p = tmp_path / "f.bin"
    p.write_bytes(b"abcdef")
    closed.clear()
    opened.clear()
    with pytest.raises(ValueError, match="zu groß"):
        archives._read_input(str(p), True)
    assert len(opened) == 1 and closed == opened


def test_read_input_works_without_o_nonblock(tmp_path, monkeypatch):
    monkeypatch.delattr(os, "O_NONBLOCK", raising=False)
    p = tmp_path / "f.bin"
    p.write_bytes(b"abc")
    assert archives._read_input(str(p), True) == b"abc"
