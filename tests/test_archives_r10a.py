# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 10a: macOS metadata skipped in archives; calendar/vCard stub reasons."""
import io
import tarfile
import zipfile

import pytest

from belegtool_archives import archives

PDF = b"%PDF-1.4\n%x\n"


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in members.items():
            z.writestr(k, v)
    return buf.getvalue()


def _tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        for k, v in members.items():
            ti = tarfile.TarInfo(k)
            ti.size = len(v)
            tf.addfile(ti, io.BytesIO(v))
    return buf.getvalue()


JUNK = {
    "Belege/Beleg.pdf": PDF,
    "__MACOSX/Belege/._Beleg.pdf": b"\x00\x05\x16\x07junk",
    ".DS_Store": b"\x00\x00\x00\x01Bud1",
    "Belege/.DS_Store": b"x",
    "Belege/._other.pdf": b"x",
}


@pytest.mark.parametrize("build,fn", [(_zip, archives.extract_zip_to_structure),
                                      (_tar, archives.extract_tar_to_structure)])
def test_macos_metadata_skipped(build, fn):
    names = _names(fn(build(JUNK)))
    assert sorted(names) == ["Beleg.pdf", "Belege"], names


@pytest.mark.parametrize("build,fn", [(_zip, archives.extract_zip_to_structure),
                                      (_tar, archives.extract_tar_to_structure)])
def test_lookalike_names_stay(build, fn):
    names = _names(fn(build({"x._y.pdf": PDF, ".hidden.pdf": PDF})))
    assert sorted(names) == ["hidden.pdf", "x._y.pdf"], names  # ordinary dotfiles kept (sanitizer strips the dot)


@pytest.mark.parametrize("build,fn", [(_zip, archives.extract_zip_to_structure),
                                      (_tar, archives.extract_tar_to_structure)])
def test_skipped_members_do_not_count_and_do_not_convert(build, fn):
    budget = archives._new_budget()
    members = {f"__MACOSX/._{i}.pdf": PDF for i in range(budget.max_members + 5)}
    members["a.pdf"] = PDF
    assert _names(fn(build(members))) == ["a.pdf"]


def test_nested_zip_skips_metadata():
    outer = _zip({"in.zip": _zip(JUNK)})
    names = _names(archives.extract_zip_to_structure(outer))
    assert "._other.pdf" not in names and ".DS_Store" not in names
    assert "Beleg.pdf" in names and not any("MACOSX" in n for n in names)


def test_skip_does_not_read_member(monkeypatch):
    seen = []
    orig = archives._convert

    def spy(budget, content, name):
        seen.append(name)
        return orig(budget, content, name)

    monkeypatch.setattr(archives, "_convert", spy)
    archives.extract_zip_to_structure(_zip(JUNK))
    assert not any("._" in n or "DS_Store" in n for n in seen), seen


@pytest.mark.parametrize("ctype,ext,reason", [
    ("text/calendar", ".ics", "Kalendereintrag"),
    ("text/vcard", ".vcf", "Kontakt (vCard)"),
    ("text/x-vcard", ".vcf", "Kontakt (vCard)"),
    ("text/csv", ".csv", "kein Dateiname"),
])
def test_nameless_text_stub_reasons(ctype, ext, reason):
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n--B\r\nContent-Type: "
           + ctype.encode() + b"\r\n\r\nBEGIN:X\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    hit = [n for n in names if n.startswith("namenloser Anhang 2026-11-29 07-15-42" + ext)]
    assert hit and reason in hit[0], names
