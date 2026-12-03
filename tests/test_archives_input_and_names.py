# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Input-size cap for the raw container (all entry points), central leaf-name sanitizing for EML/MSG,
case-insensitive de-duplication."""
import io
import tarfile
import zipfile
from email.message import EmailMessage

import pytest

from belegtool_archives import archives

PDF = b"%PDF-1.4\n%x\n"
CFB = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 8
CAP = 20_000  # byte cap -> input cap = 2 * CAP


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


@pytest.fixture
def cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", CAP)
    return archives._ARCHIVE_MAX_INPUT_BYTES_FACTOR * CAP


def _pad_zip(size: int) -> bytes:
    """A valid zip of exactly `size` bytes (prepended padding is accepted by zipfile)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.pdf", PDF)
    raw = buf.getvalue()
    return b"\0" * (size - len(raw)) + raw


def _pad_tar(size: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo("a.pdf")
        ti.size = len(PDF)
        tf.addfile(ti, io.BytesIO(PDF))
    raw = buf.getvalue()
    assert size >= len(raw)
    return raw + b"\0" * (size - len(raw))  # trailing zero blocks are fine for tar


def _eml(size: int) -> bytes:
    m = EmailMessage()
    m["Subject"] = "x"
    m.set_content("hi")
    raw = m.as_bytes()
    return raw + b"\n" * (size - len(raw))


def _msg(size: int) -> bytes:
    return CFB + b"\0" * (size - len(CFB))


ENTRY = {
    "zip": (archives.extract_zip_to_structure, _pad_zip),
    "tar": (archives.extract_tar_to_structure, _pad_tar),
    "eml": (archives.extract_email_to_structure, _eml),
    "msg": (archives.extract_email_to_structure, _msg),
}


def _stub_msg(monkeypatch):
    class M:
        subject = "S"
        date = None

        def main_body(self, cap=None):
            return None

        def attachments(self):
            return []

    monkeypatch.setattr(archives.msg_reader, "open_msg", lambda data: M())


@pytest.mark.parametrize("fmt", ["zip", "tar", "eml", "msg"])
def test_input_over_cap_refused_bytes_bytesio_path(fmt, cap, tmp_path, monkeypatch):
    _stub_msg(monkeypatch)
    fn, make = ENTRY[fmt]
    big = make(cap + 1)
    for src in (big, io.BytesIO(big)):
        with pytest.raises(ValueError, match="Container zu groß") as ei:
            fn(src)
        assert "Ungültig" not in str(ei.value)
    p = tmp_path / "c.bin"
    p.write_bytes(big)
    with pytest.raises(ValueError, match="Container zu groß"):
        fn(str(p))


@pytest.mark.parametrize("fmt", ["zip", "tar", "eml", "msg"])
def test_input_exactly_at_cap_still_works(fmt, cap, tmp_path, monkeypatch):
    _stub_msg(monkeypatch)
    fn, make = ENTRY[fmt]
    data = make(cap)
    assert len(data) == cap
    p = tmp_path / "c.bin"
    p.write_bytes(data)
    for src in (data, io.BytesIO(data), str(p)):
        out = fn(src)
        assert isinstance(out, list) and out


def test_path_size_checked_before_reading(cap, tmp_path, monkeypatch):
    p = tmp_path / "c.zip"
    p.write_bytes(b"\0" * (cap + 1))

    def boom(*a, **k):
        raise AssertionError("must not open an oversized file")

    monkeypatch.setattr("builtins.open", boom)
    with pytest.raises(ValueError, match="Container zu groß"):
        archives.extract_zip_to_structure(str(p))


def test_filelike_read_is_bounded(cap):
    class Stream:
        def __init__(self):
            self.asked = []

        def read(self, n=-1):
            self.asked.append(n)
            return b"\0" * (cap + 1 if n < 0 or n > cap else n)

    s = Stream()
    with pytest.raises(ValueError, match="Container zu groß"):
        archives.extract_zip_to_structure(s)
    assert s.asked == [cap + 1]


def test_cap_follows_monkeypatched_byte_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 100)
    with pytest.raises(ValueError, match="Container zu groß"):
        archives.extract_tar_to_structure(b"\0" * 201)


def test_nested_container_not_subject_to_input_cap(cap):
    # a nested call (budget handed in) is bounded by the budget only, never by the input cap
    inner = _pad_zip(cap + 500)
    out = archives.extract_zip_to_structure(inner, _budget=archives._new_budget())
    assert _names(out) == ["a.pdf"]


# ---------------------------------------------------------------- names
def test_safe_leaf_name_rules():
    f = archives._safe_leaf_name
    assert f("..\\..\\x.pdf", "A") == "_.._x.pdf"
    assert f("a/../../b.pdf", "A") == "a_.._.._b.pdf"
    assert f("a\x00b\x1f.pdf", "A") == "ab.pdf"
    assert f("..", "A") == "A" and f(".", "A") == "A" and f(" . . ", "A") == "A" and f("", "A") == "A"
    assert f(None, "A") == "A"
    assert f("CON:", "A") == "CON_"
    assert f("  .x.pdf. ", "A") == "x.pdf"
    for bad in ("/", "\\", ":"):
        assert bad not in f(f"a{bad}b", "A")


def test_safe_leaf_name_caps_length_keeps_extension():
    n = archives._safe_leaf_name("a" * 300 + ".pdf", "A")
    assert len(n) == 150 and n.endswith(".pdf")
    n = archives._safe_leaf_name("b" * 300, "A")
    assert len(n) == 150
    n = archives._safe_leaf_name("c" * 300 + "." + "e" * 20, "A")  # long "extension" is not kept
    assert len(n) == 150


def test_split_member_path_fallback_is_safe_leaf():
    for raw in ("..", "C:", "", ".", "../.."):
        assert archives._split_member_path(raw) == ([], "_")
    assert archives._split_member_path("a/b.pdf") == (["a"], "b.pdf")


def _eml_with(filename, subject="s", ctype=("application", "pdf")):
    m = EmailMessage()
    m["Subject"] = subject
    m.set_content("body")
    m.add_attachment(PDF, maintype=ctype[0], subtype=ctype[1], filename=filename)
    return m.as_bytes()


@pytest.mark.parametrize("fn", ["..\\..\\x.pdf", "a/../../b.pdf", "a\\x00b.pdf", "..", "CON:", "x" * 300 + ".pdf"])
def test_eml_attachment_names_are_single_safe_leaves(fn):
    out = archives.extract_email_to_structure(_eml_with(fn))
    assert all("children" not in n or n["children"] == [] for n in out), out  # no folders
    for n in _walk(out):
        nm = n["name"]
        assert not any(c in nm for c in "/\\:\x00"), nm
        assert len(nm) <= 150
        assert nm == nm.strip(" .")
    att = [n["name"] for n in out][1:]
    assert len(att) == 1
    if fn == "x" * 300 + ".pdf":
        assert att[0].endswith(".pdf") and len(att[0]) == 150
    if fn == "a/../../b.pdf":
        assert att[0] == "a_.._.._b.pdf"
    if fn == "..\\..\\x.pdf":
        assert att[0] == "_.._x.pdf"
    if fn == "..":
        assert att[0].startswith("Anhang")


def test_eml_subject_with_nul_backslash_and_long():
    out = archives.extract_email_to_structure(_eml_with("f.pdf", subject="a\x00b\\c:d/e"))
    assert out[0]["name"].startswith("ab_c-d-e") and ".." not in out[0]["name"]
    out = archives.extract_email_to_structure(_eml_with("f.pdf", subject="S" * 400))
    assert len(out[0]["name"]) <= 150 and (out[0]["name"].endswith(".html") or out[0]["name"].endswith(".txt"))


def test_eml_empty_subject_after_sanitizing_falls_back_to_mail():
    m = EmailMessage()
    m["Subject"] = "..."
    m.set_content("x")
    name = archives.extract_email_to_structure(m.as_bytes())[0]["name"]
    assert name.startswith("Mail") and ".." not in name


def test_eml_content_id_name_sanitized():
    m = EmailMessage()
    m["Subject"] = "s"
    m.set_content("x")
    m.add_attachment(b"\x89PNG", maintype="image", subtype="png", disposition="inline")
    m.get_payload()[-1]["Content-ID"] = "<a/..\\b:c@x>"
    out = archives.extract_email_to_structure(m.as_bytes())
    nm = out[-1]["name"]
    # a hostile Content-ID can no longer reach the name at all
    assert nm.startswith("namenloser Anhang ") and "a_" not in nm and "/" not in nm and "\\" not in nm and ":" not in nm


def _fake_msg(monkeypatch, subject, atts):
    class A:
        def __init__(self, name, kind="data", display=None, inner=None):
            self.name, self.kind, self.display_name, self._inner = name, kind, display, inner
            self.size, self.reason = 4, ""

        def read(self, cap=None):
            return PDF

        def message(self):
            return self._inner

    class M:
        date = None

        def __init__(self, subj, items):
            self.subject, self._items = subj, items

        def main_body(self, cap=None):
            return None

        def attachments(self):
            return self._items

    monkeypatch.setattr(archives.msg_reader, "open_msg", lambda data: M(subject, atts(A, M)))


def test_msg_names_sanitized_and_case_insensitive_dedup(monkeypatch):
    _fake_msg(monkeypatch, "a\x00b\\c", lambda A, M: [
        A("..\\..\\x.pdf"), A("a\x00b.pdf"), A("CON:"), A("Bild.pdf"), A("BILD.pdf"), A("y" * 300 + ".pdf"),
        A(None, kind="embedded", display="Re: T/x", inner=M("I", [])),
        A(None, kind="embedded", display="RE: T/X", inner=M("I", [])),
    ])
    names = [n["name"] for n in archives.extract_email_to_structure(CFB)]
    assert "_.._x.pdf" in names and "ab.pdf" in names and "CON_" in names
    assert "Bild.pdf" in names and "BILD (2).pdf" in names
    assert "Re_ T_x.msg" in names and "RE_ T_X (2).msg" in names
    assert any(len(n) == 150 and n.endswith(".pdf") for n in names)
    assert all(not any(c in n for c in "/\\:\x00") and len(n) <= 150 for n in names)


def test_msg_subject_base_name_safe(monkeypatch):
    _fake_msg(monkeypatch, "a\x00b\\c", lambda A, M: [])
    out = archives.extract_email_to_structure(CFB)
    assert [n["name"] for n in out] == ["ab_c – nicht importierbar"]


# ---------------------------------------------------------------- dedup
def test_eml_case_insensitive_dedup_keeps_first_spelling():
    m = EmailMessage()
    m["Subject"] = "s"
    m.set_content("x")
    for n in ("Bild.png", "BILD.png", "bild.PNG"):
        m.add_attachment(b"\x89PNG", maintype="image", subtype="png", filename=n)
    names = [n["name"] for n in archives.extract_email_to_structure(m.as_bytes())][1:]
    assert names == ["Bild.png", "BILD (2).png", "bild (3).PNG"]


def test_dedup_suffix_respects_length_cap():
    # _make_uniq is local to extract_email_to_structure: exercise it through an EML with long equal names
    m = EmailMessage()
    m["Subject"] = "s"
    m.set_content("x")
    long = "L" * 300 + ".png"
    for _ in range(3):
        m.add_attachment(b"\x89PNG", maintype="image", subtype="png", filename=long)
    names = [n["name"] for n in archives.extract_email_to_structure(m.as_bytes())][1:]
    assert len(set(x.casefold() for x in names)) == 3
    assert all(len(x) <= 150 and x.endswith(".png") for x in names)
    assert names[1].endswith(" (2).png") and names[2].endswith(" (3).png")
