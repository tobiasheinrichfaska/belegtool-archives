# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Regression tests, audit round 5 (B1 nestable junk bypass, B2 sparse tar members,
E2 strict declared charset, E3 MSG name de-dup, E4 nameless text/calendar)."""
import gzip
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


def _zip(members: dict, deflate=False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as z:
        for k, v in members.items():
            z.writestr(k, v)
    return buf.getvalue()


def _tar(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for k, v in members.items():
            ti = tarfile.TarInfo(k)
            ti.size = len(v)
            tf.addfile(ti, io.BytesIO(v))
    return buf.getvalue()


CAP = 200_000


@pytest.fixture
def cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", CAP)
    return CAP


# ---- B1 ----
def test_b1_zip_junk_named_zip_is_charged(cap):
    junk = b"\0" * cap
    data = _zip({f"j{i}.zip": junk for i in range(30)}, deflate=True)
    budget = archives._new_budget()
    try:
        out = archives.extract_zip_to_structure(data, _budget=budget)
    except ValueError:
        out = []  # strict declared-size pre-check
    assert budget.bytes <= CAP
    assert not any("content" in n for n in _walk(out))


def test_b1_zip_junk_with_honest_small_cap_members(cap):
    # declared sizes small enough to pass the pre-check: each junk is charged and stays charged
    junk = b"\0" * (CAP // 40)
    data = _zip({f"j{i}.zip": junk for i in range(30)}, deflate=True)
    budget = archives._new_budget()
    out = archives.extract_zip_to_structure(data, _budget=budget)
    assert out
    assert budget.bytes == 30 * len(junk)
    assert all("nicht importierbar" in n["name"] for n in out)


def test_b1_tar_junk_named_zip_is_charged(cap):
    junk = b"\0" * (CAP // 40)
    budget = archives._new_budget()
    out = archives.extract_tar_to_structure(_tar({f"j{i}.zip": junk for i in range(30)}), _budget=budget)
    assert out
    assert budget.bytes == 30 * len(junk)
    assert all("nicht importierbar" in n["name"] for n in out)


def test_b1_tar_junk_over_cap_rejected(cap):
    junk = b"\0" * CAP
    budget = archives._new_budget()
    with pytest.raises(ValueError):
        archives.extract_tar_to_structure(_tar({f"j{i}.zip": junk for i in range(30)}), _budget=budget)
    assert budget.bytes <= CAP


@pytest.mark.parametrize("kind", ["zip", "tar", "tgz"])
def test_b1_valid_nested_container_still_accepted_and_refunded(cap, kind):
    leaf = PDF + b"x" * 40_000
    inner = _zip({"m.pdf": leaf})
    tar = _tar({"i.zip": inner})
    budget = archives._new_budget()
    if kind == "zip":
        out = archives.extract_zip_to_structure(_zip({"i.zip": inner}), _budget=budget)
    elif kind == "tar":
        out = archives.extract_tar_to_structure(tar, _budget=budget)
    else:
        out = archives.extract_tar_to_structure(gzip.compress(tar), _budget=budget)
    assert "m.pdf" in _names(out)
    assert budget.bytes <= CAP
    # zip/tar: the charge for i.zip is refunded once it opens as a container; only the leaf stays
    # charged (observed 40012). tgz: the gzip stream is charged once at its inflated tar size
    # (observed 51200) and the member inside it adds nothing; the leaf is charged as before.
    expected = {"zip": len(leaf), "tar": len(leaf), "tgz": len(tar) + len(leaf)}[kind]
    assert budget.bytes == expected


def test_b1_nested_tar_in_zip_accepted(cap):
    inner = _tar({"m.pdf": PDF + b"x" * 40_000})
    out = archives.extract_zip_to_structure(_zip({"i.tar": inner}))
    assert "m.pdf" in _names(out)


def test_b1_chain_bounded(cap):
    inner = _zip({f"p{i}.pdf": PDF + b"r" * 30_000 for i in range(3)})
    outer = _zip({f"i{i}.zip": inner for i in range(4)})
    budget = archives._new_budget()
    try:
        archives.extract_zip_to_structure(outer, _budget=budget)
    except ValueError:
        pass
    assert budget.bytes <= CAP


def test_refund_never_exceeds_outstanding():
    b = archives._new_budget()
    b.take_bytes(10)
    b.refund(1000)
    assert b.bytes == 0
    b.refund(-5)
    assert b.bytes == 0


# ---- B2 ----
def _sparse_tar(n: int, realsize: int, name="a.pdf") -> bytes:
    """n PAX GNU.sparse 1.0 members of ``realsize`` bytes of holes each (tiny stored payload)."""
    smap = b"1\n0\n0\n"
    smap += b"\0" * (-len(smap) % 512)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for i in range(n):
            nm = name if i == 0 else f"{i}{name}"
            ti = tarfile.TarInfo(f"GNUSparseFile.0/{nm}")
            ti.size = len(smap)
            ti.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0",
                              "GNU.sparse.name": nm, "GNU.sparse.realsize": str(realsize)}
            tf.addfile(ti, io.BytesIO(smap))
    return buf.getvalue()


def test_b2_helper_really_builds_sparse_members():
    tf = tarfile.open(fileobj=io.BytesIO(_sparse_tar(3, 100_000)))
    sizes = [len(tf.extractfile(m).read()) for m in tf]
    assert sizes == [100_000] * 3


def test_b2_sparse_members_in_gzip_tar_bounded(cap):
    data = gzip.compress(_sparse_tar(10, CAP))
    assert len(data) < 5000
    seen = []
    orig = archives._convert

    def spy(budget, content, name):
        seen.append(len(content))
        return orig(budget, content, name)
    archives._convert = spy
    budget = archives._new_budget()
    try:
        try:
            archives.extract_tar_to_structure(data, _budget=budget)
        except ValueError:
            pass
    finally:
        archives._convert = orig
    assert sum(seen) <= CAP * 1.1
    assert budget.bytes <= CAP


def test_b2_sparse_nestable_not_refunded_below_stream(cap):
    data = gzip.compress(_sparse_tar(10, CAP, name="a.zip"))
    budget = archives._new_budget()
    try:
        archives.extract_tar_to_structure(data, _budget=budget)
    except ValueError:
        pass
    assert budget.bytes <= CAP
    assert budget.bytes == 30720  # observed: the sparse nested tar is charged up to the stream's refusal point


def test_b2_normal_tgz_unchanged(cap):
    out = archives.extract_tar_to_structure(gzip.compress(_tar({f"f{i}.pdf": PDF for i in range(5)})))
    assert sum(1 for n in out if "content" in n) == 5


# ---- E ----
def _body(raw):
    seen = []
    orig = archives._convert

    def spy(budget, content, name):
        seen.append(content)
        return orig(budget, content, name)
    archives._convert = spy
    try:
        archives.extract_email_to_structure(raw)
    finally:
        archives._convert = orig
    return seen[0]


def test_e2_declared_utf8_with_latin1_bytes_falls_back_to_cp1252():
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
           b"Content-Transfer-Encoding: 8bit\r\n\r\n" + "Grüße".encode("cp1252"))
    body = _body(raw).decode("utf-8")
    assert "Grüße" in body and "�" not in body


def test_e2_declared_charset_valid_and_ascii_bad_bytes():
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=iso-8859-1\r\n"
           b"Content-Transfer-Encoding: 8bit\r\n\r\n" + "Grüße".encode("latin-1"))
    assert "Grüße" in _body(raw).decode("utf-8")
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n"
           b"Content-Transfer-Encoding: 8bit\r\n\r\n" + "Grüße".encode("utf-8"))
    assert "Grüße" in _body(raw).decode("utf-8")


def test_e3_msg_children_dedup_names(monkeypatch):
    class Att:
        kind = "data"
        size = len(PDF)
        reason = ""

        def __init__(self, name):
            self.name = name

        def read(self, cap=None):
            return PDF

    class Msg:
        subject = "S"
        date = None

        def main_body(self, cap=None):
            return None

        def attachments(self):
            return [Att("image001.pdf"), Att("image001.pdf")]

    monkeypatch.setattr(archives.msg_reader, "open_msg", lambda data, meter=None: Msg())
    out = archives.extract_email_to_structure(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 8)
    names = [n["name"] for n in out if "content" in n]
    assert "image001.pdf" in names and "image001 (2).pdf" in names


def _mixed(part: bytes) -> bytes:
    return (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
            b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n--B\r\n" + part + b"\r\n--B--\r\n")


@pytest.mark.parametrize("ctype,ext,why", [("text/calendar", ".ics", "Kalendereintrag"),
                                           ("text/x-vcard", ".vcf", "Kontakt (vCard)")])
def test_e4_nameless_calendar_vcard_not_dropped(ctype, ext, why):
    raw = _mixed(b"Content-Type: " + ctype.encode() + b"\r\n\r\nBEGIN:X")
    names = _names(archives.extract_email_to_structure(raw))
    assert any(n.startswith("namenloser Anhang 2026-11-29 07-15-42" + ext) and why in n for n in names), names


def test_e4_plain_next_to_html_still_dropped():
    raw = (b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nplain\r\n"
           b"--B\r\nContent-Type: text/html\r\n\r\n<p>h</p>\r\n--B--\r\n")
    names = _names(archives.extract_email_to_structure(raw))
    assert not any("kein Dateiname" in n for n in names), names
