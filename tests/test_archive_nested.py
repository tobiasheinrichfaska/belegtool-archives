# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""#12 — nested archive *and* mail extraction (depth-bounded, shared budget).

A `.zip`/`.tar` or a `.msg`/`.eml` nested *inside* another container used to degrade
to "nicht importierbar" (UniversalImporter.convert has no container branch). These
tests lock the new behaviour: an inner container becomes a FOLDER whose children are
the extracted members, recursion is depth-bounded (anti zip-quine), and the bomb
budget (decoded bytes + member count) is SHARED across all nesting levels so nested
containers can't compound the per-container caps.
"""
import io

import pytest
import tarfile
import zipfile

from belegtool_archives import archives
from helpers import create_valid_pdf


def _zip_bytes(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, payload in members.items():
            z.writestr(name, payload)
    return buf.getvalue()


def _tar_bytes(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _eml_bytes(subject="Mail", attachments=()):
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = "a@b.test"
    msg.set_content("Body")
    for fname, payload, (maintype, subtype) in attachments:
        msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=fname)
    return msg.as_bytes()


def _walk(struct):
    """Yield every node (leaf or folder) in a nested extraction structure."""
    for node in struct:
        yield node
        if "children" in node:
            yield from _walk(node["children"])


def _pdf_leaves(struct):
    return [n for n in _walk(struct)
            if "content" in n and n["content"].getvalue().startswith(b"%PDF")]


# ----------------------------------------------------------------- zip in zip
def test_zip_in_zip_becomes_folder_with_extracted_child():
    pdf = create_valid_pdf(pages=1)
    inner = _zip_bytes({"doc.pdf": pdf})
    outer = _zip_bytes({"inner.zip": inner})

    struct = archives.extract_zip_to_structure(outer)
    # the inner zip is a FOLDER, not a "nicht importierbar" leaf
    folders = [n for n in struct if n["name"] == "inner.zip" and "children" in n]
    assert len(folders) == 1
    # its child is the extracted PDF
    assert any(c["name"] == "doc.pdf" and c["content"].getvalue().startswith(b"%PDF")
               for c in folders[0]["children"])


# ----------------------------------------------------- cross kind: eml in zip
def test_eml_in_zip_is_recursed():
    pdf = create_valid_pdf(pages=1)
    eml = _eml_bytes(attachments=[("beleg.pdf", pdf, ("application", "pdf"))])
    outer = _zip_bytes({"mail.eml": eml})

    struct = archives.extract_zip_to_structure(outer)
    folder = next(n for n in struct if n["name"] == "mail.eml")
    assert "children" in folder
    # the mail's pdf attachment is reachable through the recursion
    assert any(c.get("name") == "beleg.pdf" for c in _walk(folder["children"]))


# ----------------------------------------------------- cross kind: zip in eml
def test_zip_attachment_in_eml_is_recursed():
    pdf = create_valid_pdf(pages=1)
    inner = _zip_bytes({"rechnung.pdf": pdf})
    eml = _eml_bytes(attachments=[("anhang.zip", inner, ("application", "zip"))])

    struct = archives.extract_email_to_structure(eml)
    folder = next((n for n in _walk(struct) if n.get("name") == "anhang.zip"), None)
    assert folder is not None and "children" in folder
    assert any(c.get("name") == "rechnung.pdf" for c in _walk(folder["children"]))


# --------------------------------------------------------- zip in tar (mixed)
def test_zip_in_tar_is_recursed():
    pdf = create_valid_pdf(pages=1)
    inner = _zip_bytes({"x.pdf": pdf})
    outer = _tar_bytes({"inner.zip": inner})

    struct = archives.extract_tar_to_structure(outer)
    folder = next(n for n in struct if n["name"].endswith("inner.zip"))
    assert "children" in folder
    assert any(c.get("name") == "x.pdf" for c in _walk(folder["children"]))


# --------------------------------------------------------- tar in zip (mixed)
def test_tar_in_zip_is_recursed():
    pdf = create_valid_pdf(pages=1)
    inner = _tar_bytes({"t.pdf": pdf})
    outer = _zip_bytes({"inner.tar": inner})

    struct = archives.extract_zip_to_structure(outer)
    folder = next(n for n in struct if n["name"] == "inner.tar")
    assert "children" in folder
    assert any(c.get("name") == "t.pdf" for c in _walk(folder["children"]))


# ------------------------------------------------ forwarded mail (.eml in .eml)
def test_forwarded_eml_attachment_is_recursed():
    from email.message import EmailMessage
    pdf = create_valid_pdf(pages=1)
    inner = _eml_bytes(subject="Inner", attachments=[("rg.pdf", pdf, ("application", "pdf"))])
    outer = EmailMessage()
    outer["Subject"] = "Outer"
    outer["From"] = "a@b.test"
    outer.set_content("siehe Weiterleitung")
    # attach the inner mail as a .eml file → recursion must open it and reach its pdf
    outer.add_attachment(inner, maintype="application", subtype="octet-stream",
                         filename="weiterleitung.eml")

    struct = archives.extract_email_to_structure(outer.as_bytes())
    folder = next((n for n in _walk(struct) if n.get("name") == "weiterleitung.eml"), None)
    assert folder is not None and "children" in folder
    assert any(c.get("name") == "rg.pdf" for c in _walk(folder["children"]))


# ----------------------------------------------- cross kind: zip inside a .msg
@pytest.mark.needs_msg
def test_zip_attachment_in_msg_is_recursed():
    pdf = create_valid_pdf(pages=1)
    inner = _zip_bytes({"m.pdf": pdf})

    from msg_fixture import msg
    struct = archives.extract_email_to_structure(msg("Mit Zip", "Text", [("anhang.zip", inner)]))

    folder = next((n for n in _walk(struct) if n.get("name") == "anhang.zip"), None)
    assert folder is not None and "children" in folder
    assert any(c.get("name") == "m.pdf" for c in _walk(folder["children"]))


# ------------------------------------------------------------- depth bounding
def test_recursion_is_depth_bounded():
    pdf = create_valid_pdf(pages=1)
    blob = _zip_bytes({"doc.pdf": pdf})
    # wrap far deeper than _ARCHIVE_MAX_DEPTH so the limit must trigger
    for i in range(_max_depth() + 3):
        blob = _zip_bytes({f"lvl{i}.zip": blob})

    struct = archives.extract_zip_to_structure(blob)
    names = [n["name"] for n in _walk(struct)]
    assert any("zu tief verschachtelt" in n for n in names)


def _max_depth() -> int:
    return getattr(archives, "_ARCHIVE_MAX_DEPTH")


def test_depth_limit_constant_exists_and_is_sane():
    # The shared byte/member budget bounds the total work; the depth only stops
    # zip-quines, so a deep limit stays safe. 10 = real-world mail/archive chains.
    d = _max_depth()
    assert isinstance(d, int) and 1 <= d <= 10


def _zip_chain(nested: int) -> bytes:
    """A top-level zip holding lvl1.zip › … › lvl<nested>.zip; the innermost holds doc.pdf."""
    blob = _zip_bytes({"doc.pdf": create_valid_pdf(pages=1)})
    for i in range(nested, 0, -1):
        blob = _zip_bytes({f"lvl{i}.zip": blob})
    return blob


def test_ten_nested_levels_are_opened_the_eleventh_is_not():
    names = [n["name"] for n in _walk(archives.extract_zip_to_structure(_zip_chain(10)))]
    assert "doc.pdf" in names and not any("zu tief" in n for n in names)

    names = [n["name"] for n in _walk(archives.extract_zip_to_structure(_zip_chain(11)))]
    assert "doc.pdf" not in names
    assert "lvl11.zip – nicht importierbar (zu tief verschachtelt)" in names


# --------------------------------------------- shared budget (no compounding)
def _deflated_zip_bytes(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, payload in members.items():
            z.writestr(name, payload)
    return buf.getvalue()


def test_decoded_byte_budget_is_shared_across_nesting(monkeypatch):
    # Each PDF is padded so its DECODED size P dominates, while the deflated inner
    # zip blobs stay tiny. Otherwise the outer zip's read of a nested blob (capped by
    # the remaining budget) would trip before the budget logic under test runs.
    pdf = create_valid_pdf(pages=1) + b"%" + b"0" * 20000
    p = len(pdf)
    inner1 = _deflated_zip_bytes({"one.pdf": pdf})
    inner2 = _deflated_zip_bytes({"two.pdf": pdf})
    outer = _zip_bytes({"i1.zip": inner1, "i2.zip": inner2})
    # precondition: the blobs fit comfortably inside the budget reads below
    assert max(len(inner1), len(inner2)) < p // 4

    # Budget = one PDF + half a PDF. Nested blobs are not charged themselves (their
    # members are). i1's pdf consumes P; i2 (P bytes, only P//2 left) is refused as a
    # whole by the per-container pre-check → degraded, not raised. Exactly one PDF
    # survives. Per-call budgets would reset for each nested call and import BOTH.
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", p + p // 2)
    struct = archives.extract_zip_to_structure(outer)
    leaves = _pdf_leaves(struct)
    assert [n["name"] for n in leaves] == ["one.pdf"]
    assert any("nicht importierbar" in n["name"] for n in _walk(struct))

    # Control: with a large budget the same input imports BOTH PDFs, no degradation.
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 10 * p)
    struct = archives.extract_zip_to_structure(outer)
    assert sorted(n["name"] for n in _pdf_leaves(struct)) == ["one.pdf", "two.pdf"]
    assert not any("nicht importierbar" in n["name"] for n in _walk(struct))


def test_shared_member_budget_bounds_total(monkeypatch):
    # 2 inner zips, each 2 members; a shared member cap of 3 can't admit all 4.
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 3)
    pdf = create_valid_pdf(pages=1)
    inner1 = _zip_bytes({"a.pdf": pdf, "b.pdf": pdf})
    inner2 = _zip_bytes({"c.pdf": pdf, "d.pdf": pdf})
    outer = _zip_bytes({"i1.zip": inner1, "i2.zip": inner2})

    struct = archives.extract_zip_to_structure(outer)
    # fewer than the 4 leaf PDFs are materialized, and a limit marker appears.
    assert len(_pdf_leaves(struct)) < 4
    assert any("Limit überschritten" in n["name"] for n in _walk(struct))


# -------------------------------------------- nested container that is corrupt
def test_corrupt_nested_zip_degrades_not_raises():
    # A bogus inner ".zip" must degrade to "nicht importierbar", not abort the import.
    outer = _zip_bytes({"good.pdf": create_valid_pdf(pages=1),
                        "bad.zip": b"PK-not-really-a-zip"})
    struct = archives.extract_zip_to_structure(outer)
    assert any(n["name"].startswith("bad.zip") and "nicht importierbar" in n["name"]
               for n in _walk(struct))
    # the sibling good.pdf still imported
    assert any(n.get("name") == "good.pdf" for n in _pdf_leaves(struct))
