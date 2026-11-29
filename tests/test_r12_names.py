# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""R12-1: a GENERATED entry name (``Anhang…``, ``Bild_…``, ``<subject> (Teil n)…``) never equals another entry name of the
same mail, compared case-insensitively - whichever part comes first, and also when a real name only receives its
extension later. Real names are never changed (two real parts with one name stay two entries)."""
import collections
import io
import random
import re

import pytest

from belegtool_archives import extract_email_to_structure

P = b"JVBERi0xLjQK"                       # base64 of "%PDF-1.4\n"
PNG = b"iVBORw0KGgoAAAANSUhEUg=="         # base64 of the PNG signature + a few bytes


def _conv(content, name):
    return io.BytesIO(b"%PDF")


def _mail(parts, subject="Hallo", body=True):
    s = (f"From: a@b\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n").encode()
    if body:
        s += b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
    for h in parts:
        payload = PNG if "image/png" in h else P
        s += b"--B\r\n" + h.encode() + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + payload + b"\r\n"
    return s + b"--B--\r\n"


def _names(parts, **kw):
    return [c["name"] for c in extract_email_to_structure(_mail(parts, **kw), convert_member=_conv)]


def _unique(names):
    low = [n.lower() for n in names]
    return len(low) == len(set(low))


def test_real_name_without_extension_gets_its_extension_before_generated_names_are_chosen():
    names = _names(['Content-Type: application/pdf; name="Anhang"\r\nContent-Disposition: attachment', "Content-Type: application/pdf"])
    assert _unique(names), names
    assert names[1:] == ["Anhang.pdf", "Anhang 2.pdf"], names


def test_extension_found_by_the_bytes_is_reserved_too():
    names = _names(['Content-Type: application/octet-stream; name="Anhang"\r\nContent-Disposition: attachment',
                    "Content-Type: application/pdf"])
    assert _unique(names), names


def test_real_name_in_other_case_still_blocks_the_generated_one():
    names = _names(['Content-Type: application/pdf; name="ANHANG"\r\nContent-Disposition: attachment', "Content-Type: application/pdf"])
    assert _unique(names), names


def test_description_name_does_not_collide_with_an_extensionless_real_name():
    names = _names(["Content-Type: application/pdf\r\nContent-Description: Rechnung.pdf",
                    'Content-Type: application/pdf; name="Rechnung"\r\nContent-Disposition: attachment'])
    assert _unique(names), names


@pytest.mark.parametrize("ctype,ext", [("text/plain", ".txt"), ("text/html", ".html")])
def test_generated_name_does_not_collide_with_the_body_entry(ctype, ext):
    names = _names([f"Content-Type: {ctype}\r\nContent-Disposition: attachment"], subject="Anhang", body=False)
    assert names[0] == "Anhang.txt" and _unique(names), names


def test_inline_images_without_cid_get_distinct_names():
    names = _names(["Content-Type: image/png\r\nContent-Disposition: inline"] * 2)
    assert _unique(names) and names[1:] == ["Bild_inline.png", "Bild_inline 2.png"], names


def test_inline_images_with_the_same_cid_get_distinct_names():
    names = _names(["Content-Type: image/png\r\nContent-ID: <x>"] * 3)
    assert _unique(names) and names[1:] == ["Bild_x.png", "Bild_x 2.png", "Bild_x 3.png"], names


def test_numbering_is_per_name_not_shared_between_stems():
    names = _names(["Content-Type: image/png\r\nContent-ID: <x>", "Content-Type: image/png\r\nContent-ID: <x>",
                    "Content-Type: image/png\r\nContent-ID: <y>", "Content-Type: application/pdf", "Content-Type: application/pdf"])
    assert names[1:] == ["Bild_x.png", "Bild_x 2.png", "Bild_y.png", "Anhang.pdf", "Anhang 2.pdf"], names


def test_generated_image_name_yields_to_a_real_one():
    names = _names(['Content-Type: image/png; name="Bild_x.png"\r\nContent-Disposition: attachment', "Content-Type: image/png\r\nContent-ID: <x>"])
    assert _unique(names) and names[1] == "Bild_x.png", names


def test_extra_text_part_yields_to_a_real_name():
    names = _names(['Content-Type: text/plain; name="Hallo (Teil 2).txt"\r\nContent-Disposition: attachment',
                    "Content-Type: text/plain"], body=True)
    assert _unique(names), names


def test_real_duplicates_are_kept_as_they_are():
    """Class d (documented): the names of REAL parts are never changed - two `invoice.pdf` stay two entries."""
    names = _names(['Content-Type: application/pdf; name="invoice.pdf"\r\nContent-Disposition: attachment'] * 2)
    assert names[1:] == ["invoice.pdf", "invoice.pdf"], names


# --- property: random mails, no collision unless two REAL names are equal -------------------------------------------------
_SHAPES = [
    "Content-Type: application/pdf",
    "Content-Type: application/octet-stream",
    "Content-Type: application/pdf\r\nContent-Description: Rechnung.pdf",
    "Content-Type: application/pdf\r\nContent-Description: anhang.pdf",
    "Content-Type: application/pdf\r\nContent-Description: Anhang 2.pdf",
    'Content-Type: application/pdf; name="Anhang"\r\nContent-Disposition: attachment',
    'Content-Type: application/pdf; name="anhang.PDF"\r\nContent-Disposition: attachment',
    'Content-Type: application/pdf; name="Rechnung"\r\nContent-Disposition: attachment',
    'Content-Type: application/pdf; name="Rechnung.pdf"\r\nContent-Disposition: attachment',
    'Content-Type: application/pdf; name="Anhang 2.pdf"\r\nContent-Disposition: attachment',
    'Content-Type: application/octet-stream; name="Anhang"\r\nContent-Disposition: attachment',
    'Content-Type: application/octet-stream; name="Anhang 2"\r\nContent-Disposition: attachment',
    'Content-Type: image/png; name="Bild_x.png"\r\nContent-Disposition: attachment',
    'Content-Type: image/png; name="Bild_inline"\r\nContent-Disposition: attachment',
    'Content-Type: text/plain; name="Hallo (Teil 2).txt"\r\nContent-Disposition: attachment',
    "Content-Type: text/plain\r\nContent-Disposition: attachment",
    "Content-Type: text/plain",
    "Content-Type: text/html",
    "Content-Type: text/csv",
    "Content-Type: image/png\r\nContent-ID: <x>",
    "Content-Type: image/png\r\nContent-ID: <X>\r\nContent-Disposition: inline",
    "Content-Type: image/png\r\nContent-Disposition: inline",
    "Content-Type: image/png",
]


def _family(h):
    m = re.search(r'name="([^"]+)"', h)
    return m.group(1).lower().rsplit(".", 1)[0] if m else None


@pytest.mark.parametrize("seed", [1, 2])
def test_random_mails_never_collide(seed):
    rnd = random.Random(seed)
    for _ in range(300):
        parts = []
        for _ in range(rnd.randint(2, 6)):
            h = rnd.choice(_SHAPES)
            if _family(h) is not None and _family(h) in [_family(q) for q in parts]:
                continue                                  # two REAL names of one family: out of scope (class d)
            parts.append(h)
        subject = rnd.choice(("Hallo", "Anhang", "Bild_x"))
        names = _names(parts, subject=subject, body=rnd.random() < 0.7)
        dup = [n for n, c in collections.Counter(x.lower() for x in names).items() if c > 1]
        # a real part named like the body ("Hallo (Teil 2).txt" cannot equal "Hallo.txt") is excluded by construction
        assert not dup, (subject, parts, names)
