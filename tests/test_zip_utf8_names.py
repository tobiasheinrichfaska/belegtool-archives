"""ZIP member names: macOS / Unix zippers write UTF-8 names without the UTF-8 flag (bit 11),
which zipfile then reads as cp437 ("Beläg" -> "Bel├ñg"). Real cp437/cp850 names must stay."""

import io
import unicodedata
import zipfile

import pytest

from belegtool_archives.archives import extract_zip_to_structure

PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
UNIX, DOS = 3, 0


def _zip(raw_name: bytes, create_system: int) -> bytes:
    """A ZIP whose member name is exactly ``raw_name``, UTF-8 flag not set."""
    placeholder = "X" * len(raw_name)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo(placeholder)
        info.create_system = create_system
        z.writestr(info, PDF)
    data = buf.getvalue()
    assert data.count(placeholder.encode("ascii")) == 2  # local header + central directory
    return data.replace(placeholder.encode("ascii"), raw_name)


def _names(data: bytes):
    out = []

    def walk(nodes):
        for node in nodes:
            out.append(node["name"])
            walk(node.get("children", []))

    walk(extract_zip_to_structure(data))
    return out


@pytest.mark.parametrize("name", ["Beläg.pdf", "Überweisung €.pdf",
                                  unicodedata.normalize("NFD", "Müller.pdf"), "Счёт.pdf"])
def test_utf8_name_without_flag_from_a_unix_zipper(name):
    assert _names(_zip(name.encode("utf-8"), UNIX)) == [name]


def test_utf8_folder_names_are_recovered_too():
    assert _names(_zip("Büro/Beläg.pdf".encode("utf-8"), UNIX)) == ["Büro", "Beläg.pdf"]


@pytest.mark.parametrize("codec,name", [("cp437", "Beläg.pdf"), ("cp437", "Müller Öl.pdf"),
                                        ("cp437", "façade ñ.pdf"), ("cp850", "ÄÖÜ äöü ß.pdf")])
@pytest.mark.parametrize("system", [DOS, UNIX])
def test_real_dos_codepage_names_are_not_reinterpreted(codec, name, system):
    raw = name.encode(codec)
    assert _names(_zip(raw, system)) == [raw.decode("cp437")]


def test_a_dos_made_entry_is_never_reinterpreted():
    """"├ñ" is valid UTF-8 as bytes: on a DOS/Windows entry the ZIP specification wins."""
    assert _names(_zip("Beläg.pdf".encode("utf-8"), DOS)) == ["Bel├ñg.pdf"]


def test_bytes_decoding_to_control_characters_stay_cp437():
    raw = b"a\xc2\x85b.pdf"  # valid UTF-8 for U+0085, which no file name carries
    assert _names(_zip(raw, UNIX)) == [raw.decode("cp437")]
