# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 14: zip refusals outside the declared-size pre-check, folder-collision name cap, tar stream cap order,
mixed-type multi-stream tar, zip error reasons, converter buffer normalisation, MSG attachment names, RTF \\u range."""
import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zipfile

import pytest

from belegtool_archives import archives, names as names_mod
from belegtool_archives.rtf_deencap import deencapsulate
from helpers import create_valid_pdf
from msg_fixture import message_tree, msg

PDF = create_valid_pdf(1)


def _walk(nodes):
    for n in nodes:
        yield n
        yield from _walk(n.get("children", []))


def _names(nodes):
    return [n["name"] for n in _walk(nodes)]


def _zip(files, compress=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compress) as z:
        for n, c in files:
            z.writestr(n, c)
    return buf.getvalue()


def _tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for n, c in files:
            ti = tarfile.TarInfo(n)
            ti.size = len(c)
            t.addfile(ti, io.BytesIO(c))
    return buf.getvalue()


def _patch_zip(data: bytes, member: str, *, method=None, flags=None, usize=None) -> bytes:
    """Rewrite header fields of ONE member (central directory; local header too for method/flags)."""
    b = bytearray(data)
    nm = member.encode()
    cd = bytes(b).index(b"PK\x01\x02" + b"", 0)
    while True:
        fnlen = struct.unpack_from("<H", b, cd + 28)[0]
        extra = struct.unpack_from("<H", b, cd + 30)[0]
        comment = struct.unpack_from("<H", b, cd + 32)[0]
        if bytes(b[cd + 46:cd + 46 + fnlen]) == nm:
            break
        cd += 46 + fnlen + extra + comment
    off = struct.unpack_from("<I", b, cd + 42)[0]
    if method is not None:
        struct.pack_into("<H", b, cd + 10, method)
        struct.pack_into("<H", b, off + 8, method)
    if flags is not None:
        struct.pack_into("<H", b, cd + 8, flags)
        struct.pack_into("<H", b, off + 6, flags)
    if usize is not None:
        struct.pack_into("<I", b, cd + 24, usize)
    return bytes(b)


# ------------------------------------------------------------------ 1) refused members stay out of the declared sum
def _spy_open(monkeypatch):
    opened = []
    orig = zipfile.ZipFile.open

    def spy(self, name, *a, **kw):
        opened.append(getattr(name, "filename", name))
        return orig(self, name, *a, **kw)

    monkeypatch.setattr(zipfile.ZipFile, "open", spy)
    return opened


def test_unsupported_method_member_is_not_counted_in_declared_precheck(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1 << 20)
    raw = _zip([("ok1.pdf", PDF), ("huge.pdf", b"\0" * (1100 * 1024)), ("ok2.pdf", PDF)])
    raw = _patch_zip(raw, "huge.pdf", method=12)
    opened = _spy_open(monkeypatch)
    names = [n["name"] for n in archives.extract_zip_to_structure(raw)]
    assert names == ["ok1.pdf", "huge.pdf – nicht importierbar (nicht unterstütztes Komprimierverfahren (12))",
                     "ok2.pdf"]
    assert "huge.pdf" not in opened and opened == ["ok1.pdf", "ok2.pdf"]


def test_encrypted_member_is_refused_unread_and_not_counted():
    raw = _zip([("ok1.pdf", PDF), ("geheim.pdf", b"\0" * 1000), ("ok2.pdf", PDF)])
    raw = _patch_zip(raw, "geheim.pdf", flags=1, usize=600 * 1024 * 1024)  # declared above the real 500 MB cap
    names = [n["name"] for n in archives.extract_zip_to_structure(raw)]
    assert names == ["ok1.pdf", "geheim.pdf – nicht importierbar (verschlüsselt (Passwort erforderlich))", "ok2.pdf"]


def test_ratio_suspect_member_is_not_counted_and_never_opened(monkeypatch):
    raw = _zip([("ok1.pdf", PDF), ("bombe.pdf", b"\0" * 1000), ("ok2.pdf", PDF)])
    raw = _patch_zip(raw, "bombe.pdf", usize=600 * 1024 * 1024)
    opened = _spy_open(monkeypatch)
    names = [n["name"] for n in archives.extract_zip_to_structure(raw)]
    assert names == ["ok1.pdf", f"bombe.pdf – nicht importierbar ({archives.ZIP_RATIO_REFUSAL})", "ok2.pdf"]
    assert "bombe.pdf" not in opened


def test_member_refusal_helper_is_the_single_source():
    raw = _zip([("a", b"x"), ("b", b"x")])
    with zipfile.ZipFile(io.BytesIO(_patch_zip(raw, "b", method=14, flags=0))) as z:
        a, b = z.infolist()
        assert archives._member_refusal(a) is None
        assert archives._member_refusal(b) == "nicht unterstütztes Komprimierverfahren (14)"


def test_tar_links_with_forged_size_do_not_count_in_declared_precheck():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        ti = tarfile.TarInfo("ok.pdf")
        ti.size = len(PDF)
        t.addfile(ti, io.BytesIO(PDF))
        for name, kind in (("hard", tarfile.LNKTYPE), ("sym", tarfile.SYMTYPE)):
            li = tarfile.TarInfo(name)
            li.type, li.linkname, li.size = kind, "ok.pdf", 600 * 1024 * 1024
            t.addfile(li)
        fi = tarfile.TarInfo("fifo")
        fi.type, fi.size = tarfile.FIFOTYPE, 600 * 1024 * 1024
        t.addfile(fi)
    names = _names(archives.extract_tar_to_structure(buf.getvalue()))
    assert names == ["ok.pdf", "hard – nicht importierbar (Verknüpfung)", "sym – nicht importierbar (Verknüpfung)"]


# ------------------------------------------------------------------ 2) folder-collision suffix is capped
LONG = "A" * 146 + ".zip"


@pytest.mark.parametrize("folder_first", [True, False])
def test_folder_collision_suffix_is_capped_to_leaf_limit(folder_first):
    inner = _zip([("x.pdf", PDF)])
    files = [(LONG + "/y.pdf", PDF), (LONG, inner)] if folder_first else [(LONG, inner), (LONG + "/y.pdf", PDF)]
    names = _names(archives.extract_zip_to_structure(_zip(files)))
    long_names = [n for n in names if n.startswith("A")]
    assert len(long_names) == 2 and all(len(n) <= archives._MAX_LEAF_NAME for n in long_names)
    assert long_names[0] == LONG and long_names[1] == "A" * 142 + ".zip (2)"


def test_claim_name_caps_plain_folders_too():
    sib = names_mod.Siblings()
    assert names_mod.claim_name(sib, "B" * 150, False, lambda: 150) == "B" * 150
    sib.keys.add(names_mod.sibling_key("B" * 150))
    second = names_mod.claim_name(sib, "B" * 150, False, lambda: 150)
    assert second == "B" * 146 + " (2)" and len(second) == 150


# ------------------------------------------------------------------ 3) tar stream cap before charge
def test_stream_cap_is_checked_before_work_is_charged():
    budget = archives._new_budget()
    with pytest.raises(ValueError, match="zu viele Datenströme"):
        archives._inflate_tar_stream(gzip.compress(b"") * (archives._MAX_TAR_STREAMS + 1), budget)
    assert budget.work == archives._MAX_TAR_STREAMS * archives._STREAM_WORK_COST


def test_stream_flood_does_not_overshoot_a_nearly_spent_work_budget():
    budget = archives._new_budget()
    budget.work = budget.max_work - 20000
    with pytest.raises(ValueError, match="Gesamtmenge"):
        archives.extract_tar_to_structure(gzip.compress(b"") * 1000, _budget=budget)
    assert budget.work <= budget.max_work


# ------------------------------------------------------------------ 4) mixed-type multi-stream tar
_COMP = {"gz": gzip.compress, "bz2": bz2.compress, "xz": lzma.compress}


@pytest.mark.parametrize("first,second", [("gz", "bz2"), ("gz", "xz"), ("bz2", "gz"), ("xz", "gz"), ("xz", "bz2")])
def test_mixed_type_streams_are_read(first, second):
    tar = _tar([("a.pdf", PDF), ("b.pdf", PDF)])
    cut = 512 * 2  # header + one data block of a.pdf
    blob = _COMP[first](tar[:cut]) + _COMP[second](tar[cut:])
    assert _names(archives.extract_tar_to_structure(blob)) == ["a.pdf", "b.pdf"]


@pytest.mark.parametrize("kind", ["gz", "bz2", "xz"])
def test_garbage_after_last_stream_gets_the_end_of_archive_stub(kind):
    blob = _COMP[kind](_tar([("a.pdf", PDF)])) + b"JUNK-JUNK"
    assert _names(archives.extract_tar_to_structure(blob)) == [
        "a.pdf", "<Weitere Daten nach Archivende> – nicht importierbar (ignoriert)"]


@pytest.mark.parametrize("kind", ["gz", "bz2", "xz"])
def test_nul_padding_after_last_stream_is_silent(kind):
    blob = _COMP[kind](_tar([("a.pdf", PDF)])) + b"\0" * 100
    assert _names(archives.extract_tar_to_structure(blob)) == ["a.pdf"]


def test_stream_limit_and_budget_still_apply_to_mixed_streams():
    blob = gzip.compress(_tar([("a.pdf", PDF)])[:1024]) + bz2.compress(_tar([("a.pdf", PDF)])[1024:]) \
        + gzip.compress(b"") * (archives._MAX_TAR_STREAMS + 1)
    with pytest.raises(ValueError, match="zu viele Datenströme"):
        archives.extract_tar_to_structure(blob)


# ------------------------------------------------------------------ 5) zip member error reasons
def test_encrypted_member_reason_is_short_german_text():
    # the flag is honoured before zipfile can raise its repr-carrying RuntimeError
    raw = _patch_zip(_zip([("e.pdf", PDF)]), "e.pdf", flags=1)
    (node,) = archives.extract_zip_to_structure(raw)
    assert node["name"] == "e.pdf – nicht importierbar (verschlüsselt (Passwort erforderlich))"
    assert "ZipInfo" not in node["name"]


@pytest.mark.parametrize("exc,expected", [
    (RuntimeError("File <ZipInfo filename='x' file_size=50> is encrypted, password required for extraction"),
     "verschlüsselt (Passwort erforderlich)"),
    (RuntimeError("something <ZipInfo x> else"), "RuntimeError"),
    (zipfile.BadZipFile("Bad CRC-32 for file 'x'"), "Archiv beschädigt"),
    (NotImplementedError("compression type 99 (<ZipInfo x>)"), "nicht unterstütztes Verfahren"),
    (KeyError("<ZipInfo x>"), "KeyError"),
])
def test_zip_error_reason_is_type_based(exc, expected):
    assert archives._zip_error_reason(exc) == expected


def test_bad_crc_member_stub_has_fixed_reason():
    raw = bytearray(_zip([("k.pdf", PDF)], zipfile.ZIP_STORED))
    raw[raw.index(PDF) + 5] ^= 0xFF  # payload no longer matches the CRC
    (node,) = archives.extract_zip_to_structure(bytes(raw))
    assert node["name"] == "k.pdf – nicht importierbar (Archiv beschädigt)"


# ------------------------------------------------------------------ 6) converter output buffers
def _convert_with(out):
    budget = archives._new_budget()
    budget.convert_member = lambda content, name: out
    return archives._convert(budget, PDF, "x.png")


def _end_bytesio():
    b = io.BytesIO()
    b.write(PDF)
    return b


def _mid_bytesio():
    b = io.BytesIO(PDF)
    b.seek(7)
    return b


class _SubBytesIO(io.BytesIO):
    pass


@pytest.mark.parametrize("make", [
    _end_bytesio, _mid_bytesio,
    lambda: io.BufferedReader(io.BytesIO(PDF)),
    lambda: bytearray(PDF), lambda: memoryview(PDF), lambda: PDF,
    lambda: _SubBytesIO(PDF),
])
def test_convert_returns_plain_bytesio_at_position_zero(make):
    got = _convert_with(make())
    assert type(got) is io.BytesIO and got.tell() == 0 and got.read() == PDF


def test_convert_rewinds_a_plain_bytesio_in_place():
    b = _end_bytesio()
    assert _convert_with(b) is b


def test_unrewound_converter_output_becomes_a_nonempty_leaf():
    def conv(content, name):
        out = io.BytesIO()
        out.write(PDF)
        return out

    (node,) = archives.extract_zip_to_structure(_zip([("a.png", b"png")]), conv)
    assert node["name"] == "a.png" and node["content"].read() == PDF


# ------------------------------------------------------------------ 7) MSG attachment names
def _msg_names(atts):
    return [n["name"] for n in archives.extract_email_to_structure(msg("R", "x", atts))]


@pytest.mark.needs_msg
def test_nameless_msg_attachment_without_mime_tag_gets_bin_extension():
    names = _msg_names([{"name": None, "data": b"\x00\x01payload"}])
    assert "namenloser Anhang 2026-11-29 07-15-42.bin" in names and "Anhang" not in names


@pytest.mark.needs_msg
def test_embedded_msg_name_does_not_burn_the_raw_name():
    inner = message_tree("Innen", "Inneres")
    names = _msg_names([("Bericht", PDF), {"name": "Bericht", "embedded": inner}])
    assert "Bericht" in names and "Bericht.msg" in names and "Bericht (2).msg" not in names


@pytest.mark.needs_msg
def test_embedded_msg_name_claims_only_the_final_name_in_either_order():
    inner = message_tree("Innen", "Inneres")
    names = _msg_names([{"name": "Bericht", "embedded": inner}, ("Bericht", PDF)])
    assert "Bericht.msg" in names and "Bericht" in names and "Bericht (2)" not in names


# ------------------------------------------------------------------ 8) RTF \u range
def _u(n: int, html=False) -> str:
    head = b"\\fromhtml1" if html else b"\\fromtext"
    body = b"{\\rtf1\\ansi" + head + b" \\u" + str(n).encode() + b"?}"
    kind, out = deencapsulate(body)
    return out.decode() if isinstance(out, bytes) else out


@pytest.mark.parametrize("n,expected", [
    (65536, "�"), (70000, "�"), (-40000, "�"), (-32769, "�"),
    (-32768, "耀"), (-1, "￿"), (65535, "￿"), (65, "A"), (0, "\0"),
])
def test_u_outside_signed_16_bit_range_is_replacement_char(n, expected):
    assert _u(n) == expected


def test_u_out_of_range_in_html_mode_is_a_replacement_reference():
    assert _u(70000, html=True) == "&#65533;"


# ------------------------------------------------------------------ 11) boundaries at the REAL constants (no monkeypatch)
def _depth_of(nodes):
    return 1 + max((_depth_of(n["children"]) for n in nodes if "children" in n), default=0)


def test_real_path_depth_limit_23_folders_plus_leaf():
    assert archives._MAX_PATH_DEPTH == 24
    fits = "/".join(f"d{i}" for i in range(23)) + "/x.pdf"        # 24 segments: 23 folders + the leaf
    tree = archives.extract_zip_to_structure(_zip([(fits, PDF)]))
    assert _depth_of(tree) - 1 == 23  # folder levels and _names(tree)[-1] == "x.pdf"
    over = "/".join(f"d{i}" for i in range(24)) + "/x.pdf"        # 25 segments: the overflow folds into the leaf
    tree = archives.extract_zip_to_structure(_zip([(over, PDF)]))
    assert _depth_of(tree) - 1 == 23  # folder levels and _names(tree)[-1] == "d23_x.pdf"


def test_real_parsed_header_cost_just_at_the_budget_passes_and_one_more_unit_is_rejected(monkeypatch):
    # ADAPTED (cost model, integers: exact): the cost is counted where the stdlib parses (the per-mail guarded header
    # factory), not in a raw pre-scan. A fetch whose cost brings the sum exactly to the budget passes; one unit less
    # budget refuses it.
    value = "text/plain; charset=utf-8"
    cost = archives._header_cost("content-type", value)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 5 * cost)
    reg = archives._GuardedHeaderRegistry()
    for _ in range(5):
        reg("Content-Type", value)                                           # exactly at the budget: accepted
    assert reg.cost == 5 * cost
    with pytest.raises(ValueError, match="zu viele Kopfzeilen mit strukturierten Feldern"):
        reg("Content-Type", value)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", 5 * cost - 1)
    reg = archives._GuardedHeaderRegistry()
    with pytest.raises(ValueError, match="zu viele Kopfzeilen mit strukturierten Feldern"):
        for _ in range(5):
            reg("Content-Type", value)
