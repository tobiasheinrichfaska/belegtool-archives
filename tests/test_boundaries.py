# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Boundary (off-by-one) invariants of the bomb / depth / member / input caps in archives.py.

Every test pins a limit EXACTLY: the value equal to the cap is accepted, cap + 1 is refused. Caps are scaled down by
monkeypatching the module constants; verdicts and counters only, no wall clock."""
import gzip
import io
import struct
import tarfile
import zipfile

import pytest

from belegtool_archives import archives


def _passthrough(content: bytes, name: str) -> io.BytesIO:
    return io.BytesIO(content)


KW = {"convert_member": _passthrough}


def _pdf(n: int) -> bytes:
    """A 'PDF' of exactly n bytes (n >= 8)."""
    return b"%PDF-1.4" + b"0" * (n - 8)


def _zip(files, method=zipfile.ZIP_DEFLATED, comment=b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, content in files:
            z.writestr(name, content)
        z.comment = comment
    return buf.getvalue()


def _forge_declared_size(data: bytes, name: str, new_size: int) -> bytes:
    """Overwrite the uncompressed size declared in the central directory entry of ``name``."""
    b = bytearray(data)
    i = b.find(b"PK\x01\x02")
    while i >= 0:
        nlen = struct.unpack_from("<H", b, i + 28)[0]
        if bytes(b[i + 46:i + 46 + nlen]) == name.encode():
            struct.pack_into("<I", b, i + 24, new_size)
            return bytes(b)
        i = b.find(b"PK\x01\x02", i + 4)
    raise AssertionError("entry not found")


def _corrupt_deflate_stream(data: bytes, name: str) -> bytes:
    """Replace the deflate payload of ``name`` by an invalid block (zlib.error on the first read)."""
    info = zipfile.ZipFile(io.BytesIO(data)).getinfo(name)
    start = info.header_offset + 30 + len(info.filename.encode())
    b = bytearray(data)
    b[start:start + info.compress_size] = b"\xff" * info.compress_size
    return bytes(b)


def _plain_tar(members) -> bytes:
    """Minimal plain tar: 512-byte headers, padded data, two zero end blocks (no 10 KiB record padding)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(content)
            tf.addfile(ti, io.BytesIO(content))
    raw = buf.getvalue()
    used = sum(512 + -(-len(c) // 512) * 512 for _, c in members) + 1024
    return raw[:used]


def _names(children):
    return [c["name"] for c in children]


def _find(children, name):
    for c in children:
        if c["name"] == name:
            return c
    raise AssertionError(f"{name!r} not in {_names(children)!r}")


@pytest.fixture
def caps(monkeypatch):
    """Scale the caps: byte cap, member cap, work factor, input factor (all read lazily by the module)."""
    def apply(max_bytes=None, max_members=None, work_factor=None, input_factor=50):
        if max_bytes is not None:
            monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", max_bytes)
        if max_members is not None:
            monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", max_members)
        if work_factor is not None:
            monkeypatch.setattr(archives, "_ARCHIVE_WORK_FACTOR", work_factor)
        monkeypatch.setattr(archives, "_ARCHIVE_MAX_INPUT_BYTES_FACTOR", input_factor)
    return apply


# ---------------------------------------------------------------- #4 total folder depth

def _depth_of_leaf(children, leaf_name):
    """(folder levels above the leaf, leaf node name) of the single chain down to a leaf containing 'content'."""
    levels = 0
    cur = children
    while True:
        assert len(cur) == 1
        node = cur[0]
        if "content" in node:
            return levels, node["name"]
        levels += 1
        cur = node["children"]


def test_path_with_exactly_max_total_folder_levels_is_kept_and_one_more_is_folded(monkeypatch):
    """A member path of 120 parts (119 folders + leaf) keeps its leaf name; 121 parts fold the overflow into the leaf
    so the folder depth never exceeds 119 (_MAX_TOTAL_FOLDER_DEPTH = 120 counts the leaf level)."""
    monkeypatch.setattr(archives, "_MAX_PATH_DEPTH", 500)  # lift the per-member cap so the TOTAL cap binds
    p120 = "/".join([f"d{i}" for i in range(119)] + ["f.pdf"])
    levels, leaf = _depth_of_leaf(archives.extract_zip_to_structure(_zip([(p120, _pdf(20))]), **KW), "f.pdf")
    assert (levels, leaf) == (119, "f.pdf")
    p121 = "/".join([f"d{i}" for i in range(120)] + ["f.pdf"])
    levels, leaf = _depth_of_leaf(archives.extract_zip_to_structure(_zip([(p121, _pdf(20))]), **KW), "f.pdf")
    assert (levels, leaf) == (119, "d119_f.pdf")


def test_nested_archives_open_down_to_level_119_and_stub_level_120(monkeypatch):
    """Container nesting is followed while folder_depth + 1 < 120: c119.zip still opens, c120.zip becomes the
    'zu tief verschachtelt' stub (the nesting-depth cap is lifted so only the total folder-depth cap binds)."""
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_DEPTH", 1000)
    content = _zip([("leaf.pdf", _pdf(20))])  # content of c120.zip
    for k in range(119, -1, -1):  # content of c{k}.zip (k = 0: the top-level archive)
        content = _zip([(f"c{k + 1}.zip", content)], method=zipfile.ZIP_STORED)
    tree = archives.extract_zip_to_structure(content, **KW)
    cur = tree
    for k in range(1, 120):
        node = _find(cur, f"c{k}.zip")
        cur = node["children"]
    assert _names(cur) == ["c120.zip – nicht importierbar (zu tief verschachtelt)"]
    assert cur[0]["children"] == []


# ---------------------------------------------------------------- #5 declared entry pre-check

def _forge_declared_entries(data: bytes, count: int) -> bytes:
    b = bytearray(data)
    i = b.rfind(b"PK\x05\x06")
    struct.pack_into("<H", b, i + 8, count)
    struct.pack_into("<H", b, i + 10, count)
    return bytes(b)


def test_declared_entry_count_of_exactly_ten_times_max_members_passes_the_precheck(caps):
    """The EOCD pre-check refuses only declared > 10 * max_members: exactly 10 * max passes, 10 * max + 1 is refused."""
    caps(max_members=3)
    base = _zip([("a.pdf", _pdf(20))])
    tree = archives.extract_zip_to_structure(_forge_declared_entries(base, 30), **KW)
    assert _names(tree) == ["a.pdf"]
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(_forge_declared_entries(base, 31), **KW)


# ---------------------------------------------------------------- #6 member count

def test_zip_with_exactly_max_members_imports_all_and_one_more_is_refused(caps):
    """max_members files import completely; max_members + 1 files are refused with 'zu viele Einträge'."""
    caps(max_members=3)
    files = [(f"f{i}.pdf", _pdf(20)) for i in range(4)]
    tree = archives.extract_zip_to_structure(_zip(files[:3]), **KW)
    assert sorted(_names(tree)) == ["f0.pdf", "f1.pdf", "f2.pdf"]
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(_zip(files), **KW)


# ---------------------------------------------------------------- #7 declared total vs. room

def test_zip_whose_declared_total_equals_the_byte_cap_is_accepted_and_cap_plus_one_refused(caps):
    """A single member of exactly the byte cap imports (declared total == read_room is not 'over'); cap + 1 is refused."""
    caps(max_bytes=100)
    tree = archives.extract_zip_to_structure(_zip([("a.pdf", _pdf(100))]), **KW)
    assert "content" in _find(tree, "a.pdf")
    with pytest.raises(ValueError):
        archives.extract_zip_to_structure(_zip([("a.pdf", _pdf(101))]), **KW)


# ---------------------------------------------------------------- #9 zero room left

def test_member_starting_with_zero_room_degrades_to_a_limit_stub(caps):
    """After a member filled the byte cap exactly, the next (empty) member starts with read_room == 0 and degrades to
    'Limit überschritten' (a stub, no exception); it must not be read on and fail for another reason."""
    caps(max_bytes=100)
    tree = archives.extract_zip_to_structure(_zip([("a.pdf", _pdf(100)), ("b.pdf", b"")]), **KW)
    assert "content" in _find(tree, "a.pdf")
    assert _names(tree)[1] == "b.pdf – nicht importierbar (Limit überschritten)"


# ---------------------------------------------------------------- #11 reservation settled

def test_reservation_of_an_overdeclared_member_is_settled_to_its_real_size(caps):
    """A member declaring 90 % of the cap but delivering 10 bytes is charged 10 after reading, so the following nested
    container still gets its room (settle line: take_bytes(got - reserve))."""
    caps(max_bytes=1000)
    n = _zip([("m.pdf", _pdf(500))])
    outer = _zip([("a.pdf", _pdf(10)), ("n.zip", n)], method=zipfile.ZIP_STORED)
    outer = _forge_declared_size(outer, "a.pdf", 1000 - len(n) - 10)
    tree = archives.extract_zip_to_structure(outer, **KW)
    assert "content" in _find(tree, "a.pdf")
    assert _names(_find(tree, "n.zip")["children"]) == ["m.pdf"]


def test_reservation_of_a_member_failing_mid_stream_is_refunded(caps):
    """A member with an over-declared size whose deflate stream is broken (zlib.error, not a CRC failure) refunds its
    reservation, so the following nested container still gets its room (take_bytes(got - reserve) in the except path)."""
    caps(max_bytes=1000)
    n = _zip([("m.pdf", _pdf(500))])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        zi = zipfile.ZipInfo("a.pdf")
        zi.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(zi, _pdf(50))
        zi2 = zipfile.ZipInfo("n.zip")
        zi2.compress_type = zipfile.ZIP_STORED
        z.writestr(zi2, n)
    outer = _corrupt_deflate_stream(buf.getvalue(), "a.pdf")
    outer = _forge_declared_size(outer, "a.pdf", 1000 - len(n) - 10)
    tree = archives.extract_zip_to_structure(outer, **KW)
    assert "nicht importierbar" in _find_prefix(tree, "a.pdf")["name"]
    assert _names(_find(tree, "n.zip")["children"]) == ["m.pdf"]


def _find_prefix(children, prefix):
    for c in children:
        if c["name"].startswith(prefix):
            return c
    raise AssertionError(f"{prefix!r} not in {_names(children)!r}")


# ---------------------------------------------------------------- #12 exactly fills the remaining room

def test_member_that_exactly_fills_the_remaining_room_is_accepted(caps):
    """A member whose real size equals the remaining room (here: work-bound after a refunded nested container, with the
    declared total strictly below the cap) is accepted; got == remaining is not an overflow."""
    cap = 3000
    caps(max_bytes=cap, work_factor=1)
    n = _zip([("m.pdf", _pdf(100))])
    s = cap - len(n) - 100
    outer = _zip([("n.zip", n), ("b.pdf", _pdf(s))], method=zipfile.ZIP_STORED)
    tree = archives.extract_zip_to_structure(outer, **KW)
    assert len(_find(tree, "b.pdf")["content"].getbuffer()) == s
    assert _names(_find(tree, "n.zip")["children"]) == ["m.pdf"]


# ---------------------------------------------------------------- #14 inflated tar exactly at the limit

def _tgz_of_size_class():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("f.pdf")
        ti.size = 40
        tf.addfile(ti, io.BytesIO(_pdf(40)))
    gz = buf.getvalue()
    return gz, len(gzip.decompress(gz))


def test_tgz_inflating_to_exactly_the_limit_is_accepted_and_one_byte_less_room_refused(caps):
    """A .tgz whose inflated stream is exactly the byte cap imports; with a cap one byte smaller it is refused."""
    gz, inflated = _tgz_of_size_class()
    caps(max_bytes=inflated)
    tree = archives.extract_tar_to_structure(gz, **KW)
    assert "content" in _find(tree, "f.pdf")
    caps(max_bytes=inflated - 1)
    with pytest.raises(ValueError, match="überschreitet"):
        archives.extract_tar_to_structure(gz, **KW)


# ---------------------------------------------------------------- #16 work charged by _inflate_tar_stream

_TAR = _plain_tar([("p.pdf", _pdf(1024))])  # 2560 bytes


def test_inflated_tar_stream_is_charged_as_work(caps):
    """With work cap == byte cap, three nested .tgz that each inflate to L bytes exhaust the WORK budget (the inflated
    stream is charged once to work on success) before the byte budget: the third degrades with the work message."""
    L = len(_TAR)
    tgz = gzip.compress(_TAR, mtime=0)
    g = len(tgz)
    caps(max_bytes=3 * L + 3 * g + 1000, work_factor=1)
    outer = _zip([(f"t{i}.tgz", tgz) for i in (1, 2, 3)], method=zipfile.ZIP_STORED)
    tree = archives.extract_zip_to_structure(outer, **KW)
    assert _names(_find(tree, "t1.tgz")["children"]) == ["p.pdf"]
    assert _names(_find(tree, "t2.tgz")["children"]) == ["p.pdf"]
    assert "Gesamtmenge" in _find_prefix(tree, "t3.tgz")["name"]
    assert "nicht importierbar" in _find_prefix(tree, "t3.tgz")["name"]


def test_overflowing_tar_stream_charges_work_so_siblings_degrade(caps):
    """A .tgz bomb that overflows the room charges its inflation work (not bytes): afterwards the work budget is spent
    and the next sibling member degrades to 'Limit überschritten' instead of being imported."""
    cap = 5000
    caps(max_bytes=cap, work_factor=1)
    bomb = gzip.compress(b"\0" * (cap + 1000), mtime=0)
    outer = _zip([("bomb.tgz", bomb), ("b.pdf", _pdf(100))], method=zipfile.ZIP_STORED)
    tree = archives.extract_zip_to_structure(outer, **KW)
    assert "nicht importierbar" in _find_prefix(tree, "bomb.tgz")["name"]
    assert _find_prefix(tree, "b.pdf")["name"] == "b.pdf – nicht importierbar (Limit überschritten)"


def test_truncated_tar_stream_charges_work_so_siblings_degrade(caps):
    """A truncated .tgz that already inflated 9000 bytes is charged to the work budget as well as the byte budget; the
    byte budget alone would still leave room for the next sibling, the work budget does not."""
    plain = b"\0" * 9000
    truncated = gzip.compress(plain, mtime=0)[:-8]  # cut the CRC/ISIZE trailer
    g = len(truncated)
    caps(max_bytes=9000 + g + 1024, work_factor=1)  # work: g + 1024 (stream) + 9000 spends it exactly (never beyond)
    outer = _zip([("cut.tgz", truncated), ("b.pdf", _pdf(300))], method=zipfile.ZIP_STORED)
    tree = archives.extract_zip_to_structure(outer, **KW)
    assert "unvollständig" in _find_prefix(tree, "cut.tgz")["name"]
    assert _find_prefix(tree, "b.pdf")["name"] == "b.pdf – nicht importierbar (Limit überschritten)"


# ---------------------------------------------------------------- #22 raw input cap

@pytest.mark.parametrize("form", ["bytes", "bytearray", "bytesio", "path"])
def test_input_of_exactly_the_cap_is_accepted_and_cap_plus_one_refused(caps, tmp_path, form):
    """The raw input cap refuses only len > cap: a container of exactly cap bytes imports, cap + 1 raises 'zu groß'
    (bytes, bytearray, BytesIO and file path)."""
    size = 400
    caps(max_bytes=size, input_factor=1)
    exact = _zip([("a.pdf", _pdf(20))], comment=b"x" * (size - len(_zip([("a.pdf", _pdf(20))]))))
    over = _zip([("a.pdf", _pdf(20))], comment=b"x" * (size + 1 - len(_zip([("a.pdf", _pdf(20))]))))
    assert (len(exact), len(over)) == (size, size + 1)

    def wrap(raw):
        if form == "bytes":
            return raw
        if form == "bytearray":
            return bytearray(raw)
        if form == "bytesio":
            return io.BytesIO(raw)
        p = tmp_path / f"c{len(raw)}.zip"
        p.write_bytes(raw)
        return str(p)

    assert _names(archives.extract_zip_to_structure(wrap(exact), **KW)) == ["a.pdf"]
    with pytest.raises(ValueError, match="zu groß"):
        archives.extract_zip_to_structure(wrap(over), **KW)


# ---------------------------------------------------------------- #23 / #24 e-mail header budgets

def _two_values(total: int):
    """Subject + Date header VALUES whose sizes add up to exactly ``total`` characters."""
    n1 = total // 2
    return "a" * n1, "b" * (total - n1)


def test_parsed_header_fetches_totalling_exactly_the_budget_pass_and_one_more_unit_is_refused(monkeypatch):
    """ADAPTED (cost model): the summed model cost of all structured fetches may equal _EML_COST_BUDGET; one unit more is
    refused (counted by the per-mail guarded header factory, where the stdlib parses)."""
    subject, date = _two_values(100)
    total = archives._header_cost("subject", subject) + archives._header_cost("date", date)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", total)
    reg = archives._GuardedHeaderRegistry()
    reg("Subject", subject)
    reg("Date", date)
    monkeypatch.setattr(archives, "_EML_COST_BUDGET", total - 1)
    reg = archives._GuardedHeaderRegistry()
    reg("Subject", subject)
    with pytest.raises(ValueError, match="zu viele Kopfzeilen"):
        reg("Date", date)
    raw = b"Subject: " + subject.encode() + b"\r\nDate: " + date.encode() + b"\r\n\r\nbody\r\n"
    with pytest.raises(ValueError, match="zu viele Kopfzeilen"):          # end to end: both headers are read
        archives.extract_email_to_structure(raw)


def test_content_type_value_with_exactly_the_group_cap_passes_and_one_more_char_is_refused():
    """ADAPTED (the ';' count cap is subsumed by the cost model): a parsed value may be exactly _EML_MAX_HEADER_GROUP
    chars long (the per-value cap); one more is refused. The budget is raised so only the cap decides."""
    cap = archives._EML_MAX_HEADER_GROUP
    reg = archives._GuardedHeaderRegistry()
    prefix = "text/plain; a="
    reg("Content-Type", prefix + "x" * (cap - len(prefix)))
    with pytest.raises(ValueError, match=r"zu langen Kopfzeilenblock \(> 16 KiB\)"):
        reg("Content-Type", prefix + "x" * (cap - len(prefix) + 1))
