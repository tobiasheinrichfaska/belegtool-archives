# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r4 R4-8: the limits the README documents are pinned (a silent change of a cap is a behaviour change of the security
boundary) and the edges that no test hit are exercised: ``cap`` and ``cap + 1`` on each side."""
import io
import tarfile

import pytest

from belegtool_archives import archives, limits, msg_reader, rtf_deencap
from mail_support import Rec, flat, PDF
from msg_fixture import cfb, message_tree, msg

KIB, MIB = 1024, 1024 * 1024

_LATIN2_L_STROKE = b"\xc5\x82\r\n"          # 0xB3 decoded as ISO-8859-2 ('ł'), re-encoded as UTF-8


@pytest.mark.parametrize("module, name, value", [
    (archives, "_ARCHIVE_MAX_DEPTH", 10),
    (archives, "_MAX_TOTAL_FOLDER_DEPTH", 120),
    (archives, "_MAX_TAR_HEADERS", 20_000),
    (archives, "_MAX_PATH_DEPTH", 24),
    (archives, "_MAX_HEADER_BYTES", 16 * KIB),
    (archives, "_MAX_REPAIR_PASSES", 4),
    (archives, "_MAX_BOUNDARY_CANDIDATES", 16),
    (limits, "BOMB_CAP_BYTES", 500 * MIB),
    (limits, "BOMB_CAP_ENTRIES", 500),
    (msg_reader, "MAX_BODY_BYTES", 64 * MIB),
    (msg_reader, "MAX_PROPS_BYTES", 2 * MIB),
    (msg_reader, "MAX_ATTACH_PROPS_BYTES", 1 * MIB),
    (msg_reader, "MAX_NAME_BYTES", 64 * KIB),
    (msg_reader, "MAX_RTF_BYTES", 4 * MIB),
    (msg_reader, "MAX_RTF_RAW_BYTES", 8 * MIB),
    (msg_reader, "MAX_RTF_TOTAL_BYTES", 16 * MIB),
    (msg_reader, "MAX_DEENCAP_BYTES", 4 * MIB),
    (msg_reader, "MAX_READ_BYTES", 64 * MIB),
    (rtf_deencap, "_MAX_DEPTH", 500),
])
def test_documented_limits_are_pinned(module, name, value):
    assert getattr(module, name) == value


# --- archive path / header caps -----------------------------------------------------------------------------------------------
def test_member_path_depth_is_capped_and_the_rest_folds_into_the_name():
    split = archives._split_member_path
    assert split("a/b/c/d.pdf", 4) == (["a", "b", "c"], "d.pdf")
    assert split("a/b/c/d.pdf", 3) == (["a", "b"], "c/d.pdf")
    assert split("a/b/c/d.pdf", 1) == ([], "a/b/c/d.pdf")
    deep = "/".join(f"d{i}" for i in range(40)) + "/f.pdf"
    folders, base = split(deep, 1000)                               # a caller can lower the cap, never raise it
    assert len(folders) == archives._MAX_PATH_DEPTH - 1 and base.endswith("/f.pdf")


def test_tar_declared_total_equal_to_the_cap_is_allowed_one_more_is_refused():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name in ("a.pdf", "b.pdf"):
            info = tarfile.TarInfo(name)
            info.size = len(PDF)
            t.addfile(info, io.BytesIO(PDF))
    data = buf.getvalue()

    def run(cap):
        budget = archives._new_budget()
        budget.max_bytes = cap
        return archives.extract_tar_to_structure(data, _budget=budget, convert_member=Rec())

    assert len(run(2 * len(PDF))) == 2
    with pytest.raises(ValueError):
        run(2 * len(PDF) - 1)


def test_a_structural_header_of_exactly_16_kib_keeps_its_parameters_one_more_loses_them():
    """The reduction (``_reduced_structure_header``) keeps only type + boundary: a ``charset`` placed after 16 KB of padding is
    honoured at exactly the cap and dropped one character above it."""
    def body_for(total):
        head, tail = "text/plain; x-p=", "; charset=iso-8859-2"
        header = head + "v" * (total - len(head) - len(tail)) + tail
        data = ("From: a@b\r\nSubject: s\r\nContent-Type: " + header + "\r\nContent-Transfer-Encoding: 8bit\r\n\r\n").encode() + b"\xb3\r\n"
        got = []
        archives.extract_email_to_structure(data, convert_member=lambda content, name: (got.append(content), io.BytesIO(PDF))[1])
        return got[0]

    assert body_for(archives._MAX_HEADER_BYTES) == _LATIN2_L_STROKE
    assert body_for(archives._MAX_HEADER_BYTES + 1) != _LATIN2_L_STROKE


# --- .msg edges -----------------------------------------------------------------------------------------------------------------
def _embedded(*, method=None, drop_props=False):
    tree = message_tree("inner", "b", header=24)
    if drop_props:
        del tree["__properties_version1.0"]
    spec = {"name": "m.msg", "embedded": tree}
    if method is not None:
        spec["method"] = method
    return cfb(message_tree("s", "b", [spec]))


def _names(data):
    return list(flat(archives.extract_email_to_structure(data, convert_member=Rec())))


def test_attach_method_5_means_an_embedded_message_even_without_its_properties():
    """Recognised as embedded, then refused for what is wrong with it - not mistaken for a custom attachment."""
    names = _names(_embedded(drop_props=True))
    assert any("keine Nachrichten-Eigenschaften" in n for n in names), names
    assert not any("benutzerdefinierter Anhang" in n for n in names), names


def test_an_embedded_message_is_recognised_by_its_properties_even_with_another_attach_method():
    assert any(n.startswith("m.msg/") for n in _names(_embedded(method=6)))


def test_a_storage_that_is_neither_is_reported_as_a_custom_attachment():
    names = _names(_embedded(method=6, drop_props=True))
    assert any("benutzerdefinierter Anhang nicht unterstützt" in n for n in names), names


def test_the_per_file_read_budget_allows_exactly_what_is_left():
    message = msg_reader.open_msg(msg("Betreff", "body"))
    path = message._prefix + ["__substg1.0_0037001F"]
    size = len("Betreff") * 2
    message._read_left[0] = size
    assert len(message._stream_path(path, None)) == size and message._read_left[0] == 0
    message._read_left[0] = size - 1
    with pytest.raises(msg_reader.MsgTooLarge):
        message._stream_path(path, None)


# --- RTF edges -------------------------------------------------------------------------------------------------------------------
def _nested(groups):
    return b"{\\rtf1\\ansi\\fromtext " + b"{" * (groups - 1) + b"x" + b"}" * (groups - 1) + b"}"


def test_rtf_group_depth_500_is_allowed_501_is_not():
    assert rtf_deencap.deencapsulate(_nested(500)) is not None
    assert rtf_deencap.deencapsulate(_nested(501)) is None


def test_a_negative_uc_counts_as_zero_skipped_characters():
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext \\uc-1\\u233?x}") == ("text", "é?x")
    assert rtf_deencap.deencapsulate(b"{\\rtf1\\ansi\\fromtext \\uc2\\u233?abx}") == ("text", "ébx")


def test_the_header_words_are_read_from_the_first_2048_bytes_only():
    start = b"{\\rtf1\\ansi\\fromtext "
    word = b"\\ansicpg1251"

    def decode_with_word_at(offset):
        return rtf_deencap.deencapsulate(start + b" " * (offset - len(start)) + word + b" \\'e0}")

    assert decode_with_word_at(2048 - len(word))[1].endswith("\u0430")          # cp1251: the number ends exactly at byte 2048
    assert not decode_with_word_at(2048 - len(word) + 1)[1].endswith("\u0430")    # cut at the window edge: not 1251
    far = b"{\\rtf1\\ansi" + b" " * 3000 + b"\\fromtext hello}"
    assert rtf_deencap.deencapsulate(far) is None                               # \fromtext beyond the window: not encapsulated
