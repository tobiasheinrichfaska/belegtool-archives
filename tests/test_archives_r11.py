# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 11: EML header-group pre-scan, tar data after the end marker, converter output charged, MSG MIME tag,
log hygiene, input path checks, MSG body cap / RTF overflow accounting, dotfile archive names."""
import io
import logging
import os
import tarfile
import threading
import time
import zipfile

import pytest

from belegtool_archives import archives, msg_reader
from helpers import create_valid_pdf
from msg_fixture import cfb, lzfu_compressed, message_tree, msg

PDF = create_valid_pdf(1)
HDR = b"From: a@b.de\r\nSubject: x\r\n"


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, c in files:
            z.writestr(n, c)
    return buf.getvalue()


def _tar(files, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for n, c in files:
            ti = tarfile.TarInfo(n)
            ti.size = len(c)
            t.addfile(ti, io.BytesIO(c))
    return buf.getvalue()


def _names(nodes):
    out = []
    for n in nodes:
        out.append(n["name"])
        out.extend(_names(n.get("children", [])))
    return out


# --- A: EML header-group pre-scan -----------------------------------------------------------------------------------
def _passes(raw):
    archives._scan_eml_bytes(raw)
    return True


def _rejected(raw):
    """The rejection message (so a test pins WHICH limit fired)."""
    with pytest.raises(ValueError, match="E-Mail") as exc:
        archives._scan_eml_bytes(raw)
    return str(exc.value)


def test_folded_params_attack_is_rejected():
    # 80k parameters, folded every 40 items: no physical line is long, but the header group is ~0.8 MB.
    items = [b"p%d=v" % i for i in range(80_000)]
    folded = b";\r\n ".join(b"; ".join(items[i:i + 40]) for i in range(0, len(items), 40))
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(HDR + b"Content-Type: text/plain; " + folded + b"\r\n\r\nbody")


def test_whitespace_continuation_header_block_is_rejected():
    # a Subject is truncated, not refused, up to the 1 MiB sanity bound of unparsed fields (3 MB here)
    assert "zu langen Kopfzeilenblock (> 1024 KiB)" in _rejected(
        HDR + b"Subject: s\r\n" + b" \r\n" * 1_000_000 + b"\r\nbody")


def test_long_folded_header_rejected_by_size():
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(
        HDR + b"Content-Type: s\r\n" + b" " + b"f" * 70_000 + b"\r\n\r\nbody")


def test_pretty_json_body_passes():
    body = b"{\r\n" + b'  "a": [\r\n' + b'    {"k": 1},\r\n' * 7500 + b"  ]\r\n}\r\n"
    assert _passes(HDR + b"Content-Type: text/plain\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" + body)


def test_200k_line_csv_passes():
    assert _passes(HDR + b"\r\n" + b"1;2\r\n" * 300_000)


def test_wrapped_html_mail_passes():
    html = b"<p>" + b"word " * 4000
    wrapped = b"\r\n".join(html[i:i + 998] for i in range(0, len(html), 998))
    assert _passes(HDR + b"Content-Type: text/html\r\n\r\n" + wrapped)


def test_minified_8bit_html_line_judged_by_the_same_rule():
    line = b"<html><body>" + b"x" * 190_000 + b"</body></html>"
    assert _passes(HDR + b"\r\n" + line)  # no field-name-like prefix: not a header group
    assert _passes(HDR + b"\r\nNote:" + line)  # r12: unparsed field name, 190 KB < 1 MiB sanity bound
    # starts like a parsed header: one group of 190 KB
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(HDR + b"\r\nContent-Type:" + line)
    assert _passes(HDR + b"\r\nSubject:" + line)   # a Subject is truncated before it is parsed, never refused


def test_adversarial_inputs_get_the_expected_verdict():
    # Scaled-down versions of the 100 MB adversarial inputs (measured: the pre-scan stays linear, 100 MB in a few
    # seconds). Only verdicts are asserted, no wall-clock; each input is built and released inside the loop.
    cases = [(lambda: b"a" * 8_000_000, True),
             (lambda: b"Content-Type: a\r\n" + b" b\r\n" * 200_000 + b"\r\n", False),
             (lambda: b"Content-Type: s\r\n" + b" \r\n" * 100_000, False),
             (lambda: (b"A" * 76 + b"\r\n") * 100_000, True)]
    for build, accepted in cases:
        raw = build()
        if accepted:
            assert _passes(raw)
        else:
            assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(raw)
        del raw


# --- B: tar data after the end marker -------------------------------------------------------------------------------
def test_second_tar_after_end_marker_is_reported():
    data = _tar([("a.pdf", PDF)]) + _tar([("b.pdf", PDF)])
    names = _names(archives.extract_tar_to_structure(data))
    assert "a.pdf" in names
    assert any(n.startswith("<Weitere Daten nach Archivende>") and "nicht importierbar" in n for n in names)


def test_tar_plus_one_nul_block_plus_tar_is_reported():
    first = _tar([("a.pdf", PDF)])
    data = first + b"\0" * 512 + _tar([("b.pdf", PDF)])
    names = _names(archives.extract_tar_to_structure(data))
    assert any(n.startswith("<Weitere Daten nach Archivende>") for n in names)


def test_plain_tar_and_nul_padding_have_no_stub():
    data = _tar([("a.pdf", PDF)]) + b"\0" * 4096
    assert _names(archives.extract_tar_to_structure(data)) == ["a.pdf"]
    gz = _tar([("a.pdf", PDF)], mode="w:gz")
    assert _names(archives.extract_tar_to_structure(gz)) == ["a.pdf"]


# --- C: converter output is charged ---------------------------------------------------------------------------------
def test_converter_output_over_cap_becomes_stub_not_abort(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1024 * 1024)

    def conv(content, name):
        if name == "big.png":
            return b"%PDF" + b"0" * (5 * 1024 * 1024)
        return PDF
    z = _zip([("big.png", b"0123456789"), ("ok.pdf", PDF)])
    res = archives.extract_zip_to_structure(z, convert_member=conv)
    assert [n["name"] for n in res if "content" in n] == ["ok.pdf"]
    assert any(n["name"].startswith("big.png") and "zu groß" in n["name"] for n in res)


def test_converter_output_over_cap_in_tar_and_mail_attachment(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1024 * 1024)

    def conv(content, name):
        return io.BytesIO(b"%PDF" + b"0" * (5 * 1024 * 1024)) if name.endswith(".png") else PDF
    res = archives.extract_tar_to_structure(_tar([("big.png", b"0123456789")]), convert_member=conv)
    assert "zu groß" in res[0]["name"]
    raw = (b"From: a@b.de\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
           b"--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: image/png; name=a.png\r\n"
           b"Content-Disposition: attachment; filename=a.png\r\nContent-Transfer-Encoding: 7bit\r\n\r\n0123456789\r\n--B--\r\n")
    res = archives.extract_email_to_structure(raw, convert_member=conv)
    assert any(n["name"].startswith("a.png") and "zu groß" in n["name"] for n in res)


def test_converter_output_is_charged_to_the_budget():
    budget = archives._new_budget(lambda c, n: b"%PDF" + b"0" * 5000)
    archives._member_result(b"0123456789", "a.png", 0, budget, 0, 10)
    assert budget.bytes == 4 + 5000 - 10  # delta over the input that was already charged
    assert budget.work >= 4 + 5000 - 10


def test_default_passthrough_is_not_double_charged():
    budget = archives._new_budget()
    archives._member_result(PDF, "a.pdf", 0, budget, 0, 0)
    assert budget.bytes == 0 and budget.work == 0


# --- D: MSG attachment MIME tag -------------------------------------------------------------------------------------
def _msg_with_mime(name, data, mime):
    tree = message_tree("S", "b", [{"name": name, "data": data}])
    tree["__attach_version1.0_#00000000"]["__substg1.0_370E001F"] = mime.encode("utf-16-le")
    return cfb(tree)


@pytest.mark.needs_msg
def test_msg_attachment_without_extension_uses_mime_tag():
    res = archives.extract_email_to_structure(_msg_with_mime("Rechnung", PDF, "application/pdf"))
    assert "Rechnung.pdf" in _names(res)
    assert not any("nicht importierbar" in n for n in _names(res))


@pytest.mark.needs_msg
def test_msg_attachment_unknown_ext_with_zip_mime_is_expanded():
    z = _zip([("in.pdf", PDF)])
    res = archives.extract_email_to_structure(_msg_with_mime("x.dat", z, "application/zip"))
    assert "in.pdf" in _names(res)


# --- E: logs carry no PII -------------------------------------------------------------------------------------------
def test_logs_contain_no_subject_names_or_exception_messages(caplog):
    caplog.set_level(logging.DEBUG, logger="belegtool_archives")
    secret = "Kontoauszug_X"
    raw = (f"From: a@b.de\r\nSubject: Steuerbescheid Mueller\r\nMIME-Version: 1.0\r\n"
           f"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
           f"--B\r\nContent-Type: application/pdf; name={secret}.pdf\r\nContent-Disposition: attachment; "
           f"filename={secret}.pdf\r\n\r\nxx\r\n--B--\r\n").encode()

    def conv(content, name):
        raise ValueError(f"cannot convert {secret}.pdf")
    archives.extract_email_to_structure(raw, convert_member=conv)
    text = "\n".join(r.getMessage() + (str(r.exc_info[1]) if r.exc_info else "") for r in caplog.records)
    assert caplog.records
    for s in ("Mueller", "Steuerbescheid", secret, "cannot convert"):
        assert s not in text


def test_msg_logs_contain_no_exception_messages(caplog):
    caplog.set_level(logging.DEBUG, logger="belegtool_archives")
    with pytest.raises(ValueError):
        archives.extract_email_to_structure(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"Geheimnis" * 100)
    assert "Geheimnis" not in "\n".join(r.getMessage() for r in caplog.records)


# --- F: _read_input -------------------------------------------------------------------------------------------------
@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
def test_fifo_path_is_refused_without_blocking(tmp_path):
    fifo = str(tmp_path / "p")
    os.mkfifo(fifo)
    keep = os.open(fifo, os.O_RDWR)  # a writer exists: a plain open() would succeed and read() block
    outcome = []

    def run():
        try:
            archives._read_input(fifo, True)
            outcome.append(None)
        except BaseException as e:
            outcome.append(e)
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(5)
    os.write(keep, b"x")
    os.close(keep)  # lets a blocked reader finish
    th.join(5)
    assert outcome and isinstance(outcome[0], ValueError) and "keine reguläre Datei" in str(outcome[0])


def test_missing_file_and_directory_are_value_errors(tmp_path):
    with pytest.raises(ValueError):
        archives._read_input(str(tmp_path / "nope"), True)
    with pytest.raises(ValueError):
        archives._read_input(str(tmp_path), True)


def test_lenient_tar_branch_validates_type():
    for bad in ([1, 2], {"a": 1}, 5):
        with pytest.raises(TypeError):
            archives.extract_tar_to_structure(bad)


def test_bytes_subclass_with_dunder_bytes_hits_the_cap(monkeypatch):
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_UNCOMPRESSED_BYTES", 1024)  # input cap 2 KiB

    class Sneaky(bytes):
        def __len__(self):
            return 10

        def __bytes__(self):
            return b"\0" * 10_000
    with pytest.raises(ValueError, match="zu groß"):
        archives._read_input(Sneaky(b"0123456789"), True, lenient=True)

    class Obj:
        def __len__(self):
            return 10

        def __bytes__(self):
            return b"\0" * 10_000
    with pytest.raises(ValueError, match="zu groß"):
        archives._read_input(Obj(), True, lenient=True)


# --- G: msg_reader caches and RTF overflow --------------------------------------------------------------------------
@pytest.mark.needs_msg
def test_main_body_cap_is_enforced_after_caching():
    m = msg_reader.open_msg(msg("S", "x" * 5000))
    assert m.main_body(cap=None)
    with pytest.raises(msg_reader.MsgTooLarge):
        m.main_body(cap=100)
    assert m.main_body(cap=None)[1]


@pytest.mark.needs_msg
def test_rtf_overflow_not_set_by_compressed_size_check(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_BYTES", 10)
    m = msg_reader.open_msg(msg("S", None, rtf=lzfu_compressed(b"{\\rtf1 " + b"a" * 2000 + b"}")))
    with pytest.raises(msg_reader.MsgTooLarge):
        m.rtf_body
    assert m.rtf_overflow() == 0


@pytest.mark.needs_msg
def test_rtf_overflow_charges_what_was_decoded(monkeypatch):
    monkeypatch.setattr(msg_reader, "MAX_RTF_OUTPUT_BYTES", 1000)
    rtf = lzfu_compressed(b"{\\rtf1 " + b"ab" * 3000 + b"}")
    m = msg_reader.open_msg(msg("S", None, rtf=rtf))
    with pytest.raises(msg_reader.MsgTooLarge):
        m.rtf_body
    assert m.rtf_overflow() == 0  # honest header: refused before any decoding, nothing to charge
    import struct
    lying = bytearray(rtf)
    struct.pack_into("<I", lying, 4, 10)  # header claims 10 bytes: the decoder runs and stops at the cap
    m2 = msg_reader.open_msg(msg("S", None, rtf=bytes(lying)))
    with pytest.raises(msg_reader.MsgTooLarge):
        m2.rtf_body
    assert m2.rtf_overflow() == 1000


# --- H: dotfile-named archives --------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", [".tar.gz", ".tar.bz2", ".tar.xz"])
def test_dotfile_multipart_archive_is_recursed(name):
    mode = {"gz": "w:gz", "bz2": "w:bz2", "xz": "w:xz"}[name.rsplit(".", 1)[1]]
    inner = _tar([("in.pdf", PDF)], mode=mode)
    res = archives.extract_zip_to_structure(_zip([(name, inner)]))
    assert res[0]["name"] == "_" + name
    assert _names(res[0]["children"]) == ["in.pdf"]


def test_dotfile_zip_still_recursed():
    res = archives.extract_zip_to_structure(_zip([(".zip", _zip([("in.pdf", PDF)]))]))
    assert res[0]["name"] == "_.zip" and _names(res[0]["children"]) == ["in.pdf"]
