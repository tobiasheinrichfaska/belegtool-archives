# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 1 of 0.2.1: TAR header budgets, .msg name budget, forged ZIP entry counts, lost mail parts,
RTF line breaks and members that used to vanish or stub without a reason."""

import base64
import io
import struct
import tarfile
import zipfile

import pytest

import msg_fixture as F
from belegtool_archives import archives, msg_reader, rtf_deencap
from helpers import create_valid_pdf

PDF = create_valid_pdf()


def _names(nodes, ind=""):
    out = []
    for n in nodes:
        out.append(ind + n["name"])
        out += _names(n.get("children", []), ind + "  ")
    return out


def _tar(members, fmt=tarfile.PAX_FORMAT, gz=False, global_headers=None):
    """members: (name, data) or prepared TarInfo objects with data."""
    buf = io.BytesIO()
    kw = {"pax_headers": global_headers} if global_headers else {}
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w", format=fmt, **kw) as t:
        for name, data in members:
            info = name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _zip(pairs):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in pairs:
            z.writestr(name, data)
    return buf.getvalue()


# -- TAR: extended header budgets (H1, H3) -------------------------------------------------------------------------

def test_stdlib_tarinfo_still_has_the_header_hook():
    assert callable(tarfile.TarInfo._proc_member)


@pytest.mark.parametrize("fmt", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT], ids=["pax", "gnu"])
def test_one_oversized_extended_header_is_refused_with_a_reason(fmt):
    data = _tar([("a" * 1_100_000 + ".pdf", PDF)], fmt=fmt, gz=True)
    with pytest.raises(ValueError, match="Kopfdaten"):
        archives.extract_tar_to_structure(data)


def test_extended_headers_are_budgeted_across_the_whole_import(monkeypatch):
    monkeypatch.setattr(archives, "_TAR_MAX_EXT_HEADER_TOTAL", 20_000, raising=False)
    inner = _tar([("a" * 6000 + "%d.pdf" % i, PDF) for i in range(2)])
    data = _zip([("one.tar", inner), ("two.tar", inner)])
    names = _names(archives.extract_zip_to_structure(data))
    assert names[0] == "one.tar"
    assert any(n.startswith("two.tar – nicht importierbar") and "Kopfdaten" in n for n in names)


def test_many_global_header_records_are_refused():
    data = _tar([("a.pdf", PDF)], gz=True, global_headers={"k%06d" % i: "v" for i in range(2000)})
    with pytest.raises(ValueError, match="globale"):
        archives.extract_tar_to_structure(data)


def test_global_records_accumulating_over_several_global_headers_are_refused(monkeypatch):
    monkeypatch.setattr(archives, "_TAR_MAX_GLOBAL_RECORDS", 30, raising=False)
    parts = []
    for block in range(4):
        head = tarfile.TarInfo.create_pax_global_header({"k%d_%d" % (block, i): "v" for i in range(20)})
        parts.append(head)
    data = b"".join(parts) + _tar([("a.pdf", PDF)])
    with pytest.raises(ValueError, match="globale"):
        archives.extract_tar_to_structure(data)


def test_a_member_name_longer_than_a_zip_name_can_be_becomes_a_stub():
    data = _tar([("d/" + "a" * 70_000 + ".pdf", PDF), ("ok.pdf", PDF)])
    names = _names(archives.extract_tar_to_structure(data))
    assert "ok.pdf" in names
    stub = [n for n in names if "Name zu lang" in n]
    assert len(stub) == 1 and len(stub[0]) < 250 and ".pdf" in stub[0]


@pytest.mark.parametrize("fmt", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT], ids=["pax", "gnu"])
def test_legitimate_long_names_and_pax_attributes_still_import(fmt):
    members = []
    for i in range(500):
        info = tarfile.TarInfo("ordner/" + "n" * 4000 + "%d.pdf" % i)
        if fmt == tarfile.PAX_FORMAT:
            info.pax_headers = {"SCHILY.xattr.com.apple.quarantine": "q" * 2000}
        members.append((info, PDF))
    result = archives.extract_tar_to_structure(
        _tar(members, fmt=fmt, gz=True, global_headers={"comment": "c" * 40} if fmt == tarfile.PAX_FORMAT else None))
    assert len(result) == 1 and len(result[0]["children"]) == 500
    assert all("content" in n for n in result[0]["children"])


@pytest.mark.needs_msg
@pytest.mark.parametrize("records,readable", [(200, True), (20_000, False)], ids=["large", "oversized"])
def test_msg_property_streams_are_bounded_tightly(records, readable):
    filler = [(0x7F000003 + (i << 16), 0) for i in range(records)]
    data = F.msg("S", "text", extra_props=filler)
    if readable:
        assert msg_reader.open_msg(data).subject == "S"
    else:
        with pytest.raises(msg_reader.MsgError):
            msg_reader.open_msg(data)


# -- MSG: name strings have their own budget (H2) ------------------------------------------------------------------

@pytest.mark.needs_msg
def test_an_oversized_msg_attachment_name_is_shortened_not_dropped():
    data = F.msg("S", "text", [{"name": "a" * 20_000 + ".pdf", "short": "kurz.pdf", "data": PDF}])
    att = next(iter(msg_reader.open_msg(data).attachments()))
    assert len(att.long_name) == msg_reader.MAX_NAME_BYTES and att.long_name.endswith("aaa.pdf")
    assert any(n.startswith("aaa") and n.endswith(".pdf") for n in _names(archives.extract_email_to_structure(data)))


@pytest.mark.needs_msg
def test_an_oversized_msg_subject_is_shortened_not_dropped():
    data = F.msg("s" * 20_000, "text")
    assert msg_reader.open_msg(data).subject == "s" * msg_reader.MAX_NAME_BYTES
    assert _names(archives.extract_email_to_structure(data))[0].startswith("sss")


@pytest.mark.needs_msg
def test_long_but_legitimate_msg_names_survive():
    name = "n" * 2000 + ".pdf"
    data = F.msg("s" * 2000, "text", [{"name": name, "short": "kurz.pdf", "data": PDF}])
    message = msg_reader.open_msg(data)
    assert message.subject == "s" * 2000
    assert next(iter(message.attachments())).long_name == name


# -- ZIP: forged entry count (L3) ----------------------------------------------------------------------------------

def test_a_forged_eocd_count_is_refused_before_zipfile_builds_the_entries(monkeypatch):
    data = bytearray(_zip([("%d" % i, b"") for i in range(100)]))
    end = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, end + 8, 1, 1)
    monkeypatch.setattr(archives, "_ARCHIVE_MAX_MEMBERS", 5)

    def never(*a, **k):
        raise AssertionError("central directory was parsed")

    monkeypatch.setattr(zipfile, "ZipFile", never)
    with pytest.raises(ValueError, match="zu viele Einträge"):
        archives.extract_zip_to_structure(bytes(data))


def test_the_central_directory_count_does_not_reject_an_archive_at_the_member_cap():
    data = _zip([("%d.pdf" % i, PDF) for i in range(500)])
    assert len(archives.extract_zip_to_structure(data)) == 500


# -- nothing vanishes silently (L5) --------------------------------------------------------------------------------

def test_a_zip_concatenated_behind_another_zip_is_reported():
    names = _names(archives.extract_zip_to_structure(_zip([("a.pdf", PDF)]) + _zip([("b.pdf", PDF)])))
    assert "b.pdf" in names
    assert any("vor dem Archiv" in n for n in names)


def test_a_self_extracting_prefix_is_not_reported():
    assert _names(archives.extract_zip_to_structure(b"MZ" + b"\0" * 200 + _zip([("a.pdf", PDF)]))) == ["a.pdf"]


def test_a_directory_entry_with_data_is_reported():
    names = _names(archives.extract_zip_to_structure(_zip([("beleg.pdf/", PDF)])))
    assert any("Ordnereintrag mit Daten" in n for n in names)


@pytest.mark.parametrize("build,fn", [
    (_zip, archives.extract_zip_to_structure), (_tar, archives.extract_tar_to_structure)], ids=["zip", "tar"])
def test_an_archive_of_nothing_but_system_files_says_so(build, fn):
    names = _names(fn(build([("._Rechnung.pdf", PDF)])))
    assert len(names) == 1 and "Systemdateien" in names[0]


def test_system_files_beside_real_files_stay_silent():
    data = _zip([("a.pdf", PDF), ("__MACOSX/._a.pdf", b"x")])
    assert _names(archives.extract_zip_to_structure(data)) == ["a.pdf"]


def test_an_unknown_tar_entry_type_is_reported():
    odd = tarfile.TarInfo("vendor.pdf")
    odd.type = b"Z"
    names = _names(archives.extract_tar_to_structure(_tar([(odd, PDF), ("ok.pdf", PDF)])))
    assert "ok.pdf" in names
    assert any(n.startswith("vendor.pdf – nicht importierbar (unbekannter Eintragstyp)") for n in names)


@pytest.mark.parametrize("kind", [b"V", b"D"], ids=["volume-label", "dumpdir"])
def test_tar_bookkeeping_entries_stay_silent(kind):
    info = tarfile.TarInfo("label")
    info.type = kind
    assert _names(archives.extract_tar_to_structure(_tar([(info, b""), ("ok.pdf", PDF)]))) == ["ok.pdf"]


# -- ZIP names: no-break spaces and soft hyphens (M1) --------------------------------------------------------------

@pytest.mark.parametrize("name", ["Beleg Nr.\u00a05 Büro.pdf", "Bildschirmfoto 10.00\u202fPM ä.pdf",
                                  "Über\u00adweisung.pdf", "Müller \u200d Co.pdf"],
                         ids=["nbsp", "narrow-nbsp", "soft-hyphen", "zwj"])
def test_utf8_names_with_spaces_and_format_characters_are_recovered(name):
    raw = name.encode("utf-8")
    placeholder = "X" * len(raw)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo(placeholder)
        info.create_system = 3
        z.writestr(info, PDF)
    data = buf.getvalue().replace(placeholder.encode("ascii"), raw)
    info = zipfile.ZipFile(io.BytesIO(data)).infolist()[0]
    assert archives._member_name(info) == name


# -- mail parts (M2, L1, L4) ---------------------------------------------------------------------------------------

def _mixed(*parts):
    out = (b"From: a@b\nSubject: S\nDate: Mon, 01 Jan 2026 10:00:00 +0000\nMIME-Version: 1.0\n"
           b"Content-Type: multipart/mixed; boundary=B\n\n")
    for p in parts:
        out += b"--B\n" + p + b"\n"
    return out + b"--B--\n"


HTML = b"Content-Type: text/html\n\n<p>Hallo</p>"
GOOD = b"Content-Type: application/pdf\nContent-Disposition: attachment; filename=good.pdf\n\n%PDF-1.4\n%%EOF"


@pytest.mark.parametrize("charset,value", [("utf-16", "abc"), ("undefined", "a.pdf"), ("idna", "..a")])
@pytest.mark.parametrize("header", [
    "Content-Type: application/pdf\nContent-Disposition: attachment; filename*=%s''%s",
    "Content-Type: application/pdf; name*=%s''%s\nContent-Disposition: attachment"], ids=["disposition", "type"])
def test_a_broken_rfc2231_file_name_costs_only_the_name(header, charset, value):
    bad = (header % (charset, value)).encode("ascii") + b"\n\n%PDF-1.4"
    names = _names(archives.extract_email_to_structure(_mixed(HTML, bad, GOOD)))
    assert "good.pdf" in names
    assert names[0].startswith("S ") and "nicht importierbar" not in names[0]
    assert any(n.startswith("namenloser Anhang") and n.endswith(".pdf") for n in names)
    assert not any("Unbekannte" in n for n in names)


def test_a_part_that_cannot_be_processed_is_a_stub_and_the_rest_imports(monkeypatch):
    real = archives._name_for_ctype

    def flaky(fname, ctype):
        if fname == "boese.pdf":
            raise KeyError("x")
        return real(fname, ctype)

    monkeypatch.setattr(archives, "_name_for_ctype", flaky)
    bad = GOOD.replace(b"good.pdf", b"boese.pdf")
    names = _names(archives.extract_email_to_structure(_mixed(HTML, bad, GOOD)))
    assert "good.pdf" in names
    assert any("Teil nicht lesbar" in n for n in names)


def test_a_plain_text_part_beside_an_html_body_is_not_dropped():
    note = b"Content-Type: text/plain\n\nNEUE IBAN"
    names = _names(archives.extract_email_to_structure(_mixed(HTML, GOOD, note)))
    # imported as a nameless text node since the trailing-text change (was the stub 'kein Dateiname')
    assert any(n.startswith("namenloser Anhang ") and n.endswith(".txt") for n in names), names
    assert not any("kein Dateiname" in n for n in names), names


def test_the_plain_rendering_of_an_alternative_stays_silent():
    alt = (b"Content-Type: multipart/alternative; boundary=A\n\n--A\nContent-Type: text/plain\n\nHallo\n"
           b"--A\nContent-Type: text/html\n\n<p>Hallo</p>\n--A--")
    assert len(archives.extract_email_to_structure(_mixed(alt, GOOD))) == 2


def test_an_attached_mail_in_base64_is_decoded():
    inner = (b"From: x@y\nSubject: Innen\nContent-Type: multipart/mixed; boundary=I\n\n--I\n" +
             GOOD.replace(b"good.pdf", b"innen.pdf") + b"\n--I--\n")
    part = (b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n"
            b"Content-Disposition: attachment; filename=in.eml\n\n" + base64.encodebytes(inner))
    names = _names(archives.extract_email_to_structure(_mixed(HTML, part)))
    assert "  innen.pdf" in names


# -- stubs carry a reason (L2) -------------------------------------------------------------------------------------

def _refusing(content, name):
    if name.endswith((".html", ".txt")):
        raise ValueError("Host-Grund")
    return content


def test_body_stub_of_an_eml_says_why():
    assert "(Host-Grund)" in _names(archives.extract_email_to_structure(_mixed(HTML), convert_member=_refusing))[0]


@pytest.mark.needs_msg
def test_body_stub_of_a_msg_says_why():
    assert "(Host-Grund)" in _names(archives.extract_email_to_structure(F.msg("S", "t"), convert_member=_refusing))[0]


@pytest.mark.needs_msg
def test_an_empty_msg_attachment_says_why():
    names = _names(archives.extract_email_to_structure(F.msg("S", "t", [{"name": "leer.pdf", "data": b""}])))
    assert "leer.pdf – nicht importierbar (leer)" in names


@pytest.mark.needs_msg
def test_an_unreadable_msg_attachment_says_why(monkeypatch):
    def boom(self, cap=None):
        raise KeyError("x")

    monkeypatch.setattr(msg_reader.MsgAttachment, "read", boom)
    names = _names(archives.extract_email_to_structure(F.msg("S", "t", [("a.pdf", PDF)])))
    assert "a.pdf – nicht importierbar (nicht lesbar)" in names


def test_an_unreadable_mail_says_why(monkeypatch):
    def boom(*a, **k):
        raise KeyError("x")

    monkeypatch.setattr(archives, "_repair_multiparts", boom)
    assert _names(archives.extract_email_to_structure(_mixed(HTML))) == \
        ["Unbekannte E-Mail – nicht importierbar (nicht lesbar)"]


# -- RTF de-encapsulation (M3) -------------------------------------------------------------------------------------

def test_html_mode_keeps_paragraphs_and_tabs():
    rtf = (rb"{\rtf1\ansi\fromhtml1 {\*\htmltag64 <p>}Zeile1\par Zeile2\tab Ende\line Schluss"
           rb"{\*\htmltag72 </p>}{\*\htmltag84 <a\par href='x'>}}")
    assert rtf_deencap.deencapsulate(rtf) == ("html", b"<p>Zeile1\r\nZeile2\tEnde\r\nSchluss</p><a\r\nhref='x'>")


def test_html_mode_ignores_paragraphs_inside_htmlrtf_runs():
    rtf = rb"{\rtf1\ansi\fromhtml1 {\*\htmltag64 <p>}\htmlrtf \par\tab\htmlrtf0 x}"
    assert rtf_deencap.deencapsulate(rtf) == ("html", b"<p>x")


def test_typographic_control_words_are_kept():
    words = rb"\lquote a\rquote \ldblquote b\rdblquote \endash \emdash \bullet "
    assert rtf_deencap.deencapsulate(rb"{\rtf1\ansi\fromtext " + words + b"}") == \
        ("text", "‘a’“b”–—•")
    assert rtf_deencap.deencapsulate(rb"{\rtf1\ansi\fromhtml1 " + words + b"}") == \
        ("html", b"&#8216;a&#8217;&#8220;b&#8221;&#8211;&#8212;&#8226;")
