# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 12: EML header-group limit by field name (structured headers 16 KiB, others 1 MiB; Subject: truncated, not refused), calendar stub noise."""
import pytest

from belegtool_archives import archives

HDR = b"From: a@b.de\r\nSubject: x\r\n"


def _passes(raw):
    archives._scan_eml_bytes(raw)
    return True


def _rejected(raw):
    """The rejection message (so a test pins WHICH limit fired)."""
    with pytest.raises(ValueError, match="E-Mail") as exc:
        archives._scan_eml_bytes(raw)
    return str(exc.value)


def test_to_with_4000_addresses_passes():
    to = b"To: " + b",\r\n ".join(b"Max Mustermann <user%d@example.org>" % i for i in range(4000)) + b"\r\n"
    assert len(to) > 100_000
    assert _passes(HDR + to + b"\r\nbody")


def test_references_with_3000_ids_passes():
    refs = b"References: " + b"\r\n ".join(b"<id%d.abcdef0123456789@mail.example.org>" % i for i in range(3000)) + b"\r\n"
    assert len(refs) > 100_000
    assert _passes(HDR + refs + b"\r\nbody")


def test_content_type_unfolded_params_rejected():
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(
        HDR + b"Content-Type: text/plain; " + b"; ".join(b"p%d=v" % i for i in range(80_000)) + b"\r\n\r\nbody")


def test_content_type_folded_params_rejected():
    items = [b"p%d=v" % i for i in range(80_000)]
    folded = b";\r\n ".join(b"; ".join(items[i:i + 40]) for i in range(0, len(items), 40))
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(HDR + b"Content-Type: text/plain; " + folded + b"\r\n\r\nbody")


def test_header_name_is_case_insensitive():
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(
        HDR + b"CONTENT-disposition: attachment; " + b"x=1; " * 20_000 + b"\r\n\r\nbody")


def test_subject_70k_is_truncated_not_rejected():
    assert _passes(b"From: a@b.de\r\nSubject: " + b"s" * 70_000 + b"\r\n\r\nbody")   # was refused at 64 KiB
    assert _passes(b"From: a@b.de\r\nContent-ID: " + b"s" * 70_000 + b"\r\n\r\nbody")   # Content-ID is truncated too (pass 5)
    assert "zu langen Kopfzeilenblock (> 16 KiB)" in _rejected(
        b"From: a@b.de\r\nContent-Language: " + b"s" * 70_000 + b"\r\n\r\nbody")


def test_unknown_header_2mib_rejected():
    assert "zu langen Kopfzeilenblock (> 1024 KiB)" in _rejected(
        HDR + b"X-Foo: " + b"f" * (2 * 1024 * 1024) + b"\r\n\r\nbody")


def test_unknown_header_just_below_1mib_passes():
    assert _passes(HDR + b"X-Foo: " + b"f" * (1024 * 1024 - 100) + b"\r\n\r\nbody")


# --- calendar noise ---------------------------------------------------------------------------------------------
def _names(nodes):
    out = []
    for n in nodes:
        out.append(n["name"])
        out.extend(_names(n.get("children", [])))
    return out


def _mixed(*parts: bytes) -> bytes:
    raw = b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n"
    for p in parts:
        raw += b"--M\r\n" + p + b"\r\n"
    return raw + b"--M--\r\n"


ALT = (b"Content-Type: multipart/alternative; boundary=B\r\n\r\n"
       b"--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
       b"--B\r\nContent-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR\r\n--B--")


@pytest.mark.parametrize("att_type", ["text/calendar", "application/ics"])
def test_inline_calendar_stub_suppressed_when_real_attachment_exists(att_type):
    att = (b"Content-Type: " + att_type.encode() + b'; name="invite.ics"\r\n'
           b'Content-Disposition: attachment; filename="invite.ics"\r\n\r\nBEGIN:VCALENDAR')
    names = _names(archives.extract_email_to_structure(_mixed(ALT, att)))
    assert not any("Kalendereintrag" in n for n in names), names
    assert any(n.startswith("invite.ics") for n in names), names


def test_inline_calendar_stub_kept_when_only_copy():
    names = _names(archives.extract_email_to_structure(_mixed(ALT)))
    assert sum("Kalendereintrag" in n for n in names) == 1, names


def test_inline_calendar_stub_kept_when_other_part_is_not_a_calendar_file():
    att = (b'Content-Type: application/pdf; name="a.pdf"\r\n'
           b'Content-Disposition: attachment; filename="a.pdf"\r\n\r\n%PDF-1.4')
    names = _names(archives.extract_email_to_structure(_mixed(ALT, att)))
    assert sum("Kalendereintrag" in n for n in names) == 1, names
