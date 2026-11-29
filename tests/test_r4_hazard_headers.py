# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r4 R4-2: ``email.message._parseparam`` (CPython <= 3.12.x) re-counts the whole prefix for every ``;`` inside an open
quote, so a Content-Type / Content-Disposition of 16 KB (just under the header cap) cost 92 ms PER PART: 100 parts 9.5 s on 3.12.3.
A parameter header with many semicolons inside quotes is therefore reduced like an oversized one; real headers (0-2 quoted
semicolons, usually < 256 characters) are never touched."""
import base64

import pytest

from belegtool_archives import archives
from mail_support import attachment_names, mail, PDF

B64 = base64.encodebytes(PDF)


def test_quoted_semicolon_counter_is_linear_and_exact():
    assert archives._quoted_semicolons('a="x;y"; b=c') == 1
    assert archives._quoted_semicolons('a="' + ";" * 100) == 100              # an unterminated quote runs to the end
    assert archives._quoted_semicolons('a="\\";;;"; b') == 3                   # an escaped quote does not close
    assert archives._quoted_semicolons('a="x"; b="y;z"; c="1;2;3"') == 3
    assert archives._quoted_semicolons("no quotes; at all;") == 0


def test_the_hazard_thresholds_are_pinned():
    """Long enough (> 256) AND more than 32 semicolons inside quotes."""
    assert (archives._PARAM_SAFE_CHARS, archives._MAX_QUOTED_SEMICOLONS) == (256, 32)

    def header(length, quoted):
        head = 'inline; filename="' + ";" * quoted + '"'
        return head + "x" * (length - len(head))

    assert not archives._param_hazard(header(256, 200))        # short: handed to the parser whatever it holds
    assert not archives._param_hazard(header(257, 32))
    assert archives._param_hazard(header(257, 33))
    assert not archives._param_hazard('inline; filename="a.pdf"')
    assert archives._param_hazard('inline; filename="' + ";" * 5000)


@pytest.mark.parametrize("disposition", [
    'attachment; filename="a;b.pdf"',                                                              # short, a quoted ';'
    'attachment; filename="' + "p;" * 20 + "z" * 250 + '.pdf"',                                     # > 256 chars, 20 quoted ';'
    'attachment; filename="a.pdf"; ' + "x-p=1; " * 100,                                            # many parameters, none quoted
    'attachment; filename="a.pdf"; ' + '; '.join(f'x-q{i}="v"' for i in range(60)),                 # many quoted values, no ';' inside
])
def test_legitimate_parameter_headers_keep_their_file_name(disposition):
    data = mail(('Content-Type: application/pdf\r\nContent-Disposition: %s\r\nContent-Transfer-Encoding: base64' % disposition).encode(), B64)
    names = attachment_names(data)
    assert any(n.endswith(".pdf") and not n.startswith("Anhang") for n in names), names


def test_a_hazardous_header_gives_no_name_but_keeps_the_attachment():
    hdr = 'attachment; filename="a.pdf"; x-p="' + ";" * 300
    data = mail(('Content-Type: application/pdf\r\nContent-Disposition: %s\r\nContent-Transfer-Encoding: base64' % hdr).encode(), B64)
    names = attachment_names(data)
    assert "Anhang.pdf" in names and "a.pdf" not in names, names


@pytest.mark.parametrize("where", ["Content-Disposition: inline; filename=\"", "Content-Type: image/png; name=\"", "multipart"])
def test_hostile_quote_header_stays_cheap_on_every_python(where):
    """100 parts x 16 KB of '"' + ';': 9.8 s on CPython 3.12.3 (``str.count`` per semicolon in ``_parseparam``), 0.05 s now."""
    from cost_support import measure_cpu
    code = ("where = %r\nfill = ';' * 16000\n"
            "if where == 'multipart':\n"
            "    kids = ''.join('--B\\r\\nContent-Type: multipart/mixed; x=\"' + fill + '\\r\\n\\r\\nx\\r\\n' for _ in range(100))\n"
            "elif where.startswith('Content-Disposition'):\n"
            "    kids = ''.join('--B\\r\\n' + where + fill + '\\r\\nContent-Type: text/plain\\r\\n\\r\\nx\\r\\n' for _ in range(100))\n"
            "else:\n"
            "    kids = ''.join('--B\\r\\nContent-Disposition: inline\\r\\n' + where + fill + '\\r\\n\\r\\nx\\r\\n' for _ in range(100))\n"
            "data = ('From: a@b\\r\\nMIME-Version: 1.0\\r\\nContent-Type: multipart/mixed; boundary=\"B\"\\r\\n\\r\\n' + kids + '--B--\\r\\n').encode()") % where
    cpu = min(measure_cpu(code) for _ in range(2))      # CPU time, best of two: immune to a loaded runner (mutant: ~10 s)
    assert cpu < 4.0, cpu
