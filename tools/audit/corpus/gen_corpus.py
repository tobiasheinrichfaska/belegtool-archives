# SPDX-License-Identifier: AGPL-3.0-or-later
"""Benign differential corpus generator: 4 audit suites in one file (generators only, nothing is stored in the repo).

    python3 -I tools/audit/corpus/gen_corpus.py --out DIR [--suites r12c,p2c,p3c,p6c] [--limit N]

Writes the inputs into ``DIR`` and ``DIR/manifest.json`` (a list of ``{"id", "kind", "file", "desc"[, "conv"]}``). Case ids
carry the suite as prefix (``r12c/z01``, ``p2c/q01``, ``p3c/n12``, ``p6c/q60``); file names are ``<suite>_<id>.<ext>``.
r12c = 111 cases (77 + 34: zip/tar/eml/msg of normal use), p2c = 54, p3c = 78 (incl. converter-return variants via ``conv``),
p6c = 61. The suites are the audit rounds that grew the corpus; every case is a LEGITIMATE input of the kind a bookkeeping
office receives (the classification rules are in the README). Needs ``tests/msg_fixture.py`` for the .msg cases.
Generating the whole corpus writes ~110 MB (MB-sized RTF newsletters, line-count shapes) and takes ~3 min (pure-Python LZFu compression); use --limit or --suites for less.
"""
import argparse
import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import random
import struct
import sys
import tarfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import common  # noqa: E402


class _Enough(Exception):
    pass


def suite_r12c_a(add, mf):
    """suite r12c_a (ported from the audit generators; ids keep their original names under the prefix)."""


    def pdf(tag):
        return f"%PDF-1.4\n% {tag}\n1 0 obj<<>>endobj\n%%EOF\n".encode()


    def crlf(s):
        return s.replace("\n", "\r\n").encode("utf-8")

    # ---------------- ZIP ----------------
    def mkzip(entries, comp=zipfile.ZIP_DEFLATED):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", comp) as z:
            for name, data in entries:
                if data is None:
                    zi = zipfile.ZipInfo(name)
                    zi.external_attr = (0o40755 << 16) | 0x10
                    z.writestr(zi, b"")
                else:
                    z.writestr(name, data, compress_type=comp)
        return b.getvalue()

    add("z01", "zip", "z01.zip", mkzip([(f"Beleg {i:02d}.pdf", pdf(f"z01-{i}")) for i in range(10)]), "plain zip, 10 PDFs")
    add("z02", "zip", "z02.zip", mkzip([
        ("Belege/März/Rechnung Müller ÄÖÜß.pdf", pdf("a")),
        ("Belege/Rückerstattung NFD.pdf", pdf("b")),          # NFD umlaut
        ("Belege/Kontoauszug Januar 2024.pdf", pdf("c")),
        ("Belege/Beleg mit Leerzeichen .pdf", pdf("d")),           # space before ext
        ("Belege/Rechnung 2024-01 (Kopie).pdf", pdf("e")),
        ("Belege/Rechnung.pdf ", pdf("f")),                         # trailing space in name
    ]), "subfolders with umlauts, NFD, spaces, parentheses, trailing-space name")
    add("z03", "zip", "z03.zip", mkzip([
        ("Belege/", None), ("Belege/2024/", None), ("Belege/2024/Jan.pdf", pdf("j")), ("Leer/", None),
    ]), "zip with directory entries (incl. empty folder)")
    inner = mkzip([(f"inner{i}.pdf", pdf(f"in{i}")) for i in range(3)])
    add("z04", "zip", "z04.zip", mkzip([("inner.zip", inner), ("top.pdf", pdf("top"))]), "nested zip with 3 PDFs + top PDF")
    add("z05", "zip", "z05.zip", mkzip([
        ("Fotos/Quittung.jpg", b"\xff\xd8\xff\xe0" + b"x" * 64),
        ("Fotos/Scan.png", b"\x89PNG\r\n\x1a\n" + b"y" * 64),
        ("Office/Rechnung.docx", b"PK\x03\x04docx-fake"),
        ("Web/Beleg.html", b"<html><body>Beleg</body></html>"),
    ]), "zip with jpg/png/docx/html members (converter)")
    add("z06", "zip", "z06.zip", mkzip([("a/Beleg.pdf", pdf("a")), ("b/Beleg.pdf", pdf("b")), ("Beleg.pdf", pdf("r"))]), "same leaf name in different folders")
    add("z07", "zip", "z07.zip", mkzip([("Beleg.pdf", pdf("1")), ("BELEG.PDF", pdf("2")), ("beleg.pdf", pdf("3"))]), "case-only duplicate names in one folder")
    add("z08", "zip", "z08.zip", mkzip([("Belege/Beleg.pdf", pdf("x")), ("__MACOSX/Belege/._Beleg.pdf", b"\x00\x05\x16\x07macmeta"), ("__MACOSX/", None)]), "macOS __MACOSX/._ AppleDouble companion")
    add("z09", "zip", "z09.zip", mkzip([("a/b/c/d/e/Tief.pdf", pdf("deep")), ("a/b/c/d/Zwischen.pdf", pdf("mid"))]), "5 levels of folders")
    add("z10", "zip", "z10.zip", mkzip([("Rechnung 10:30 Uhr.pdf", pdf("colon")), ("Stand 2024/Auszug.pdf", pdf("slash"))]), "colon in member name (Windows-invalid but legal in zip)")
    # cp437 name without UTF-8 flag (typical Windows/SendTo zip)
    raw = mkzip([("Mu_ller.pdf", pdf("cp437"))])
    raw = raw.replace(b"Mu_ller", b"Mu\x81ller")
    add("z11", "zip", "z11.zip", raw, "name in cp437 without UTF-8 flag (Mü byte 0x81, same length patch)")
    add("z12", "zip", "z12.zip", mkzip([("Mixed stored.pdf", pdf("s"))], zipfile.ZIP_STORED) and mkzip([("Mixed stored.pdf", pdf("s")), ("Mixed deflate.pdf", pdf("d"))]), "stored and deflated members")
    add("z13", "zip", "z13.zip", mkzip([("Belege/Beleg.pdf", pdf("a")), ("Belege/Scan 1.JPG", b"\xff\xd8\xff" + b"j" * 40)]), "upper-case extension JPG")
    add("z14", "zip", "z14.zip", mkzip([("Rechnung.pdf", pdf("ok")), ("Notizen.txt", b"Notiz zu Beleg 3\n"), ("Daten.csv", b"a;b\n1;2\n")]), "pdf plus txt and csv members (non-convertible?)")
    add("z15", "zip", "z15.zip", mkzip([("Beleg bz2.pdf", pdf("bz"))]), "control: plain zip, single PDF with space in name")

    # ---------------- TAR family ----------------
    def mktar(entries, mode="w", fmt=tarfile.GNU_FORMAT):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode=mode, format=fmt) as t:
            for name, data in entries:
                if data is None:
                    ti = tarfile.TarInfo(name); ti.type = tarfile.DIRTYPE; ti.mode = 0o755
                    t.addfile(ti)
                else:
                    ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644
                    t.addfile(ti, io.BytesIO(data))
        return b.getvalue()

    tar_entries = [(f"Beleg {i:02d}.pdf", pdf(f"t{i}")) for i in range(10)]
    add("t01", "tar", "t01.tar", mktar(tar_entries), "plain tar, 10 PDFs")
    sub = [("Belege/", None), ("Belege/März/Rechnung Müller.pdf", pdf("m")), ("Belege/Rechnung 2024-01 (Kopie).pdf", pdf("k"))]
    add("t02", "tar", "t02.tgz", mktar(sub, "w:gz"), "tgz name, subfolders, umlauts, dir entries")
    add("t03", "tar", "t03.tar.gz", mktar(sub, "w:gz"), "tar.gz name, same content")
    add("t04", "tar", "t04.tar.bz2", mktar(sub, "w:bz2"), "tar.bz2 same content")
    add("t05", "tar", "t05.tar.xz", mktar(sub, "w:xz"), "tar.xz same content")
    a = mktar([("Teil1/A.pdf", pdf("a"))], "w:gz"); b2 = mktar([("Teil2/B.pdf", pdf("b"))], "w:gz")
    add("t06", "tar", "t06.tgz", a + b2, "multi-stream gzip (two concatenated tgz)")
    add("t07", "tar", "t07.tar", mktar([("Dir/", None), ("Dir/x.pdf", pdf("x"))]), "tar with directory entry")
    add("t08", "tar", "t08.tar", mktar([("nested.zip", mkzip([("n.pdf", pdf("n"))])), ("top.pdf", pdf("t"))]), "tar containing nested zip")
    add("t09", "tar", "t09.tar", mktar([("Übersicht Ärger Größe.pdf", pdf("u")), ("Belege/Ruckerstattung.pdf", pdf("r"))], fmt=tarfile.PAX_FORMAT), "PAX tar with UTF-8 names")
    long = "Sehr langer Dateiname " * 6 + "Ende.pdf"
    add("t10", "tar", "t10.tar", mktar([(long, pdf("long")), ("Kurz.pdf", pdf("s"))]), "GNU longname (>100 chars)")
    si = tarfile.TarInfo("Link.pdf"); si.type = tarfile.SYMTYPE; si.linkname = "Original.pdf"
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        t.addfile(tarfile.TarInfo("Original.pdf"), io.BytesIO(pdf("o")))
        t.addfile(si)
    add("t11", "tar", "t11.tar", b.getvalue(), "tar with symlink to a PDF in same archive")
    add("t12", "tar", "t12.tgz", mktar([("__MACOSX/._Beleg.pdf", b"\x00\x05\x16\x07"), ("Beleg.pdf", pdf("mac"))], "w:gz"), "tgz with macOS AppleDouble file")
    add("t13", "tar", "t13.tar", mktar([("Beleg: Mai/Rechnung 10/2024.pdf", pdf("colon"))]), "colon and slash inside a tar name (folder split by /)")
    add("t14", "tar", "t14.tar", mktar([("Bild.jpg", b"\xff\xd8\xff" + b"j" * 30), ("Doc.docx", b"PK\x03\x04fake")]), "tar with jpg and docx (converter)")

    # ---------------- EML ----------------
    def mail(headers, body_block):
        return crlf("\n".join(headers) + "\n" + body_block)

    HDR = ["From: Max Muster <max@example.invalid>", "To: buero@example.invalid", "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0", "Message-ID: <abc123@example.invalid>"]
    add("e01", "email", "e01.eml", mail(HDR + ["Subject: Belege Mai", "Content-Type: text/plain; charset=utf-8"], "Anbei die Belege.\n"), "plain text only")
    add("e02", "email", "e02.eml", mail(HDR + ["Subject: Belege", "Content-Type: multipart/alternative; boundary=\"ALT\""],
        "--ALT\nContent-Type: text/plain; charset=utf-8\n\nText-Teil\n--ALT\nContent-Type: text/html; charset=utf-8\n\n<html><body><p>HTML-Teil</p></body></html>\n--ALT--\n"), "html + plain alternative, no attachments")
    add("e03", "email", "e03.eml", mail(HDR + ["Subject: Rechnung", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nSiehe Anhang.\n--MIX\nContent-Type: application/pdf; name=\"Rechnung.pdf\"\nContent-Disposition: attachment; filename=\"Rechnung.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("eml-a")).decode() + "--MIX--\n"), "pdf attachment named normally")
    add("e04", "email", "e04.eml", mail(["From: a@example.invalid", "To: b@example.invalid", "Date: Mon, 03 Jun 2024 09:15:00 +0200", "Subject: =?utf-8?q?Rechnung_M=C3=BCller_f=C3=BCr_Juni?=", "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"], "Text.\n"), "RFC2047 umlaut subject")
    add("e05", "email", "e05.eml", mail(HDR + ["Subject: UTF8 Körper", "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: 8bit"], "Grüße, Äpfel, € und ß.\n"), "utf-8 body declared")
    hdr_l1 = ("From: a@example.invalid\nTo: b@example.invalid\nSubject: Latin1\nMIME-Version: 1.0\n"
              "Content-Type: text/plain; charset=ISO-8859-1\nContent-Transfer-Encoding: 8bit\n\n").encode()
    add("e06", "email", "e06.eml", hdr_l1 + "Grüße aus Köln, Müller.\n".encode("iso-8859-1"), "latin-1 body declared correctly")
    hdr_cp = ("From: a@example.invalid\nTo: b@example.invalid\nSubject: cp1252\nMIME-Version: 1.0\n"
              "Content-Type: text/plain; charset=windows-1252\nContent-Transfer-Encoding: 8bit\n\n").encode()
    add("e07", "email", "e07.eml", hdr_cp + "Betrag 12,50 € – “Zitat” ü.\n".encode("cp1252"), "windows-1252 body with euro, dashes, quotes")
    add("e08", "email", "e08.eml", mail(HDR + ["Subject: Namen", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n" +
        "".join(f"--MIX\nContent-Type: application/pdf; name=\"{n}\"\nContent-Disposition: attachment; filename=\"{n}\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf(n)).decode() for n in ["Beleg: 10/2024 Äpfel.pdf", "Rechnung Müller.pdf", "Quittung\\Scan.pdf"]) + "--MIX--\n"),
        "attachments with ':' '/' '\\' and umlauts")
    add("e09", "email", "e09.eml", mail(HDR + ["Subject: Dubletten", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n" +
        "".join(f"--MIX\nContent-Type: application/pdf; name=\"Beleg.pdf\"\nContent-Disposition: attachment; filename=\"Beleg.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf(f"d{i}")).decode() for i in range(2)) + "--MIX--\n"),
        "two attachments both named Beleg.pdf")
    add("e10", "email", "e10.eml", mail(HDR + ["Subject: Logo", "Content-Type: multipart/related; boundary=\"REL\""],
        "--REL\nContent-Type: multipart/alternative; boundary=\"ALT\"\n\n--ALT\nContent-Type: text/plain; charset=utf-8\n\nText mit Logo\n--ALT\nContent-Type: text/html; charset=utf-8\n\n<html><body><img src=\"cid:logo1\"></body></html>\n--ALT--\n"
        "--REL\nContent-Type: image/png\nContent-ID: <logo1>\nContent-Disposition: inline; filename=\"logo.png\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(b"\x89PNG\r\n\x1a\n" + b"L" * 40).decode() + "--REL--\n"),
        "inline logo with Content-ID in multipart/related")
    fwd = ("Content-Type: text/plain; charset=utf-8\n\nWeitergeleitet.\n--FW\nContent-Type: message/rfc822\nContent-Disposition: attachment\n\n"
           "From: x@example.invalid\nSubject: Original\nContent-Type: multipart/mixed; boundary=\"IN\"\n\n--IN\nContent-Type: text/plain\n\nOriginaltext\n--IN\nContent-Type: application/pdf; name=\"Orig.pdf\"\nContent-Disposition: attachment; filename=\"Orig.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("orig")).decode() + "--IN--\n")
    add("e11", "email", "e11.eml", mail(HDR + ["Subject: Fwd", "Content-Type: multipart/mixed; boundary=\"FW\""], "--FW\n" + fwd + "--FW--\n"), "forwarded message/rfc822 with pdf")
    add("e12", "email", "e12.eml", mail(HDR + ["Subject: Signiert", "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"SG\""],
        "--SG\nContent-Type: multipart/mixed; boundary=\"MIX\"\n\n--MIX\nContent-Type: text/plain; charset=utf-8\n\nSigniert.\n--MIX\nContent-Type: application/pdf; name=\"Beleg.pdf\"\nContent-Disposition: attachment; filename=\"Beleg.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("sg")).decode() + "--MIX--\n"
        "--SG\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"smime.p7s\"\n\n" + __import__("base64").encodebytes(b"\x30\x80" + b"S" * 60).decode() + "--SG--\n"),
        "S/MIME multipart/signed with smime.p7s next to a PDF")
    add("e13", "email", "e13.eml", mail(HDR + ["Subject: PGP", "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=\"PG\""],
        "--PG\nContent-Type: text/plain; charset=utf-8\n\nPGP-signierter Text.\n--PG\nContent-Type: application/pgp-signature\n\n-----BEGIN PGP SIGNATURE-----\n\niQEzBAEBCAAdFiEE\n-----END PGP SIGNATURE-----\n--PG--\n"),
        "PGP multipart/signed, nameless application/pgp-signature (no PDF)")
    add("e14", "email", "e14.eml", mail(HDR + ["Subject: TNEF", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nSiehe winmail.\n--MIX\nContent-Type: application/ms-tnef; name=\"winmail.dat\"\nContent-Disposition: attachment; filename=\"winmail.dat\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(b"\x78\x9f\x3e\x22" + b"\x01\x00" * 20).decode() + "--MIX--\n"),
        "winmail.dat (TNEF) attachment")
    add("e15", "email", "e15.eml", mail(HDR + ["Subject: Einladung", "Content-Type: multipart/alternative; boundary=\"ALT\""],
        "--ALT\nContent-Type: text/plain; charset=utf-8\n\nTermin am Montag.\n--ALT\nContent-Type: text/calendar; method=REQUEST; charset=utf-8\n\nBEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nSUMMARY:Besprechung\nEND:VEVENT\nEND:VCALENDAR\n--ALT--\n"),
        "calendar invite text/calendar inside alternative")
    add("e16", "email", "e16.eml", mail(HDR + ["Subject: Nur Anhang", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: application/pdf; name=\"Nur.pdf\"\nContent-Disposition: attachment; filename=\"Nur.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("nur")).decode() + "--MIX--\n"),
        "mail with only an attachment and no body part")
    many = "".join(f"--MIX\nContent-Type: application/pdf; name=\"Seite {i:03d}.pdf\"\nContent-Disposition: attachment; filename=\"Seite {i:03d}.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf(f"p{i}")).decode() for i in range(200))
    add("e17", "email", "e17.eml", mail(HDR + ["Subject: 200 Anhänge", "Content-Type: multipart/mixed; boundary=\"MIX\""], "--MIX\nContent-Type: text/plain; charset=utf-8\n\nViele.\n" + many + "--MIX--\n"), "200 PDF attachments")
    add("e18", "email", "e18.eml", mail(HDR + ["Subject: Namenlos", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n--MIX\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("noname")).decode() + "--MIX--\n"), "PDF part without any filename")
    add("e19", "email", "e19.eml", mail(HDR + ["Subject: Inline", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: application/pdf; name=\"Inline.pdf\"\nContent-Disposition: inline; filename=\"Inline.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("inl")).decode() + "--MIX--\n"), "PDF with Content-Disposition inline, no text body")
    add("e20", "email", "e20.eml", mail(HDR + ["Subject: Kopie", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n--MIX\nContent-Type: application/pdf; name=\"Rechnung 2024-01 (Kopie).pdf\"\nContent-Disposition: attachment; filename=\"Rechnung 2024-01 (Kopie).pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("kop")).decode() + "--MIX--\n"), "attachment name with spaces and parentheses")
    add("e21", "email", "e21.eml", mail(HDR + ["Subject: Scan", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: image/jpeg; name=\"Quittung.jpg\"\nContent-Disposition: attachment; filename=\"Quittung.jpg\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(b"\xff\xd8\xff" + b"q" * 50).decode() + "--MIX--\n"), "jpeg attachment (converter)")
    add("e22", "email", "e22.eml", mail(HDR + ["Subject: RFC2231", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=utf-8''Rechnung%20M%C3%BCller.pdf\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("231")).decode() + "--MIX--\n"), "RFC 2231 encoded filename*")
    add("e23", "email", "e23.eml", mail(HDR + ["Subject: Eingebettet", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n--MIX\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"Weiter.eml\"\n\n" + "From: y@example.invalid\nSubject: Innen\nContent-Type: multipart/mixed; boundary=\"IN2\"\n\n--IN2\nContent-Type: application/pdf; name=\"Innen.pdf\"\nContent-Disposition: attachment; filename=\"Innen.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("innen")).decode() + "--IN2--\n" + "\n--MIX--\n"),
        "attached .eml (message/rfc822 with filename) containing a PDF")
    add("e24", "email", "e24.eml", mail(HDR + ["Subject: Leerzeichen", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n--MIX\nContent-Type: application/pdf; name=\"Beleg.pdf \"\nContent-Disposition: attachment; filename=\"Beleg.pdf \"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("sp")).decode() + "--MIX--\n"), "attachment filename with trailing space")
    add("e25", "email", "e25.eml", mail(["Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"], "Kein Betreff, kein From.\n"), "no Subject and no From header")
    add("e26", "email", "e26.eml", mail(HDR + ["Subject: Leerer Text", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\n\n--MIX\nContent-Type: application/pdf; name=\"A.pdf\"\nContent-Disposition: attachment; filename=\"A.pdf\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(pdf("a")).decode() + "--MIX--\n"), "empty text/plain part plus PDF")
    add("e27", "email", "e27.eml", mail(HDR + ["Subject: Word", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n--MIX\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document; name=\"Brief.docx\"\nContent-Disposition: attachment; filename=\"Brief.docx\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(b"PK\x03\x04docx").decode() + "--MIX--\n"), "docx attachment (converter)")
    add("e28", "email", "e28.eml", mail(HDR + ["Subject: Mit eml", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nText\n--MIX\nContent-Type: application/octet-stream; name=\"Anhang.zip\"\nContent-Disposition: attachment; filename=\"Anhang.zip\"\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(mkzip([("in.pdf", pdf("zipmail"))])).decode() + "--MIX--\n"), "zip attachment inside mail")
    add("e29", "email", "e29.eml", mail(HDR + ["Subject: Nur Text", "Content-Type: text/plain; charset=utf-8"], "Nur Text, kein Anhang, aber mit Umlauten: Ähre.\n"), "control: plain text, umlauts, no attachment")

    # ---------------- MSG ----------------
    def strip_codepage_prop(tree):
        props = tree["__properties_version1.0"]
        head, rest = props[:32], props[32:]
        kept = b"".join(rest[i:i + 16] for i in range(0, len(rest), 16) if struct.unpack_from("<I", rest, i)[0] != 0x3FFD0003)
        tree["__properties_version1.0"] = head + kept
        return tree

    ATT = lambda n, d: (n, d)
    add("m01", "msg", "m01.msg", mf.msg("Beleg: Mai 2024", "Anbei.", [("Rechnung.pdf", pdf("m1"))]), "subject with colon")
    add("m02", "msg", "m02.msg", mf.msg("Long", "Anbei.", [{"name": "Rechnung Sehr Langer Dateiname Für Die Steuerberatung 2024 Januar.pdf", "short": "RECHNU~1.PDF", "data": pdf("long")}]), "attachment with long name and 8.3 short name")
    inner_msg = mf.message_tree("Innen", "Inneres.", [("innen.pdf", pdf("innen-m"))], header=24)
    add("m03", "msg", "m03.msg", mf.msg("Weiter", "Siehe unten.", [{"name": "Weitergeleitet.msg", "embedded": inner_msg, "display": "Weitergeleitet"}]), "embedded message (attached .msg)")
    rtf = b"{\\rtf1\\ansi\\ansicpg1252\\deff0 {\\fonttbl{\\f0 Arial;}}\\f0 Sehr geehrte Damen und Herren, anbei der Beleg \\'fc.\\par}"
    add("m04", "msg", "m04.msg", mf.msg("RTF", None, [("Beleg.pdf", pdf("rtf"))], rtf=mf.lzfu_compressed(rtf)), "RTF-only body (compressed RTF, no plain body)")
    t_ansi = mf.message_tree("Ansi Betreff äöü", "Grüße € ß Müller", [("Beleg.pdf", pdf("ansi"))], ansi=True, codepage="cp1252")
    add("m05", "msg", "m05.msg", mf.cfb(strip_codepage_prop(t_ansi)), "ANSI (cp1252) strings without PidTagMessageCodepage")
    add("m06", "msg", "m06.msg", mf.msg("HTML", None, [], html="<html><body><p>Grüße</p></body></html>", ansi=True, codepage="cp1252"), "html body in cp1252 with codepage property")
    add("m07", "msg", "m07.msg", mf.msg("Umlaut", "Text", [("Rechnung Müller.pdf", pdf("umlaut"))]), "attachment name with umlaut")
    add("m08", "msg", "m08.msg", mf.msg("Dubletten", "Text", [("Beleg.pdf", pdf("1")), ("Beleg.pdf", pdf("2"))]), "two attachments with identical names")
    add("m09", "msg", "m09.msg", mf.msg("Logo", "Text", [("logo.png", b"\x89PNG\r\n\x1a\n" + b"g" * 30, "logo1")]), "inline image with content id")
    add("m10", "msg", "m10.msg", mf.msg("Nur Anhang", None, [("Nur.pdf", pdf("nur-m"))]), "no body, only attachment")
    add("m11", "msg", "m11.msg", mf.msg("Unicode Betreff Ärger", "Plain UTF-16 Körper €", []), "UTF-16 subject and body, no attachments")
    add("m12", "msg", "m12.msg", mf.msg("", "Leerer Betreff", [("A.pdf", pdf("noSubj"))]), "empty subject")
    add("m13", "msg", "m13.msg", mf.msg("Zip im MSG", "Text", [("archiv.zip", mkzip([("zin.pdf", pdf("zin"))]))]), "zip attachment inside msg")
    add("m14", "msg", "m14.msg", mf.msg("Methode", "Text", [{"name": "Beleg.pdf", "data": pdf("meth"), "method": 1, "display": "Beleg"}]), "attachment by value with display name")
    add("m15", "msg", "m15.msg", mf.msg("Zwei Anhänge", "Text", [("Rechnung 2024-01 (Kopie).pdf", pdf("kop-m")), ("Scan_März.pdf", pdf("maerz"))]), "two attachments: parentheses and umlaut")
    add("m16", "msg", "m16.msg", mf.msg("Normal", "Ein Text.", []), "control: plain msg without attachments")
    add("m17", "msg", "m17.msg", mf.msg("Zeit: 10:30", "Text", [("Quittung.jpg", b"\xff\xd8\xff" + b"j" * 30)]), "subject with colon and jpg attachment (converter)")

    # Pack the nested .msg in a zip (benign: mail forwarded as zip)
    add("x01", "zip", "x01.zip", mkzip([("Mail 1.msg", mf.msg("Zip-Mail", "Text", [("a.pdf", pdf("xa"))]))]), "zip containing a .msg")
    add("x02", "zip", "x02.zip", mkzip([("Mail.eml", mail(HDR + ["Subject: In Zip", "Content-Type: text/plain; charset=utf-8"], "Text\n"))]), "zip containing an .eml")




def suite_r12c_b(add, mf):
    """suite r12c_b (ported from the audit generators; ids keep their original names under the prefix)."""


    def pdf(tag, pad=0):
        return f"%PDF-1.4\n% {tag}\n".encode() + b"%" + b"0" * pad + b"\n1 0 obj<<>>endobj\n%%EOF\n"

    def b64(data):
        return base64.encodebytes(data).decode()

    def fold(name, items, comma=",", width=78):
        out, cur = [], name + ":"
        for k, it in enumerate(items):
            tok = " " + it + (comma if k < len(items) - 1 else "")
            if len(cur) + len(tok) > width and cur != name + ":":
                out.append(cur); cur = tok
            else:
                cur += tok
        out.append(cur)
        return "\n".join(out)

    def mail(headers, body):
        h = ("\n".join(headers) + "\n\n").encode("utf-8")
        b = body.encode("utf-8") if isinstance(body, str) else body
        return (h + b).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")

    HDR = ["From: Max Muster <max@example.invalid>", "To: buero@example.invalid",
           "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0", "Message-ID: <abc123@example.invalid>"]

    def att(boundary_name, ctype, fname, data, disp="attachment"):
        return (f"--{boundary_name}\nContent-Type: {ctype}; name=\"{fname}\"\n"
                f"Content-Disposition: {disp}; filename=\"{fname}\"\nContent-Transfer-Encoding: base64\n\n" + b64(data))

    def mkzip(entries, comp=zipfile.ZIP_DEFLATED):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", comp) as z:
            for name, data in entries:
                if data is None:
                    zi = zipfile.ZipInfo(name); zi.external_attr = (0o40755 << 16) | 0x10; z.writestr(zi, b"")
                else:
                    z.writestr(name, data, compress_type=comp)
        return b.getvalue()

    def mktar(entries, mode="w", fmt=tarfile.GNU_FORMAT):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode=mode, format=fmt) as t:
            for name, data in entries:
                ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644
                t.addfile(ti, io.BytesIO(data))
        return b.getvalue()

    # ---- EML: headers ----
    to_list = [f"kollege{i:04d}.name@example.invalid" for i in range(2000)]
    add("n01", "email", "n01.eml", mail([fold("To", to_list), "From: Max Muster <max@example.invalid>",
        "Subject: Rundschreiben", "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"],
        "Rundschreiben an alle Kollegen.\n"), "legit To header, 2000 addresses (~70 KB folded)")
    refs300 = [f"<20240101.{i:06d}.a1b2c3d4e5f60718@lists.example.invalid>" for i in range(300)]
    add("n02", "email", "n02.eml", mail(HDR + [fold("References", refs300, comma=""), "In-Reply-To: <20240101.000299.a1b2c3d4e5f60718@lists.example.invalid>",
        "List-Id: <belege.lists.example.invalid>", "Subject: Re: Belege", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nAntwort.\n" + att("MIX", "application/pdf", "Beleg.pdf", pdf("ml300")) + "\n--MIX--\n"),
        "mailing list reply, References with 300 ids (~18 KB folded) + PDF")
    refs2000 = [f"<20240101.{i:06d}.a1b2c3d4e5f60718@lists.example.invalid>" for i in range(2000)]
    add("n03", "email", "n03.eml", mail(HDR + [fold("References", refs2000, comma=""), "Subject: Re: Belege",
        "Content-Type: text/plain; charset=utf-8"], "Antwort auf lange Kette.\n"),
        "mailing list, References with 2000 ids (~120 KB folded), no attachment")
    sig = bytes(range(256)) * 2
    dkim = ("v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.invalid; s=sel1; t=1717398900; h=from:to:subject:date:message-id;"
            " bh=" + b64(hashlib.sha256(b"body").digest()).replace("\n", "") + ";")
    dkim_b = b64(sig).replace("\n", "")
    add("n04", "email", "n04.eml", mail(HDR + ["Subject: DKIM Beleg", "DKIM-Signature: " + "\n\t".join([dkim, "b=" + dkim_b[:300], " " + dkim_b[300:]][0:1]) + "\n\t" + dkim_b[:300] + "\n\t" + dkim_b[300:600] + "\n\t" + dkim_b[600:],
        "Content-Type: multipart/mixed; boundary=\"MIX\""], "--MIX\nContent-Type: text/plain; charset=utf-8\n\nSigniert.\n" + att("MIX", "application/pdf", "Beleg.pdf", pdf("dkim")) + "\n--MIX--\n"),
        "DKIM-signed mail, folded DKIM-Signature header + PDF")
    arc = ["ARC-Seal: i=1; a=rsa-sha256; t=1717398900; cv=none; d=example.invalid; s=arc1; b=" + dkim_b[:200],
           "ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=example.invalid; s=arc1; h=from:to:subject; bh=" + b64(b"x").replace("\n", "") + "; b=" + dkim_b[200:400],
           "ARC-Authentication-Results: i=1; mx.example.invalid; dkim=pass header.d=example.invalid; spf=pass smtp.mailfrom=example.invalid"]
    add("n05", "email", "n05.eml", mail(HDR + arc + ["Subject: ARC Beleg", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nWeitergeleitet.\n" + att("MIX", "application/pdf", "Beleg.pdf", pdf("arc")) + "\n--MIX--\n"),
        "ARC-Seal / ARC-Message-Signature / ARC-Authentication-Results + PDF")
    # Outlook-style: mixed > (related(html + 3 inline sig images) , PDF)
    rel = ("--REL\nContent-Type: text/html; charset=utf-8\n\n<html><body><p>Anbei</p>"
           + "".join(f"<img src=\"cid:sig{i}@x\">" for i in range(3)) + "</body></html>\n"
           + "".join(f"--REL\nContent-Type: image/png; name=\"image00{i}.png\"\nContent-ID: <sig{i}@x>\nContent-Disposition: inline; filename=\"image00{i}.png\"\nContent-Transfer-Encoding: base64\n\n" + b64(b"\x89PNG\r\n\x1a\n" + bytes([i]) * 120) for i in range(1, 4))
           + "--REL--\n")
    add("n06", "email", "n06.eml", mail(["From: Outlook <o@example.invalid>", "To: buero@example.invalid", "Subject: Outlook Beleg",
        "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0", "X-MS-Has-Attach: yes", "Thread-Index: AQHbZ1x2Y3Z4a5b6c7d8",
        "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: multipart/related; boundary=\"REL\"\n\n" + rel + att("MIX", "application/pdf", "Rechnung.pdf", pdf("outlook")) + "\n--MIX--\n"),
        "Outlook-style: related HTML with 3 inline signature images + PDF attachment")
    # Apple Mail: multipart/mixed with smime.p7m next to a PDF
    add("n07", "email", "n07.eml", mail(HDR + ["Subject: Apple Mail", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=us-ascii\n\nSiehe Anhang.\n"
        "--MIX\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\nContent-Disposition: attachment; filename=\"smime.p7m\"\nContent-Transfer-Encoding: base64\n\n" + b64(b"\x30\x80" + bytes(range(200))) + "\n"
        + att("MIX", "application/pdf", "Beleg.pdf", pdf("apple")) + "\n--MIX--\n"), "Apple Mail multipart/mixed: smime.p7m + PDF")
    report = ("Content-Type: text/plain; charset=us-ascii\n\nThis is an automatically generated delivery status notification.\n"
              "--RPT\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; mx.example.invalid\n\nFinal-Recipient: rfc822; x@example.invalid\nAction: failed\nStatus: 5.1.1\nDiagnostic-Code: smtp; 550 5.1.1 user unknown\n"
              "--RPT\nContent-Type: message/rfc822\n\nFrom: max@example.invalid\nTo: x@example.invalid\nSubject: Belege\nContent-Type: text/plain\n\nOriginaltext.\n--RPT--\n")
    add("n08", "email", "n08.eml", mail(["From: MAILER-DAEMON@example.invalid", "To: max@example.invalid", "Subject: Undelivered Mail Returned to Sender",
        "Date: Mon, 03 Jun 2024 09:16:00 +0200", "MIME-Version: 1.0", "Content-Type: multipart/report; report-type=delivery-status; boundary=\"RPT\""],
        "--RPT\n" + report), "bounce report multipart/report with delivery-status + original")
    ics = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Example//EN\nBEGIN:VEVENT\nUID:abc@example.invalid\nDTSTART:20240610T100000Z\nSUMMARY:Besprechung Jahresabschluss\nEND:VEVENT\nEND:VCALENDAR\n"
    add("n09", "email", "n09.eml", mail(["From: Kalender <k@example.invalid>", "To: buero@example.invalid", "Subject: Einladung: Besprechung",
        "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: multipart/alternative; boundary=\"ALT\"\n\n--ALT\nContent-Type: text/plain; charset=utf-8\n\nEinladung.\n"
        "--ALT\nContent-Type: text/calendar; method=REQUEST; charset=utf-8\n\n" + ics + "--ALT--\n"
        + "--MIX\nContent-Type: application/ics; name=\"invite.ics\"\nContent-Disposition: attachment; filename=\"invite.ics\"\nContent-Transfer-Encoding: 7bit\n\n" + ics + "\n--MIX--\n"),
        "meeting invite: alternative with text/calendar + invite.ics attachment")
    csv_lines = "".join(f"{i};Müller {i % 97};{i % 1000},50\n" for i in range(300000))
    add("n10", "email", "n10.eml", mail(HDR + ["Subject: Export", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nExport anbei.\n--MIX\nContent-Type: text/csv; name=\"export.csv\"\nContent-Disposition: attachment; filename=\"export.csv\"\nContent-Transfer-Encoding: 8bit\n\n"
        "Nr;Name;Betrag\n" + csv_lines + "\n--MIX--\n"), "CSV 8bit attachment, 300k short lines (~5 MB)")
    json_pretty = "{\n" + ",\n".join(f'  "beleg_{i}": {{\n    "betrag": {i}.5,\n    "datum": "2024-06-{i%28+1:02d}"\n  }}' for i in range(300)) + "\n}\n"
    add("n11", "email", "n11.eml", mail(HDR + ["Subject: JSON", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nJSON anbei.\n--MIX\nContent-Type: application/json; name=\"belege.json\"\nContent-Disposition: attachment; filename=\"belege.json\"\nContent-Transfer-Encoding: 7bit\n\n" + json_pretty + "\n--MIX--\n"),
        "pretty-printed JSON 7bit text attachment")
    # ---- ZIP ----
    add("n12", "zip", "n12.zip", mkzip([("Belege/Beleg.pdf", pdf("mac1")), ("Belege/.DS_Store", b"\x00\x00\x00\x01Bud1" + b"\0" * 40), ("__MACOSX/", None),
        ("__MACOSX/Belege/", None), ("__MACOSX/Belege/._Beleg.pdf", b"\x00\x05\x16\x07mac"), (".DS_Store", b"\x00\x00\x00\x01Bud1" + b"\0" * 40)]),
        "macOS zip: __MACOSX/._ companions, .DS_Store at root and in folder")
    raw = mkzip([("Belege/Marz.pdf", pdf("w1")), ("Belege/Ruckerstattung.pdf", pdf("w2")), ("Belege/Plain.pdf", pdf("w3"))])
    raw = raw.replace(b"Marz", b"M\x84rz").replace(b"Ruckerstattung", b"R\x81ckerstattung")
    add("n13", "zip", "n13.zip", raw, "Windows backslash-free cp437 names (Mär, Rückerstattung) without UTF-8 flag, subfolder")
    inner_tgz = gzip.compress(mktar([("Teil/A.pdf", pdf("ta")), ("Teil/B.pdf", pdf("tb"))]))
    add("n14", "tar", "n14.tar.gz", gzip.compress((lambda r: r + b"\0" * ((-len(r)) % 10240))(mktar([("Belege/A.pdf", pdf("bf20")), ("Belege/B.pdf", pdf("bf20b"))]))),
        "tar.gz GNU blocking factor 20 (padded to 10240)")
    raw_t = mktar([("Belege/Padding.pdf", pdf("pad"))])
    add("n15", "tar", "n15.tgz", gzip.compress(raw_t + b"\0" * 10240), "tgz with zero padding inside the gzip stream")
    add("n34", "tar", "n34.tgz", gzip.compress(mktar([("Belege/Trail.pdf", pdf("trail"))])) + b"\0" * 512, "tgz with zero bytes after the gzip stream")
    add("n16", "zip", "n16.zip", mkzip([("archiv.tar.gz", gzip.compress(mktar([("Innen/I1.pdf", pdf("i1")), ("Innen/I2.pdf", pdf("i2"))]))), ("Top.pdf", pdf("top16"))]),
        "zip containing a .tar.gz containing two PDFs")
    add("n20", "zip", "n20.zip", mkzip([(f"Belege/2024/Monat {m:02d}/Beleg {m:02d}-{i:03d} Müller.pdf", pdf(f"z{m}{i}")) for m in range(1, 13) for i in range(12)]),
        "modern UTF-8 zip, 144 PDFs in 12 month folders with umlauts")
    # ---- TAR ----
    add("n21", "tar", "n21.tar", mktar([("Beleg 1.pdf", pdf("u1")), ("Beleg 2.pdf", pdf("u2")), ("Beleg 3.pdf", pdf("u3"))], fmt=tarfile.USTAR_FORMAT),
        "ustar tar, 3 PDFs")
    add("n30", "tar", "n30.tar.bz2", bz2.compress(mktar([("Belege/Übersicht März.pdf", pdf("pax1")), ("Belege/Größe.pdf", pdf("pax2"))], fmt=tarfile.PAX_FORMAT)),
        "tar.bz2 PAX with umlaut names")
    # ---- More EML ----
    qp_body = "Die Notiz ist sehr lang und wird mit weichen Umbrüchen über mehrere Zeilen geschrieben, damit Quoted-Printable greift =C3=A4 Ä.\n"
    add("n22", "email", "n22.eml", mail(HDR + ["Subject: QP", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n" + "Gr=C3=BC=C3=9Fe aus K=C3=B6ln, siehe Notiz=\n im Anhang.\n"
        "--MIX\nContent-Type: text/plain; name=\"notiz.txt\"\nContent-Disposition: attachment; filename=\"notiz.txt\"\nContent-Transfer-Encoding: quoted-printable\n\n" + qp_body.replace("Ä", "=C3=84").replace("ä", "=C3=A4") + "\n--MIX--\n"),
        "quoted-printable body with soft breaks + QP text attachment")
    add("n23", "email", "n23.eml", mail(["From: a@example.invalid", "To: b@example.invalid", "Subject: =?utf-8?B?UmVjaG51bmcgw5xiZXJnYWJl?=",
        "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"], "Base64-Betreff.\n"),
        "RFC 2047 base64 subject (Rechnung Übergabe)")
    add("n24", "email", "n24.eml", mail(HDR + ["Subject: Thunderbird", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=UTF-8\n\nThunderbird-Mail.\n--MIX\nContent-Type: application/pdf; name=\"Nur Typ.pdf\"\nContent-Transfer-Encoding: base64\n\n" + b64(pdf("tb")) + "--MIX--\n"),
        "PDF with name only in Content-Type, no Content-Disposition")
    recv = [f"Received: from mx{i}.example.invalid (mx{i}.example.invalid [192.0.2.{i % 250 + 1}]) by mx{i+1}.example.invalid; Mon, 03 Jun 2024 09:{i%60:02d}:00 +0200" for i in range(30)]
    long_line = "Lorem ipsum " * 75 + "Ende."  # 900+ chars, below 998
    add("n25", "email", "n25.eml", mail(recv + HDR + ["Subject: Viele Hops", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\n" + long_line + "\n--MIX\n" + att("MIX", "application/pdf", "Beleg.pdf", pdf("hops")) + "\n--MIX--\n"),
        "30 Received hops, one 900-char body line, PDF")
    add("n26", "email", "n26.eml", mail(HDR + ["Thread-Topic: Belege", "Thread-Index: AQHbZ1x2Y3Z4a5b6c7d8e9f0", "X-MS-Exchange-Organization-AuthAs: Internal",
        "Content-Class: urn:content-classes:message", "X-MS-TNEF-Correlator: ", "Subject: Exchange Beleg", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nExchange.\n" + att("MIX", "application/pdf", "Exchange Beleg.pdf", pdf("exch")) + "\n--MIX--\n"),
        "Exchange headers (Thread-Index, X-MS-*, Content-Class) + PDF")
    add("n27", "email", "n27.eml", mail(HDR + ["Subject: Groß", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: text/plain; charset=utf-8\n\nGroßes PDF.\n" + att("MIX", "application/pdf", "Scan Gross.pdf", pdf("big", pad=1500000)) + "\n--MIX--\n"),
        "1.5 MB PDF attachment, base64")
    add("n31", "email", "n31.eml", mail(HDR + ["Subject: HTML inline", "Content-Type: text/html; charset=utf-8", "Content-Transfer-Encoding: 8bit"],
        "<html><body><p>Hallo</p><img src=\"data:image/png;base64," + b64(b"\x89PNG\r\n\x1a\n" + b"q" * 40).replace("\n", "") + "\"></body></html>\n"),
        "html-only mail with data: URI image (no cid)")
    add("n32", "email", "n32.eml", mail(["From: Max Muster <max@example.invalid>", "Sender: sekr@example.invalid", "To: buero@example.invalid",
        "Cc: chef@example.invalid, kanzlei@example.invalid", "Date: Mon, 03 Jun 2024 09:15:00 +0200", "Subject: Ohne Message-ID",
        "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"], "Keine Message-ID, zwei Empfaenger in Cc.\n"),
        "no Message-ID, Sender and Cc lists")
    add("n33", "email", "n33.eml", mail(HDR + ["Subject: Alternative im Mix", "Content-Type: multipart/mixed; boundary=\"MIX\""],
        "--MIX\nContent-Type: multipart/alternative; boundary=\"ALT\"\n\n--ALT\nContent-Type: text/plain; charset=utf-8\n\nText.\n--ALT\nContent-Type: text/html; charset=utf-8\n\n<p>Text.</p>\n--ALT--\n"
        + att("MIX", "application/pdf", "Alt.pdf", pdf("altmix")) + "\n--MIX--\n"), "multipart/alternative nested in mixed + PDF")
    # ---- MSG ----
    add("n17", "msg", "n17.msg", mf.msg("Signaturbilder", "Siehe Signatur.", [("image001.png", b"\x89PNG\r\n\x1a\n" + b"1" * 50), ("image001.png", b"\x89PNG\r\n\x1a\n" + b"2" * 50)]),
        "two attachments both named image001.png")
    t = mf.message_tree("Beleg ohne Endung", "Anbei.", [("Scan", pdf("noext"))])
    t["__attach_version1.0_#00000000"]["__substg1.0_370E001F"] = mf._utf16("application/pdf")
    add("n18", "msg", "n18.msg", mf.cfb(t), "extensionless PDF attachment, MIME tag application/pdf")
    add("n19", "msg", "n19.msg", mf.msg("Rechnung „Müller“ – ‘Juni’", "Grüße €", [("Beleg.pdf", pdf("quote"))], ansi=True, codepage="cp1252"),
        "Windows-1252 smart quotes and dashes in subject (ANSI strings)")
    add("n28", "msg", "n28.msg", mf.msg("25 Belege", "Viele.", [(f"Beleg {i:02d}.pdf", pdf(f"m28-{i}")) for i in range(25)]), "msg with 25 PDF attachments")
    # ---- zip with pdf and thumbs ----
    add("n29", "zip", "n29.zip", mkzip([("Thumbs.db", b"\xd0\xcf\x11\xe0" + b"\0" * 60), ("Belege/Auszug 1.pdf", pdf("z29a")), ("Belege/Sub/Auszug 2.pdf", pdf("z29b"))]),
        "zip with Thumbs.db next to two PDFs in subfolders")




def suite_p2c(add, mf):
    """suite p2c (ported from the audit generators; ids keep their original names under the prefix)."""
    def pdf(tag, pad=0):
        return f"%PDF-1.4\n% {tag}\n".encode() + b"%" + b"0" * pad + b"\n1 0 obj<<>>endobj\n%%EOF\n"
    def b64(d): return base64.encodebytes(d).decode()
    def mail(headers, body):
        h = ("\n".join(headers) + "\n\n").encode(); b = body.encode("utf-8") if isinstance(body, str) else body
        return (h + b).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    HDR = ["From: Max Muster <max@example.invalid>", "To: buero@example.invalid", "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0"]
    def att(bd, ct, fn, data):
        return (f"--{bd}\nContent-Type: {ct}; name=\"{fn}\"\nContent-Disposition: attachment; filename=\"{fn}\"\nContent-Transfer-Encoding: base64\n\n" + b64(data))
    def mixed(subject, text, atts):
        return mail(HDR + [f"Subject: {subject}", 'Content-Type: multipart/mixed; boundary="MIX"'],
            "--MIX\nContent-Type: text/plain; charset=utf-8\n\n" + text + "\n" + "\n".join(att("MIX", "application/pdf", n, d) for n, d in atts) + "\n--MIX--\n")
    def mkzip(entries, comp=zipfile.ZIP_DEFLATED):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", comp) as z:
            for e in entries:
                name, data = e[0], e[1]; c = e[2] if len(e) > 2 else comp
                z.writestr(name, data, compress_type=c)
        return b.getvalue()
    def mktar(entries, mode="w", fmt=tarfile.GNU_FORMAT, extra=None):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode=mode, format=fmt) as t:
            for name, data in entries:
                ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644; t.addfile(ti, io.BytesIO(data))
            if extra: extra(t)
        return b.getvalue()
    PD = lambda t: pdf(t)
    T3 = [("A.pdf", PD("a")), ("Sub/B.pdf", PD("b")), ("C.pdf", PD("c"))]

    # ---------- EML ----------
    dl = b"".join(b"Date: Mon, 03 Jun 2024 09:15:%02d +0200\n" % (i % 60) for i in range(3 * 1024 * 1024 // 42 + 1))[:3 * 1024 * 1024]
    add("p01", "email", "p01.eml", mail(HDR + ["Subject: Date lines", "Content-Type: text/plain; charset=utf-8"], dl), "3 MB plain text body of 'Date:' lines (R2)")
    cl = b"".join(b"Content-Type: text/plain; charset=utf-8\n" for _ in range(3 * 1024 * 1024 // 40 + 1))[:3 * 1024 * 1024]
    add("p02", "email", "p02.eml", mail(HDR + ["Subject: CT lines", "Content-Type: text/plain; charset=utf-8"], cl), "3 MB plain text body of 'Content-Type:' lines (R2)")
    add("p03", "email", "p03.eml", mail(HDR + ["Subject: Date lines + pdf", 'Content-Type: multipart/mixed; boundary="MIX"'],
        b"--MIX\nContent-Type: text/plain; charset=utf-8\n\n" + dl + b"\n" + att("MIX", "application/pdf", "Beleg.pdf", PD("p03")).encode() + b"\n--MIX--\n"), "multipart: 3 MB Date: lines text part + pdf")
    add("p04", "email", "p04.eml", mail(HDR + ["Subject: Content-Type lines (qp)", "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: quoted-printable"], cl), "3 MB CT lines, quoted-printable")
    dig = ["--DG\nContent-Type: message/rfc822\n\nFrom: a@example.invalid\nSubject: Beitrag %d\nContent-Type: text/plain\n\nText %d\n" % (i, i) for i in range(5)]
    dig.append("--DG\n\nFrom: a@example.invalid\nSubject: Beitrag mit PDF\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"IN\"\n\n--IN\nContent-Type: text/plain\n\nsiehe Anhang\n" + att("IN", "application/pdf", "Digest.pdf", PD("dg")) + "\n--IN--\n")
    add("p05", "email", "p05.eml", mail(HDR + ["Subject: [liste] Digest Vol 12", 'Content-Type: multipart/digest; boundary="DG"'], "\n".join(dig) + "\n--DG--\n"), "mailing-list multipart/digest, 6 messages, one with pdf")
    mb = "".join("From max@example.invalid Mon Jun  3 09:15:00 2024\nFrom: max@example.invalid\nSubject: Alt %d\nDate: Mon, 03 Jun 2024 09:15:00 +0200\n\nText %d\n\n" % (i, i) for i in range(50))
    add("p06", "email", "p06.eml", mail(HDR + ["Subject: Fwd: mbox", "Content-Type: text/plain; charset=utf-8"], mb), "forwarded mbox pasted as text (50 messages)")
    add("p06b", "email", "p06b.eml", mail(HDR + ["Subject: Fwd: mbox + pdf", 'Content-Type: multipart/mixed; boundary="MIX"'], "--MIX\nContent-Type: text/plain\n\n" + mb + att("MIX", "application/pdf", "B.pdf", PD("p06b")) + "\n--MIX--\n"), "forwarded mbox text + pdf")
    add("p08", "email", "p08.eml", mail(HDR + ["Subject: kein boundary", "Content-Type: multipart/mixed"], "--X\nContent-Type: text/plain\n\nHallo Text\n--X--\n"), "multipart without boundary parameter")
    add("p09", "email", "p09.eml", mail(HDR + ["Subject: boundary fehlt im Body", 'Content-Type: multipart/mixed; boundary="NOPE"'], "Nur Text, kein Trenner.\n"), "boundary declared but absent from body")
    add("p10", "email", "p10.eml", mail(HDR + ["Subject: boundary leer", 'Content-Type: multipart/alternative; boundary=""'], "x\n"), "empty boundary")
    rec = ["Received: from h%d.example.invalid by mx.example.invalid; Mon, 03 Jun 2024 09:15:00 +0200" % i for i in range(60)]
    add("p11", "email", "p11.eml", mail(rec + HDR + ["Subject: viele Hops", "Content-Type: text/plain"], "Text\n"), "60 Received headers")
    big_html = "<html><body>" + "<p>Zeile Rechnung 123 äöü</p>\n" * 70000 + "</body></html>"
    add("p12", "email", "p12.eml", mail(HDR + ["Subject: Newsletter", "Content-Type: text/html; charset=utf-8"], big_html), "2 MB HTML body")
    add("p13", "email", "p13.eml", mail(HDR + ["Subject: alt", 'Content-Type: multipart/alternative; boundary="ALT"'], "--ALT\nContent-Type: text/plain\n\nplain\n--ALT\nContent-Type: text/html\n\n<p>html</p>\n--ALT--\n"), "alternative text+html, no attachment")
    inner = mixed("Innen", "inner", [("Innen.pdf", PD("in1"))]).decode()
    mid = mail(HDR + ["Subject: Mitte", 'Content-Type: multipart/mixed; boundary="M2"'], "--M2\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"Innen.eml\"\n\n" + inner + "\n--M2--\n").decode()
    add("p14", "email", "p14.eml", mail(HDR + ["Subject: Aussen", 'Content-Type: multipart/mixed; boundary="M1"'], "--M1\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"Mitte.eml\"\n\n" + mid + "\n--M1--\n"), "eml in eml in eml")
    add("p15", "email", "p15.eml", mixed("LF", "t", [("X.pdf", PD("lf"))]).replace(b"\r\n", b"\n"), "LF line endings only")
    add("p16", "email", "p16.eml", mixed("Gross", "t", [("Gross.pdf", pdf("big", 5_000_000))]), "5 MB pdf attachment")
    add("p17", "email", "p17.eml", mail(HDR + ["Subject: latin1", "Content-Type: text/plain; charset=iso-8859-1", "Content-Transfer-Encoding: 8bit"], "Gr\xfc\xdfe aus M\xfcnchen\n".encode("latin-1")), "latin-1 8bit body")
    add("p18", "email", "p18.eml", mail(HDR + ["Subject: digest ohne boundary", "Content-Type: multipart/digest"], "--DG\n\nFrom: a@example.invalid\nSubject: x\n\ny\n--DG--\n"), "multipart/digest without boundary")
    add("p19", "email", "p19.eml", mail(HDR + ["Subject: Date lines in multipart text", 'Content-Type: multipart/mixed; boundary="MIX"'], b"--MIX\nContent-Type: text/plain\n\n" + (b"Date: x\n" * 400000) + b"--MIX--\n"), "3.2 MB of 'Date: x' lines in multipart text")
    add("p20", "email", "p20.eml", mail(HDR + ["Subject: only headers", "Content-Type: text/plain"], b""), "empty body")
    big_csv = b"1,2\n" * 6_000_000
    add("p07", "email", "p07.eml", mail(HDR + ["Subject: CSV", 'Content-Type: multipart/mixed; boundary="MIX"'], b"--MIX\nContent-Type: text/plain\n\nCSV anbei\n--MIX\nContent-Type: text/csv; name=\"daten.csv\"\nContent-Disposition: attachment; filename=\"daten.csv\"\nContent-Transfer-Encoding: 7bit\n\n" + big_csv + b"--MIX--\n"), "24 MB raw CSV attachment, 6M lines (7bit)")

    # ---------- ZIP ----------
    def patch_aes(z, name):
        nb = name.encode()
        out = bytearray(z)
        i = out.find(b"PK\x03\x04" + b"")  # local headers: find the one with name
        pos = 0
        while True:
            p = out.find(b"PK\x03\x04", pos)
            if p < 0: break
            nl = struct.unpack_from("<H", out, p + 26)[0]
            if bytes(out[p + 30:p + 30 + nl]) == nb:
                struct.pack_into("<H", out, p + 6, struct.unpack_from("<H", out, p + 6)[0] | 1); struct.pack_into("<H", out, p + 8, 99)
            pos = p + 4
        pos = 0
        while True:
            p = out.find(b"PK\x01\x02", pos)
            if p < 0: break
            nl = struct.unpack_from("<H", out, p + 28)[0]
            if bytes(out[p + 46:p + 46 + nl]) == nb:
                struct.pack_into("<H", out, p + 8, struct.unpack_from("<H", out, p + 8)[0] | 1); struct.pack_into("<H", out, p + 10, 99)
            pos = p + 4
        return bytes(out)
    add("q01", "zip", "q01.zip", patch_aes(mkzip([("A.pdf", PD("a")), ("Geheim.pdf", PD("g")), ("B.pdf", PD("b")), ("Sub/C.pdf", PD("c"))]), "Geheim.pdf"), "zip: AES-flagged (method 99) member + normal siblings")
    zc = mkzip([("A.pdf", PD("a")), ("Geheim.pdf", PD("g")), ("B.pdf", PD("b"))])
    def flag_only(z, name):
        out = bytearray(z); nb = name.encode()
        for sig, off_nl, off_flag in ((b"PK\x03\x04", 26, 6), (b"PK\x01\x02", 28, 8)):
            pos = 0
            while True:
                p = out.find(sig, pos)
                if p < 0: break
                nl = struct.unpack_from("<H", out, p + off_nl)[0]; st = p + (30 if sig == b"PK\x03\x04" else 46)
                if bytes(out[st:st + nl]) == nb: struct.pack_into("<H", out, p + off_flag, struct.unpack_from("<H", out, p + off_flag)[0] | 1)
                pos = p + 4
        return bytes(out)
    add("q02", "zip", "q02.zip", flag_only(zc, "Geheim.pdf"), "zip: classic ZipCrypto-flagged member + siblings")
    add("q03", "zip", "q03.zip", mkzip([("A.pdf", PD("a")), ("Bz.pdf", PD("bz"), zipfile.ZIP_BZIP2), ("B.pdf", PD("b")), ("Lz.pdf", PD("lz"), zipfile.ZIP_LZMA), ("C.pdf", PD("c"), zipfile.ZIP_STORED)]), "zip with bz2 + lzma + stored members and deflate siblings")
    random.seed(5)
    chunks = []
    blk = random.randbytes(1024)
    for i in range(110):  # 110 MiB
        m = bytearray(1024 * 1024)
        for j in range(3): m[j * 330_000:j * 330_000 + 1024] = random.randbytes(1024)
        chunks.append(bytes(m))
    big = b"".join(chunks)
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("A.pdf", PD("a")); z.writestr("Dicht.bin", big); z.writestr("B.pdf", PD("b")); z.writestr("Sub/C.pdf", PD("c"))
    zbd = zb.getvalue()
    add("q04", "zip", "q04.zip", zbd, "zip: member 110 MiB at ratio ~300 + siblings")
    def bad_crc(z, name):
        out = bytearray(z); nb = name.encode(); p = 0
        while True:
            p = out.find(b"PK\x03\x04", p)
            if p < 0: break
            nl = struct.unpack_from("<H", out, p + 26)[0]
            if bytes(out[p + 30:p + 30 + nl]) == nb: out[p + 14] ^= 0xFF
            p += 4
        return bytes(out)
    add("q05", "zip", "q05.zip", bad_crc(mkzip([("A.pdf", PD("a")), ("Kaputt.pdf", PD("k")), ("B.pdf", PD("b"))]), "Kaputt.pdf"), "zip: bad CRC member + siblings")
    add("q06", "zip", "q06.zip", mkzip([("../../evil.pdf", PD("e")), ("/abs/x.pdf", PD("x")), ("ok.pdf", PD("ok")), ("a/../b.pdf", PD("b")), ("leer.pdf", b"")]), "zip: traversal/absolute names and an empty member")
    add("q07", "zip", "q07.zip", mkzip([("A.pdf", PD("a")), ("B.pdf", PD("b"))]) [:-22] + b"PK\x05\x06" + b"\0" * 16 + struct.pack("<H", 5000) + b"c" * 5000, "zip with garbage in EOCD comment area (comment length lies)")
    add("q08", "zip", "q08.zip", b"junk-prefix-self-extractor" * 100 + mkzip([("A.pdf", PD("a")), ("B.pdf", PD("b"))]), "zip with 2.6 KB junk prefix")
    add("q09", "zip", "q09.zip", mkzip([(f"M{i:03d}.pdf", PD(f"m{i}")) for i in range(300)]), "zip with 300 PDFs")
    add("q10", "zip", "q10.zip", mkzip([("A.txt", "Grüße".encode()), ("B.csv", b"a;b\n1;2\n"), ("C.pdf", PD("c")), ("D.xyz", b"\0\1\2")]), "zip with txt/csv/pdf/unknown ext")

    # ---------- TAR ----------
    tarplain = mktar(T3)
    add("r01", "tar", "r01.tar.xz", lzma.compress(tarplain, format=lzma.FORMAT_XZ) + b"\0" * 8, "tar.xz with xz stream padding (8 zero bytes)")
    add("r02", "tar", "r02.tgz", gzip.compress(mktar(T3[:2])) + gzip.compress(mktar([("Z.pdf", PD("z"))])), "concatenated tgz (cat a.tgz b.tgz)")
    add("r03", "tar", "r03.tgz", gzip.compress(tarplain + b"\0" * 10240), "tgz with 10240 zero bytes of padding inside the tar stream")
    add("r04", "tar", "r04.tgz", gzip.compress(tarplain) + b"\0" * 10240, "tgz with 10240 zero bytes after the gzip stream")
    add("r05", "tar", "r05.tgz", gzip.compress(tarplain) + b"TRAILING GARBAGE" * 20, "tgz with trailing garbage")
    add("r06", "tar", "r06.tar.bz2", bz2.compress(tarplain) + b"\0" * 512, "tar.bz2 with trailing zeros")
    add("r07", "tar", "r07.tar", tarplain + b"trailing garbage after end blocks" * 5, "plain tar with trailing garbage after end blocks")
    add("r08", "tar", "r08.tar.xz", lzma.compress(mktar(T3[:1])) + lzma.compress(mktar(T3[1:])), "concatenated xz streams (two tars)")
    def pax_extra(t): pass
    add("r09", "tar", "r09.tar", mktar([("sehr/" * 40 + "tief/Beleg Lang " + "x" * 120 + ".pdf", PD("pax"))], fmt=tarfile.PAX_FORMAT), "pax tar with very long path")
    def hl(t):
        ti = tarfile.TarInfo("Hart.pdf"); ti.type = tarfile.LNKTYPE; ti.linkname = "A.pdf"; t.addfile(ti)
        ti = tarfile.TarInfo("Leer"); ti.type = tarfile.DIRTYPE; t.addfile(ti)
    add("r10", "tar", "r10.tar", mktar(T3, extra=hl), "tar with hardlink and directory entries")
    add("r11", "tar", "r11.tgz", gzip.compress(mktar([(f"P{i:03d}.pdf", PD(f"p{i}")) for i in range(300)])), "tgz with 300 PDFs")
    add("r12", "tar", "r12.tgz", gzip.compress(tarplain)[:-20], "truncated tgz")
    add("r13", "tar", "r13.tar.xz", lzma.compress(tarplain)[:-10], "truncated xz")

    # ---------- MSG ----------
    t = mf.message_tree("Ohne Endung jpg", "Anbei.", [("Foto", b"\xff\xd8\xff\xe0" + b"1" * 60 + b"\xff\xd9")])
    t["__attach_version1.0_#00000000"]["__substg1.0_370E001F"] = mf._utf16("image/jpeg")
    add("s01", "msg", "s01.msg", mf.cfb(t), "msg: extensionless attachment + image/jpeg MIME tag")
    zipb = mkzip([("Inner.pdf", PD("innerz"))])
    t = mf.message_tree("Namenlos zip", "Anbei.", [{"name": None, "data": zipb}])
    add("s02", "msg", "s02.msg", mf.cfb(t), "msg: nameless attachment without tag (zip bytes)")
    t = mf.message_tree("Namenlos pdf", "Anbei.", [{"name": None, "data": PD("nn")}])
    add("s03", "msg", "s03.msg", mf.cfb(t), "msg: nameless attachment, pdf bytes, no tag")
    t = mf.message_tree("Namenlos pdf tag", "Anbei.", [{"name": None, "data": PD("nt")}])
    t["__attach_version1.0_#00000000"]["__substg1.0_370E001F"] = mf._utf16("application/pdf")
    add("s04", "msg", "s04.msg", mf.cfb(t), "msg: nameless attachment with application/pdf tag")
    t = mf.message_tree("Fuenf namenlos", "Anbei.", [{"name": None, "data": PD(f"n{i}")} for i in range(5)])
    add("s05", "msg", "s05.msg", mf.cfb(t), "msg: 5 nameless pdf attachments")
    t = mf.message_tree("Ext ohne Tag", "Anbei.", [("Scan", PD("noext2"))])
    add("s06", "msg", "s06.msg", mf.cfb(t), "msg: extensionless attachment, no MIME tag (pdf bytes)")
    t = mf.message_tree("Namenlos tar", "Anbei.", [{"name": None, "data": gzip.compress(tarplain)}])
    add("s07", "msg", "s07.msg", mf.cfb(t), "msg: nameless attachment, tgz bytes")
    rtfbody = "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0 Arial;}}\\viewkind4\\uc1\n" + "".join("\\pard\\f0\\fs20 Newsletter Zeile %d \\'e4\\'f6\\'fc \\b fett\\b0\\par\n" % i for i in range(38000)) + "}"
    rb = rtfbody.encode("ascii")
    add("s08", "msg", "s08.msg", mf.msg("RTF Newsletter", None, [("Beleg.pdf", PD("rtfnews"))], rtf=mf.lzfu_uncompressed(rb)), "msg: 2 MiB RTF newsletter body (uncompressed LZFu)")
    add("s09", "msg", "s09.msg", mf.msg("RTF Newsletter c", None, [("Beleg.pdf", PD("rtfnews2"))], rtf=mf.lzfu_compressed(rb)), "msg: 2 MiB RTF newsletter body (compressed LZFu)")
    htmlenc = "{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 \\deff0{\\fonttbl{\\f0 Arial;}}\n" + "".join("{\\*\\htmltag64 <p>}Zeile %d \\'e4{\\*\\htmltag72 </p>}\\par\n" % i for i in range(30000)) + "}"
    add("s10", "msg", "s10.msg", mf.msg("HTML-RTF", None, [], rtf=mf.lzfu_compressed(htmlenc.encode("ascii"))), "msg: html-encapsulated RTF body 30000 paragraphs")




def suite_p3c(add, mf):
    """suite p3c (ported from the audit generators; ids keep their original names under the prefix)."""
    def pdf(tag, pad=0):
        return f"%PDF-1.4\n% {tag}\n".encode() + b"%" + b"0" * pad + b"\n1 0 obj<<>>endobj\n%%EOF\n"
    def b64(d): return base64.encodebytes(d).decode()
    def mail(headers, body):
        h = ("\n".join(headers) + "\n\n").encode(); b = body.encode("utf-8") if isinstance(body, str) else body
        return (h + b).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    HDR = ["From: Max Muster <max@example.invalid>", "To: buero@example.invalid", "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0"]
    def att(bd, ct, fn, data):
        return (f"--{bd}\nContent-Type: {ct}; name=\"{fn}\"\nContent-Disposition: attachment; filename=\"{fn}\"\nContent-Transfer-Encoding: base64\n\n" + b64(data))
    def mixed_decl(decl, real, subject, text, atts, ctparam=None):
        ct = ctparam or f'Content-Type: multipart/mixed; boundary={decl}'
        return mail(HDR + [f"Subject: {subject}", ct],
            f"--{real}\nContent-Type: text/plain; charset=utf-8\n\n" + text + "\n" + "\n".join(att(real, "application/pdf", n, d) for n, d in atts) + f"\n--{real}--\n")
    def mkzip(entries):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            for n, d in entries: z.writestr(n, d)
        return b.getvalue()
    def mktar(entries, fmt=tarfile.GNU_FORMAT):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w", format=fmt) as t:
            for name, data in entries:
                ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644; t.addfile(ti, io.BytesIO(data))
        return b.getvalue()
    PD = lambda t: pdf(t)
    P2 = [("A.pdf", PD("a")), ("Sub/B.pdf", PD("b"))]

    # ---- wrong / unquoted boundaries ----
    add("n01", "email", "n01.eml", mixed_decl('"WRONG"', "REAL", "wrong boundary", "Text", [("Beleg.pdf", PD("n01")), ("Zwei.pdf", PD("n01b"))]), "declared WRONG, body uses REAL: text + 2 base64 PDFs")
    add("n02", "email", "n02.eml", mixed_decl("B1X'", "B1X'", "apostrophe unquoted", "Text", [("Beleg.pdf", PD("n02"))]), "unquoted boundary=B1X' (apostrophe) matching body")
    add("n03", "email", "n03.eml", mixed_decl("A'B", "A'B", "apostrophe mid", "Text", [("Beleg.pdf", PD("n03")), ("Zwei.pdf", PD("n03b"))]), "unquoted boundary=A'B")
    add("n04", "email", "n04.eml", mixed_decl("(1)+_,./:=?x", "(1)+_,./:=?x", "specials unquoted", "Text", [("Beleg.pdf", PD("n04"))]), "unquoted boundary with RFC bchars (parens etc.)")
    add("n05", "email", "n05.eml", mixed_decl('"WRONG"', "REAL", "wrong no parts", "Text", []), "declared WRONG, body real but only a text part")
    add("n06", "email", "n06.eml", mail(HDR + ["Subject: wrong, text only", 'Content-Type: multipart/mixed; boundary="WRONG"'], "Hallo,\n\nnur Text, kein Trenner.\n--\nMax\n"), "declared boundary absent; body has a '--' signature line")
    inner = "--IN2\nContent-Type: text/plain\n\ninner text\n" + att("IN2", "application/pdf", "Innen.pdf", PD("n07")) + "\n--IN2--\n"
    add("n07", "email", "n07.eml", mail(HDR + ["Subject: inner wrong", 'Content-Type: multipart/mixed; boundary="OUT"'],
        "--OUT\nContent-Type: text/plain\n\nouter\n--OUT\nContent-Type: multipart/alternative; boundary=\"NOPE\"\n\n" + inner + "--OUT--\n"), "outer ok, inner multipart declares NOPE but uses IN2 (with pdf)")
    lvl = "--L3\nContent-Type: text/plain\n\ntief\n" + att("L3", "application/pdf", "Tief.pdf", PD("n08")) + "\n--L3--\n"
    l2 = "--L2\nContent-Type: multipart/mixed; boundary=\"X3\"\n\n" + lvl + "--L2--\n"
    add("n08", "email", "n08.eml", mail(HDR + ["Subject: 3 deep wrong", 'Content-Type: multipart/mixed; boundary="X1"'], "--L1\nContent-Type: multipart/mixed; boundary=\"X2\"\n\n" + l2 + "--L1--\n"), "3 nested multiparts, all declare wrong boundaries (L1/L2/L3 real)")
    add("n09", "email", "n09.eml", mail(HDR + ["Subject: sig first", 'Content-Type: multipart/mixed; boundary="WRONG"'],
        "--Gruss\nVorspann mit Zeile die wie Delimiter aussieht\n--REAL\nContent-Type: text/plain\n\nText\n" + att("REAL", "application/pdf", "Beleg.pdf", PD("n09")) + "\n--REAL--\n"), "wrong declared; a '--Gruss' text line precedes the real boundary (recovery picks the first candidate)")
    em = "From: a@example.invalid\nSubject: innen\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"NOPE\"\n\n--RR\nContent-Type: text/plain\n\nhi\n" + att("RR", "application/pdf", "Fwd.pdf", PD("n10")) + "\n--RR--\n"
    add("n10", "email", "n10.eml", mail(HDR + ["Subject: fwd with broken inner", 'Content-Type: multipart/mixed; boundary="O"'], "--O\nContent-Type: text/plain\n\nsiehe\n--O\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"fwd.eml\"\n\n" + em + "\n--O--\n"), "message/rfc822 attachment whose own multipart boundary is wrong")
    add("n11", "email", "n11.eml", mixed_decl('""', "REAL", "empty boundary", "Text", [("Beleg.pdf", PD("n11"))]), "declared boundary empty, real parts")
    add("n12", "email", "n12.eml", mixed_decl("", "REAL", "no boundary", "Text", [("Beleg.pdf", PD("n12"))], ctparam="Content-Type: multipart/mixed"), "no boundary parameter at all, real parts in body")
    add("n13", "email", "n13.eml", mixed_decl('"WRONG"', "R" * 71, "71-char real boundary", "Text", [("Beleg.pdf", PD("n13"))]), "real boundary is 71 chars (above the 70 bchars recovery limit)")
    # 60 broken siblings (cap of 50 recoveries)
    sub = lambda i: f"--OUT\nContent-Type: multipart/mixed; boundary=\"NOPE{i}\"\n\n--S{i}\nContent-Type: text/plain\n\nt{i}\n" + att(f"S{i}", "application/pdf", f"P{i}.pdf", PD(f"n14_{i}")) + f"\n--S{i}--\n"
    add("n14", "email", "n14.eml", mail(HDR + ["Subject: 60 broken", 'Content-Type: multipart/mixed; boundary="OUT"'], "".join(sub(i) for i in range(60)) + "--OUT--\n"), "60 sibling multiparts each with wrong declared boundary (recovery cap 50)")

    # ---- digest ----
    dm = lambda i: f"--DG\nContent-Type: message/rfc822\n\nFrom: a@example.invalid\nSubject: Beitrag {i}\nContent-Type: text/plain\n\nText {i}\n"
    add("n15", "email", "n15.eml", mail(HDR + ["Subject: Digest 20", 'Content-Type: multipart/digest; boundary="DG"'], "".join(dm(i) for i in range(19)) + "--DG\nContent-Type: message/rfc822\n\nFrom: b@example.invalid\nSubject: mit PDF\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"IN\"\n\n--IN\nContent-Type: text/plain\n\nx\n" + att("IN", "application/pdf", "Dg.pdf", PD("n15")) + "\n--IN--\n--DG--\n"), "digest with 20 message/rfc822 sub-messages, one with PDF")
    dn = lambda i: f"--DG\n\nFrom: a@example.invalid\nSubject: Beitrag {i}\n\nText {i}\n"
    add("n16", "email", "n16.eml", mail(HDR + ["Subject: Digest no CT", 'Content-Type: multipart/digest; boundary="DG"'], "".join(dn(i) for i in range(20)) + "--DG--\n"), "digest, 20 sub-parts without Content-Type (default message/rfc822)")
    dn2 = lambda i: f"--DG\n\nFrom: a@example.invalid\nSubject: Beitrag {i}\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"I{i}\"\n\n--I{i}\nContent-Type: text/plain\n\nx\n" + att(f"I{i}", "application/pdf", f"D{i}.pdf", PD(f"n17_{i}")) + f"\n--I{i}--\n"
    add("n17", "email", "n17.eml", mail(HDR + ["Subject: Digest no CT with PDFs", 'Content-Type: multipart/digest; boundary="DG"'], "".join(dn2(i) for i in range(20)) + "--DG--\n"), "digest, 20 sub-parts without CT, each a multipart mail with PDF")
    add("n18", "email", "n18.eml", mail(HDR + ["Subject: Digest blank sub-headers", 'Content-Type: multipart/digest; boundary="DG"'], "".join(f"--DG\n\n\nText {i}\n" for i in range(20)) + "--DG--\n"), "digest, sub-parts with empty header block")
    dg_hidden = "".join(f"--DG\n\nFrom: a@example.invalid\nSubject: s{i}\nContent-Type: text/plain; " + "; ".join(f"p{j}=v" for j in range(15000))[:-0 or None] + "\n\nbody\n" for i in range(8))
    add("n19", "email", "n19.eml", mail(HDR + ["Subject: digest hidden", 'Content-Type: multipart/digest; boundary="DG"'], dg_hidden + "--DG--\n"), "digest hidden header block: 8 parts x 15000 params (~480KB)")

    # ---- DSN ----
    dsn = ("--DSN\nContent-Type: text/plain\n\nDelivery failed.\n--DSN\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; mx.example.invalid\nArrival-Date: Mon, 03 Jun 2024 09:15:00 +0200\n\n"
           "Final-Recipient: rfc822; x@example.invalid\nAction: failed\nStatus: 5.1.1\n\nFinal-Recipient: rfc822; y@example.invalid\nAction: failed\nStatus: 5.1.1\n\n"
           "--DSN\nContent-Type: message/rfc822\n\nFrom: max@example.invalid\nSubject: original\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"OR\"\n\n--OR\nContent-Type: text/plain\n\nOrig\n" + att("OR", "application/pdf", "Orig.pdf", PD("n20")) + "\n--OR--\n--DSN--\n")
    add("n20", "email", "n20.eml", mail(HDR + ["Subject: Undeliverable", 'Content-Type: multipart/report; report-type=delivery-status; boundary="DSN"'], dsn), "DSN bounce: text + delivery-status (3 blocks) + original with pdf")
    dsn2 = ("--DSN\nContent-Type: message/delivery-status\n\n" + "\n".join(f"Final-Recipient: rfc822; u{i}@example.invalid\nAction: failed\n" for i in range(300)) + "\n--DSN\nContent-Type: text/rfc822-headers\n\nFrom: max@example.invalid\nSubject: orig\n\n--DSN--\n")
    add("n21", "email", "n21.eml", mail(HDR + ["Subject: Undeliverable 300", 'Content-Type: multipart/report; report-type=delivery-status; boundary="DSN"'], dsn2), "DSN with 300 recipient blocks + rfc822-headers")
    dsn3 = "--DSN\nContent-Type: message/delivery-status\n\n" + "\n" * 5000 + "Action: failed\n\n--DSN--\n"
    add("n22", "email", "n22.eml", mail(HDR + ["Subject: DSN blank chain", 'Content-Type: multipart/report; report-type=delivery-status; boundary="DSN"'], dsn3), "DSN with 5000 empty lines (empty-block chain)")

    # ---- many attachments / params ----
    def rfc2231(i, n=4):
        fn = f"Rechnung_Müller_{i:04d}_" + "x" * 40 + ".pdf"
        chunks = [fn[k:k + 20] for k in range(0, len(fn), 20)][:n] if n else [fn]
        cd = "Content-Disposition: attachment;\n " + ";\n ".join(f"filename*{k}*=utf-8''" + "".join("%%%02X" % b if not (chr(b).isalnum() or chr(b) in "._-") else chr(b) for b in c.encode()) if k == 0 else f"filename*{k}*=" + "".join("%%%02X" % b if not (chr(b).isalnum() or chr(b) in "._-") else chr(b) for b in c.encode()) for k, c in enumerate(chunks))
        return f"--M\nContent-Type: application/pdf\n{cd}\nContent-Transfer-Encoding: base64\n\n" + b64(PD(f"n23_{i}"))
    add("n23", "email", "n23.eml", mail(HDR + ["Subject: 500 rfc2231", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + "".join(rfc2231(i) for i in range(500)) + "--M--\n"), "500 attachments, each with 4-part RFC2231 filename continuations (utf-8 encoded)")
    add("n24", "email", "n24.eml", mail(HDR + ["Subject: 500 rfc2231 short", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + "".join(rfc2231(i, 2) for i in range(500)) + "--M--\n"), "500 attachments, 2-part RFC2231")
    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
    news = "--REL\nContent-Type: multipart/alternative; boundary=\"ALT\"\n\n--ALT\nContent-Type: text/plain\n\nplain\n--ALT\nContent-Type: text/html\n\n" + "".join(f'<img src="cid:i{i}">' for i in range(300)) + "\n--ALT--\n" + "".join(f"--REL\nContent-Type: image/png\nContent-ID: <i{i}>\nContent-Disposition: inline; filename=\"i{i}.png\"\nContent-Transfer-Encoding: base64\n\n" + b64(png) for i in range(300)) + "--REL--\n"
    add("n25", "email", "n25.eml", mail(HDR + ["Subject: Newsletter", 'Content-Type: multipart/related; boundary="REL"'], news), "newsletter: html + 300 cid inline PNG images")
    add("n26", "email", "n26.eml", mail(HDR + ["Subject: " + "S" * 60000, "Content-Type: text/plain"], "Text\n"), "60 KB single-token Subject")
    add("n27", "email", "n27.eml", mail(HDR + ["Subject: " + "\n ".join("Wort%d" % i * 1 + "x" * 70 for i in range(850)), "Content-Type: text/plain"], "Text\n"), "~62 KB folded Subject (850 folds)")
    add("n28", "email", "n28.eml", mail(HDR + ["Subject: " + "S" * 70000, "Content-Type: text/plain"], "Text\n"), "70 KB Subject (above 64 KiB cap)")
    add("n29", "email", "n29.eml", mail(HDR + ["Subject: 5000 small parts", 'Content-Type: multipart/mixed; boundary="M"'], "".join(f"--M\nContent-Type: text/plain\n\nteil {i}\n" for i in range(5000)) + "--M--\n"), "5000 tiny text parts")
    add("n30", "email", "n30.eml", mail(HDR + ["Subject: 5000 small pdfs", 'Content-Type: multipart/mixed; boundary="M"'], "".join(f"--M\nContent-Type: application/pdf; name=\"p{i}.pdf\"\nContent-Disposition: attachment; filename=\"p{i}.pdf\"\nContent-Transfer-Encoding: base64\n\n" + b64(PD(f"n30_{i}")) for i in range(5000)) + "--M--\n"), "5000 tiny PDF attachments")
    ps = lambda k: "; ".join(f"k{j}=v{j}" for j in range(k))
    add("n31", "email", "n31.eml", mail(HDR + ["Subject: params 199", 'Content-Type: multipart/mixed; boundary="M"; ' + ps(199)], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("n31")) + "\n--M--\n"), "top Content-Type with ~200 ';' params (at limit)")
    add("n32", "email", "n32.eml", mail(HDR + ["Subject: params 201", 'Content-Type: multipart/mixed; boundary="M"; ' + ps(250)], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("n32")) + "\n--M--\n"), "top Content-Type with 250 ';' params (over)")
    add("n33", "email", "n33.eml", mail(HDR + ["Subject: 30 x 150 params", 'Content-Type: multipart/mixed; boundary="M"'], "".join(f"--M\nContent-Type: application/pdf; name=\"p{i}.pdf\"; " + ps(150) + f"\nContent-Disposition: attachment; filename=\"p{i}.pdf\"\nContent-Transfer-Encoding: base64\n\n" + b64(PD(f"n33_{i}")) for i in range(30)) + "--M--\n"), "30 parts each Content-Type with 150 params")
    add("n34", "email", "n34.eml", mail(HDR + ["Subject: 600 x 150 params", 'Content-Type: multipart/mixed; boundary="M"'], "".join(f"--M\nContent-Type: application/pdf; name=\"p{i}.pdf\"; " + ps(150) + f"\nContent-Disposition: attachment; filename=\"p{i}.pdf\"\nContent-Transfer-Encoding: base64\n\n" + b64(PD(f"n34_{i}")) for i in range(600)) + "--M--\n"), "600 parts x 150 params (per-mail total ~2 MiB)")

    # ---- tar streams ----
    t1 = mktar(P2[:1]); t2 = mktar(P2[1:]); t3 = mktar([("C.pdf", PD("c"))])
    add("t01", "tar", "t01.tar.xz", lzma.compress(t1) + b"\0" * 4 + lzma.compress(t2) + b"\0" * 8 + lzma.compress(t3), "xz: 3 concatenated streams with 4 and 8 byte padding")
    add("t02", "tar", "t02.tar.xz", lzma.compress(t1) + b"\0" * 3 + lzma.compress(t2), "xz: 2 streams, 3-byte (invalid) padding")
    add("t03", "tar", "t03.tar.xz", lzma.compress(t1) + b"\0" * 4 + lzma.compress(t2) + b"\0" * 8, "xz: padding between and at end")
    add("t04", "tar", "t04.tgz", gzip.compress(t1) + bz2.compress(t2), "gz + bz2 mixed streams")
    add("t05", "tar", "t05.tgz", gzip.compress(t1) + lzma.compress(t2) + bz2.compress(t3), "gz + xz + bz2 mixed streams")
    add("t06", "tar", "t06.tar.bz2", bz2.compress(b"") + bz2.compress(mktar(P2)), "empty first bz2 stream, then bz2 tar")
    add("t07", "tar", "t07.tgz", gzip.compress(b"") + gzip.compress(mktar(P2)), "empty first gz stream, then tgz")
    add("t08", "tar", "t08.tar.xz", lzma.compress(b"") + lzma.compress(mktar(P2)), "empty first xz stream, then xz tar")
    add("t09", "tar", "t09.tar.bz2", bz2.compress(b""), "only an empty bz2 stream")
    add("t10", "tar", "t10.tar.bz2", b"".join(bz2.compress(b"") for _ in range(5)) + bz2.compress(mktar(P2)), "5 empty bz2 streams then data")
    add("t11", "tar", "t11.tar.xz", lzma.compress(t1) + b"\0" * 4 + b"TRAILING", "xz padding then garbage")
    add("t12", "tar", "t12.tar.xz", lzma.compress(t1) + b"\0" * (1 << 20) + lzma.compress(t2), "xz: 1 MiB of NUL padding between streams")
    add("t13", "tar", "t13.tgz", b"".join(gzip.compress(mktar([(f"P{i}.pdf", PD(f"t13_{i}"))])) for i in range(1001)), "1001 concatenated gz streams (cap 1000)")
    add("t14", "tar", "t14.tar.xz", lzma.compress(t1) + b"\0" * 4, "xz: padding at end only")
    add("t15", "tar", "t15.tar.bz2", bz2.compress(b"") + bz2.compress(b""), "two empty bz2 streams")

    # ---- msg rtf ----
    def rtf_with(n_specials, prefix="{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0 Arial;}}"):
        # '{}' pairs are 2 specials, 2 bytes
        base = prefix.count("{") + prefix.count("}") + prefix.count("\\") + 1  # closing brace
        k = (n_specials - base) // 2
        return (prefix + "Text " + "{}" * k + "}").encode("ascii")
    r19 = rtf_with(1_900_000); r21 = rtf_with(2_100_000)
    for rb in (r19, r21): assert abs((rb.count(b"{") + rb.count(b"}") + rb.count(b"\\")) - (1_900_000 if rb is r19 else 2_100_000)) < 6
    add("m01", "msg", "m01.msg", mf.msg("RTF 1.9M", None, [], rtf=mf.lzfu_uncompressed(r19)), "msg: RTF-only body, 1.9M specials (under cap)")
    add("m02", "msg", "m02.msg", mf.msg("RTF 2.1M", None, [], rtf=mf.lzfu_uncompressed(r21)), "msg: RTF-only body, 2.1M specials (over cap) -> stub RTF zu komplex")
    add("m03", "msg", "m03.msg", mf.msg("RTF 2.1M + pdf", None, [("Beleg.pdf", PD("m03"))], rtf=mf.lzfu_uncompressed(r21)), "msg: RTF-only 2.1M specials + pdf attachment")
    add("m04", "msg", "m04.msg", mf.msg("RTF 2.1M + text", "Klartext vorhanden", [("Beleg.pdf", PD("m04"))], rtf=mf.lzfu_uncompressed(r21)), "msg: plain text body + RTF 2.1M specials (no stub expected)")
    add("m05", "msg", "m05.msg", mf.msg("RTF 2.1M + html", None, [], html="<p>html body</p>", rtf=mf.lzfu_uncompressed(r21)), "msg: html body + RTF 2.1M specials (no stub expected)")
    r21b = ("{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 <p>}Hallo{\\*\\htmltag72 </p>}" + "{}" * 1_050_000 + "}").encode("ascii")
    add("m06", "msg", "m06.msg", mf.msg("HTML-RTF 2.1M", None, [], rtf=mf.lzfu_uncompressed(r21b)), "msg: fromhtml RTF with 2.1M specials")
    r19b = ("{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 <p>}Hallo{\\*\\htmltag72 </p>}" + "{}" * 940_000 + "}").encode("ascii")
    add("m07", "msg", "m07.msg", mf.msg("HTML-RTF 1.9M", None, [], rtf=mf.lzfu_uncompressed(r19b)), "msg: fromhtml RTF with 1.9M specials")


    def spec(b): return b.count(b"{") + b.count(b"}") + b.count(b"\\")
    def exact(n, head):
        b = head.encode("ascii"); need = n - spec(b) - 1   # final closing brace
        b += b"{}" * (need // 2) + (b"\\b " if need % 2 else b"") + b"}"
        assert spec(b) == n, (spec(b), n); return b
    HH = "{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 <p>}Hallo{\\*\\htmltag72 </p>}"
    HT = "{\\rtf1\\ansi\\fromtext Hallo \\par "
    add("m08", "msg", "m08.msg", mf.msg("fromhtml exactly 2000000", None, [], rtf=mf.lzfu_uncompressed(exact(2_000_000, HH))), "msg: fromhtml RTF exactly 2,000,000 specials (at cap -> allowed)")
    add("m09", "msg", "m09.msg", mf.msg("fromhtml 2000001", None, [], rtf=mf.lzfu_uncompressed(exact(2_000_001, HH))), "msg: fromhtml RTF 2,000,001 specials (over -> stub)")
    add("m10", "msg", "m10.msg", mf.msg("fromtext 2.1M", None, [], rtf=mf.lzfu_uncompressed(exact(2_100_000, HT))), "msg: fromtext RTF 2.1M specials -> stub")
    add("m11", "msg", "m11.msg", mf.msg("fromhtml 2.1M + pdf", None, [("Beleg.pdf", PD("m11"))], rtf=mf.lzfu_uncompressed(exact(2_100_000, HH))), "msg: fromhtml 2.1M + pdf attachment")
    add("m12", "msg", "m12.msg", mf.msg("fromhtml 2.1M + html", None, [], html="<p>real html</p>", rtf=mf.lzfu_uncompressed(exact(2_100_000, HH))), "msg: fromhtml 2.1M + html body (no stub)")
    add("m13", "msg", "m13.msg", mf.msg("fromtext 2.1M + text", "Klartext", [], rtf=mf.lzfu_uncompressed(exact(2_100_000, HT))), "msg: fromtext 2.1M + plain text body (no stub)")
    add("m14", "msg", "m14.msg", mf.msg("fromhtml 1.9M compressed", None, [], rtf=mf.lzfu_compressed(exact(1_900_000, HH))), "msg: fromhtml 1.9M, compressed LZFu")
    add("m15", "msg", "m15.msg", mf.msg("fromhtml 2.1M compressed", None, [], rtf=mf.lzfu_compressed(exact(2_100_000, HH))), "msg: fromhtml 2.1M, compressed LZFu")

    # ---- converter variants (conv key) ----
    mail_pdf = mail(HDR + ["Subject: conv", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("cv")) + "\n--M--\n")
    for k, mode in enumerate(["closed", "unrewound", "none", "str", "bytearray", "memoryview", "raises", "emptybytes"]):
        add(f"v0{k}e", "email", f"v0{k}e.eml", mail_pdf, f"eml + converter returning {mode}", conv=mode)
    for k, mode in enumerate(["closed", "unrewound"]):
        add(f"v1{k}z", "zip", f"v1{k}z.zip", mkzip(P2), f"zip + converter returning {mode}", conv=mode)
        add(f"v2{k}t", "tar", f"v2{k}t.tgz", gzip.compress(mktar(P2)), f"tgz + converter returning {mode}", conv=mode)
        add(f"v3{k}m", "msg", f"v3{k}m.msg", mf.msg("conv", "t", [("Beleg.pdf", PD("v3"))]), f"msg + converter returning {mode}", conv=mode)



def suite_p6c(add, mf):
    """suite p6c (ported from the audit generators; ids keep their original names under the prefix)."""
    def pdf(tag, pad=0): return f"%PDF-1.4\n% {tag}\n".encode() + b"%" + b"0" * pad + b"\n1 0 obj<<>>endobj\n%%EOF\n"
    PD = pdf
    def b64(d): return base64.encodebytes(d).decode()
    def mail(headers, body):
        h = ("\n".join(headers) + "\n\n").encode(); b = body.encode("utf-8") if isinstance(body, str) else body
        return (h + b).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    HDR = ["From: Max Muster <max@example.invalid>", "To: buero@example.invalid", "Date: Mon, 03 Jun 2024 09:15:00 +0200", "MIME-Version: 1.0"]
    def att(bd, ct, fn, data, extra=None):
        cd = extra or f'Content-Disposition: attachment; filename="{fn}"'
        return (f"--{bd}\nContent-Type: {ct}; name=\"{fn}\"\n{cd}\nContent-Transfer-Encoding: base64\n\n" + b64(data))
    def mixed(subject, atts, extra_hdr=(), bd="M", text="Text"):
        return mail(HDR + [f"Subject: {subject}", f'Content-Type: multipart/mixed; boundary="{bd}"'] + list(extra_hdr),
            f"--{bd}\nContent-Type: text/plain; charset=utf-8\n\n{text}\n" + "\n".join(att(bd, "application/pdf", n, d) for n, d in atts) + f"\n--{bd}--\n")
    def mkzip(entries):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            for n, d in entries: z.writestr(n, d)
        return b.getvalue()
    def mktar(entries, mode="w:gz"):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode=mode) as t:
            for name, data in entries:
                ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o644; t.addfile(ti, io.BytesIO(data))
        return b.getvalue()

    # ---- shared parse budget ----
    eml20 = lambda i: mixed(f"Beleg {i}", [(f"B{i}_{j}.pdf", PD(f"q{i}_{j}")) for j in range(19)])
    E300 = [(f"mail/m{i:03d}.eml", eml20(i)) for i in range(300)]
    M100 = [(f"msg/o{i:03d}.msg", mf.msg(f"Msg {i}", "Anbei", [(f"A{i}a.pdf", PD(f"qm{i}a")), (f"A{i}b.pdf", PD(f"qm{i}b"))])) for i in range(100)]
    P100 = [(f"pdf/p{i:03d}.pdf", PD(f"qp{i}")) for i in range(100)]
    add("q01", "zip", "q01.zip", mkzip(E300), "zip of 300 ordinary .eml, 20 parts each (text+19 PDF)")
    add("q02", "zip", "q02.zip", mkzip(M100), "zip of 100 .msg (2 PDFs each)")
    add("q03", "zip", "q03.zip", mkzip(P100), "zip of 100 PDFs")
    add("q04", "zip", "q04.zip", mkzip(E300 + M100 + P100), "zip of 300 eml + 100 msg + 100 pdf (shared budget)")
    add("q05", "tar", "q05.tgz", mktar(E300 + M100 + P100), "tgz of the same 500 members")
    add("q06", "zip", "q06.zip", mkzip([(f"x/m{i}.zip", mkzip(E300[i*30:(i+1)*30])) for i in range(10)]), "zip of 10 zips each 30 eml (nested containers)")
    ps = lambda n: "; ".join(f"p{j}=v{j}" for j in range(n))
    def pm(i, np_): return mail(HDR + [f"Subject: heavy {i}", 'Content-Type: multipart/mixed; boundary="M"'],
        "".join(f"--M\nContent-Type: application/pdf; name=\"p{k}.pdf\"; " + ps(np_) + f"\nContent-Disposition: attachment; filename=\"p{k}.pdf\"\nContent-Transfer-Encoding: base64\n\n" + b64(PD(f"q07_{i}_{k}")) for k in range(20)) + "--M--\n")
    add("q07", "zip", "q07.zip", mkzip([(f"h{i}.eml", pm(i, 100)) for i in range(60)]), "zip of 60 eml, each 20 parts x 100 params (heavy but legal per mail)")
    add("q08", "zip", "q08.zip", mkzip([(f"h{i}.eml", pm(i, 150)) for i in range(200)]), "zip of 200 eml, each 20 parts x 150 params (shared budget exhaustion?)")
    add("q09", "zip", "q09.zip", mkzip([(f"h{i}.eml", pm(i, 190)) for i in range(5)] + [("tail.pdf", PD("tail"))] + [(f"ok{i}.eml", eml20(i)) for i in range(3)]), "5 heavy eml then ordinary eml: later ordinary mails should still import")

    # ---- header shapes ----
    fn40 = "Rechnung_" + "ä" * 40 + ".pdf"
    import urllib.parse
    enc = urllib.parse.quote(fn40, safe="")
    chunks = [enc[i:i+6] for i in range(0, len(enc), 6)]
    chunks = chunks[:40] if len(chunks) >= 40 else chunks
    cd40 = 'Content-Disposition: attachment;\n ' + ";\n ".join((f"filename*0*=utf-8''{c}" if k == 0 else f"filename*{k}*={c}") for k, c in enumerate(chunks))
    add("q10", "email", "q10.eml", mail(HDR + ["Subject: rfc2231 %d params" % len(chunks), 'Content-Type: multipart/mixed; boundary="M"'],
        "--M\nContent-Type: text/plain\n\nx\n--M\nContent-Type: application/pdf\n" + cd40 + "\nContent-Transfer-Encoding: base64\n\n" + b64(PD("q10")) + "\n--M--\n"), "40-param RFC2231 filename")
    def a2231(i):
        e = urllib.parse.quote(f"Beleg_äöü_{i}.pdf", safe="")
        return f"--M\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=utf-8''{e}\nContent-Transfer-Encoding: base64\n\n" + b64(PD(f"q11a{i}"))
    def a2047(i):
        w = base64.b64encode(f"Beleg_äöü_{i}.pdf".encode()).decode()
        return f'--M\nContent-Type: application/pdf; name="=?utf-8?B?{w}?="\nContent-Disposition: attachment; filename="=?utf-8?B?{w}?="\nContent-Transfer-Encoding: base64\n\n' + b64(PD(f"q11b{i}"))
    add("q11", "email", "q11.eml", mail(HDR + ["Subject: 500 non-ascii names", 'Content-Type: multipart/mixed; boundary="M"'],
        "--M\nContent-Type: text/plain\n\nx\n" + "\n".join(a2231(i) if i % 2 == 0 else a2047(i) for i in range(500)) + "\n--M--\n"), "500 attachments, non-ASCII names (250 RFC2231 + 250 RFC2047)")
    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    cid = lambda i: f"--R\nContent-Type: image/png; name=\"i{i}.png\"\nContent-ID: <img{i}@example.invalid>\nContent-Disposition: inline; filename=\"i{i}.png\"\nContent-Transfer-Encoding: base64\n\n" + b64(png)
    html = "<html><body>" + "".join(f'<img src="cid:img{i}@example.invalid">' for i in range(300)) + "</body></html>"
    add("q12", "email", "q12.eml", mail(HDR + ["Subject: Newsletter 300 cid", 'Content-Type: multipart/related; boundary="R"'],
        "--R\nContent-Type: text/html; charset=utf-8\n\n" + html + "\n" + "\n".join(cid(i) for i in range(300)) + "\n--R--\n"), "newsletter with 300 cid inline images")
    add("q12b", "email", "q12b.eml", mail(HDR + ["Subject: Newsletter 300 cid + pdf", 'Content-Type: multipart/mixed; boundary="O"'],
        "--O\nContent-Type: multipart/related; boundary=\"R\"\n\n--R\nContent-Type: text/html; charset=utf-8\n\n" + html + "\n" + "\n".join(cid(i) for i in range(300)) + "\n--R--\n" + att("O", "application/pdf", "Rechnung.pdf", PD("q12b")) + "\n--O--\n"), "newsletter 300 cid images inside mixed with a PDF")
    add("q13", "email", "q13.eml", mixed("S" * 4096, [("A.pdf", PD("q13"))]), "4 KiB plain Subject")
    subj = " ".join("=?utf-8?B?" + base64.b64encode(("ü" * 10).encode()).decode() + "?=" for _ in range(100))
    add("q14", "email", "q14.eml", mixed(subj, [("A.pdf", PD("q14"))]), "4 KiB RFC2047-encoded Subject (100 words)")
    add("q14b", "email", "q14b.eml", mixed("Wort " * 820, [("A.pdf", PD("q14b"))]), "4 KiB Subject of words")
    add("q15", "email", "q15.eml", mail(HDR + ["Subject: ct spaces", 'Content-Type: multipart/mixed;' + " " * 12000 + 'boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("q15")) + "\n--M--\n"), "12 KiB spaces inside top Content-Type")
    add("q16", "email", "q16.eml", mail(HDR + ["Subject: ct spaces folded", 'Content-Type: multipart/mixed;\n' + "\n".join(" " * 100 for _ in range(120)) + '\n boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("q16")) + "\n--M--\n"), "12 KiB folded whitespace lines inside Content-Type")
    add("q17", "email", "q17.eml", mail(HDR + ["Subject: ct spaces in part", 'Content-Type: multipart/mixed; boundary="M"'], "".join(f"--M\nContent-Type: application/pdf;" + " " * 12000 + f'name="p{i}.pdf"\nContent-Disposition: attachment; filename="p{i}.pdf"\nContent-Transfer-Encoding: base64\n\n' + b64(PD(f"q17{i}")) for i in range(30)) + "--M--\n"), "30 parts each with 12 KiB spaces in Content-Type")
    add("q18", "email", "q18.eml", mail(HDR + ["Subject: ct tabs and comments", 'Content-Type: multipart/mixed;' + " (c)" * 3000 + ' boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("q18")) + "\n--M--\n"), "12 KiB of (c) comments in Content-Type")
    add("q19", "email", "q19.eml", mail(HDR + ["Subject: ct quoted junk", 'Content-Type: multipart/mixed; boundary="M"; x="' + "\\\"" * 5000 + '"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("q19")) + "\n--M--\n"), "10 KiB of escaped quotes in a parameter")

    # ---- DSN ----
    def dsn(orig_blank, tok_in_orig=False, ds_blank=0, extra_text=""):
        orig = "From: max@example.invalid\nSubject: original\nMIME-Version: 1.0\nContent-Type: text/plain\n\n" + extra_text + "Original body\n" + "\n" * orig_blank + "end\n"
        return mail(HDR + ["Subject: Undeliverable", 'Content-Type: multipart/report; report-type=delivery-status; boundary="DSN"'],
            "--DSN\nContent-Type: text/plain\n\nDelivery failed.\n--DSN\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; mx.example.invalid\n\nFinal-Recipient: rfc822; x@example.invalid\nAction: failed\nStatus: 5.1.1\n" + "\n" * ds_blank + "\n--DSN\nContent-Type: message/rfc822\n\n" + orig + "--DSN--\n")
    add("q20", "email", "q20.eml", dsn(0), "small DSN")
    add("q21", "email", "q21.eml", dsn(5000), "DSN with original of 5000 blank lines")
    add("q22", "email", "q22.eml", dsn(150000), "DSN with original of 150000 blank lines (HEAD: >100k cap on whole mail)")
    add("q23", "email", "q23.eml", dsn(0, ds_blank=150000), "DSN whose delivery-status part itself has 150000 blank lines")
    add("q24", "email", "q24.eml", dsn(99000), "DSN with ~99000 blank lines (just under cap)")
    add("q25", "email", "q25.eml", dsn(101000), "DSN with ~101000 blank lines (just over cap)")
    add("q26", "email", "q26.eml", mixed("no dsn", [("A.pdf", PD("q26"))], text="\n" * 150000 + "end"), "ordinary mail, 150000 blank lines in text body, no DSN token")
    add("q27", "email", "q27.eml", mixed("quotes dsn", [("A.pdf", PD("q27"))], text="Der Typ message/delivery-status ist ein Zustellbericht.\n" + "\n" * 150000 + "end"), "ordinary mail mentioning message/delivery-status in text + 150000 blank lines in body (false positive?)")
    add("q28", "email", "q28.eml", mixed("fwd bounce", [("A.pdf", PD("q28"))], text="Content-Type: message/delivery-status\n" + "\n" * 120000), "mail with token + 120000 blank lines in body (aligned lines of 1 byte)")
    big_orig_pdf = mixed("orig with pdf", [("Orig.pdf", PD("q29"))], text="x\n" + "\n" * 150000 + "y")
    add("q29", "email", "q29.eml", mail(HDR + ["Subject: Bounce w/ large orig attached", 'Content-Type: multipart/report; report-type=delivery-status; boundary="DSN"'],
        "--DSN\nContent-Type: text/plain\n\nfailed\n--DSN\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; x\n\nFinal-Recipient: rfc822; x@example.invalid\nAction: failed\n\n--DSN\nContent-Type: message/rfc822\n\n" + big_orig_pdf.decode("latin-1") + "\n--DSN--\n"), "DSN whose original (with a PDF) has 150000 blank lines")

    # ---- nested broken multiparts with real PDF parts ----
    def nest(depth, break_all=True, break_levels=None):
        # innermost: real pdf; each level L declares wrong boundary when broken
        inner = f"--L{depth}\nContent-Type: text/plain\n\nTief\n" + att(f"L{depth}", "application/pdf", "Tief.pdf", PD(f"nest{depth}")) + f"\n--L{depth}--\n"
        for lv in range(depth - 1, 0, -1):
            brk = break_all if break_levels is None else (lv in break_levels)
            decl = f"WRONG{lv}" if brk else f"L{lv}"
            inner = f"--L{lv}\nContent-Type: text/plain\n\ntext{lv}\n--L{lv}\nContent-Type: multipart/mixed; boundary=\"{decl}\"\n\n" + inner + f"--L{lv}--\n"
            # note: sub-part boundary decl for level lv+1 is declared in the part header; real delimiter used inside is L{lv+1}
        return inner
    def nest_mail(depth, break_all=True, break_levels=None):
        body = nest(depth, break_all, break_levels)
        # top-level declares wrong boundary when break_all
        top = "WRONGTOP" if break_all else "L1"
        return mail(HDR + [f"Subject: nested {depth}", f'Content-Type: multipart/mixed; boundary="{top}"'], body)
    for k, d in enumerate([1, 2, 3, 5, 9, 100]):
        add(f"q3{k}", "email", f"q3{k}.eml", nest_mail(d), f"nested multiparts depth {d}, all boundaries wrong, real PDF innermost")
    add("q36", "email", "q36.eml", nest_mail(5, False, {4}), "depth 5, top sound, only level-4 boundary wrong")
    add("q37", "email", "q37.eml", nest_mail(9, False, {2, 8}), "depth 9, top sound, levels 2 and 8 wrong")
    add("q38", "email", "q38.eml", nest_mail(9, False, set(range(1, 9))), "depth 9, top sound, all subs wrong")
    add("q39", "email", "q39.eml", nest_mail(9, True), "depth 9 all wrong (== q34, kept for pdf-loss comparison)")
    # forwarded chain
    def fwd(depth, broken=False, as_att=False):
        cur = mixed("Tiefste", [("Tief.pdf", PD("fwd_deep"))], bd="D")
        for lv in range(depth):
            bd = f"F{lv}"
            decl = f"WR{lv}" if broken else bd
            if as_att:
                part = f'--{bd}\nContent-Type: application/octet-stream; name="fwd{lv}.eml"\nContent-Disposition: attachment; filename="fwd{lv}.eml"\nContent-Transfer-Encoding: base64\n\n' + b64(cur)
            else:
                part = f"--{bd}\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"fwd{lv}.eml\"\n\n" + cur.decode("latin-1").replace("\r\n", "\n")
            cur = mail(HDR + [f"Subject: FW {lv}", f'Content-Type: multipart/mixed; boundary="{decl}"'], f"--{bd}\nContent-Type: text/plain\n\nsiehe unten\n" + part + f"\n--{bd}--\n")
        return cur
    add("q40", "email", "q40.eml", fwd(10), "forwarded-as-message/rfc822 chain 10 deep, PDF innermost")
    add("q41", "email", "q41.eml", fwd(10, broken=True), "forwarded chain 10 deep, every level declares wrong boundary")
    add("q42", "email", "q42.eml", fwd(10, as_att=True), "forwarded chain 10 deep as .eml octet-stream attachments (base64)")
    add("q43", "email", "q43.eml", fwd(10, broken=True, as_att=True), "chain 10 deep as .eml attachments, all wrong boundaries")
    add("q44", "email", "q44.eml", fwd(30), "forwarded chain 30 deep (depth cap?)")

    # ---- header floods ----
    addrs = ", ".join(f"user{i}@example.invalid" for i in range(4000))
    add("q50", "email", "q50.eml", mixed("To flood", [("A.pdf", PD("q50"))], ["To: " + addrs.replace(", ", ",\n ")]), "To: with 4000 addresses (folded)")
    add("q50b", "email", "q50b.eml", mixed("To flood oneline", [("A.pdf", PD("q50b"))], ["Cc: " + addrs]), "Cc: with 4000 addresses on one ~100 KB line")
    rec = "".join(f"Received: from h{i}.example.invalid (h{i} [10.0.{i%250}.{i%200}]) by mx{i}.example.invalid with ESMTP id X{i}; Mon, 03 Jun 2024 09:15:00 +0200\n" for i in range(5000))
    add("q51", "email", "q51.eml", mail(rec.splitlines() + HDR + ["Subject: Received flood", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("q51")) + "\n--M--\n"), "5000 Received headers")
    dk = "DKIM-Signature: v=1; a=rsa-sha256; d=example.invalid; s=sel; h=from:to:subject:date; bh=" + "A" * 100 + "; b=" + "\n ".join("B" * 70 for _ in range(115))
    add("q52", "email", "q52.eml", mixed("DKIM 8k", [("A.pdf", PD("q52"))], [dk]), "one 8 KB DKIM-Signature")
    add("q53", "email", "q53.eml", mixed("DKIM 200x8k", [("A.pdf", PD("q53"))], [dk] * 200), "200 DKIM-Signatures of 8 KB (1.6 MB header)")
    add("q54", "zip", "q54.zip", mkzip([(f"f{i}.eml", mixed(f"flood {i}", [("A.pdf", PD(f"q54{i}"))], ["To: " + addrs.replace(", ", ",\n ")])) for i in range(50)]), "zip of 50 mails each with To: 4000 addresses")
    add("q55", "email", "q55.eml", mail(HDR + ["Subject: Received x5000 folded", 'Content-Type: multipart/mixed; boundary="M"'] + [f"X-Trace-{i}: " + "a=b; " * 30 + "\n " + "c=d; " * 30 for i in range(5000)], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/pdf", "A.pdf", PD("q55")) + "\n--M--\n"), "5000 unknown X- headers folded")

    # ---- digest / mbox ----
    dg = lambda i: f"--DG\nContent-Type: message/rfc822\n\nFrom: a@example.invalid\nSubject: Beitrag {i}\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"I{i}\"\n\n--I{i}\nContent-Type: text/plain\n\nx\n" + att(f"I{i}", "application/pdf", f"D{i}.pdf", PD(f"q60_{i}")) + f"\n--I{i}--\n"
    add("q60", "email", "q60.eml", mail(HDR + ["Subject: Digest 20 with pdfs", 'Content-Type: multipart/digest; boundary="DG"'], "".join(dg(i) for i in range(20)) + "--DG--\n"), "digest of 20 messages, each with a PDF")
    add("q61", "email", "q61.eml", mail(HDR + ["Subject: Digest 20 wrong boundary", 'Content-Type: multipart/digest; boundary="NOPE"'], "".join(dg(i) for i in range(20)) + "--DG--\n"), "digest of 20 messages, wrong declared boundary")
    mbox = "".join(f"From a{i}@example.invalid Mon Jun  3 09:15:00 2024\nFrom: a{i}@example.invalid\nSubject: m{i}\n\nBody {i}\n\n" for i in range(2000))
    add("q62", "email", "q62.eml", mixed("mbox in body", [("A.pdf", PD("q62"))], text=mbox), "mbox of 2000 messages pasted into the text body, + PDF")
    add("q63", "email", "q63.eml", mail(HDR + ["Subject: mbox plain", "Content-Type: text/plain"], mbox), "mbox pasted as sole text/plain body (no PDF)")
    add("q64", "email", "q64.eml", mail(HDR + ["Subject: mbox as attachment", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n" + att("M", "application/mbox", "Archiv.mbox", mbox.encode()) + "\n" + att("M", "application/pdf", "A.pdf", PD("q64")) + "\n--M--\n"), "mbox file attached + PDF")
    add("q65", "email", "q65.eml", mail(HDR + ["Subject: mbox as message/rfc822", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: message/rfc822\n\n" + mbox + "--M--\n"), "mbox text as the body of a message/rfc822 part")
    add("q66", "email", "q66.eml", mail(HDR + ["Subject: digest in digest", 'Content-Type: multipart/digest; boundary="A"'], "--A\n\nFrom: x@example.invalid\nSubject: inner\nContent-Type: multipart/digest; boundary=\"B\"\n\n" + "".join(f"--B\n\nFrom: y@example.invalid\nSubject: i{i}\n\nt{i}\n" for i in range(50)) + "--B--\n--A--\n"), "digest nested in a digest, no explicit CT")
    add("q67", "email", "q67.eml", mail(HDR + ["Subject: pdf in eml in msg-like", 'Content-Type: multipart/mixed; boundary="M"'], "--M\nContent-Type: text/plain\n\nx\n--M\nContent-Type: message/delivery-status\n\n" + "Final-Recipient: rfc822; x@example.invalid\n\n" * 3000 + "--M--\n"), "message/delivery-status with 3000 blocks as mixed part")



SUITES = {"r12c": (suite_r12c_a, suite_r12c_b), "p2c": (suite_p2c,), "p3c": (suite_p3c,), "p6c": (suite_p6c,)}


def generate(out_dir, suites=("r12c", "p2c", "p3c", "p6c"), limit=None):
    os.makedirs(out_dir, exist_ok=True)
    mf = common.load_msg_fixture()
    if mf is None:
        raise SystemExit("tests/msg_fixture.py not found (set BELEGTOOL_MSG_FIXTURE=/path/to/msg_fixture.py)")
    cases = []

    for suite in suites:
        def add(cid, kind, fname, data, desc, conv=None, _suite=suite):
            fn = "%s_%s" % (_suite, fname)
            with open(os.path.join(out_dir, fn), "wb") as f:
                f.write(data)
            d = {"id": "%s/%s" % (_suite, cid), "kind": kind, "file": fn, "desc": desc}
            if conv:
                d["conv"] = conv
            cases.append(d)
            if limit is not None and len(cases) >= limit:
                raise _Enough()
        try:
            for fnc in SUITES[suite]:
                fnc(add, mf)
        except _Enough:
            break
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(cases, f, ensure_ascii=False, indent=1)
    return cases


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True, help="directory to write the corpus into (created)")
    ap.add_argument("--suites", default="r12c,p2c,p3c,p6c")
    ap.add_argument("--limit", type=int, default=None, help="stop after N cases (smoke test)")
    a = ap.parse_args(argv)
    cases = generate(a.out, [s for s in a.suites.split(",") if s], a.limit)
    per = {}
    for c in cases:
        per[c["id"].split("/")[0]] = per.get(c["id"].split("/")[0], 0) + 1
    print(json.dumps({"cases": len(cases), "per_suite": per, "out": a.out}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
