# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""A generated corpus of ordinary mail collections and a comparable snapshot of its import.

``legit_golden.json`` is this snapshot taken with release v0.2.0; regenerate it only from that tag:
``git archive v0.2.0 belegtool_archives | tar -x -C <dir>`` and ``python tests/legit_corpus.py <dir>``.

The mails hold nothing the later releases changed on purpose (no ``\\par``/typographic words outside ``\\htmlrtf``)."""
import hashlib
import io
import json
import pathlib
import random
import struct
import sys
import tarfile
import zipfile

_WORDS = ("Rechnung Beleg Position Frist Konto Betrag Lieferung Anlage Termin Rueckfrage Muster Verein Kasse "
          "offen bezahlt geprueft bitte Freitag Montag danke Gruesse").split()


def _text(rng, chars):
    out, size = [], 0
    while size < chars:
        word = rng.choice(_WORDS) if rng.random() < 0.8 else str(rng.randrange(10 ** 6))
        out.append(word)
        size += len(word) + 1
    return " ".join(out)


def _html_rtf(rng, chars):
    parts = [r"{\rtf1\ansi\ansicpg1252\fromhtml1 {\fonttbl{\f0 Calibri;}}{\*\htmltag19 <html>}{\*\htmltag148 <table>}"]
    size = 0
    while size < chars:
        row = "{\\*\\htmltag64 <p>}\\htmlrtf {\\htmlrtf0 %s \\'e4\\htmlrtf\\par}\\htmlrtf0\n{\\*\\htmltag72 </p>}\n" % _text(rng, 90)
        parts.append(row)
        size += len(row)
    parts.append(r"{\*\htmltag27 </html>}}")
    return "".join(parts).encode()


def literal_lzfu(rtf):
    """A valid LZFu container of literals only (fast to build)."""
    from compressed_rtf.crc32 import crc32
    body = b"".join(b"\0" + rtf[i:i + 8] for i in range(0, len(rtf), 8))
    return struct.pack("<II4sI", len(body) + 12, len(rtf), b"LZFu", crc32(body)) + body


def mails(count=24):
    """``count`` different .msg files of the ordinary shapes."""
    import msg_fixture
    rng = random.Random(20261214)
    out = []
    for i in range(count):
        atts = [("Anlage %d-%d.pdf" % (i, k), b"%PDF-1.4\n" + bytes(rng.getrandbits(8) for _ in range(rng.randrange(200, 9000))))
                for k in range(i % 3)]
        kind, subject = i % 6, "Rechnung %d Beleg\u00e4" % i
        if kind == 0:
            data = msg_fixture.msg(subject, _text(rng, 600), atts, rtf=literal_lzfu(_html_rtf(rng, 20_000 + i * 2_000)))
        elif kind == 1:
            data = msg_fixture.msg(subject, None, atts, rtf=msg_fixture.lzfu_compressed(_html_rtf(rng, 6_000)))
        elif kind == 2:
            data = msg_fixture.msg(subject, _text(rng, 3000), atts, html="<html><body>%s</body></html>" % _text(rng, 4000))
        elif kind == 3:
            inner = msg_fixture.message_tree("Vorherige %d" % i, _text(rng, 500), header=24,
                                             rtf=literal_lzfu(_html_rtf(rng, 5_000)))
            data = msg_fixture.msg(subject, _text(rng, 800), atts + [{"name": "Verlauf %d" % i, "embedded": inner}])
        elif kind == 4:
            data = msg_fixture.msg(subject, _text(rng, 900), atts, ansi=True,
                                   rtf=msg_fixture.lzfu_uncompressed(b"{\\rtf1\\ansi Ohne Kapselung}"))
        else:
            rtf = b"{\\rtf1\\ansi\\fromtext " + _text(rng, 2000).encode() + b"}"
            data = msg_fixture.msg("", None, atts, rtf=literal_lzfu(rtf))
        out.append(("Mail %03d.msg" % i, data))
    return out


def containers():
    members = mails()
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            z.writestr("Ordner/" + name, data)
    tarred = io.BytesIO()
    with tarfile.open(fileobj=tarred, mode="w:gz") as t:
        for name, data in members[:12]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    found = [("zip", "zip", zipped.getvalue()), ("targz", "tar", tarred.getvalue())]
    found += [("msg %d" % i, "email", members[i][1]) for i in range(6)]
    return found


def _convert(content, name):
    return b"%PDF-1.4\n" + hashlib.sha256(content).hexdigest()[:16].encode()


def _walk(nodes, prefix):
    for node in nodes:
        path = prefix + node["name"]
        if "content" in node:
            yield path + " = " + node["content"].getvalue()[9:].decode("ascii", "replace")
        else:
            yield path + "/"
            yield from _walk(node["children"], path + "/")


def snapshot(archives):
    extract = {"zip": archives.extract_zip_to_structure, "tar": archives.extract_tar_to_structure,
               "email": archives.extract_email_to_structure}
    return {label: list(_walk(extract[kind](data, convert_member=_convert), "")) for label, kind, data in containers()}


if __name__ == "__main__":
    sys.path.insert(0, sys.argv[1])
    sys.path.insert(1, str(pathlib.Path(__file__).parent))
    from belegtool_archives import archives as _archives
    target = pathlib.Path(__file__).with_name("legit_golden.json")
    target.write_text(json.dumps(snapshot(_archives), indent=0) + "\n", encoding="ascii", newline="\n")
    print(_archives.__file__, target)
