# SPDX-License-Identifier: AGPL-3.0-or-later
"""Random differential fuzz of two library versions (and invariant check of the new one).

    python3 -I tools/audit/fuzz.py --old DIR --new DIR [--n 2000] [--seed S] [--strict] [--expect-identical] [--keep FILE.json]

``--old``/``--new`` are directories that CONTAIN ``belegtool_archives/`` (default for both: the repo root). The generator builds
``--n`` seeded cases (zip/tar/tgz/eml/msg and special mails: digests, delivery-status, broken boundaries, long headers, rfc822
chains; zip/tar names with traversal, device names, bidi, duplicates, links; concatenated gzip/bz2/xz streams; truncations and
bit flips). Each version runs ALL cases in its own child process, twice per case: with an explicit ``_new_budget`` (the host path)
and with the default budget, at small caps (64 KiB bytes, 20 members, depth 4) so that every limit is reached.
Result: counts of cases that differ (grouped by category) and the INVARIANT check of the NEW version:
  I1 only ValueError (or no exception) escapes an extractor          I2 budget counters stay within their limits
  I3 every returned leaf starts with %PDF and has bytes content      I4 explicit-budget run == default-budget run (tree + status; except inputs over the top-level input cap)
  I5 the result is deterministic (running NEW twice gives the same digest; implied when OLD == NEW)
Exit code 1 with ``--strict`` when an invariant is violated, with ``--expect-identical`` also when OLD and NEW differ.
"""
import argparse
import bz2
import gzip
import hashlib
import io
import json
import logging
import lzma
import os
import pickle
import random
import re as _re
import subprocess
import sys
import tarfile
import tempfile
import warnings
import zipfile
import zlib
from email import policy
from email.message import EmailMessage

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

warnings.simplefilter("ignore")
mf = None
rnd = random.Random(0)
PDF = b"%PDF-1.4\n% fz\n1 0 obj<<>>endobj\n%%EOF\n"

BASE = ["a.pdf","A.PDF","a.Pdf","Beleg 1.pdf","Müller.pdf","Mu\u0308ller.pdf","日本語.pdf","x\\y.pdf","..\\z.pdf","..","...",".","..pdf",".pdf",".zip",".tar.gz",
 "CON","con.pdf","NUL.txt","COM1.pdf","LPT\u00b9.pdf","aux","dup.pdf","dup.pdf","Dup.pdf","d/e/f.pdf","d\\e\\f.pdf","/abs.pdf","C:\\x.pdf","C:x.pdf",
 "x.pdf ","x.pdf.","  lead.pdf","a\x00b.pdf","a\u202eb.pdf","a\tb.pdf","__MACOSX/._a.pdf","._a.pdf",".DS_Store","Thumbs.db","note.txt","pic.jpg","img.PNG","t.docx",
 "inner.zip","inner.tgz","inner.tar","mail.eml","msg.msg","r.rtf","h.html","e.xyz","noext","a b.pdf","ä.pdf","ß.pdf","ẞ.pdf","İ.pdf","ǅ.pdf"]
def name():
    r = rnd.random()
    if r < .6: n = rnd.choice(BASE)
    elif r < .7: n = "n" * rnd.choice([100,255,256,300,1000]) + rnd.choice([".pdf",".txt",".zip",""])
    elif r < .8: n = "/".join(rnd.choice(["d","D","é","..",".","x y","COM2","a\\b"]) for _ in range(rnd.randint(1,8))) + "/f.pdf"
    elif r < .9: n = "".join(chr(rnd.choice([rnd.randint(32,126),rnd.randint(0xA0,0x2FF),rnd.randint(0x3040,0x30FF),0x200B,0x202E,0x0301,0x7f,0x1F600])) for _ in range(rnd.randint(1,25))) + rnd.choice([".pdf",".txt",""])
    else: n = rnd.choice(BASE).upper() if rnd.random()<.5 else rnd.choice(BASE).lower()
    return n
def payload(depth):
    r = rnd.random()
    if r < .45: return PDF + b"\0" * rnd.choice([0,0,10,500,5000])
    if r < .55: return b"hello text " * rnd.randint(1,20)
    if r < .62: return b"BIG" + str(rnd.choice([1000,20000,70000])).encode()   # converter inflates
    if r < .70: return PDF + b"\0" * rnd.choice([20000,40000,70000,200000])
    if r < .75: return b""
    if r < .80: return bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1,60)))
    if depth < 5 and rnd.random() < .5:
        k = rnd.choice(["zip","tar","tgz","eml","msg"])
        return container(k, depth + 1)
    return PDF
def entries(depth):
    ch=[1,2,3,4,6,10,15,22,30] if depth==0 else [1,1,2,2,3,4]
    return [(name(), payload(depth)) for _ in range(rnd.choice(ch))]
def mkzip(es, comp):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in es:
            zi = zipfile.ZipInfo("x"); zi.filename = n; zi.orig_filename = n
            zi.date_time = (2026,1,2,3,4,6); zi.compress_type = comp
            if rnd.random() < .05 and n and not n.endswith("/"): zi.filename = zi.orig_filename = n + "/"
            z.writestr(zi, d)
    return b.getvalue()
def mktar(es, mode):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode, format=tarfile.PAX_FORMAT) as t:
        for n, d in es:
            ti = tarfile.TarInfo(n); ti.size = len(d)
            r = rnd.random()
            if r < .06: ti.type = tarfile.SYMTYPE; ti.linkname = "target"; ti.size = 0; d = b""
            elif r < .1: ti.type = tarfile.DIRTYPE; ti.size = 0; d = b""
            elif r < .12: ti.type = tarfile.LNKTYPE; ti.linkname = "a.pdf"; ti.size = 0; d = b""
            t.addfile(ti, io.BytesIO(d))
    return b.getvalue()
def mkeml(es):
    m = EmailMessage(policy=policy.SMTP); m["From"]="a@b.c"; m["To"]="d@e.f"; m["Subject"]="s"
    m.set_content("body")
    for n, d in es:
        mt, st = rnd.choice([("application","pdf"),("application","octet-stream"),("text","plain"),("application","zip"),("message","rfc822")]) if rnd.random() < .5 else ("application","octet-stream")
        if (mt, st) == ("message","rfc822"): 
            m.add_attachment(d, maintype="application", subtype="octet-stream", filename=n if rnd.random()<.85 else None)
        else:
            try: m.add_attachment(d, maintype=mt, subtype=st, filename=n if rnd.random()<.85 else None)
            except Exception: m.add_attachment(d, maintype="application", subtype="octet-stream", filename="fallback.pdf")
    try: return m.as_bytes()
    except Exception: return b"From: a@b\r\n\r\nx"
def mkmsg(es):
    atts = []
    for n, d in es[:10]:
        r = rnd.random()
        if r < .1 and False: pass
        atts.append({"name": n if rnd.random()<.9 else None, "data": d, "short": None if rnd.random()<.8 else "SHORT~1.PDF"})
    for a in atts:
        if a["short"] is None and a["name"]: a["short"] = a["name"][:12]
    try: return mf.msg("Subj", "Body text", atts)
    except Exception: return mf.msg("S","b",[])
def container(kind, depth):
    es = entries(depth)
    if kind == "zip": return mkzip(es, rnd.choice([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_DEFLATED]))
    if kind == "tar": return mktar(es, "w")
    if kind == "tgz": return gzip.compress(mktar(es, "w"), mtime=0) if rnd.random()<.6 else mktar(es, rnd.choice(["w:gz","w:bz2","w:xz"]))
    if kind == "eml": return mkeml(es)
    return mkmsg(es)

import re as _re
def mut_eml(data):
    r = rnd.random()
    try:
        if r < .12: return _re.sub(rb'boundary="?([^";\r\n]+)"?', b'boundary="WRONG"', data, count=1)
        if r < .22: return _re.sub(rb'boundary="([^"]+)"', rb"boundary=\1", data, count=1)
        if r < .30: return _re.sub(rb';\s*boundary="[^"]*"', b"", data, count=1)
        if r < .38: return data.replace(b"multipart/mixed", b"multipart/digest", 1)
        if r < .46:
            i = data.find(b"\r\n\r\n"); return data[:i+4] + b"--Gruss\r\n" + data[i+4:]
        if r < .52: return data.replace(b"Content-Type: text/plain", b"Content-Type: text/plain" + b"".join(b"; k%d=v" % j for j in range(rnd.choice([5, 150, 260]))), 1)
        if r < .58:
            i = data.find(b"\r\n\r\n"); return data[:i+4] + b"".join(b"--B%d\r\n" % j for j in range(rnd.choice([3, 200, 3000]))) + data[i+4:]
        if r < .64: return data.replace(b"multipart/mixed", b"multipart/report; report-type=delivery-status", 1)
        if r < .70: return data.replace(b"Subject: s", b"Subject: s" + b"x" * rnd.choice([100, 70000]), 1)
    except Exception: pass
    return data
def mut_tar(data):
    r = rnd.random()
    try:
        if r < .10: return gzip.compress(data[:len(data)//2 or 1]) + bz2.compress(data[:1]) if False else data
        raw = None
        return data
    except Exception: return data
def tar_multi(es):
    kind = rnd.choice(["xzpad","mixed","bzempty","gzempty","xz3","plain"])
    t1 = mktar(es[:max(1,len(es)//2)], "w"); t2 = mktar(es[len(es)//2:] or [("z.pdf", PDF)], "w")
    if kind == "xzpad": return lzma.compress(t1) + b"\0" * rnd.choice([4, 8, 3, 0, 12]) + lzma.compress(t2) + b"\0" * rnd.choice([0, 4, 5])
    if kind == "mixed": return rnd.choice([gzip.compress, bz2.compress, lzma.compress])(t1) + rnd.choice([gzip.compress, bz2.compress, lzma.compress])(t2)
    if kind == "bzempty": return b"".join(bz2.compress(b"") for _ in range(rnd.choice([1,1,3]))) + bz2.compress(t1)
    if kind == "gzempty": return gzip.compress(b"") + gzip.compress(t1)
    if kind == "xz3": return lzma.compress(t1) + b"\0" * 4 + lzma.compress(t2) + b"\0" * 8 + lzma.compress(t1)
    return gzip.compress(t1) + gzip.compress(t2)

def eml_special():
    """digest / DSN / broken multipart / long header builders (new for P6C)"""
    k = rnd.choice(["digest","dsn","broken","longhdr","chain","dsnblank","mbox"])
    H = "From: a@example.invalid\r\nTo: b@example.invalid\r\nSubject: s\r\nDate: Mon, 03 Jun 2024 09:15:00 +0200\r\nMIME-Version: 1.0\r\n"
    def att(bd, fn, d):
        import base64
        return f'--{bd}\r\nContent-Type: application/pdf; name="{fn}"\r\nContent-Disposition: attachment; filename="{fn}"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + base64.encodebytes(d).decode().replace("\n","\r\n")
    def inner(i):
        return f'From: a@x.invalid\r\nSubject: i{i}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="I{i}"\r\n\r\n--I{i}\r\nContent-Type: text/plain\r\n\r\nx\r\n' + att(f"I{i}", f"D{i}.pdf", PDF) + f'\r\n--I{i}--\r\n'
    if k == "digest":
        n = rnd.choice([1, 3, 20, 60]); decl = rnd.choice(["DG", "NOPE", ""])
        ct = 'multipart/digest; boundary="%s"' % decl if decl else "multipart/digest"
        body = "".join("--DG\r\n" + rnd.choice(["Content-Type: message/rfc822\r\n", ""]) + "\r\n" + (inner(i) if rnd.random() < .5 else f"From: a@x\r\nSubject: t{i}\r\n\r\ntext\r\n") for i in range(n)) + "--DG--\r\n"
        return (H + "Content-Type: " + ct + "\r\n\r\n" + body).encode()
    if k in ("dsn", "dsnblank"):
        bl = rnd.choice([0, 3, 300, 3000, 20000]) if k == "dsn" else rnd.choice([30000, 70000, 150000])
        where = rnd.choice(["ds", "orig", "text"])
        ds = "Reporting-MTA: dns; x\r\n\r\nFinal-Recipient: rfc822; x@e.invalid\r\nAction: failed\r\n" + ("\r\n" * bl if where == "ds" else "") + "\r\n"
        orig = inner(0) if rnd.random() < .5 else "From: a@x\r\nSubject: o\r\n\r\nO\r\n" + ("\r\n" * bl if where == "orig" else "")
        tx = "failed\r\n" + ("\r\n" * bl if where == "text" else "")
        tok = rnd.choice(["message/delivery-status", "Message/Delivery-Status", "message / delivery-status", "message/delivery-status; x=y"])
        return (H + 'Content-Type: multipart/report; report-type=delivery-status; boundary="DSN"\r\n\r\n--DSN\r\nContent-Type: text/plain\r\n\r\n' + tx + f'--DSN\r\nContent-Type: {tok}\r\n\r\n' + ds + '--DSN\r\nContent-Type: message/rfc822\r\n\r\n' + orig + '--DSN--\r\n').encode()
    if k == "broken":
        depth = rnd.choice([1, 2, 3, 5, 8, 9, 12, 100]); brk = rnd.random() < .7
        cur = f"--L{depth}\r\nContent-Type: text/plain\r\n\r\nt\r\n" + att(f"L{depth}", "T.pdf", PDF) + f"\r\n--L{depth}--\r\n"
        for lv in range(depth - 1, 0, -1):
            decl = f"W{lv}" if (brk and rnd.random() < .8) else f"L{lv+1}"
            cur = f'--L{lv}\r\nContent-Type: multipart/mixed; boundary="{decl}"\r\n\r\n' + cur + f"--L{lv}--\r\n"
        top = "WTOP" if brk and rnd.random() < .6 else "L1"
        return (H + f'Content-Type: multipart/mixed; boundary="{top}"\r\n\r\n' + cur).encode()
    if k == "longhdr":
        h = rnd.choice(["Subject", "Content-Type", "To", "DKIM-Signature", "Received", "X-Foo", "Content-Disposition", "Message-ID"])
        val = rnd.choice([" " * 5000, "a" * 20000, "; ".join("p%d=v" % j for j in range(rnd.choice([50, 150, 260]))), ", ".join("u%d@e.invalid" % j for j in range(2000)), " (c)" * 3000, "=?utf-8?B?w7w=?= " * 600])
        pre = f'Content-Type: multipart/mixed; boundary="M"\r\n' if h != "Content-Type" else ""
        hv = f"{h}: " + (("multipart/mixed; boundary=\"M\"; " + val) if h == "Content-Type" else val) + "\r\n"
        return (H + pre + hv + "\r\n--M\r\nContent-Type: text/plain\r\n\r\nx\r\n" + att("M", "A.pdf", PDF) + "\r\n--M--\r\n").encode()
    if k == "chain":
        cur = (H + 'Content-Type: text/plain\r\n\r\nleaf\r\n').encode()
        for lv in range(rnd.choice([2, 5, 10, 14])):
            decl = rnd.choice([f"F{lv}", f"F{lv}", "WRONG"])
            if rnd.random() < .5:
                part = f"--F{lv}\r\nContent-Type: message/rfc822\r\n\r\n" + cur.decode("latin-1")
            else:
                import base64
                part = f'--F{lv}\r\nContent-Type: application/octet-stream; name="f{lv}.eml"\r\nContent-Disposition: attachment; filename="f{lv}.eml"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + base64.encodebytes(cur).decode().replace("\n", "\r\n")
            cur = (H + f'Content-Type: multipart/mixed; boundary="{decl}"\r\n\r\n--F{lv}\r\nContent-Type: text/plain\r\n\r\nfw\r\n' + part + f"\r\n--F{lv}--\r\n").encode("latin-1", "replace")
        return cur
    # mbox pasted
    n = rnd.choice([5, 200, 2000])
    return (H + "Content-Type: text/plain\r\n\r\n" + "".join(f"From a{i}@e.invalid Mon Jun  3 09:15:00 2024\r\nFrom: a@e\r\nSubject: m\r\n\r\nb\r\n\r\n" for i in range(n))).encode()


def make_cases(n, seed):
    """The seeded case list: [{"i", "kind", "entry", "data"}]."""
    global rnd, mf
    mf = common.load_msg_fixture()
    if mf is None:
        raise SystemExit("tests/msg_fixture.py not found (BELEGTOOL_MSG_FIXTURE=...)")
    rnd = random.Random(seed)
    cases = []
    for i in range(n):
        kind = rnd.choice(["zip","zip","tar","tgz","tgz","eml","eml","eml","eml","msg","spec","spec","spec"])
        if kind == "spec":
            if rnd.random() < .15:
                cases.append({"i": i, "kind": "zip", "entry": "zip", "data": mkzip([("m%d.eml" % j, eml_special()) for j in range(rnd.randint(3, 8))], zipfile.ZIP_DEFLATED)}); continue
            data = eml_special()
            cases.append({"i": i, "kind": "eml", "entry": "eml", "data": data}); continue
        data = container(kind, 0)
        if kind == "eml" and rnd.random() < .6: data = mut_eml(data)
        if kind == "tgz" and rnd.random() < .3: data = tar_multi(entries(0))
        ent = {"zip":"zip","tar":"tar","tgz":"tar","eml":"eml","msg":"eml"}[kind]
        if rnd.random() < .03: data = data[:rnd.randint(0, len(data))]      # truncated
        elif rnd.random() < .02: data = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0,300)))
        elif rnd.random() < .02 and kind != "msg": 
            b = bytearray(data); 
            for _ in range(3):
                if b: b[rnd.randrange(len(b))] ^= 0xFF
            data = bytes(b)
        cases.append({"i": i, "kind": kind, "entry": ent, "data": data})

    return cases


# ------------------------------------------------------------------------------------------------ worker (one version)

def worker(root, cases_path, out_path):
    sys.path.insert(0, root)
    logging.disable(logging.CRITICAL)
    import belegtool_archives.archives as A
    common.freeze_clock(A)
    A._ARCHIVE_MAX_UNCOMPRESSED_BYTES = 64 * 1024
    A._ARCHIVE_MAX_MEMBERS = 20
    A._ARCHIVE_MAX_DEPTH = 4
    calls = []
    inflated = [0]

    class Cnt:
        def __init__(s, d):
            s.d = d

        def decompress(s, *a, **k):
            o = s.d.decompress(*a, **k)
            inflated[0] += len(o)
            return o

        def __getattr__(s, n):
            return getattr(s.d, n)
    _zd, _bz, _lz = zlib.decompressobj, bz2.BZ2Decompressor, lzma.LZMADecompressor
    zlib.decompressobj = lambda *a, **k: Cnt(_zd(*a, **k))
    bz2.BZ2Decompressor = lambda *a, **k: Cnt(_bz(*a, **k))
    lzma.LZMADecompressor = lambda *a, **k: Cnt(_lz(*a, **k))

    def conv(content, name):
        calls.append([name, len(content)])
        if content[:4] == b"%PDF":
            return content
        if content[:3] == b"BIG":
            return io.BytesIO(PDF + b"\0" * int(content[3:].split(b" ")[0] or 0) if content[3:4].isdigit() else PDF)
        if name.lower().endswith((".txt", ".jpg", ".png", ".docx", ".rtf", ".html")) and content[:1] != b"\0":
            return io.BytesIO(PDF + content[:50])
        raise ValueError("kein PDF")

    def bud(b):
        return {k: v for k, v in vars(b).items() if k != "convert_member" and isinstance(v, (int, float, str, bool, type(None)))}

    def one(fn, data, usebud):
        calls.clear()
        inflated[0] = 0
        b = A._new_budget(conv) if usebud else None
        try:
            tree = common.ser(fn(data, convert_member=conv, **({"_budget": b} if usebud else {})))
            st, exc = "ok", None
        except BaseException as e:      # noqa: BLE001
            tree, st, exc = None, "EXC %s: %s" % (type(e).__name__, str(e)), type(e).__name__
        return {"st": st, "exc": exc, "isVE": exc is None or exc in ("ValueError", "_ArchiveTooLarge", "_EmlHeaderTooComplex", "_OutputTooLarge",
                                                                       "_ConverterOutputInvalid", "_InvalidPdf", "_InflateError"),
                "tree": tree, "bud": bud(b) if b else None, "calls": [list(c) for c in calls], "infl": inflated[0]}
    fns = {"zip": A.extract_zip_to_structure, "tar": A.extract_tar_to_structure, "eml": A.extract_email_to_structure}
    res = []
    for c in pickle.load(open(cases_path, "rb")):
        fn = fns[c["entry"]]
        res.append({"i": c["i"], "kind": c["kind"], "withbud": one(fn, c["data"], True), "default": one(fn, c["data"], False)})
    json.dump({"res": res, "limits": {"bytes": A._ARCHIVE_MAX_UNCOMPRESSED_BYTES, "members": A._ARCHIVE_MAX_MEMBERS}},
              open(out_path, "w"), ensure_ascii=False, sort_keys=True)


# ------------------------------------------------------------------------------------------------ compare

def _tag(l):
    l = l.strip()
    for key, t in (("Weitere Daten nach Archivende", "stub:trailing data"), ("Verknüpfung", "stub:link"), ("MIME-Struktur", "stub:MIME-Struktur")):
        if key in l:
            return t
    if "nicht importierbar" in l:
        return "stub:other"
    if l.startswith("["):
        return "folder"
    return "leaf"


def classify(x, y):
    c = []
    if x["st"] != y["st"]:
        c.append("status: %s -> %s" % (_re.sub(r"\d+", "N", x["st"])[:70], _re.sub(r"\d+", "N", y["st"])[:70]))
    if x["tree"] != y["tree"] and x["tree"] is not None and y["tree"] is not None:
        fx, fy = common.flat_ser(x["tree"]), common.flat_ser(y["tree"])
        xs, ys = set(fx), set(fy)
        c.append("tree: -%s +%s" % (sorted({_tag(l) for l in fx if l not in ys}), sorted({_tag(l) for l in fy if l not in xs})))
    if x["calls"] != y["calls"] and x["tree"] == y["tree"]:
        c.append("calls-only")
    if x["bud"] != y["bud"]:
        c.append("budget-state")
    if x["infl"] > y["infl"] * 1 and x["infl"] != y["infl"]:
        c.append("old-inflated-more(note)")
    elif y["infl"] > x["infl"]:
        c.append("new-inflated-more(note)")
    return c


def invariants(new, limits):
    """Violations of I1..I4 in the NEW digest -> list of (invariant, case, detail)."""
    v = []

    def leaves(t):
        for n in t or []:
            if "F" in n:
                yield from leaves(n["c"])
            elif "L" in n:
                yield n
    for r in new:
        for mode in ("withbud", "default"):
            x = r[mode]
            if not x["isVE"]:
                v.append(("I1", r["i"], "%s in %s: %s" % (x["exc"], mode, x["st"][:80])))
        b = r["withbud"]["bud"]
        if b:
            for k, lim in (("bytes", "max_bytes"), ("work", "max_work"), ("members", "max_members"), ("parse_cost", "max_parse_cost"), ("lines", "max_lines")):
                if k in b and lim in b and b[k] > b[lim]:
                    v.append(("I2", r["i"], "%s %s > %s %s" % (k, b[k], lim, b[lim])))
        for n in leaves(r["withbud"]["tree"]):
            if n["n"] < 4 or "k" not in n:
                v.append(("I3", r["i"], "leaf %r too short" % n["L"][:40]))
        if "Container zu groß" in r["default"]["st"]:      # the input cap applies only to the top-level call WITHOUT an explicit budget
            continue
        if (r["withbud"]["st"], r["withbud"]["tree"]) != (r["default"]["st"], r["default"]["tree"]):
            v.append(("I4", r["i"], "explicit-budget run differs from default-budget run"))
    return v


def run_version(root, cases_path, label, tmp):
    out = os.path.join(tmp, label + ".json")
    p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--worker", root, cases_path, out], capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit("worker %s failed (rc=%s): %s" % (label, p.returncode, p.stderr[-600:]))
    return json.load(open(out))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--old", default=None, help="dir containing belegtool_archives/ (default: repo root)")
    ap.add_argument("--new", default=None)
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20261129606)
    ap.add_argument("--strict", action="store_true", help="exit 1 on an invariant violation")
    ap.add_argument("--expect-identical", action="store_true", help="exit 1 when OLD and NEW differ in any case")
    ap.add_argument("--keep", default=None, help="write the full report (JSON) to this file")
    a = ap.parse_args(argv)
    old, new = common.resolve_pkg(a.old), common.resolve_pkg(a.new)
    cases = make_cases(a.n, a.seed)
    with tempfile.TemporaryDirectory(prefix="audit-fuzz-") as tmp:
        cp = os.path.join(tmp, "cases.pkl")
        pickle.dump(cases, open(cp, "wb"))
        ro = run_version(old, cp, "old", tmp)
        rn = run_version(new, cp, "new", tmp)
    cats = {}
    ndiff = 0
    for p, q in zip(ro["res"], rn["res"]):
        for mode in ("withbud", "default"):
            if p[mode] == q[mode]:
                continue
            real = [c for c in classify(p[mode], q[mode]) if not c.endswith("(note)")] or ["only-notes"]
            ndiff += 1
            for c in real:
                cats.setdefault(c, []).append((p["i"], p["kind"], mode))
    viol = invariants(rn["res"], rn["limits"])
    report = {"n": len(cases), "seed": a.seed, "old": old, "new": new, "limits": rn["limits"], "diff_case_modes": ndiff,
              "of": 2 * len(cases), "categories": {k: {"count": len(v), "first": v[:3]} for k, v in sorted(cats.items(), key=lambda kv: -len(kv[1]))},
              "invariant_violations": [list(x) for x in viol[:50]], "n_violations": len(viol),
              "kinds": {k: sum(1 for c in cases if c["kind"] == k) for k in sorted({c["kind"] for c in cases})}}
    print(json.dumps(report, ensure_ascii=False))
    if a.keep:
        json.dump(report, open(a.keep, "w"), ensure_ascii=False, indent=1)
    if a.strict and viol:
        return 1
    if a.expect_identical and ndiff:
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "--worker":
        worker(sys.argv[2], sys.argv[3], sys.argv[4])
        sys.exit(0)
    sys.exit(main())
