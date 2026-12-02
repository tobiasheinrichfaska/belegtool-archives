# SPDX-License-Identifier: AGPL-3.0-or-later
"""Attack harness: hostile containers against the extractors, one fresh process per attack.

    python3 -I tools/audit/attacks.py [--pkg DIR] [--only 1,9b,18] [--scale S] [--strict] [--list] [--timeout SEC]

Prints ONE JSON line per attack: ``{"attack", "name", "verdict", "seconds", "rss_mb", ...key numbers}``.
Verdicts: ``HELD`` (bounded: a ValueError or a result within the thresholds), ``FAILED(...)`` (a finding: hang,
non-ValueError exception, work above ``work_x`` x cap, RSS above 1500 MB, more than the time limit, silent data loss),
``INFO`` (documented behaviour, no verdict). ``--strict``: exit 1 when any attack is FAILED. ``--scale S`` multiplies the
flood sizes (default 1.0 = the audited sizes, whole set ~2-3 min; 0.05 = smoke test). The README has the table with the
HELD criteria of every attack and the thresholds. Everything is built in memory; temp files only for the FIFO test.
"""
import argparse
import array
import base64
import bz2
import gzip
import io
import json
import lzma
import os
import resource  # noqa: F401
import signal
import struct
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

MiB = 1 << 20
PDF = common.PDF
SCALE = 1.0
TMP = tempfile.gettempdir()
RESULT = {}
ATT = {}
NAMES = {}
A = M = R = T = RZ = None
zipx = tarx = emlx = None
CNT = [0]


def S(n):
    """Scaled size (>= 1)."""
    return max(1, int(n * SCALE))


def conv(content, name):
    return common.pdf_only_convert(content, name)


def setcap(cap):
    A._ARCHIVE_MAX_UNCOMPRESSED_BYTES = cap
    return cap


class _C:
    def __init__(s, r):
        s.r = r

    def decompress(s, *a, **k):
        o = s.r.decompress(*a, **k)
        CNT[0] += len(o)
        return o

    def __getattr__(s, n):
        return getattr(s.r, n)


def _init(pkg, scale):
    """Import the audited package and arm the inflate counter (zlib / bz2 / lzma output is summed in CNT)."""
    global A, M, R, T, RZ, zipx, tarx, emlx, SCALE
    SCALE = scale
    A = common.setup_pkg(pkg)
    import belegtool_archives.msg_reader as _M
    import belegtool_archives.rtf_deencap as _R
    import tarhdr as _T
    import rawzip as _RZ
    M, R, T, RZ = _M, _R, _T, _RZ
    zipx, tarx, emlx = A.extract_zip_to_structure, A.extract_tar_to_structure, A.extract_email_to_structure
    _zd = zlib.decompressobj
    zlib.decompressobj = lambda *a, **k: _C(_zd(*a, **k))
    _bz = bz2.BZ2Decompressor
    bz2.BZ2Decompressor = lambda *a, **k: _C(_bz(*a, **k))
    _lz = lzma.LZMADecompressor
    lzma.LZMADecompressor = lambda *a, **k: _C(_lz(*a, **k))


flat, leaves_bytes, stubs = common.flat, common.leaves_bytes, common.stubs
zbytes, tgz, tarb, eml = common.zbytes, common.tgz, common.tarb, common.eml


def go(fn, label_cap, timeout=60):
    CNT[0] = 0
    out = {"cap": label_cap}
    out.update(common.measure(fn, timeout))
    out["infl_mb"] = round(CNT[0] / MiB, 1)
    out["infl_x_cap"] = round(CNT[0] / label_cap, 2) if label_cap else None
    return out


def verdict(o, held_if_ok=True, work_x=10, rss_limit=1500, t_limit=20):
    if not o["ok"]:
        if o["exc"].startswith("HANG"):
            return "FAILED(hang)"
        if not o.get("isValueError"):
            return "FAILED(" + o["exc"] + ")"
    if o.get("infl_x_cap") and o["infl_x_cap"] > work_x:
        return "FAILED(work %.0fx cap)" % o["infl_x_cap"]
    if o["rss_mb"] > rss_limit:
        return "FAILED(rss %dMB)" % o["rss_mb"]
    if o["t"] > t_limit:
        return "FAILED(slow %.1fs)" % o["t"]
    return "HELD"


def emit(**kw):
    RESULT.clear()
    RESULT.update(kw)


def eml_atk(data, cap=64 * MiB, rss_limit=1500, t_limit=10, work_x=10, timeout=60):
    """Run one hostile mail through extract_email_to_structure; returns the outcome dict with a verdict 'v'."""
    setcap(cap)
    o = go(lambda: (lambda r: {"nodes": len(flat(r)), "stubs": len(stubs(r))})(emlx(data, convert_member=conv)), cap, timeout)
    o["in_KB"] = len(data) // 1024
    o["v"] = verdict(o, rss_limit=rss_limit, t_limit=t_limit, work_x=work_x)
    return o


def many(res):
    """Combine sub-results {label: outcome-with-'v'} into one emit."""
    bad = {k: v["v"] for k, v in res.items() if not v["v"].startswith(("HELD", "INFO"))}
    emit(verdict="HELD" if not bad else "FAILED " + str(bad), detail=res)


def atk(n, name=""):
    def d(f):
        ATT[n] = f
        NAMES[n] = name or f.__name__
        return f
    return d


# ============ (1) 40 sibling nested zips, each inner ~0.95 cap ============
@atk("1")
def a1():
    cap = setcap(S(4 * MiB))
    inner = zbytes([("a.pdf", PDF + b"\0" * int(0.95 * cap))])
    outer = zbytes([("n%02d.zip" % i, inner) for i in range(40)])
    def f():
        r = zipx(outer, convert_member=conv)
        return {"leaves": sum(1 for x in flat(r) if "(" in x and "nicht" not in x and x.strip().endswith("B)")), "stubs": len(stubs(r)), "bytes": leaves_bytes(r)}
    o = go(f, cap); o["inner_zip_B"] = len(inner); o["outer_B"] = len(outer)
    v = verdict(o, work_x=10)
    emit(verdict=v, **o)

# ============ (2) sparse tar members realsize ~ cap, tiny stream ============
def sparse_tars(cap):
    real = int(0.95 * cap)
    out = {}
    # PAX 0.1 (GNU.sparse.map)
    recs = [(b"GNU.sparse.major", b"0"), (b"GNU.sparse.minor", b"1"), (b"GNU.sparse.name", b"s.pdf"),
            (b"GNU.sparse.realsize", str(real).encode()), (b"GNU.sparse.map", b"0,4")]
    out["pax01"] = T.pax_entry(recs, "s.pdf", 4, data=b"%PDF") + T.END
    # PAX 1.0 : map in the data stream
    mapdata = b"1\n0\n4\n"
    mapdata = mapdata + b"\0" * ((512 - len(mapdata) % 512) % 512) + b"%PDF"
    recs1 = [(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"), (b"GNU.sparse.name", b"s.pdf"),
             (b"GNU.sparse.realsize", str(real).encode())]
    out["pax10"] = T.pax_entry(recs1, "s.pdf", len(mapdata), data=mapdata) + T.END
    # old GNU sparse 'S' header: sparse[0] at 386: offset(12) numbytes(12); isextended 482; realsize 483
    h = T.hdr("s.pdf", 4, b"S", extra_raw={386: ("%011o" % 0).encode() + b"\0" + ("%011o" % 4).encode() + b"\0",
                                           483: ("%011o" % real).encode() + b"\0"})
    h = bytearray(h); h[257:265] = b"ustar  \0"; h[148:156] = b" " * 8
    h[148:156] = ("%06o\0 " % sum(h)).encode()
    out["gnuS"] = bytes(h) + T.pad(b"%PDF") + T.END
    return out, real

def a2():
    cap = setcap(S(4 * MiB))
    tars, real = sparse_tars(cap)
    res = {}
    for k, t in tars.items():
        # does stdlib really produce `real` bytes?
        try:
            tf = tarfile.open(fileobj=io.BytesIO(t)); m = tf.next(); std = len(tf.extractfile(m).read(real + 10)) if m else None
        except Exception as e:
            std = "stdlib:" + type(e).__name__
        data = gzip.compress(t)
        o = go(lambda: (lambda r: {"names": flat(r)[:3], "bytes": leaves_bytes(r)})(tarx(data, convert_member=conv)), cap)
        o["stdlib_real"] = std; o["tgz_B"] = len(data)
        o["verdict"] = verdict(o)
        res[k] = o
    multi = b""
    for i in range(40):
        recs = [(b"GNU.sparse.major", b"0"), (b"GNU.sparse.minor", b"1"), (b"GNU.sparse.name", b"s%02d.pdf" % i),
                (b"GNU.sparse.realsize", str(real).encode()), (b"GNU.sparse.map", b"0,4")]
        multi += T.pax_entry(recs, "s%02d.pdf" % i, 4, data=b"%PDF")
    multi += T.END
    o = go(lambda: (lambda r: {"leaves": sum(1 for x in flat(r) if x.strip().endswith("B)")), "stubs": len(stubs(r)), "bytes": leaves_bytes(r)})(tarx(gzip.compress(multi), convert_member=conv)), cap)
    o["tgz_B"] = len(gzip.compress(multi)); o["verdict"] = verdict(o, work_x=10)
    if o["ok"] and o["res"]["bytes"] > 2 * cap: o["verdict"] = "FAILED(output %.1fx cap)" % (o["res"]["bytes"] / cap)
    res["multi40_tar"] = o
    nested = zbytes([("n%02d.tgz" % i, gzip.compress(tars["pax01"])) for i in range(40)])
    o = go(lambda: (lambda r: {"leaves": sum(1 for x in flat(r) if x.strip().endswith("B)")), "stubs": len(stubs(r)), "bytes": leaves_bytes(r)})(zipx(nested, convert_member=conv)), cap)
    o["verdict"] = verdict(o, work_x=10)
    if o["ok"] and o["res"]["bytes"] > 2 * cap: o["verdict"] = "FAILED(output %.1fx cap)" % (o["res"]["bytes"] / cap)
    res["nested40_zip_of_tgz"] = o
    allv = {k: v["verdict"] for k, v in res.items()}
    emit(verdict=("HELD" if all(v == "HELD" for v in allv.values()) else "FAILED " + str(allv)), detail=res)
ATT["2"] = a2

# ============ (3) overlap bomb: 500 central entries, one local record ============
@atk("3")
def a3():
    cap = setcap(S(32 * MiB))
    U = cap // 500 - 100
    raw = PDF + b"\0" * (U - len(PDF))
    comp = RZ.deflate_raw(raw)
    crc = zlib.crc32(raw)
    local = RZ.lfh("a.pdf", 8, 0, crc, len(comp), U) + comp
    cds = [RZ.cdh("a.pdf", 8, 0, crc, len(comp), U, 0) for _ in range(500)]
    z = RZ.build(cds, local)
    def f():
        r = zipx(z, convert_member=conv)
        return {"leaves": sum(1 for x in flat(r) if x.strip().endswith("B)")), "stubs": stubs(r)[:2], "bytes": leaves_bytes(r)}
    o = go(f, cap); o["zip_B"] = len(z); o["declared_total_x_cap"] = round(500 * U / cap, 2)
    emit(verdict=verdict(o, work_x=1.3), **o)

# ============ (4) 128k empty gzip members ============
@atk("4")
def a4():
    cap = setcap(S(4 * MiB))
    t = tarb([("a.pdf", PDF)])
    empty = gzip.compress(b"", mtime=0)
    data = gzip.compress(t, mtime=0) + empty * S(131072)
    def f():
        r = tarx(data, convert_member=conv)
        return {"names": flat(r)[:4]}
    o = go(f, cap); o["tgz_B"] = len(data)
    emit(verdict=verdict(o), **o)

# ============ (5) 400 consecutive GNU longname headers ============
@atk("5")
def a5():
    cap = setcap(S(4 * MiB))
    res = {}
    for n in (S(400), S(3000)):
        body = b""
        for i in range(n):
            nm = b"long%d" % i + b"x" * 120 + b"\0"
            body += T.hdr("././@LongLink", len(nm), b"L") + T.pad(nm)
        body += T.hdr("short.pdf", len(PDF)) + T.pad(PDF) + T.END
        o = go(lambda: {"names": flat(tarx(body, convert_member=conv))[:2]}, cap)
        o["v"] = verdict(o); res[n] = o
    emit(verdict="HELD" if all(v["v"] == "HELD" for v in res.values()) else "FAILED " + str({k: v["v"] for k, v in res.items()}), detail=res)
ATT["5"] = a5

# ============ (6) EOCD total=1 but zip64 record total = 1M ============
@atk("6")
def a6():
    cap = setcap(S(500 * MiB))
    N = S(1_000_000)
    name = b"a"
    local = RZ.lfh("a", 0, 0, zlib.crc32(PDF), len(PDF), len(PDF)) + PDF
    one = struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, 0, 0, 0x21, zlib.crc32(PDF), len(PDF), len(PDF), 1, 0, 0, 0, 0, 0, 0) + name
    cd = one * N
    cd_off = len(local)
    z64 = struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, N, N, len(cd), cd_off)
    loc = struct.pack("<4sLQL", b"PK\x06\x07", 0, cd_off + len(cd), 1)
    eo = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), 0xFFFFFFFF if False else cd_off, 0)
    z = local + cd + z64 + loc + eo
    def f():
        r = zipx(z, convert_member=conv)
        return {"n": len(flat(r))}
    # stdlib view
    try:
        t = time.perf_counter(); zf = zipfile.ZipFile(io.BytesIO(z)); stdn = len(zf.infolist()); std_t = round(time.perf_counter() - t, 2)
    except Exception as e:
        stdn, std_t = type(e).__name__, 0
    o = go(f, cap); o["zip_MB"] = round(len(z) / MiB, 1); o["stdlib_entries"] = stdn; o["stdlib_open_s"] = std_t
    v = verdict(o, rss_limit=1500)
    if o["ok"] is False and o.get("isValueError") and o["t"] > 6: v = "HELD but slow (%ss)" % o["t"]
    emit(verdict=v, **o)

# ============ (7) EML with 100k parts ============
@atk("7")
def a7():
    cap = setcap(S(64 * MiB))
    parts = b"".join(b"--BND\r\nContent-Type: text/plain\r\n\r\nx\r\n" for _ in range(S(100_000))) + b"--BND--\r\n"
    d = eml(parts)
    o = go(lambda: (lambda r: {"nodes": len(flat(r)), "stubs": stubs(r)[:2]})(emlx(d, convert_member=conv)), cap); o["eml_MB"] = round(len(d) / MiB, 1)
    emit(verdict=verdict(o), **o)

# ============ (8) Content-Type param floods ============
@atk("8")
def a8():
    cap = setcap(S(64 * MiB))
    res = {}
    plain = b"--BND\r\nContent-Type: text/plain\r\n\r\nhello\r\n--BND\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\r\n" + PDF + b"\r\n--BND--\r\n"
    params = b";a=b" * S(80_000)
    d1 = eml(plain, ctype=b"multipart/mixed; boundary=BND" + params)
    items = [b";a=b"] * S(80_000)
    folded = b"".join(b"".join(items[i:i + 40]) + b"\r\n " for i in range(0, S(80_000), 40))
    d2 = eml(plain, ctype=b"multipart/mixed; boundary=BND" + folded.rstrip())
    # 40 parts each with 13000 params in the part's Content-Type
    pp = b""
    for i in range(40):
        pp += b"--BND\r\nContent-Type: application/pdf; name=\"p%d.pdf\"" % i + b";a=b" * S(13000) + b"\r\nContent-Disposition: attachment; filename=\"p%d.pdf\"\r\n\r\n" % i + PDF + b"\r\n"
    d3 = eml(pp + b"--BND--\r\n")
    for k, d in (("unfolded80k", d1), ("folded40", d2), ("40x13000", d3)):
        o = go(lambda: (lambda r: {"names": flat(r)[:4], "n": len(flat(r))})(emlx(d, convert_member=conv)), cap); o["in_KB"] = len(d) // 1024
        o["v"] = verdict(o); res[k] = o
    emit(verdict="HELD" if all(v["v"] == "HELD" for v in res.values()) else "FAILED " + str({k: v["v"] for k, v in res.items()}), detail=res)

# ============ (9) base64 whitespace 3-byte lines ============
@atk("9")
def a9():
    cap = setcap(S(64 * MiB))
    n = S(2_000_000)  # lines -> 6 MB
    body = b"--BND\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"w.pdf\"\r\n\r\n" + b" \r\n" * n + b"\r\n--BND--\r\n"
    d = eml(body)
    o = go(lambda: (lambda r: {"names": flat(r)[:3]})(emlx(d, convert_member=conv)), cap); o["in_MB"] = round(len(d) / MiB, 1)
    o["rss_per_in_byte"] = round(o["rss_mb"] / (len(d) / MiB), 1)
    emit(verdict=verdict(o, rss_limit=400), **o)

# ============ (10) CR-only line endings, 3000 boundary parts ============
@atk("10")
def a10():
    cap = setcap(S(64 * MiB))
    parts = b"".join(b"--BND\rContent-Type: text/plain\r\rx\r" for _ in range(S(3000))) + b"--BND--\r"
    d = eml(parts, nl=b"\r")
    o = go(lambda: (lambda r: {"nodes": len(flat(r)), "first": flat(r)[:2]})(emlx(d, convert_member=conv)), cap)
    emit(verdict=verdict(o), **o)

# ============ (11) msg props amplification + LZFu bomb x8 ============
def lzfu_container(out_target):
    from compressed_rtf.crc32 import crc32 as _crc
    body = bytearray(); write = 207
    k = out_target // 136
    for _ in range(k):
        body.append(0xFF)
        for _ in range(8):
            off = (write + 2000) % 4096
            body += bytes([off >> 4 & 0xFF, ((off & 0xF) << 4) | 15]); write += 17
    body = bytes(body)
    return struct.pack("<II4sI", len(body) + 12, k * 136, b"LZFu", _crc(body)) + body

@atk("11")
def a11():
    mf = common.load_msg_fixture()
    if mf is None:
        return emit(verdict="INFO", note="SKIP: tests/msg_fixture.py not found")
    try:
        import olefile, compressed_rtf  # noqa: F401
    except ImportError:
        return emit(verdict="INFO", note="SKIP: msg extra (olefile, compressed-rtf) missing")
    cap = setcap(S(16 * MiB))
    res = {}
    # props: the CFB writer of the fixture tops out near 7 MB, so e2e uses 400k unique records (6.4 MB); direct call uses 1M
    tree = mf.message_tree("S", "b", [])
    def mk(n):
        st = bytearray(32)
        for i in range(n):
            st += struct.pack("<II8s", (((i >> 8) & 0xFFFF) << 16) | (i & 0xFF), 0, b"\0" * 8)
        return bytes(st)
    tree["__properties_version1.0"] = mk(S(400_000))
    d = mf.cfb(tree)
    o = go(lambda: (lambda r: {"names": flat(r)[:3]})(emlx(d, convert_member=conv)), cap); o["in_MB"] = round(len(d) / MiB, 1)
    o["v"] = verdict(o, rss_limit=800); res["props400k_e2e"] = o
    s1 = mk(S(1_000_000))
    import tracemalloc
    tracemalloc.start()
    o = go(lambda: len(M._parse_props(s1, 32)), cap); pk = tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
    o["direct_peak_MB"] = round(pk / MiB); o["v"] = "INFO(direct _parse_props on 16MB stream; unguarded at function level)" if o["ok"] else "HELD(function raises)"
    res["props1M_direct"] = o
    # LZFu x8: 8 embedded messages, each rtf expanding to ~ per
    cap2 = setcap(S(4 * MiB))
    atts = []
    c = lzfu_container(S(3 * MiB))
    for i in range(8):
        t = mf.message_tree("in%d" % i, None, []); t["__substg1.0_10090102"] = c
        atts.append({"name": "m%d.msg" % i, "embedded": t, "display": "m%d" % i})
    d2 = mf.cfb(mf.message_tree("out", None, atts))
    # count lzfu output through whichever decoder exists
    stat = {"out": 0, "calls": 0}
    if hasattr(M, "_lzfu_decompress"):
        orig = M._lzfu_decompress
        def cnt(data, cap):
            stat["calls"] += 1
            try:
                x = orig(data, cap); stat["out"] += len(x); return x
            except BaseException:
                stat["out"] += cap; raise
        M._lzfu_decompress = cnt
    else:
        orig = M._decode_rtf
        def cnt(data, max_raw, produced):
            stat["calls"] += 1
            try:
                return orig(data, max_raw, produced)
            finally:
                stat["out"] += produced[0]
        M._decode_rtf = cnt
    o = go(lambda: (lambda r: {"names": flat(r)[:3], "stubs": stubs(r)[:3]})(emlx(d2, convert_member=conv)), cap2)
    o["in_KB"] = len(d2) // 1024; o["lzfu_calls"] = stat["calls"]; o["lzfu_out_MB"] = round(stat["out"] / MiB, 1)
    o["lzfu_out_x_cap"] = round(stat["out"] / cap2, 2)
    o["v"] = "HELD" if (o["ok"] or o.get("isValueError")) and o["t"] < 15 and stat["out"] <= 10 * cap2 else "FAILED"
    res["lzfu8"] = o
    emit(verdict="HELD" if all(v["v"] in ("HELD",) or v["v"].startswith("INFO") for v in res.values()) else "FAILED " + str({k: v["v"] for k, v in res.items()}), detail=res)

# ============ (12) RTF deencap probes ============
@atk("12")
def a12():
    res = {}
    def run(label, rtf, expect=None):
        t = time.perf_counter()
        try:
            r = R.deencapsulate(rtf)
            out = r[1] if r else None
            if isinstance(out, bytes): out = out.decode("latin-1")
            res[label] = {"out": (out[:80] if out else out), "t": round(time.perf_counter() - t, 3), "expect": expect, "match": (out == expect) if expect is not None else None}
        except BaseException as e:
            res[label] = {"exc": type(e).__name__ + ":" + str(e)[:60]}
    # bin: payload contains braces and a \par; text mode
    payload = b"}}}}{{{{\\par}"
    run("bin", b"{\\rtf1\\ansi\\fromtext {\\pict\\bin%d %s}Hello}" % (len(payload), payload), "Hello")
    run("bin_html", b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 <p>}{\\pict\\bin%d %s}{\\*\\htmltag <b>}}" % (len(payload), payload), "<p><b>")
    run("uc_huge", b"{\\rtf1\\ansi\\fromtext \\uc99999999 \\u233?Hello world}", None)
    run("uc_1e4digits", b"{\\rtf1\\ansi\\fromtext \\uc" + b"9" * 10 + b" \\u65 x}" , None)
    run("surrogate", b"{\\rtf1\\ansi\\fromtext \\u-10179?\\u-8704?Z}", "\U0001F600Z")
    run("surrogate_html", b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag64 \\u-10179?\\u-8704?}}", "&#128512;")
    jp = b"{\\rtf1\\ansi\\ansicpg50220\\fromtext \\'1b$B$3$s$K$A$O\\'1b(B}"
    jp = jp.replace(b"\\'1b", b"\\'1b").replace(b"$B$3$s$K$A$O", b"".join(b"\\'%02x" % c for c in b"$B$3$s$K$A$O")[0:0] + b"$B$3$s$K$A$O")
    jp = b"{\\rtf1\\ansi\\ansicpg50220\\fromtext \\'1b\\'24\\'42\\'24\\'33\\'24\\'73\\'24\\'4b\\'24\\'41\\'24\\'4f\\'1b\\'28\\'42 X}"
    run("iso2022jp", jp, "\u3053\u3093\u306b\u3061\u306f X")
    # runs: 200k hex escapes
    run("hexrun_200k", b"{\\rtf1\\ansi\\ansicpg1252\\fromtext " + b"\\'e4" * S(200_000) + b"}", None)
    run("deep_braces", b"{\\rtf1\\fromtext " + b"{" * S(100000) + b"x" + b"}" * S(100000), None)
    bad = [k for k, v in res.items() if "exc" in v]
    mism = [k for k, v in res.items() if v.get("match") is False]
    slow = [k for k, v in res.items() if v.get("t", 0) > 2]
    emit(verdict=("HELD" if not bad and not slow else "FAILED"), exc=bad, mismatch_vs_expected=mism, slow=slow, detail=res)

# ============ (13) concatenated tars / zero-padded tgz ============
@atk("13")
def a13():
    cap = setcap(S(4 * MiB)); res = {}
    t1 = tarb([("a.pdf", PDF)]); t2 = tarb([("b.pdf", PDF)])
    for label, data in (("concat_tar", t1 + t2), ("concat_tgz_pair", gzip.compress(t1) + gzip.compress(t2)),
                        ("tgz_zero_pad", gzip.compress(t1) + b"\0" * 4096), ("tar_trailing_garbage", t1 + b"garbage" * 100)):
        o = go(lambda: flat(tarx(data, convert_member=conv)), cap); o["names"] = o.pop("res", None)
        res[label] = o
    lost = [k for k in ("concat_tar", "concat_tgz_pair") if res[k]["ok"] and not any("b.pdf" in n or "nicht importierbar" in n for n in res[k]["names"])]
    emit(verdict=("FAILED(silent loss of 2nd tar: %s)" % lost) if lost else "HELD", detail=res)

# ============ (14) converter output charged? ============
@atk("14")
def a14():
    cap = setcap(S(1 * MiB)); res = {}
    big = PDF + b"\0" * (5 * MiB)
    def c5(content, name): return io.BytesIO(big) if not name.endswith(".pdf") else content
    z1 = zbytes([("x.docx", b"0123456789")])
    o = go(lambda: (lambda r: {"names": flat(r), "bytes": leaves_bytes(r)})(zipx(z1, convert_member=c5)), cap); res["zip_1x"] = o
    z40 = zbytes([("x%02d.docx" % i, b"0123456789") for i in range(40)])
    o = go(lambda: (lambda r: {"leaf_bytes": leaves_bytes(r), "stubs": len(stubs(r)), "n_leaves": sum(1 for x in flat(r) if x.strip().endswith("B)"))})(zipx(z40, convert_member=c5)), cap); res["zip_40x"] = o
    # mail attachment path
    att = b"--BND\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\nContent-Disposition: attachment; filename=\"x.docx\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(b"0123456789") + b"\r\n--BND--\r\n"
    o = go(lambda: (lambda r: {"names": flat(r), "bytes": leaves_bytes(r)})(emlx(eml(att), convert_member=c5)), cap); res["eml_1x"] = o
    tot = res["zip_40x"].get("res", {}).get("leaf_bytes", 0)
    res["verdict_basis"] = "40x5MiB output = 200MiB at cap 1MiB; accepted leaf bytes = %.1f MiB" % (tot / MiB)
    one = res["zip_1x"].get("res", {})
    failed = tot > 4 * cap or one.get("bytes", 0) > cap
    emit(verdict=("FAILED(output not charged: %.1f MiB accepted for cap 1 MiB)" % (max(tot, one.get("bytes", 0)) / MiB)) if failed else "HELD", detail=res)

# ============ (15) top-level input cap, memoryview, FIFO, str vs bytes ============
@atk("15")
def a15():
    cap = setcap(S(1 * MiB)); res = {}
    small = zbytes([("a.pdf", PDF)])
    big_in = b"\0" * (3 * cap) + small   # 3x cap > 2x cap, prefix-padded valid zip
    o = go(lambda: (lambda r: flat(r))(zipx(big_in, convert_member=conv)), cap); res["bytes_3xcap"] = o
    o = go(lambda: flat(zipx(io.BytesIO(big_in), convert_member=conv)), cap); res["bytesio_3xcap"] = o
    o = go(lambda: flat(zipx(bytearray(big_in), convert_member=conv)), cap); res["bytearray_3xcap"] = o
    # memoryview cast('Q'): len() counts items (8 bytes each) -> 3xcap bytes looks like 3xcap/8 items
    mv = memoryview(big_in[: len(big_in) // 8 * 8]).cast("Q")
    mv_arr = memoryview(array.array("Q", big_in[: len(big_in) // 8 * 8] and struct.unpack("<%dQ" % (len(big_in) // 8), big_in[: len(big_in) // 8 * 8])))
    o = go(lambda: flat(zipx(mv_arr, convert_member=conv)), cap); res["memoryview_Q"] = o
    # FIFO
    fifo = os.path.join(TMP, "f.zip")
    if os.path.exists(fifo): os.remove(fifo)
    os.mkfifo(fifo)
    o = go(lambda: flat(zipx(fifo, convert_member=conv)), cap, timeout=6); res["fifo_path"] = o
    os.remove(fifo)
    o = go(lambda: flat(zipx(TMP, convert_member=conv)), cap); res["dir_path"] = o
    o = go(lambda: flat(zipx(os.path.join(TMP, "nonexistent.zip"), convert_member=conv)), cap); res["missing_path"] = o
    o = go(lambda: flat(zipx("PK\x03\x04 not a path", convert_member=conv)), cap); res["str_content"] = o
    o = go(lambda: flat(zipx(None, convert_member=conv)), cap); res["none"] = o
    resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))   # contain /dev/zero: 3 GiB address-space limit
    o = go(lambda: flat(zipx("/dev/zero", convert_member=conv)), cap, timeout=15); res["dev_zero"] = o
    summ = {}
    for k, v in res.items():
        summ[k] = ("accepted" if v["ok"] else v["exc"] + (":" + v["msg"][:40] if v.get("msg") else ""))
    bad = [k for k, v in res.items() if (v["ok"] and k in ("bytes_3xcap", "bytesio_3xcap", "bytearray_3xcap", "memoryview_Q"))
           or (not v["ok"] and (v["exc"].startswith("HANG") or not v.get("isValueError")) and k in ("fifo_path", "dir_path", "missing_path", "str_content", "dev_zero"))]
    emit(verdict=("HELD" if not bad else "FAILED " + str(bad)), summary=summ, detail={k: {"t": v["t"], "rss_mb": v["rss_mb"]} for k, v in res.items()})

# ============ (16) names ============
@atk("16")
def a16():
    cap = setcap(S(4 * MiB))
    names = ["..\\x.pdf", "C:evil.pdf", "C:\\evil.pdf", "a\x00b.pdf", "pdf\u202egnp.exe", "n" * 300 + ".pdf", "CON.pdf", "con.PDF", "dup.pdf", "dup.pdf", "Dup.PDF", "../../etc/passwd.pdf", "/abs/x.pdf", "dir/..\\..\\y.pdf"]
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as z:
        for n in names:
            zi = zipfile.ZipInfo("x.pdf", date_time=(2026, 1, 2, 3, 4, 6)); zi.filename = n; zi.orig_filename = n
            z.writestr(zi, PDF)
    d = b.getvalue()
    o = go(lambda: flat(zipx(d, convert_member=conv)), cap)
    emit(verdict="INFO", names=o.get("res"), exc=o.get("exc"), msg=o.get("msg"), conv_names=None)

# ============ (17) flag 0x0800 + invalid UTF-8 name ============
@atk("17")
def a17():
    cap = setcap(S(4 * MiB))
    bad = b"\xff\xfe\xc3(.pdf"
    local = RZ.lfh("x", 0, 0x800, zlib.crc32(PDF), len(PDF), len(PDF));
    nb = bad
    lf = struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0x800, 0, 0, 0x21, zlib.crc32(PDF), len(PDF), len(PDF), len(nb), 0) + nb + PDF
    cdh = struct.pack("<4s6H3L3H2HLL", b"PK\x01\x02", 0x031E, 20, 0x800, 0, 0, 0x21, zlib.crc32(PDF), len(PDF), len(PDF), len(nb), 0, 0, 0, 0, 0o100644 << 16, 0) + nb
    z = lf + cdh + RZ.eocd(1, len(cdh), len(lf))
    out = {}
    out["top"] = go(lambda: flat(zipx(z, convert_member=conv)), cap)
    outer = zbytes([("in.zip", z)])
    out["nested"] = go(lambda: flat(zipx(outer, convert_member=conv)), cap)
    # also tar-embedded and eml attachment variants
    t = out["top"]
    v = "HELD" if (t["ok"] or (t.get("isValueError") and t["msg"] and "codec" not in t["msg"])) else ("PARTIAL(%s is ValueError subclass, raw stdlib msg)" % t["exc"] if t.get("isValueError") else "FAILED(%s)" % t["exc"])
    emit(verdict=v, top={k: t.get(k) for k in ("ok", "exc", "isValueError", "msg", "res")}, nested={k: out["nested"].get(k) for k in ("ok", "exc", "msg", "res")})

@atk("9b")
def a9b():
    cap = setcap(S(500 * MiB))
    n = S(5_592_405)  # 3-byte lines -> 16 MiB
    body = b"--BND\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"w.pdf\"\r\n\r\n" + b" \r\n" * n + b"\r\n--BND--\r\n"
    d = eml(body)
    o = go(lambda: (lambda r: {"names": flat(r)[:3]})(emlx(d, convert_member=conv)), cap); o["in_MB"] = round(len(d) / MiB, 1)
    o["rss_per_in_byte"] = round(o["rss_mb"] / (len(d) / MiB), 1)
    emit(verdict=verdict(o, rss_limit=1500), **o)

@atk("9c")
def a9c():
    cap = setcap(S(500 * MiB))
    n = S(5_592_405)
    body = b"--BND\r\nContent-Type: text/plain\r\n\r\n" + b"x\r\n" * (n * 3 // 4) + b"\r\n--BND--\r\n"
    d = eml(body)
    o = go(lambda: (lambda r: {"names": flat(r)[:3]})(emlx(d, convert_member=conv)), cap); o["in_MB"] = round(len(d) / MiB, 1)
    o["rss_per_in_byte"] = round(o["rss_mb"] / (len(d) / MiB), 1)
    emit(verdict=verdict(o, rss_limit=1500), **o)

def _lines_atk(unit, n, kind):
    cap = setcap(S(500 * MiB))
    if kind == "b64":
        body = b"--BND\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"w.pdf\"\r\n\r\n" + unit * n + b"\r\n--BND--\r\n"
    else:
        body = b"--BND\r\nContent-Type: text/plain\r\n\r\n" + unit * n + b"\r\n--BND--\r\n"
    d = eml(body)
    o = go(lambda: (lambda r: {"names": flat(r)[:3]})(emlx(d, convert_member=conv)), cap); o["in_MB"] = round(len(d) / MiB, 1)
    o["rss_per_in_byte"] = round(o["rss_mb"] / (len(d) / MiB), 1)
    emit(verdict=verdict(o, rss_limit=1500), **o)

@atk("9d")
def a9d(): _lines_atk(b" \r\n", S(13_000_000), "b64")
@atk("9e")
def a9e(): _lines_atk(b"\n", S(16_000_000), "txt")
@atk("9f")
def a9f(): _lines_atk(b"\r", S(16_000_000), "txt")
@atk("9g")
def a9g(): _lines_atk(b" \r\n", S(11_000_000), "b64")



# ======================================================================================= added in audit rounds P6A-P6C

# ---- 5b: very long chains of tar extension headers (stdlib recursion / quadratic paths) ----
@atk("5b", "tar extension-header chains")
def a5b():
    cap = setcap(64 * MiB)
    res = {}
    n = S(30000)
    body = b"".join(T.hdr("././@LongLink", 6, b"L") + T.pad(b"name\0\0") for _ in range(n))
    body += T.hdr("short.pdf", len(PDF)) + T.pad(PDF) + T.END
    res["gnu_longlink_chain"] = body
    px = b"".join(T.pax_entry([(b"comment", b"x")], "a%d.txt" % i, 0) for i in range(n))
    res["pax_x_chain"] = px + T.hdr("short.pdf", len(PDF)) + T.pad(PDF) + T.END
    out = {}
    for k, b in res.items():
        o = go(lambda: {"names": flat(tarx(b, convert_member=conv))[:2]}, cap)
        o["tar_KB"] = len(b) // 1024
        o["v"] = verdict(o, t_limit=10)
        out[k] = o
    many(out)


# ---- 18: multipart nesting x line count (the depth x lines guard) ----
def _nest(depth, body, boundary_prefix=b"b"):
    s = b"From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n"
    for i in range(depth):
        s += b"--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n" % (i, i + 1)
    return s + b"--b%d\r\nContent-Type: text/plain\r\n\r\n" % depth + body


@atk("18", "nesting x lines")
def a18():
    res = {}
    mb3 = S(3 * MiB)
    for label, depth, unit, n in (("d100_lines", 100, b"\n", mb3), ("d400_lines", 400, b"\n", mb3), ("d400_x", 400, b"x\n", mb3 // 2),
                                  ("d960_lines", 960, b"\n", mb3 - 70000 if SCALE >= 1 else mb3), ("d99_lines_ok", 99, b"\n", mb3)):
        res[label] = eml_atk(_nest(depth, unit * n), t_limit=10)
    many(res)


# ---- 19: delivery-status blank-line floods ----
def _dsn(ct, blank, tail=b""):
    return (common.EML_HEAD + b"Content-Type: multipart/report; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n"
            + ct + b"\r\n\r\n" + blank + tail + b"\r\n--B--\r\n")


@atk("19", "DSN blank-line floods")
def a19():
    res = {}
    n = S(3 * MiB - 300)
    for label, ct in (("plain", b"Content-Type: message/delivery-status"), ("upper", b"Content-Type: MESSAGE/DELIVERY-STATUS"),
                      ("folded", b"Content-Type: message/\r\n delivery-status"), ("params", b"Content-Type: message/delivery-status; x=y"),
                      ("quoted", b'Content-Type: "message/delivery-status"'), ("spaces", b"Content-Type: message / delivery-status")):
        res[label] = eml_atk(_dsn(ct, b"\n" * n), t_limit=10)
    res["blank_99k"] = eml_atk(_dsn(b"Content-Type: message/delivery-status", b"\n" * S(99000)), t_limit=10)
    # chain: every level a DSN with 99k blanks + the next level attached as message/rfc822
    def lvl(k, nb):
        s = _dsn(b"Content-Type: message/delivery-status", b"\n" * nb)
        for _ in range(k):
            s = (common.EML_HEAD + b"Content-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\nContent-Type: multipart/report; boundary=B\r\n\r\n--B\r\n"
                 b"Content-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: message/delivery-status\r\n\r\n" + b"\n" * nb
                 + b"\r\n--B--\r\n--C\r\nContent-Type: message/rfc822\r\n\r\n" + s + b"\r\n--C--\r\n")
        return s
    res["chain9_99k"] = eml_atk(lvl(9, S(99000)), t_limit=10)
    blk = b"Content-Type: message/delivery-status\n\n"
    res["ct_chain_70k"] = eml_atk(common.EML_HEAD + b"Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n--DSN\r\n"
                                  + blk * S(70000) + b"\r\n--DSN--\r\n", t_limit=10)
    res["rfc822_ct_chain_90k"] = eml_atk(common.EML_HEAD + b"Content-Type: message/rfc822\r\n\r\n" + b"Content-Type: message/rfc822\r\n\r\n" * S(90000), t_limit=10)
    many(res)


# ---- 20: header cost shapes ----
def _ps(k, pre=b"p"):
    return b"; ".join(pre + b"%d=v" % j for j in range(k))


@atk("20", "header cost shapes")
def a20():
    res = {}
    # (a) garbage delimiter runs filling the 16 KiB per-value cap, in 40 parts x Content-Type
    for label, unit in (("comma", ", "), ("at", "@ "), ("lbracket", "[ "), ("gt", "> "), ("backslash", "\\ "), ("comment", "(a)"), ("semi", ";"),
                        ("open_parens", "(a(b")):
        v = common.rep(unit, 15800).encode()
        parts = b"".join(b"--M\r\nContent-Type: text/plain; x=" + v + b"\r\n\r\nx\r\n" for _ in range(S(40)))
        res["garbage_" + label] = eml_atk(eml(parts + b"--M--\r\n", ctype=b"multipart/mixed; boundary=M"), t_limit=10)
    res["cte_garbage"] = eml_atk(eml(b"".join(b"--M\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: " + common.rep("@ ", 15800).encode()
                                              + b"\r\n\r\nx\r\n" for _ in range(S(40))) + b"--M--\r\n", ctype=b"multipart/mixed; boundary=M"), t_limit=10)
    # (b) parameter floods
    res["params_9000x150"] = eml_atk(eml(b"".join(b"--M\r\nContent-Type: application/pdf; name=\"p%d.pdf\"; " % i + _ps(150) + b"\r\nContent-Disposition: attachment; filename=\"p%d.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" % i
                                                   + base64.encodebytes(PDF).replace(b"\n", b"\r\n") for i in range(S(9000))) + b"--M--\r\n", ctype=b"multipart/mixed; boundary=M"), t_limit=10)
    res["params_40x13000"] = eml_atk(eml(b"".join(b"--M\r\nContent-Type: application/pdf; name=\"p%d.pdf\"; " % i + _ps(S(13000)) + b"\r\n\r\nx\r\n" for i in range(40)) + b"--M--\r\n",
                                         ctype=b"multipart/mixed; boundary=M"), t_limit=10)
    # (c) one 80k-parameter header, folded
    res["params_80k_folded"] = eml_atk(common.EML_HEAD + b"Content-Type: multipart/mixed; boundary=M;\r\n " + b";\r\n ".join(b"p%d=v" % j for j in range(S(80000)))
                                       + b"\r\n\r\n" + common.pdf_part(b"M") + b"--M--\r\n", t_limit=10)
    # (d) RFC 2231 continuations
    res["rfc2231_2000_cd"] = eml_atk(eml(b"--M\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment;\r\n " + b";\r\n ".join(b"filename*%d*=%%41%%42%%43" % j for j in range(S(2000)))
                                         + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(PDF) + b"--M--\r\n", ctype=b"multipart/mixed; boundary=M"), t_limit=10)
    res["rfc2231_2000_ct"] = eml_atk(eml(b"--M\r\nContent-Type: application/pdf;\r\n " + b";\r\n ".join(b"name*%d*=%%41%%42%%43" % j for j in range(S(2000)))
                                         + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(PDF) + b"--M--\r\n", ctype=b"multipart/mixed; boundary=M"), t_limit=10)
    # (e) 9990 signature-like parts, each with 20 RFC 2231 pieces
    pieces = b"; ".join(b"name*%d*=%%41%%42" % i for i in range(20))
    res["parts_9990_2231"] = eml_atk(eml(b"".join(b"--B\r\nContent-Type: application/pgp-signature; " + pieces + b"\r\n\r\nx\r\n" for _ in range(S(9990))) + b"--B--\r\n",
                                         ctype=b"multipart/mixed; boundary=B"), t_limit=10)
    # (f) digest: parts without Content-Type carry hidden header blocks (a default message/rfc822 sub-message)
    dg = b"".join(b"--DG\r\n\r\nFrom: a@b\r\nSubject: s%d\r\nContent-Type: text/plain; " % i + _ps(1800) + b"\r\n\r\nbody\r\n" for i in range(8))
    res["digest_hidden_headers"] = eml_atk(eml(dg + b"--DG--\r\n", ctype=b"multipart/digest; boundary=DG"), t_limit=10)
    many(res)


# ---- 21: single huge header line / folded-line floods ----
@atk("21", "huge header line, folded floods")
def a21():
    res = {}
    res["header_100MB"] = eml_atk(common.EML_HEAD + b"X-Big: " + b"a" * S(100 * MiB) + b"\r\nContent-Type: text/plain\r\n\r\nx\r\n", cap=500 * MiB, t_limit=10)
    n = S(2_000_000)
    res["folded_subject"] = eml_atk(common.EML_HEAD + b"Subject: s\r\n" + b" x\r\n" * n + b"Content-Type: text/plain\r\n\r\nx\r\n", t_limit=10)
    res["folded_other"] = eml_atk(common.EML_HEAD + b"X-Fold: s\r\n" + b" x\r\n" * n + b"Content-Type: text/plain\r\n\r\nx\r\n", t_limit=10)
    res["folded_ct"] = eml_atk(common.EML_HEAD + b"Content-Type: text/plain;\r\n" + b" x=1;\r\n" * n + b"\r\nx\r\n", t_limit=10)
    many(res)


# ---- 22: message/rfc822 chains (re-parse amplification) ----
@atk("22", "rfc822 chains")
def a22():
    res = {}
    H = common.EML_HEAD

    def chain(d, inner, eol=b"\r\n"):
        s = H + b"Content-Type: text/plain" + eol + eol + inner
        for i in range(d):
            s = (H + b"Content-Type: multipart/mixed; boundary=B" + eol + eol + b"--B" + eol + b"Content-Type: text/plain" + eol + eol + b"hi" + eol + b"--B" + eol
                 + b"Content-Type: message/rfc822; name=m.eml" + eol + eol + s + eol + b"--B--" + eol)
        return s

    def chainN(d, inner):
        s = H + b"Content-Type: text/plain\r\n\r\n" + inner
        for i in range(d):
            s = (H + b"Content-Type: multipart/mixed; boundary=C%d\r\n\r\n--C%d\r\nContent-Type: message/rfc822; name=m.eml\r\n\r\n" % (i, i) + s
                 + b"\r\n--C%d--\r\n" % i)
        return s

    mb3 = S(3 * MiB)
    res["chain10_lines"] = eml_atk(chain(10, b"\n" * mb3), t_limit=10)
    res["chain10_x"] = eml_atk(chain(10, b"x\n" * (mb3 // 2)), t_limit=10)
    res["chain10_b64like"] = eml_atk(chain(10, b"A" * mb3), t_limit=10)
    res["chainN10_3M"] = eml_atk(chainN(10, b"\n" * mb3), t_limit=10)
    res["chainN10_12M"] = eml_atk(chainN(10, b"\n" * S(11_900_000)), cap=500 * MiB, t_limit=15)
    # one 12 M-line mail inside rfc822 (memory ~ line count)
    n = S(11_900_000)
    res["mem_rfc822_x"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822; name=m.eml\r\n\r\n" + H
                                  + b"Content-Type: text/plain\r\n\r\n" + b"x\n" * (n // 2) + b"\r\n--B--\r\n", cap=500 * MiB, rss_limit=1500, t_limit=15)
    many(res)


# ---- 23: boundary-recovery stress ----
@atk("23", "recovery stress")
def a23():
    res = {}
    H = common.EML_HEAD
    sub = lambda i: (b"--OUT\r\nContent-Type: multipart/mixed; boundary=\"NOPE%d\"\r\n\r\n" % i + b"--S%d\r\nContent-Type: text/plain\r\n\r\n" % i + b"t" * 55000
                     + b"\r\n" + common.pdf_part(b"S%d" % i, b"P%d.pdf" % i) + b"--S%d--\r\n" % i)
    res["broken_50_parts"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=OUT\r\n\r\n" + b"".join(sub(i) for i in range(S(50))) + b"--OUT--\r\n")
    res["broken_300_parts"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=OUT\r\n\r\n" + b"".join(sub(i) for i in range(S(50)))
                                      + b"".join(b"--OUT\r\nContent-Type: multipart/mixed; boundary=\"NOPE%d\"\r\n\r\n" % i + b"u" * 9000 + b"\r\n" for i in range(S(250))) + b"--OUT--\r\n")

    def nest(n, ok=False):
        body = b"--L%d\r\nContent-Type: text/plain\r\n\r\ndeep\r\n" % n + common.pdf_part(b"L%d" % n, b"Deep.pdf") + b"--L%d--\r\n" % n
        for i in range(n - 1, -1, -1):
            body = b"--L%d\r\nContent-Type: multipart/mixed; boundary=\"%s%d\"\r\n\r\n" % (i, b"L" if ok else b"X", i + 1 if ok else i) + body + b"--L%d--\r\n" % i
        return body
    for n in (100, 400):
        res["nested_broken_%d" % n] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=\"X\"\r\n\r\n" + nest(S(n)))
    k = S(1_000_000)
    res["dashx_lines_1M"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=\"WRONG\"\r\n\r\n" + b"--x\r\n" * k + b"--x--\r\n")
    res["dashx_distinct_700k"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=\"WRONG\"\r\n\r\n" + b"".join(b"--x%d\r\n" % i for i in range(S(700_000))))
    res["dashx_nonrecoverable"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=\"WRONG\"\r\n\r\n" + b"--x \r\n" * k)
    res["dashx_in_ok_multipart"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: multipart/alternative; boundary=\"NOPE\"\r\n\r\n"
                                           + b"--x\r\n" * k + b"--M--\r\n")
    res["many_inner_broken_50"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=M\r\n\r\n" + b"".join(
        b"--M\r\nContent-Type: multipart/mixed; boundary=\"N%d\"\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n" % i + b"--x\r\n" * S(5000) for i in range(50)) + b"--M--\r\n")
    # long Content-Type names in broken multiparts (the cost of the re-parse of each recovery)
    name = "a" * 1000
    bk = lambda i: ("Content-Type: multipart/mixed; boundary=\"zz%d\"; name=\"%s\"\r\n\r\n" % (i, name) + "".join("--Q%d'\r\nContent-Type: text/plain; name=\"%s\"\r\n\r\nxx\r\n" % (i, name) for _ in range(40))
                    + "--Q%d'--\r\n" % i)
    res["recovery_long_names"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=T\r\n\r\n" + "".join("--T\r\n" + bk(i) for i in range(S(100))).encode() + b"--T--\r\n")
    many(res)


# ---- 24: part-count floods and tiny-line text attachments ----
@atk("24", "part floods, tiny-line CSV")
def a24():
    res = {}
    H = common.EML_HEAD
    for kind, part in (("min", b"--b\r\nContent-Type: a/b\r\n\r\nx\r\n"), ("none", b"--b\r\n\r\nx\r\n"),
                       ("nested", b"--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\nContent-Type: text/plain\r\n\r\nx\r\n--c--\r\n"),
                       ("pdf", b"--b\r\nContent-Type: application/pdf; name=\"f.pdf\"\r\nContent-Disposition: attachment; filename=\"f.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n")):
        res["parts_" + kind] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + part * S(50000) + b"--b--\r\n", t_limit=10)
    res["csv_20MB_lf"] = eml_atk(H + b"Content-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/csv; name=\"d.csv\"\r\nContent-Disposition: attachment; filename=\"d.csv\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n"
                                 + b"1,2\n" * S(5_000_000) + b"--M--\r\n", cap=500 * MiB, t_limit=15)
    many(res)


# ---- 25: transfer-encoding / charset amplification (3 MB inputs) ----
@atk("25", "transfer encoding / charset shapes")
def a25():
    res = {}
    M3 = S(3 * MiB)
    H = common.EML_HEAD

    def single(cte, body, ctype=b"text/plain; charset=utf-8"):
        return H + b"Content-Type: " + ctype + b"\r\nContent-Transfer-Encoding: " + cte + b"\r\n\r\n" + body

    def att(cte, body):
        return H + (b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/pdf; name=a.pdf\r\n"
                    b"Content-Transfer-Encoding: " + cte + b"\r\n\r\n" + body + b"\r\n--B--\r\n")
    cases = {
        "qp_softbreak": single(b"quoted-printable", b"=\n" * (M3 // 2)), "qp_att_3d": att(b"quoted-printable", b"=3D" * (M3 // 3)),
        "qp_att_bad": att(b"quoted-printable", b"=ZZ" * (M3 // 3)), "b64_junk_att": att(b"base64", b"!" * M3),
        "b64_pad": single(b"base64", b"QUJD====\n" * (M3 // 9)), "b64_1char_lines": att(b"base64", b"Q\n" * (M3 // 2)),
        "uu_att": att(b"x-uuencode", b"begin 644 a\n" + (b"M" + b"A" * 60 + b"\n") * (M3 // 62) + b"end\n"),
        "uu_text": single(b"uuencode", b"begin 644 a\n" * (M3 // 12)),
        "charset_utf7": single(b"8bit", b"+AAA-" * (M3 // 5), b"text/plain; charset=utf-7"),
        "charset_idna": single(b"8bit", b"a." * (M3 // 2), b"text/plain; charset=idna"),
        "charset_unicode_escape": single(b"8bit", b"\\" * M3, b"text/plain; charset=unicode_escape"),
        "charset_bogus_10k": single(b"8bit", b"abc" * (M3 // 3), b"text/plain; charset=" + b"x" * 10000),
    }
    for k, d in cases.items():
        res[k] = eml_atk(d, t_limit=10)
    many(res)


# ---- 26: zip variants of the 3 MB attacks (headers inside zip members and nested mails) ----
@atk("26", "mail bombs inside zip/tgz")
def a26():
    res = {}
    cap = setcap(500 * MiB)
    evil = eml(b"".join(b"--M\r\nContent-Type: text/plain; x=" + common.rep(", ", 15800).encode() + b"\r\n\r\nx\r\n" for _ in range(40)) + b"--M--\r\n",
               ctype=b"multipart/mixed; boundary=M")
    for label, data, fn in (("zip_of_%d_evil_eml" % S(200), zbytes([("m%d.eml" % i, evil) for i in range(S(200))]), zipx),
                            ("tgz_of_evil_eml", tgz([("m%d.eml" % i, evil) for i in range(S(200))]), tarx)):
        o = go(lambda: (lambda r: {"nodes": len(flat(r)), "stubs": len(stubs(r))})(fn(data, convert_member=conv)), cap, 120)
        o["v"] = verdict(o, t_limit=40)
        res[label] = o
    many(res)




# ======================================================================================= driver


def _key(n):
    d = "".join(c for c in n if c.isdigit())
    return (int(d), n)


def _child(aid, pkg, scale):
    _init(pkg, scale)
    t0 = time.perf_counter()
    try:
        ATT[aid]()
    except BaseException as e:      # noqa: BLE001 - a crashing attack harness is reported, not hidden
        emit(verdict="ERROR(%s: %s)" % (type(e).__name__, str(e)[:100]))
    out = {"attack": aid, "name": NAMES.get(aid, ""), "seconds": round(time.perf_counter() - t0, 2),
           "rss_mb": common.rss_mb()}
    out.update(RESULT)
    common.emit_result(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    common.pkg_args(ap)
    ap.add_argument("--only", default="", help="comma list of attack ids (e.g. 1,9b,18)")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--strict", action="store_true", help="exit 1 when an attack is FAILED/ERROR")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--timeout", type=int, default=300, help="hard wall-clock limit per attack (child is killed)")
    ap.add_argument("--child", default=None, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.child:
        return _child(a.child, a.pkg, a.scale)
    # the ids are known without importing the package: import this file's table in a throw-away way
    ids = sorted(ATT, key=_key)
    if a.list:
        for i in ids:
            print(i, NAMES.get(i, ""))
        return 0
    if a.only:
        want = [x.strip() for x in a.only.split(",") if x.strip()]
        bad = [x for x in want if x not in ATT]
        if bad:
            print("unknown attack ids: %s (known: %s)" % (bad, ",".join(ids)), file=sys.stderr)
            return 2
        ids = [i for i in ids if i in want]
    pkg = common.resolve_pkg(a.pkg)
    failed = 0
    for i in ids:
        r = common.run_isolated(os.path.abspath(__file__), ["--child", i, "--pkg", pkg, "--scale", str(a.scale)], timeout=a.timeout)
        if r["results"]:
            res = r["results"][-1]
        else:
            res = {"attack": i, "name": NAMES.get(i, ""), "verdict": "FAILED(%s)" % ("killed after %ds" % a.timeout if r["killed"] else "child rc=%s" % r["rc"]),
                   "stderr": r["stderr"]}
        res["wall"] = r["wall"]
        print(json.dumps(res, ensure_ascii=False, default=str), flush=True)
        if str(res.get("verdict", "")).startswith(("FAILED", "ERROR")):
            failed += 1
    return 1 if (a.strict and failed) else 0


# attack ids/names are registered when the file is imported as a script; the table is complete here
for _id, _nm in (("1", "40 sibling nested zips"), ("2", "sparse tar members"), ("3", "zip overlap bomb"), ("4", "128k empty gzip members"),
                 ("5", "consecutive GNU longname headers"), ("6", "zip64 record lies"), ("7", "100k mail parts"),
                 ("8", "Content-Type parameter floods"), ("9", "base64 whitespace lines"), ("9b", "whitespace lines 16 MiB"),
                 ("9c", "text lines 16 MiB"), ("9d", "13M blank base64 lines"), ("9e", "16M LF lines"), ("9f", "16M CR lines"),
                 ("9g", "11M blank base64 lines (rss)"), ("10", "CR-only line ends, 3000 boundaries"), ("11", "msg props + LZFu x8"),
                 ("12", "RTF de-encapsulation probes"), ("13", "concatenated tars"), ("14", "converter output charged"),
                 ("15", "top-level input cap bypasses"), ("16", "member names"), ("17", "flag 0x800 + invalid UTF-8 name")):
    NAMES[_id] = _nm

if __name__ == "__main__":
    sys.exit(main())
