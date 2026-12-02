# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the benign corpus through ONE version of the library and store a result digest.

    python3 -I tools/audit/corpus/run_corpus.py --pkg DIR --out result.json [--corpus DIR | (generated into a temp dir)]
                                                [--suites r12c,p2c,p3c,p6c] [--limit N]

Per case: status ("ok" or "EXC <type>: <message>"), the result tree (names, sizes, content hash prefix), the calls of the
converter (name, size), the import budget counters (when the version has ``_new_budget``: bytes/work/members/parse cost/lines) and
the time. Run it once per version (old and new) and compare with ``compare_corpus.py``. Deterministic: re-running the same
version must give an IDENTICAL digest apart from the timings (compare_corpus ignores them).
"""
import argparse
import io
import json
import os
import resource
import shutil
import signal
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import common  # noqa: E402

CONV_PDF = b"%PDF-1.4\n% fixed\n%%EOF\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    common.pkg_args(ap)
    ap.add_argument("--out", required=True)
    ap.add_argument("--corpus", default=None, help="directory written by gen_corpus.py (default: generate into a temp dir)")
    ap.add_argument("--suites", default="r12c,p2c,p3c,p6c")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--case-timeout", type=int, default=120)
    a = ap.parse_args(argv)
    A = common.setup_pkg(a.pkg)

    tmp = None
    corpus = a.corpus
    if corpus is None:
        import gen_corpus
        tmp = tempfile.mkdtemp(prefix="audit-corpus-")
        corpus = tmp
        gen_corpus.generate(tmp, [s for s in a.suites.split(",") if s], a.limit)
    manifest = json.load(open(os.path.join(corpus, "manifest.json"), encoding="utf-8"))
    if a.limit is not None:
        manifest = manifest[: a.limit]

    calls = []
    mode = ["pdf"]

    def convert(content, name):
        calls.append([name, len(content)])
        m = mode[0]
        if m == "pdf":
            return CONV_PDF
        if m == "closed":
            b = io.BytesIO(CONV_PDF)
            b.close()
            return b
        if m == "unrewound":
            b = io.BytesIO()
            b.write(CONV_PDF)
            return b
        if m == "none":
            return None
        if m == "str":
            return "%PDF-1.4 string"
        if m == "bytearray":
            return bytearray(CONV_PDF)
        if m == "memoryview":
            return memoryview(CONV_PDF)
        if m == "raises":
            raise RuntimeError("boom")
        if m == "emptybytes":
            return b""
        raise SystemExit("unknown converter mode " + m)

    holder = [None]

    def run_kind(kind, data):
        kw = {}
        nb = getattr(A, "_new_budget", None)
        if nb is not None:
            holder[0] = nb(convert)
            kw["_budget"] = holder[0]
        else:
            holder[0] = None
        fn = {"zip": A.extract_zip_to_structure, "tar": A.extract_tar_to_structure}.get(kind, A.extract_email_to_structure)
        return fn(data, convert_member=convert, **kw)

    def budget_state(b):
        if b is None:
            return None
        return {k: v for k, v in vars(b).items() if isinstance(v, (int, float, str, bool, type(None)))}

    signal.signal(signal.SIGALRM, lambda *x: (_ for _ in ()).throw(TimeoutError("alarm")))
    results, timings = {}, {}
    t_all = time.perf_counter()
    for case in manifest:
        calls.clear()
        mode[0] = case.get("conv", "pdf")
        data = open(os.path.join(corpus, case["file"]), "rb").read()
        t0 = time.perf_counter()
        signal.alarm(a.case_timeout)
        try:
            tree = common.ser(run_kind(case["kind"], data))
            status = "ok"
        except BaseException as e:      # noqa: BLE001
            tree, status = None, f"EXC {type(e).__name__}: {str(e)[:160]}"
        signal.alarm(0)
        timings[case["id"]] = round(time.perf_counter() - t0, 3)
        results[case["id"]] = {"status": status, "tree": tree, "convert_calls": list(calls), "budget": budget_state(holder[0]),
                               "kind": case["kind"], "desc": case["desc"]}
    out = {"results": results, "timings": timings, "total_s": round(time.perf_counter() - t_all, 2),
           "rss_mb": common.rss_mb(), "pkg": common.resolve_pkg(a.pkg), "version": getattr(sys.modules["belegtool_archives"], "__version__", "?")}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1, sort_keys=True)
    print(json.dumps({"cases": len(results), "exceptions": sum(1 for r in results.values() if r["status"] != "ok"),
                      "wall_s": out["total_s"], "out": a.out}))
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
