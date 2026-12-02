# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare two ``run_corpus.py`` digests (OLD = A, NEW = B) and classify every difference.

    python3 -I tools/audit/corpus/compare_corpus.py A.json B.json [--strict] [--ignore-budget]

Output: per differing case a block ``=== <id> [<kind>] <desc>`` with the status change, the unified diff of the flattened result
trees (stubs are tagged) and the converter-call change; then ``identical: N differing: M total: T`` and the lists of cases that
raise in A / in B. Timings are never compared. The classification is made by a human with the README rules
(INTENDED = the commit's documented behaviour change; BENIGN = same data, different label / ordering / counter;
REGRESSION = a legitimate input lost data, a new exception, a different converter call that loses a member). ``--strict`` exits 1
when anything differs (use it to prove A vs A, and the same code before/after a refactor).
"""
import argparse
import difflib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import common  # noqa: E402


def tag(line):
    l = line.strip()
    if "Weitere Daten nach Archivende" in l:
        return "stub:trailing data"
    if "Verknüpfung" in l:
        return "stub:link"
    if "MIME-Struktur" in l:
        return "stub:MIME-Struktur"
    if "nicht importierbar" in l:
        return "stub"
    return "node"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--ignore-budget", action="store_true", help="do not report differing budget counters")
    ap.add_argument("--max-diff-lines", type=int, default=14)
    a = ap.parse_args(argv)
    A = json.load(open(a.a, encoding="utf-8"))
    B = json.load(open(a.b, encoding="utf-8"))
    ra, rb = A["results"], B["results"]
    ids = [i for i in ra if i in rb]
    only_a = sorted(set(ra) - set(rb))
    only_b = sorted(set(rb) - set(ra))
    same = 0
    n_diff = 0
    for cid in ids:
        o, n = ra[cid], rb[cid]
        lines = []
        if o["status"] != n["status"]:
            lines += [f"  status A: {o['status']}", f"  status B: {n['status']}"]
        if o["tree"] is not None and n["tree"] is not None and o["tree"] != n["tree"]:
            d = [l for l in difflib.unified_diff(common.flat_ser(o["tree"]), common.flat_ser(n["tree"]), "A", "B", lineterm="", n=0)
                 if not l.startswith(("---", "+++", "@@"))]
            tags = sorted({tag(l[1:]) + (" removed" if l.startswith("-") else " added") for l in d})
            lines.append("  tree change: " + ", ".join(tags))
            lines += ["  " + l[:200] for l in d[: a.max_diff_lines]]
            if len(d) > a.max_diff_lines:
                lines.append(f"  ... {len(d) - a.max_diff_lines} more diff lines")
        if o["convert_calls"] != n["convert_calls"]:
            oc, nc = o["convert_calls"], n["convert_calls"]
            lines.append(f"  converter calls A: {len(oc)}  B: {len(nc)}" + ("" if len(oc) > 6 or len(nc) > 6 else f"\n   {oc}\n   {nc}"))
        if not a.ignore_budget and o.get("budget") != n.get("budget"):
            lines.append(f"  budget A: {o.get('budget')}\n  budget B: {n.get('budget')}")
        if lines:
            n_diff += 1
            print(f"=== {cid} [{o['kind']}] {o['desc']}")
            print("\n".join(lines))
        else:
            same += 1
    print(f"identical: {same} differing: {n_diff} total: {len(ids)}")
    if only_a or only_b:
        print("cases only in A:", only_a, "only in B:", only_b)
    print("exceptions A:", sorted(c for c in ids if ra[c]["status"] != "ok"))
    print("exceptions B:", sorted(c for c in ids if rb[c]["status"] != "ok"))
    slow = sorted(((t, c) for c, t in B["timings"].items()), reverse=True)[:3]
    print("slowest B:", [(c, t) for t, c in slow])
    return 1 if (a.strict and (n_diff or only_a or only_b)) else 0


if __name__ == "__main__":
    sys.exit(main())
