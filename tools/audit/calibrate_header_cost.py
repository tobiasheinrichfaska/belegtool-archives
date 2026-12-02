# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calibration of the mail-header cost model (``_header_cost`` and the ``_EML_COST_*`` constants of archives.py).

The stdlib parses a structured header value lazily and in (super)linear time on every fetch; the library charges a MODEL cost
(microseconds) for each fetch and refuses before the stdlib is called. The model must be >= the real parse time for every value
the importer can fetch (<= 16 KiB). This tool does the three things of the calibration procedure:

  --fit      (default) per shape and size: real parse time of ``policy.default.header_factory(name, value)`` and the fitted
             log-log exponent / coefficient c = t / n^2 at the largest sizes -> where the quadratic terms come from.
  --verify   real time vs ``belegtool_archives.archives._header_cost`` (the CURRENT constants, read from the package chosen by
             --pkg) for every shape x size; prints the worst measured/model ratio PER FIELD and every violation (ratio > 1).
             ``--fuzz`` adds the punctuation-unit sweep (every ASCII punctuation char alone / with a letter / as ``a=<c> ``,
             x 11 fields x 3 sizes); ``--hillclimb SECS`` adds a random hill-climb per field that mutates a unit string to
             maximise real/model (the hard shapes of the audit were found this way, e.g. '=?utf-8?q?\\udcff?=\\udcff' for the
             unstructured parser and nested open '(a(b' comments for Content-Type).
  --model    print the constants and the cost of a few reference values.

Exit code 1 with ``--strict`` when a violation is a REAL one: ratio > --max-ratio (default 1.5) AND real time >= --min-real-us
(default 1000 us; below 1 ms the ratio is timer/scheduler noise on a shared machine). Timings are best-of-3 for values <= 2 KiB.
Run it on an otherwise idle machine; one full ``--verify --fuzz`` takes ~5-10 minutes, the shapes alone ~1 minute.
"""
import argparse
import json
import math
import os
import random
import signal
import string
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402
from email import policy  # noqa: E402

F = policy.default.header_factory
rep = common.rep

SHAPES = {   # name -> (header name, builder(n))
    "ct_comma": ("Content-Type", lambda n: rep(", ", n)),
    "ct_at": ("Content-Type", lambda n: rep("@ ", n)),
    "ct_lbr": ("Content-Type", lambda n: rep("[ ", n)),
    "ct_gt": ("Content-Type", lambda n: rep("> ", n)),
    "ct_bsl": ("Content-Type", lambda n: rep("\\ ", n)),
    "ct_words": ("Content-Type", lambda n: rep("7 ", n)),
    "ct_dots": ("Content-Type", lambda n: rep(".", n)),
    "ct_atom": ("Content-Type", lambda n: "text/" + rep("a", n)),
    "ct_qs": ("Content-Type", lambda n: 'text/plain; name="' + rep("a", n) + '"'),
    "ct_qs_esc": ("Content-Type", lambda n: 'text/plain; name="' + rep('\\"', n) + '"'),
    "ct_comment": ("Content-Type", lambda n: "text/plain " + rep("(", n // 2) + rep(")", n // 2)),
    "ct_comment_open": ("Content-Type", lambda n: rep("(a(b", n)),
    "ct_comment_flat": ("Content-Type", lambda n: "text/plain " + rep("(a)", n)),
    "ct_params": ("Content-Type", lambda n: "text/plain" + rep(";k=v", n)),
    "ct_params_q": ("Content-Type", lambda n: "text/plain" + rep('; kk="vv"', n)),
    "ct_rfc2231": ("Content-Disposition", lambda n: "attachment" + "".join(f";filename*{i}*=utf-8''abcdefghijklmnopqrst" for i in range(n // 40))),
    "ct_semi_empty": ("Content-Type", lambda n: "text/plain" + rep(";", n)),
    "cd_words": ("Content-Disposition", lambda n: "attachment; " + rep("7 ", n)),
    "cd_quote_open_semis": ("Content-Disposition", lambda n: 'attachment; filename="' + ";" * max(0, n - 22)),
    "cte_at": ("Content-Transfer-Encoding", lambda n: rep("@ ", n)),
    "cte_words": ("Content-Transfer-Encoding", lambda n: rep("7 ", n)),
    "cte_comment_open": ("Content-Transfer-Encoding", lambda n: rep("(", n)),
    "cid_words": ("Content-ID", lambda n: rep("7 ", n)),
    "cid_at": ("Content-ID", lambda n: rep("@ ", n)),
    "cdesc": ("Content-Description", lambda n: rep("@ ", n)),      # unstructured
    "clang": ("Content-Language", lambda n: rep("@ ", n)),
    "cloc": ("Content-Location", lambda n: rep("@ ", n)),
    "mimever": ("MIME-Version", lambda n: rep("@ ", n)),
    "msgid": ("Message-ID", lambda n: rep("@ ", n)),
    "msgid_br": ("Message-ID", lambda n: "<" + rep("a", n) + ">"),
    "date": ("Date", lambda n: rep("@ ", n)),
    "date_words": ("Date", lambda n: rep("Mon ", n)),
    "subj_ew": ("Subject", lambda n: rep("=?utf-8?q?ab?= ", n)),
    "subj_ew_b": ("Subject", lambda n: rep("=?utf-8?b?YWI=?= ", n)),
    "subj_ew_bad": ("Subject", lambda n: rep("=?utf-8?q?a?b?= ", n)),
    "subj_ew_surrogate": ("Subject", lambda n: rep("=?utf-8?q?\udcff?=\udcff", n)),
    "subj_plain": ("Subject", lambda n: rep("hello world ", n)),
    "subj_at": ("Subject", lambda n: rep("@ ", n)),
    "subj_eq": ("Subject", lambda n: rep("=? ", n)),
}
FIELDS = ["Content-Type", "Content-Disposition", "Content-Transfer-Encoding", "MIME-Version", "Message-ID", "Content-ID", "Subject",
          "Date", "Content-Language", "Content-Location", "Content-Description"]
FIT_SIZES = [512, 1024, 2048, 4096, 8192, 16384, 32768, 61440]
VERIFY_SIZES = [64, 128, 512, 2048, 8192, 16368]
ALPHA = (list('()ab"\\;=<>@,.:[] \t\'*%-_/?!{}~`') + ['=?utf-8?q?', '?=', 'é', '\udcff', '‮', '\x00', '=?utf-8?b?QQ==?=', 'a*0*=', "utf-8''%41",
         'text/plain', '(a)', '7bit', '=?utf-8?q?\udcff?=', '=?us-ascii?q?\udcff?='])


class _TO(BaseException):
    pass


def _alarm(*a):
    raise _TO()


signal.signal(signal.SIGALRM, _alarm)


def parse_time_us(name, value, reps=3, limit=30):
    """Best-of-reps real time (us) of one stdlib parse; the ``params`` access forces the lazy parameter parse where a header has one."""
    best = 1e18
    for _ in range(reps if len(value) <= 2048 else 1):
        signal.setitimer(signal.ITIMER_REAL, limit)
        t0 = time.perf_counter()
        try:
            h = F(name, value)
            try:
                getattr(h, "params", None)
            except Exception:
                pass
        except _TO:
            return limit * 1e6, "TIMEOUT"
        except RecursionError:
            pass
        except Exception:
            pass
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        best = min(best, (time.perf_counter() - t0) * 1e6)
    return best, ""


def effective(A, name, value):
    """The value the registry really parses: Subject / Content-ID are truncated BEFORE parsing (so real time and model use this)."""
    l = name.lower()
    if l == "subject" and len(value) > A._EML_SUBJECT_PARSE_MAX:
        return value[: A._EML_SUBJECT_PARSE_MAX]
    if l == "content-id" and len(value) > A._EML_CONTENT_ID_PARSE_MAX:
        return value[: A._EML_CONTENT_ID_PARSE_MAX]
    return value


def model_us(A, name, value):
    """What the library charges for one fetch of the (truncated) value."""
    value = effective(A, name, value)
    return A._header_cost(name.lower(), value), len(value)


def constants(A):
    return {k: getattr(A, k) for k in sorted(dir(A)) if k.startswith("_EML_COST") or k in ("_EML_MAX_HEADER_GROUP", "_EML_SUBJECT_PARSE_MAX", "_EML_CONTENT_ID_PARSE_MAX")}


def do_fit(shapes, sizes, cap_s):
    out = {}
    for key in shapes:
        name, b = SHAPES[key]
        rows = []
        for n in sizes:
            dt, err = parse_time_us(name, b(n), reps=1)
            rows.append((n, dt / 1e6, err))
            if dt / 1e6 > cap_s:
                break
        pts = [(n, dt) for n, dt, e in rows if dt > 0.003 and not e]
        exp = c = None
        if len(pts) >= 2:
            (n1, t1), (n2, t2) = pts[-2], pts[-1]
            exp = math.log(t2 / t1) / math.log(n2 / n1)
            c = t2 / n2 ** 2
        out[key] = {"field": name, "rows": [(n, round(dt, 5), e) for n, dt, e in rows], "exponent": None if exp is None else round(exp, 2),
                    "c_s_per_char2": None if c is None else float("%.3g" % c)}
    return out


def do_verify(A, shapes, sizes, fuzz, hill_secs, seed):
    rows = []   # (ratio, label, field, n, real_us, model_us)
    for key in shapes:
        name, b = SHAPES[key]
        for n in sizes:
            v = effective(A, name, b(n))
            if len(v) > A._EML_MAX_HEADER_GROUP:
                continue
            t, _ = parse_time_us(name, v)
            c, _ = model_us(A, name, v)
            rows.append((t / c, key, name, n, t, c))
    if fuzz:
        units = []
        for ch in string.punctuation:
            units += [ch + " ", ch, "a" + ch, "a=" + ch + " "]
        units += ["(a)", "; ", ";a=", "a=b; ", "=?utf-8?q?a?= ", '\\"', "<a@b>", "text/plain; "]
        for name in FIELDS:
            for u in units:
                for n in (256, 2048, 8192):
                    v = effective(A, name, rep(u, n))
                    t, _ = parse_time_us(name, v)
                    c, _ = model_us(A, name, v)
                    rows.append((t / c, "fuzz:%r" % u, name, n, t, c))
    if hill_secs > 0:
        rnd = random.Random(seed)
        for name in ("Content-Type", "Content-Disposition", "Content-Transfer-Encoding", "Subject", "Content-ID"):
            pre = {"content-type": "text/plain; ", "content-disposition": "attachment; "}.get(name.lower(), "")
            n = 256 if name.lower() != "content-id" else 255

            def score(u):
                v = effective(A, name, (pre + rep("".join(u), n))[:n])
                t, _ = parse_time_us(name, v, reps=3, limit=20)
                c, _ = model_us(A, name, v)
                return t / c, t, v
            pop = [(score([t])[0], [t]) for t in ALPHA]
            t_end = time.time() + hill_secs
            while time.time() < t_end:
                pop.sort(key=lambda x: -x[0])
                pop = pop[:12]
                u = list(rnd.choice(pop[:6])[1])
                r = rnd.random()
                if r < .4 or not u:
                    u.insert(rnd.randrange(len(u) + 1), rnd.choice(ALPHA))
                elif r < .6 and len(u) > 1:
                    del u[rnd.randrange(len(u))]
                else:
                    u[rnd.randrange(len(u))] = rnd.choice(ALPHA)
                u = u[:14]
                pop.append((score(u)[0], u))
            pop.sort(key=lambda x: -x[0])
            ratio, t, v = score(pop[0][1])
            rows.append((ratio, "hillclimb:%r" % "".join(pop[0][1]), name, n, t, model_us(A, name, v)[0]))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    common.pkg_args(ap)
    ap.add_argument("--fit", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--model", action="store_true")
    ap.add_argument("--shapes", default="all", help="comma list of shape names (default all)")
    ap.add_argument("--sizes", default=None, help="comma list of value lengths (default: fit %s, verify %s)" % (FIT_SIZES, VERIFY_SIZES))
    ap.add_argument("--cap-s", type=float, default=6.0, help="--fit: stop growing a shape after a parse took this long")
    ap.add_argument("--fuzz", action="store_true", help="--verify: punctuation-unit sweep")
    ap.add_argument("--hillclimb", type=float, default=0.0, metavar="SECS", help="--verify: hill-climb per field for SECS seconds")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-ratio", type=float, default=1.5)
    ap.add_argument("--min-real-us", type=float, default=1000.0)
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    A = common.setup_pkg(a.pkg)
    shapes = list(SHAPES) if a.shapes == "all" else [s for s in a.shapes.split(",") if s]
    unknown = [s for s in shapes if s not in SHAPES]
    if unknown:
        print("unknown shapes: %s" % unknown, file=sys.stderr)
        return 2
    if not (a.fit or a.verify or a.model):
        a.fit = True
    report = {"constants": constants(A)}
    rc = 0
    if a.model:
        ref = {"application/pdf; name=\"invoice.pdf\"": ("Content-Type", 'application/pdf; name="invoice.pdf"'), "garbage_16k_at": ("Content-Type", rep("@ ", 16000)),
               "garbage_256_open_comments": ("Content-Type", rep("(a(b", 256))}
        report["reference_costs_us"] = {k: A._header_cost(n.lower(), v) for k, (n, v) in ref.items()}
    if a.fit:
        sizes = [int(x) for x in a.sizes.split(",")] if a.sizes else FIT_SIZES
        report["fit"] = do_fit(shapes, sizes, a.cap_s)
    if a.verify:
        sizes = [int(x) for x in a.sizes.split(",")] if a.sizes else VERIFY_SIZES
        rows = do_verify(A, shapes, sizes, a.fuzz, a.hillclimb, a.seed)
        worst = {}
        for r in rows:
            if r[2] not in worst or r[0] > worst[r[2]][0]:
                worst[r[2]] = r
        report["verify"] = {
            "rows": len(rows),
            "worst_per_field": {f: {"ratio": round(r[0], 2), "shape": r[1], "n": r[3], "real_us": round(r[4]), "model_us": r[5]} for f, r in sorted(worst.items())},
            "violations_ratio_gt_1": [{"ratio": round(r[0], 2), "shape": r[1], "field": r[2], "n": r[3], "real_us": round(r[4]), "model_us": r[5]}
                                      for r in sorted(rows, reverse=True) if r[0] > 1.0][:40],
        }
        real = [r for r in rows if r[0] > a.max_ratio and r[4] >= a.min_real_us]
        report["verify"]["real_violations"] = len(real)
        if real and a.strict:
            rc = 1
    print(json.dumps(report, ensure_ascii=False, default=str))
    return rc


if __name__ == "__main__":
    sys.exit(main())
