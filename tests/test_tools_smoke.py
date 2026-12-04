# SPDX-License-Identifier: AGPL-3.0-or-later
"""Smoke test of the audit toolbox (tools/audit/): every tool in its tiniest mode, exit code 0 and parseable output.
Skipped when tools/audit is not next to tests/ (sdist / installed layouts). No timing or RSS assertions."""
import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

AUDIT = pathlib.Path(__file__).resolve().parent.parent / "tools" / "audit"
pytestmark = pytest.mark.skipif(not AUDIT.is_dir(), reason="tools/audit not present (sdist/installed layout)")
# Every tool script imports tools/audit/common.py (or 'resource' itself); Linux CI runs them.
posix_only = pytest.mark.skipif(importlib.util.find_spec("resource") is None,
                                reason="audit tools need the POSIX-only module 'resource' (missing on Windows)")


def run(*args, timeout=60):
    p = subprocess.run([sys.executable, "-I", *map(str, args)], capture_output=True, text=True, timeout=timeout)
    assert p.returncode == 0, (args, p.stdout[-500:], p.stderr[-800:])
    return p.stdout


def json_lines(text):
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


@posix_only
def test_attacks_smallest():
    rows = json_lines(run(AUDIT / "attacks.py", "--only", "1", "--scale", "0.05", "--strict"))
    assert len(rows) == 1 and rows[0]["attack"] == "1" and rows[0]["verdict"] == "HELD"


@posix_only
def test_attacks_list_has_all_attacks():
    ids = [line.split()[0] for line in run(AUDIT / "attacks.py", "--list").splitlines()]
    assert {str(i) for i in range(1, 18)} <= set(ids) and len(ids) >= 30


@posix_only
def test_corpus_generate_run_compare(tmp_path):
    corpus = tmp_path / "c"
    out = json.loads(run(AUDIT / "corpus" / "gen_corpus.py", "--out", corpus, "--limit", "5"))
    assert out["cases"] == 5 and len((corpus / "manifest.json").read_text()) > 10
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    for target in (a, b):
        run(AUDIT / "corpus" / "run_corpus.py", "--corpus", corpus, "--out", target, "--limit", "5")
    text = run(AUDIT / "corpus" / "compare_corpus.py", a, b, "--strict")
    assert "identical: 5 differing: 0 total: 5" in text


@posix_only
def test_fuzz_tiny_identical():
    rep = json.loads(run(AUDIT / "fuzz.py", "--n", "20", "--strict", "--expect-identical", timeout=120))
    assert rep["n"] == 20 and rep["n_violations"] == 0 and rep["diff_case_modes"] == 0


@posix_only
def test_calibration_verify_few_shapes():
    rep = json.loads(run(AUDIT / "calibrate_header_cost.py", "--verify", "--model", "--strict", "--shapes", "ct_comma,cte_at,subj_ew",
                         "--sizes", "64,512"))
    assert rep["verify"]["rows"] == 6 and "_EML_COST_BASE" in rep["constants"]


# Old and new version run at different moments: the tools must freeze the clock, or dateless mails differ by their names.
# Runs everywhere: a missing 'resource' module is stubbed, none of the exercised code uses it.
_CLOCK_PROBE = r'''
import json, pickle, sys, types
try:
    import resource
except ImportError:
    sys.modules["resource"] = types.ModuleType("resource")
sys.path.insert(0, sys.argv[1])
import common
entry, tmp = sys.argv[2], sys.argv[3]
if entry == "setup_pkg":
    print(common.setup_pkg()._mail_stamp(None))
else:
    import fuzz
    mail = b"Subject: s\r\nMIME-Version: 1.0\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4\r\n"
    pickle.dump([{"i": 0, "kind": "eml", "entry": "eml", "data": mail}], open(tmp + "/cases.pkl", "wb"))
    fuzz.worker(common.REPO_ROOT, tmp + "/cases.pkl", tmp + "/out.json")
    tree = json.load(open(tmp + "/out.json"))["res"][0]["withbud"]["tree"]
    print(" | ".join(n.get("L", "") for n in tree))
'''


@pytest.mark.parametrize("entry", ["setup_pkg", "fuzz_worker"])
def test_audit_tools_freeze_the_system_time(tmp_path, entry):
    assert "2000-01-01 00-00-00" in run("-c", _CLOCK_PROBE, AUDIT, entry, tmp_path.as_posix())


def test_host_suite_assets():
    ids = [x for x in (AUDIT / "host_known_failures.txt").read_text().splitlines() if x.strip()]
    assert len(ids) == 24 and all("::" in x for x in ids)
    assert (AUDIT / "host_stubs" / "win32api.py").is_file() and (AUDIT / "host_suite.md").is_file()
