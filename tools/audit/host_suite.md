# Runbook: host test suite against a library tree

Purpose: prove that a change of `belegtool_archives` does not break the HOST application (`tobiasheinrichfaska/DigitalerUnterlagenOrdner`,
checkout name below: `$HOST`). The host re-exports private names of this library (see `CLAUDE.md`, "Host coupling") and has
~920 tests that go through the shim `universal_importer/archives.py`. Run it after every library round that touches
`archives.py`/`budget.py`/`names.py`, once for the OLD tree and once for the NEW tree, and compare the failing ids.

The host is a Windows application. On Linux its suite runs with stubs for the Windows-only packages, and **24 tests fail there for
reasons that have nothing to do with this library** (list: `host_known_failures.txt`, one pytest node id per line). The rule:
`failed(NEW) == host_known_failures.txt` exactly; any other id is a regression of the change (or an environment drift, check A vs B).

## 1. Venv (one per library tree: A = old, B = new)

```bash
python3 -m venv /tmp/venvA && . /tmp/venvA/bin/activate
cd $HOST
pip install -r requirements-dev.txt -r requirements.txt     # pins: pytest, PyMuPDF, numpy, pypdfium2, Pillow, pi-heif, pikepdf, pypdf,
                                                            # reportlab, xhtml2pdf, olefile, compressed-rtf; NOT pywin32/pywebview/pythonnet
# the separable libraries the host depends on (own repos, pinned by tag in requirements.txt as git+https://... lines): belegtool-compress,
# datev-dokab, belegtool-archives. Install the two others NON-editable from their pinned tag; install the tree under test like this:
pip install --no-deps --force-reinstall /path/to/tree-under-test      # DIR that contains pyproject.toml + belegtool_archives/
python -c "import belegtool_archives,sys; print(belegtool_archives.__file__, belegtool_archives.__version__)"    # must point into THIS venv
```

If `requirements.txt` already lists belegtool-archives by tag, the `--force-reinstall` of the tree under test replaces it; for the baseline
(A) install the tag named there. (A pip log line `Could not find a version that satisfies lib_A` means the path was given without
`pyproject.toml`: point pip at the directory that has it.)

## 2. Stubs for the Windows-only imports

`tools/audit/host_stubs/` holds one tiny module per missing package (`win32api, win32con, win32file, win32pipe, win32security,
winerror, pythoncom, pywintypes, win32com.client` = pywin32; `webview` = pywebview; `clr` = pythonnet). Each module raises nothing on
import and answers every attribute with a `MagicMock` (`error` is a real Exception class). They are only for collecting the suite;
tests that need the real behaviour are in the known-failure list or skipped by the host itself.

```bash
export PYTHONPATH=/path/to/belegtool-archives/tools/audit/host_stubs      # the stubs directory, NOT a package
```

## 3. Run and compare

```bash
cd $HOST
python -m pytest -q -p no:cacheprovider -rfEs 2>&1 | tee /tmp/host_out_A.txt | tail -3
#   expected (library 0.2.0, Python 3.13, Linux): 24 failed, 839 passed, 60 skipped, 1 xfailed in ~40 s
grep '^FAILED ' /tmp/host_out_A.txt | sed 's/^FAILED //; s/ - .*//' | sort > /tmp/f_A.txt
sort /path/to/belegtool-archives/tools/audit/host_known_failures.txt | diff - /tmp/f_A.txt && echo "same as known"
```

Repeat with the venv of the other tree and diff the two id lists. 60 skips are normal (the host skips licence-text checks for the
packages that are not installed: `pywin32 is not installed in this test venv ...`).

## 4. What the 24 known Linux-only failures are

| Test file (host) | n | Observed failure in the stub venv |
|---|---|---|
| `tests/test_core_ipc.py` | 9 | `ValueError: not enough values to unpack (expected 2, got 0)`: the pipe handles are stubs (`win32pipe`/`win32file`), the IPC server never gets a message |
| `tests/test_core_api.py` | 6 | compression options / cancel-token tests: `assert []` / `is_compressed` False (the real compression engine is not usable here) |
| `tests/test_engine_real.py` | 3 | the real compression engine returns nothing here (`assert (None is not None)`, `0 >= 1`) |
| `tests/test_heic_import.py` | 2 | `PIL.UnidentifiedImageError` on `.heic` (no HEIC codec in this venv) |
| `tests/test_datev_coreapi.py` | 2 | `KeyError: 'local_locked'` / `assert (False is True)`: the Windows file-lock path is not available |
| `tests/test_host.py` | 1 | `RuntimeError: Failed to initialize Python.Runtime` (no pythonnet CLR) |
| `tests/test_lock_io.py` | 1 | `RuntimeError: FileLock is only supported on Windows` |

The three runs of the audit (`A` = baseline library, `B`, `C` = later rounds) produced the SAME 24 ids every time; a 25th id, or one
of the 24 passing, both deserve a look (the second means the stubs or the venv changed).

## 5. Reading a regression

1. Re-run just that id with `-x -vv` in venv A and venv B.
2. If only B fails: `git diff` of the host-visible names (`CHANGELOG.md` marks host-visible behaviour: stub labels, leaf names, error
   texts). The host's tests pin message texts and names.
3. Fix the library test-first (never weaken a bomb assertion), re-run the library suite (`python3 -m pytest -q`), then this runbook.
