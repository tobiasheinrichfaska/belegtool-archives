# CLAUDE.md — belegtool-archives

> Workspace-wide conventions (language, git, build, architecture, testing, collaboration):
> [`c:\skripte\private\general stuff\CLAUDE.md`](../../private/general%20stuff/CLAUDE.md)
> Handover for a new chat (state, decisions, open points in order): [`docs/uebergabe.md`](docs/uebergabe.md)

---

## Project overview

Separable library of the document-folder application **DigitalerUnterlagenOrdner** (host repo:
`tobiasheinrichfaska/DigitalerUnterlagenOrdner`): bomb-guarded extraction of ZIP / TAR(.gz/.bz2/.xz) / EML / MSG containers into a
nested structure `{"name", "content"|"children"}`. The host injects the member conversion (image/Office/HTML → PDF) as
`convert_member(content, name)`; the library itself converts nothing and imports nothing from the host.

**Platform:** Python ≥ 3.10 (CI 3.10–3.13, Windows 3.13) · **License:** AGPL-3.0-or-later + commercial (same as the host) ·
**Version:** see `pyproject.toml` / `belegtool_archives/__init__.py` / `CHANGELOG.md` (version and git tag are the **owner's** step).

## Key rules

- **Public repo.** No real client data, no private project names, in files and in git history. Test inputs are synthetic
  (`tests/msg_fixture.py` writes real CFB/.msg files); real Outlook mails were never tested.
- **The library must stay a bomb guard first.** Every limit is a *measured* number, not a guess. Never weaken a bomb/budget assertion
  to make a test pass; adapt numbers only when behaviour was changed on purpose, and say so in the commit.
- **Test first.** Every behaviour fix starts with a failing test (deterministic; scaled through the module constants; **no wall-clock
  or RSS assertions** — assert verdicts, exceptions, counters).
- **Logging:** logger `belegtool_archives`, constants and exception *type names* only. Never file names, subjects, payload or exception
  messages (PII). A `NullHandler` is installed in `__init__.py`.
- **Host coupling (do not rename):** the host shim `universal_importer/archives.py` re-exports these private names from
  `belegtool_archives.archives`: `_ARCHIVE_MAX_DEPTH, _ARCHIVE_MAX_MEMBERS, _ARCHIVE_MAX_UNCOMPRESSED_BYTES, _MAX_PATH_DEPTH,
  _MAX_TOTAL_FOLDER_DEPTH, _Budget, _new_budget, _not_importable, _split_member_path`. The host calls the extractors with
  `convert_member=` as keyword. `_Budget(...)` needs the keyword `max_work` (hosts must use `_new_budget`).
- **Monkeypatchable constants:** tests patch module constants on `belegtool_archives.archives` (`_ARCHIVE_MAX_UNCOMPRESSED_BYTES`, `_EML_*`,
  `_MAX_*`, ...). Code must read them **at call time** from that module namespace; moved helpers (`names.py`) receive limits as getters.
- **Names are data the host shows in its tree.** Mail body names stay as in 0.1.0 (`:` and `/` → `-`); everything else goes through the
  sanitizer (`names.safe_leaf_name`). Do not change naming rules without checking `CHANGELOG.md` "host-visible" and the host suite.
- **Deliberate deviations from extract-msg parity:** ANSI `.msg` strings default to Windows-1252 (`tests/test_msg_parity.py`).

## Project directory

| File/Folder | Purpose |
|---|---|
| `belegtool_archives/archives.py` | Public extractors (`extract_zip/tar/email_to_structure`), input cap, zip/tar loops, mail parsing with the guarded header factory, boundary recovery, MSG attachment tree, stubs (`_not_importable`) |
| `belegtool_archives/budget.py` | `_Budget` (bytes, work, members, parse cost, lines; never-refunded counters) + the **charging rules table and invariants** in its docstring |
| `belegtool_archives/names.py` | Pure naming helpers: leaf sanitizer, per-folder de-duplication, member path splitting, sibling registry |
| `belegtool_archives/msg_reader.py` | Own Outlook `.msg` reader (olefile + compressed-rtf, optional extra `msg`), bounded LZFu, code pages |
| `belegtool_archives/rtf_deencap.py` | RTF de-encapsulation (`\fromhtml`/`\fromtext`), specials bound, incremental decoders |
| `belegtool_archives/charsets.py` | Mail charset label → Python codec (alias table, WHATWG rule for the single-byte Windows code pages, refused codecs) and `decode_text` (never raises) |
| `belegtool_archives/codepages.py` | Windows code page id → Python codec table |
| `belegtool_archives/tar_guard.py` | Metered stream + `TarFile` subclass: bounds what `tarfile` reads and keeps per member header (PAX, GNU long names, sparse maps) |
| `belegtool_archives/limits.py` | Public caps (`BOMB_CAP_*`), zip refusal predicates, ratio-guard constants |
| `tests/` | ~900 tests; files named by audit round (`test_archives_r7 … r19`) plus feature files; `msg_fixture.py` builds .msg files |
| `tools/audit/` | Re-runnable audit toolbox (attacks, corpus differential, fuzz, cost-model calibration, host-suite runbook) — see its README |
| `README.md` | Contract for hosts: API, limits table, stub labels, naming, error messages, behaviour notes |
| `CHANGELOG.md` | What changed per version, host-visible behaviour marked |
| `docs/uebergabe.md` | Handover for a new chat |
| `.github/workflows/ci.yml` | Matrix ubuntu 3.10–3.13 + windows 3.13, `test-no-extras` job, `mypy belegtool_archives` |

## Commands

```bash
python3 -m pytest -q                       # ~25 s, 935 tests (msg tests skip without the `msg` extra; Windows: audit tool smoke tests skip)
python3 -X dev -W error -m pytest -q       # strict run (~150 s)
python3 -m mypy belegtool_archives         # must stay at 0 errors
pip install -e ".[dev]"                     # dev extra: pytest + olefile + compressed-rtf
python3 -m build                            # wheel + sdist (setuptools >= 77: no `License ::` classifier next to the license expression!)
```

## Known limitations (accepted, documented in README)

- The email stdlib parser has superlinear paths; the library bounds them with a calibrated cost model, a depth × lines guard and line
  budgets, but **cannot bound CPU time or memory absolutely**. A host that parses hostile mail should add an OS limit (process/ulimit/timeout).
- Converter output is allocated by the converter *before* the library can charge it.
- The shared parse-cost budget is import-wide: an early crafted mail can exhaust it and later mails become stubs (order effect).
- A mail just under the 12 M line cap can still use ~1 GB RSS.
- `_EML` depth guard reads the private stdlib attribute `BufferedSubFile._eofstack` (a test fails loudly if it disappears).
- Never tested with real Outlook `.msg` files or real-world mbox dumps beyond synthetic cases.
