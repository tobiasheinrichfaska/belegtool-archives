# tools/audit: the audit toolbox of belegtool-archives

Everything the audit rounds (r7 ... r19, P2A ... P6C) used, in one portable, stdlib-only toolbox, so a new chat can re-run the audits
without the old scratchpad. **Not part of the wheel or the sdist** (`packages = ["belegtool_archives"]`, `MANIFEST.in` does not name it;
CI runs `mypy belegtool_archives` only). `tests/test_tools_smoke.py` runs every tool in its tiniest mode (skipped when `tools/audit` is
missing).

All tools: `python3 -I tools/audit/<tool>.py ...`; **`--pkg DIR`** (or env `BELEGTOOL_PKG`, default = repo root) selects WHICH
`belegtool_archives` is audited: `DIR` is a directory that CONTAINS the package (a checkout, a `git worktree add /tmp/old <rev>`, an unpacked
sdist). They write only to a user-given `--out`/`--keep` or a temp dir, build every input in memory, and use no absolute paths.
`.msg` cases need `tests/msg_fixture.py` of this repo (override: `BELEGTOOL_MSG_FIXTURE=/path`) and, to be read, the `msg` extra.

| Tool | What it does |
|---|---|
| `common.py` | `--pkg` handling, converters (`passthrough_convert`, `pdf_only_convert`), builders (zip/tar/tgz/eml/pdf part/.msg), result-tree digest, `measure()` (seconds + RSS growth + alarm), `run_isolated()` (child process, hard timeout) |
| `lib/tarhdr.py`, `lib/rawzip.py` | hand-written tar headers (PAX, GNU sparse, long names) and raw zip records (lies about sizes/counts/offsets) |
| `attacks.py` | 17 original attacks + the P6 additions (33 entries); one fresh process each; one JSON line per attack with verdict, seconds, RSS, key numbers |
| `corpus/gen_corpus.py` `run_corpus.py` `compare_corpus.py` | benign-input differential: 304 legitimate inputs in 4 suites (`r12c` 111, `p2c` 54, `p3c` 78, `p6c` 61), run per version, compare |
| `fuzz.py` | seeded random differential fuzz OLD vs NEW in both budget modes + invariants of NEW |
| `calibrate_header_cost.py` | fits the stdlib header-parse growth; `--verify` = real parse time vs the CURRENT `_header_cost` constants, worst ratio per field |
| `host_suite.md`, `host_stubs/`, `host_known_failures.txt` | runbook for the host application's test suite on Linux (stubs for pywin32/pywebview/pythonnet, the 24 known failing ids) |

## 1. The method: audit, refute, fix test-first, re-audit

1. **Attack** the CURRENT tree with `attacks.py` (and `fuzz.py` self-run for invariants). Every FAILED verdict or threshold excess is a
   *finding candidate*.
2. **Refute** each candidate before believing it: re-run it alone (`--only ID`) at 2-3 scales (noise on a shared machine is +-30 %), check that the
   input is realistic enough to matter (a 100 MB header line cannot reach the library through the host's own input cap), and try to build
   the same effect with the stdlib alone (if `tarfile`/`email` alone already do it, the library either must bound it or document it).
   Keep only what survives; say in the notes which ones did not.
3. **Fix test first:** write the failing deterministic test (scaled through the module constants; verdicts, exceptions, counters, never
   wall-clock/RSS), see it fail, fix, see it pass. Never weaken a bomb assertion; if a number changes on purpose, say so in the commit.
4. **Re-audit** the fix: `attacks.py` (the attack that found it plus the whole set), the **corpus differential** OLD vs NEW (benign inputs must not
   change unless intended), the **fuzz differential** OLD vs NEW, `calibrate_header_cost.py --verify` when a cost constant or `_header_cost`
   moved, the library suite (`python3 -m pytest -q`, strict: `python3 -X dev -W error -m pytest -q`), `python3 -m mypy belegtool_archives`, and the host suite
   (`host_suite.md`) when a host-visible name or a private name moved. Then start again with a new attack idea against the NEW code.

### Known thresholds (what counts as a finding)

* More than **10 s** wall clock **or** more than **1.5 GB** RSS for an input of **<= 3 MB** (an `.eml` of 3 MB is the audit's standard size).
  Larger inputs (16 MiB line floods) use 1.5 GB RSS and 20 s as the limits and report RSS per input MB (memory ~ 30-60 B per line is accepted and
  documented: "a mail just under the 12 M line cap can use ~1 GB").
* Work: bytes inflated anywhere in the tree (zlib/bz2/lzma output, counted in `attacks.py`) above **10 x the byte cap** (the library's own work
  limit is 4 x cap; 10 x leaves room for the unavoidable overshoot of one chunk).
* Any exception that is **not** `ValueError` (or its subclasses) leaving an extractor: `RecursionError`, `MemoryError`, `KeyError`, ...
  Any hang (alarm).
* Output charged: more than 2 x cap of leaf bytes returned, or a converter output not charged (attack 14).
* Cost model: measured/model ratio above **1.5** with a real time of at least **1 ms** (below that the ratio is timer noise).
* Silent data loss on a benign input (corpus/fuzz: a leaf of OLD missing in NEW without an intended stub).

## 2. attacks.py

```bash
python3 -I tools/audit/attacks.py [--pkg DIR] [--only 1,9b,18] [--scale S] [--strict] [--timeout 300] [--list]
```

`--scale 1.0` (default) is the audited size, the full set takes ~80 s (2 CPU-minutes at most); `--scale 0.05` is the smoke size (flood sizes and caps shrink;
fixed-depth shapes in 18-26 stay a few seconds). Output is one JSON line per attack: `attack, name, verdict, seconds, rss_mb, wall` plus the
key numbers of the attack (`t`, `rss_mb`, `infl_x_cap` = inflated bytes / byte cap, `detail` for multi-part attacks). `--strict`: exit 1 on any
`FAILED`/`ERROR`. A crash or timeout of the child process is reported as `FAILED(child rc=...)`.

| Id | Attack | HELD when | Expected at default scale (0.2.0) |
|---|---|---|---|
| 1 | 40 sibling nested zips, each inner ~0.95 x cap (refund must not let siblings reuse the byte budget) | `ValueError` or result; inflated <= 10 x cap | ValueError (cap), inflated ~1.0 x cap |
| 2 | sparse tar members (PAX 0.1 / 1.0, old GNU `S`) with realsize ~ cap and a tiny stream; 40 of them; nested in 40 tgz in a zip | each HELD; total output <= 2 x cap; work <= 10 x cap | all HELD, members stay small |
| 3 | zip overlap bomb: 500 central entries pointing at ONE local record (declared total ~ cap) | work <= 1.3 x cap | inflated ~1.0 x cap, 500 leaves |
| 4 | tgz + 131072 empty gzip members | ValueError/ok, no hang, RSS | ValueError ("Gesamtmenge ..."), 0 s |
| 5 | 20..3000 consecutive GNU `@LongLink` headers | HELD, <= 10 s | ok, < 2 s |
| 5b | 30000 chained GNU long-name / PAX `x` headers (stdlib recursion) | HELD (no RecursionError escapes) | ValueError "Container zu groß" or ok |
| 6 | EOCD says 1 entry, zip64 record says 1 M, central directory 1 M records | ValueError (too many entries), RSS < 1.5 GB | ValueError ("zu viele Einträge"), ~3.5 s (the stdlib open is the slow part) |
| 7 | `.eml` with 100 000 parts | HELD (member cap) | ok, 501 nodes, < 0.1 s |
| 8 | Content-Type with 80 000 parameters (unfolded, folded) and 40 x 13 000 | ValueError "Parse-Aufwand" or ok, <= 10 s | ValueError, < 0.1 s |
| 9 | base64 attachment of 2 M three-byte whitespace lines (6 MB) | RSS <= 400 MB | ~185 MB |
| 9b, 9c | 16 MiB of whitespace base64 lines / of `x\r\n` text lines | HELD, RSS <= 1.5 GB | 521 MB / 244 MB (documented ~30 B per line) |
| 9d-9f | 13 M blank base64 lines, 16 M LF lines, 16 M CR lines | line cap -> ValueError | ValueError, < 0.5 s |
| 9g | 11 M blank base64 lines (just under the 12 M line cap) | HELD, RSS <= 1.5 GB | ~1.0 GB, ~6 s (the known ~1 GB case) |
| 10 | CR-only line endings, 3000 boundary parts | HELD | ok, ~1 s |
| 11 | `.msg`: 400 k property records (e2e) + 1 M direct; 8 embedded messages whose LZFu body expands 3 MiB each | HELD; LZFu output <= 10 x cap; <= 15 s | ~1 s (SKIP without olefile/compressed-rtf) |
| 12 | RTF de-encapsulation probes (`\bin`, `\uc` huge, surrogates, ISO-2022-JP, 200 k hex runs, 100 k braces) | no exception, each probe <= 2 s | HELD |
| 13 | concatenated tars / concatenated tgz / zero-padded tgz / trailing garbage | the 2nd tar is NOT silently lost (member or stub) | HELD |
| 14 | converter returning 5 MiB for a 10-byte member (cap 1 MiB), 40 x, and via mail | output is charged: accepted bytes <= 4 x cap | HELD |
| 15 | top-level input cap bypasses: 3 x cap as `bytes`/`BytesIO`/`bytearray`/`memoryview('Q')`, FIFO path, directory, missing file, `str` content, `None`, `/dev/zero` (3 GiB address-space limit) | refused with ValueError; paths never hang | HELD |
| 16 | member names (backslash, drive, NUL, bidi, long, device names, duplicates, case) | INFO only: prints the resulting names | INFO |
| 17 | zip flag 0x0800 with an invalid UTF-8 name, top level and nested | ValueError without a raw `codec` message, or ok | HELD |
| 18 | multipart nesting x lines: depth 99/100/400/960 with 3 MB of blank or `x` lines (depth x lines guard) | ValueError or ok, <= 10 s, RSS small | ValueError "zu tief verschachtelt (Zeilen x Ebenen ...)", ~7 s in total |
| 19 | delivery-status blank-line floods (6 spellings of the token, 99 k blanks, 9-level DSN chain, 70 k Content-Type chain, 90 k nested rfc822 headers) | ValueError (> 20 000 blank lines) or ok, <= 10 s each | HELD |
| 20 | header cost shapes: 8 garbage-token kinds x 40 parts just under the 16 KiB cap, CTE garbage, 9000 parts x 150 params, 40 x 13 000 params, 80 k folded params, RFC 2231 x 2000, 9990 pgp-signature parts, hidden digest headers | ValueError "Parse-Aufwand" or ok, <= 10 s each | HELD, ~3.5 s in total |
| 21 | one 100 MB header line, 2 M folded lines in Subject / X- / Content-Type | HELD, <= 10 s | HELD (RSS ~480 MB at the 100 MB header) |
| 22 | message/rfc822 chains (10 levels) around 3 MB of blank / `x` lines; 12 M lines; one 12 M-line inner mail | HELD, <= 10 s (15 s for the 12 M cases) | **`chainN10_3M` FAILED(slow 13 s)** at 0.2.0, see below |
| 23 | boundary-recovery stress: 50/300 broken sibling multiparts, 100/400 nested broken levels, 1 M `--x` lines in 5 shapes, long names in 100 broken parts | HELD, <= 10 s | HELD |
| 24 | 50 000 parts of 4 kinds, 20 MB tiny-line CSV attachment | HELD | HELD |
| 25 | 3 MB transfer-encoding / charset shapes: QP soft breaks, `=3D`, bad QP, base64 junk/padding, uuencode, UTF-7, IDNA, `unicode_escape`, a 10 000-char charset name | HELD, <= 10 s | HELD |
| 26 | 200 hostile (16 KiB garbage header) mails inside a zip / a tgz | HELD, <= 40 s (shared parse budget) | HELD |

**Open finding at 0.2.0 (attack 22, `chainN10_3M`):** ten nested `message/rfc822` levels around 3 000 000 blank lines return a normal
result (1 stub) after ~13 s (not refused: the depth x lines guard and the line budget are under their limits for this shape). It is
the only FAILED of the default run; judge it with step 2 of the method (the 12 M version is refused in 7 s).

## 3. Corpus differential (benign inputs)

```bash
python3 -I tools/audit/corpus/gen_corpus.py --out /tmp/corpus [--suites r12c,p2c,p3c,p6c] [--limit N]   # ~110 MB, ~3 min (LZFu compression in Python)
python3 -I tools/audit/corpus/run_corpus.py --pkg /tmp/old --corpus /tmp/corpus --out /tmp/res_old.json      # ~25 s
python3 -I tools/audit/corpus/run_corpus.py --pkg /tmp/new --corpus /tmp/corpus --out /tmp/res_new.json
python3 -I tools/audit/corpus/compare_corpus.py /tmp/res_old.json /tmp/res_new.json [--strict]
```

Without `--corpus`, `run_corpus.py` generates into a temp dir and removes it. Case ids are `<suite>/<id>` (`r12c/z01`, `p2c/q01`, `p3c/n12`,
`p6c/q60`); `conv` in the manifest selects a converter variant (return value closed / unrewound / None / str / bytearray / memoryview /
raises / empty). The run records status, tree (names, sizes, hash prefix), converter calls and the budget counters; `compare_corpus.py` prints, per differing case,
the status change, the tag of the change (stub label kinds), the diff lines and the converter-call change, then `identical: N differing: M total: T`.
Self-compare of the same tree must be `identical: 304 differing: 0` (the run is deterministic; 12 cases raise by design in 0.2.0: `p2c/r12, r13`,
`p3c/n19, n33, n34, t09, t13, t15`, `p6c/q18, q19, q23, q28`).

**Classification of a difference** (decide per case, write the verdict in the audit notes):

* **intended**: the documented behaviour change of this commit (a new stub label, a refusal of a shape that was a finding, a changed name rule that
  `CHANGELOG.md` lists as host-visible). The commit message must name the case id.
* **benign**: same data, different form: order of siblings, a stub that replaces a stub with another reason text, `(2)` de-duplication suffix
  moved, converter calls only (`calls-only`) with the same tree, budget counters only.
* **regression**: a leaf of OLD missing in NEW on a *legitimate* input, a new exception, a stub where OLD returned data, a different leaf name that
  the host shows, more converter calls with a lost member. Fix test-first, then re-run the comparison.

## 4. fuzz.py

```bash
python3 -I tools/audit/fuzz.py --old /tmp/old --new /tmp/new --n 2000 --seed 20261129606 [--strict] [--expect-identical] [--keep report.json]
```

3000 cases was the audit size (`--n 2000` default; ~50 s per 2000). Each version runs all cases in a child with tiny limits (64 KiB, 20 members, depth 4)
in two modes (explicit `_new_budget`, default budget). The report lists the cases that differ OLD vs NEW grouped by category (`status`, `tree: -[..] +[..]` with stub kinds,
`calls-only`, `budget-state`) and the **invariants of NEW**:

| | Invariant |
|---|---|
| I1 | only `ValueError` (and the library's private subclasses) or no exception leaves an extractor (no RecursionError/KeyError/...) |
| I2 | budget counters never exceed their limits (`bytes`, `work`, `members`, `parse_cost`, `lines`) |
| I3 | every returned leaf is bytes-like content with at least 4 bytes (the converters of the fuzz return `%PDF...`) |
| I4 | explicit-budget run == default-budget run (status and tree), except inputs over the top-level input cap (it applies to the default entry only) |
| I5 | determinism: OLD == NEW == the same tree on a self-run (`--old X --new X --expect-identical`) |

Process: `--old X --new X --expect-identical` must pass first (proves the harness is deterministic), then `--old <before> --new <after>`; every category
count is explained (intended / benign / regression as in section 3).

## 5. Cost-model calibration (`calibrate_header_cost.py`)

The constants of `archives.py` (`_EML_COST_BASE`, `_CHAR_DIV`, `_LINEAR`, `_QUAD_HEAVY/_CTE/_MEDIUM/_LIGHT`, `_UNBALANCED`, budgets
`_EML_COST_BUDGET` 30 M / `_PER_MAIL` 9 M, `_EML_MAX_HEADER_GROUP` 16 KiB) implement `_header_cost(field, value) = BASE + n/CHAR_DIV + LINEAR*d + QUAD[field]*d*n/1000
(+ UNBALANCED if '(' != ')')` in microseconds of worst-case stdlib parse time (`d` = number of delimiters, a run of white space counts once). How they were derived:

1. `--fit`: for ~40 shapes (delimiter runs `", "`, `"@ "`, `"[ "`, `"> "`, `"\\ "`, `"(a)"`, nested open comments `"(a(b"`, parameter lists, RFC 2231 pieces, encoded words with a
   lone surrogate, plain words, ...) measure the real time at 0.5 ... 60 KiB; the log-log exponent shows where the stdlib is quadratic (garbage delimiters: exponent ~2,
   c ~ 1.2e-8 ... 1.4e-8 s per char^2; `Content-Transfer-Encoding` with open `(` runs: 1.9 x the heavy coefficient; the unstructured parser (Subject/Date/Content-ID/...) with
   `=?utf-8?q?\udcff?=\udcff` runs: 2.7 x the old light coefficient).
2. Choose the **linear terms** from the small sizes (a legitimate tiny header measures 10-46 us -> BASE 40; `MIME-Version` of punctuation 0.22 us/char -> `n/4`; garbage below 128 chars 5-10 us/char
   -> `10*d`), the **quadratic coefficient per field family** from the worst shape at 256-16 384 chars (60 / 60 / 10 / 18 in 1/1000 us per d*n), the flat **unbalanced-parenthesis**
   term from the fixed ~4 ms of error handling an unclosed comment costs even at 256 chars.
3. `--verify --fuzz --hillclimb 20`: every shape x size (<= the 16 KiB cap) plus the punctuation sweep plus a hill-climb per field that mutates a unit string to maximise real/model.
   Target: **no ratio above 1 where the real time is above ~1 ms**; ratios up to ~1.2 at 256 characters (0.5 ms) were accepted as noise on a shared machine.
   0.2.0 result (shapes only, idle machine): worst ratio per field Content-Type 0.52, Content-Disposition 0.71, Content-Transfer-Encoding 0.36, Subject 0.38, Message-ID 0.56, Content-ID 0.17, others < 0.1; no
   violation. Subject/Content-ID are truncated (1024 / 255) before parsing, the tool mirrors that.
4. After a change of a constant or of `_header_cost`: re-run `--verify --fuzz --hillclimb 20` on a quiet machine, then the **attacks 8, 20, 21, 23** (do accepted worst cases still
   finish within the budget seconds?) and the corpus (legit imports must stay far below 30 M: the audited mixes cost 0.8-1.5 M with the 500-member cap).
5. The hill-climb results from the audit (not reproduced here: they depend on the seed and the machine) are summarised in the README of the library ("Guarded header factory").

## 6. Host suite

See `host_suite.md` (venv, stubs, expected `24 failed, 839 passed, 60 skipped, 1 xfailed`, the id list, reading a regression).
