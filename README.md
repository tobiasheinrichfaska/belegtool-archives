# belegtool-archives

Python library (no hard dependencies; `.msg` needs the permissive extra `msg`) that unpacks **ZIP / TAR / TGZ / EML / MSG** containers into a nested
structure (`{"name", "content": BytesIO}` leaves, `{"name", "children": [...]}` folders) with hard
**decompression-bomb guards**. The import name is `belegtool_archives`.

Used by the DigitalerUnterlagenOrdner (BelegTool) project for its import pipeline. It does not import the
host application. Origin: split out with its full history from DigitalerUnterlagenOrdner (`packages/belegtool-archives`) on 2026-11-27.

## What it does

- Recurses into nested containers (`.zip`/`.tar`/`.tgz`/`.eml`/`.msg` inside another container), depth-bounded
  (`_ARCHIVE_MAX_DEPTH = 10`); one shared budget (decoded bytes + member count, `limits.BOMB_CAP_*`) spans all levels.
- Zip members are limited to stored/deflate (bzip2/LZMA are refused); tar streams (gz/bz2/xz, multi-stream) are
  inflated bounded by the remaining budget; member paths become folder nodes (path traversal and drive letters
  stripped, total folder depth capped).
- Mail: body + attachments (EML via the standard library; MSG via the own reader `msg_reader.py` on `olefile` + `compressed-rtf`, extra `msg`). An Outlook message attached to a `.msg` is recursed like any nested container.

## Converting members

The library does not convert images/Office/HTML. The host injects a callable:

```python
from belegtool_archives import extract_zip_to_structure

def convert_member(content: bytes, name: str):   # return PDF bytes or io.BytesIO; raise on failure
    ...

tree = extract_zip_to_structure(data, convert_member=convert_member)
```

Without `convert_member` only `.pdf` members pass through; every other member degrades to a folder node
`"<name> – nicht importierbar (<reason>)"`.

## Converter contract

For hosts that inject `convert_member`:

- **Signature:** `convert_member(content: bytes, name: str) -> bytes | io.BytesIO`. Called only for non-container members (`.zip`, `.tar`, `.tgz`, `.eml`, `.msg` are recursed instead). Raise to degrade a member to a "nicht importierbar" stub; the exception text becomes the stub's reason, so keep it free of internal detail. A result without a `%PDF` header is also turned into a stub.
- **Input budget:** each member's decoded input bytes count against 500 MB (`limits.BOMB_CAP_BYTES`); total work across all nesting levels may reach 4x that (`archives._ARCHIVE_WORK_FACTOR`). This bounds what is read, not what the converter produces.
- **Output is not counted** and stays in the result tree. Enforce your own limit inside `convert_member`; we suggest at most 50 MB per converted member and a total cap for the whole call.
- **Untrusted input:** no external fetches, no macros or active content, and a time limit per conversion. The library enforces none of these.
- **Top-level input:** capped at 2x the byte cap above (`archives._ARCHIVE_MAX_INPUT_BYTES_FACTOR`). A larger container is rejected with `ValueError('Container zu groß ...')` before it is parsed. The input is read fully into memory, so enforce your own upload limit before calling any `extract_*` function as well.
- **Leaf names:** names from EML/MSG are sanitized to a single leaf name: no path separators or control characters, `:`, `/` and `\` become `_`, at most 150 characters. Leaf names from ZIP/TAR members may still be folder paths in the tree structure, but `.`, `..` and drive segments are dropped; beyond the folder depth cap the rest of the path stays in the leaf name. Hosts that write to disk must still join paths safely, i.e. resolve the target and check that it stays inside the destination folder.

## Install

```
pip install .                      # from this directory
pip install ".[msg]"               # + .msg support (olefile + compressed-rtf, both permissive - see below)
pip install "belegtool-archives @ git+https://github.com/tobiasheinrichfaska/belegtool-archives.git@v0.1.0"
pip install -e .[dev] && pytest    # development
```

## Licensing note - the `.msg` reader (2026-11-26)

`.msg` support is an own reader (`belegtool_archives/msg_reader.py`, `rtf_deencap.py`) on two **permissive** packages, installed by the
extra `msg`: **`olefile` 0.47 - BSD-2-Clause** (PyPI: `License: BSD`, classifier "BSD License", wheel `LICENSE.txt` = two-clause BSD) and
**`compressed-rtf` 1.0.7 - MIT** (PyPI: `license_expression: MIT`). They replace `extract-msg` (GPLv3) and its dependency RTFDE (LGPLv3),
which are no longer imported, listed or bundled. (A guard test against these GPL/LGPL dependencies lives in the main repository, not in this
one.) Without the extra, a top-level `.msg` input raises `ValueError('MSG-Unterstützung nicht installiert ...')`; a `.msg` nested inside a
ZIP/TAR/EML/MSG degrades to a "nicht importierbar" member, and everything else works.

Behaviour notes (pinned in `tests/test_msg_parity.py` / `tests/test_msg_reader.py`): body priority HTML (0x1013, bytes as stored) > HTML
unwrapped from an encapsulated RTF (`\fromhtml1`, simplified de-encapsulation, no RTFDE) > plain text turned into minimal HTML > raw RTF as
`.rtf`; an ordinary (non-encapsulated) RTF is NOT converted. Deliberate deviations from extract-msg: embedded messages are recursed (extract-msg
degraded them), an attachment without data no longer fails the whole mail, unreadable RTF/strings degrade instead of raising.
**Tested with synthetic files only (`tests/msg_fixture.py`) - never with real Outlook mails.**

## Behaviour notes / Migration

- Leaf names produced from mail subjects and attachments are sanitized single leaf names: `:`, `/` and `\` become `_` (e.g. a subject
  time `09:15:00` appears as `09_15_00`). This changes the names of mail bodies compared with releases before the audit rounds - hosts
  that match imported items by name must account for it. Duplicate names get ` (2)` suffixes, compared case-insensitively.
- AppleDouble sidecars (`._*`), the `__MACOSX/` tree and `.DS_Store` are skipped in ZIP/TAR archives (also nested); they do not count
  towards the member limit. Other dotfiles are kept.
- ANSI `.msg` strings default to Windows-1252 (deliberate deviation from extract-msg).
- Limits: input cap 2x the decoded cap, work cap 4x, 500 members, 10 nesting levels.

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE) and [COPYING](COPYING) (full AGPL text) - the same as the main project. As in the main project
([DigitalerUnterlagenOrdner](https://github.com/tobiasheinrichfaska/DigitalerUnterlagenOrdner)), a
**commercial license** is available for closed-source or proprietary use (contact:
tobias.a.w.heinrich@gmail.com; terms in that repository's `LICENSE_COMMERCIAL.md`). Contributions
are subject to the project's **Contributor License Agreement** (see `CONTRIBUTING.md` of the main
repository): you grant the maintainer a perpetual, worldwide, non-exclusive, royalty-free,
irrevocable right to use, modify and redistribute your contribution under any license, including
commercial licenses. The full wording of the CLA is part of this package: [`CONTRIBUTING.md`](CONTRIBUTING.md).
