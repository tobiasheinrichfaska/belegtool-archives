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
- Mail parts (`.eml`), nothing is dropped silently (decision of audit round 10):
  - A part with `Content-Disposition: attachment`, or with a filename in any text/binary type (also `inline; filename=...`: Apple Mail and
    mobile clients send PDFs and CSV/XML/ICS files like that), is an **attachment**. A named inline text file is therefore an attachment,
    never "the body". Exceptions by design: `image/*` inline keeps its own handling (imported once, named by filename or Content-ID),
    `multipart/*` is a container.
  - A binary leaf (`application/*`, `audio/*`, `video/*`, other) **without a filename and without a disposition** (a python `MIMEApplication`
    without `add_header`, a PDF inline in `multipart/related` with only a Content-ID, a single-part PDF mail) is an attachment named
    `Anhang.<ext>` (extension from the content type, else from the first bytes; `Anhang 2.pdf`, ... for further ones, numbered per extension;
    a `Content-Description` that looks like a file name is used instead). A generated name (`Anhang…`, `Bild_<cid>…`, `<body name> (Teil n)…`) never equals
    another entry name of the same mail - neither the body entry nor a real attachment, whichever comes first, compared case-insensitively; a real
    name without an extension counts with the extension it receives. Names of REAL parts are kept as they are (not sanitised, not numbered): two
    real attachments with the same name, or one named like the body entry, stay as they are. A bare image (not inline, no Content-ID, no name) is treated the same, and so
    is unnamed data text (`text/csv`, `text/xml`, `text/markdown`, `text/vcard`, `text/x-vcard`, `text/tab-separated-values`: `Anhang.csv`, ...).
    An unnamed `message/partial` or `message/external-body` is listed as „nicht importierbar (Nachrichtenteil nicht unterstützt)“.
    An inline image with a Content-ID but no filename is `Bild_<cid>.<ext>`, the extension taken from the image bytes (else the content type); `Bild_<cid> 2.<ext>`, ... when the same Content-ID (or none: `Bild_inline`) repeats.
    Stay out: the control parts of S/MIME and PGP/MIME (`pkcs7-signature`, `pgp-signature`, `pgp-encrypted`; a *named* one such as
    `smime.p7s` is still listed), empty unnamed parts, `multipart/alternative` alternatives, DSN/MDN machinery (`message/delivery-status`, ...).
  - Text: the body is the preferred *unnamed* text part (html, then plain). **Further** unnamed `text/plain|html|rtf` parts that are not an
    alternative of the body (Apple Mail's text / inline PDF / text; the preferred part of a second `multipart/alternative` group; a list
    footer) become extra entries `<body name> (Teil 2).txt`, `(Teil 3)`, ... Blank text and machine text (`text/calendar`,
    `text/rfc822-headers`, other unknown `text/*` without a filename) stay out. Text parts nested deeper than the search depth (40 levels) are not
    imported; if one of them holds text, a single entry „Tief verschachtelte Textteile – nicht importierbar (zu tief verschachtelt)“ says so.
  - A named attachment whose non-empty payload does not decode (invalid base64) leaves a `... – nicht importierbar (Inhalt nicht dekodierbar)`
    entry; a truly empty one stays silent.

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
An injected `convert_member` REPLACES that `.pdf` pass-through: it is called for every member, `.pdf` included, so it must
return the PDF itself for `.pdf` members (a converter that raises for them turns them into `nicht importierbar`).

## Limits (all hard; every one reports a reason)

Two kinds of reaction, never a silent loss: a member (or nested container) that exceeds a limit **degrades** to a
`<name> – nicht importierbar (<reason>)` leaf and the import goes on; a **top-level** container that exceeds the member count or
the declared size is **refused whole** with a `ValueError` whose German message the host shows (the safe choice for a hostile
archive: nothing partial is half-imported). Both are listed in the table.

| Where | Limit | Behaviour |
|---|---|---|
| nested containers | `limits.BOMB_CAP_BYTES` = 500 MB decoded, `limits.BOMB_CAP_ENTRIES` = 500 members, one shared budget across all nesting levels | the member that exceeds it (and every later one) degrades to `nicht importierbar (Limit überschritten)`; a nested zip/tar that inflates past the cap while it is read degrades as a whole with `… überschreitet beim Entpacken das Limit` |
| top-level zip / tar | the same 500 members / 500 MB, checked on the container's own member list and declared sizes before anything is read; a stream that inflates past the cap while it is read counts too | the whole container is refused: `ValueError` (`ZIP-Archiv enthält zu viele Einträge`, `ZIP-Archiv würde unkomprimiert … MB belegen`, the tar equivalents, `… überschreitet beim Entpacken das Limit von 500 MB`). A mail's own parts degrade instead (`Weitere Teile – nicht importierbar`) |
| nesting | `_ARCHIVE_MAX_DEPTH` = 10, total folder depth `_MAX_TOTAL_FOLDER_DEPTH` = 120 | `zu tief verschachtelt` |
| tar | `_MAX_TAR_HEADERS` = 20 000 headers (files, directories, links) per container; at most `BOMB_CAP_ENTRIES` file members | more: the container is refused (`TAR-Archiv enthält zu viele Einträge`); a damaged header ends the listing with a `Weitere Einträge - nicht importierbar (Archiv beschädigt)` placeholder; links become `Verknüpfung` placeholders |
| zip | only stored/deflate members | other methods: `nicht unterstütztes Komprimierverfahren` |
| mail structure | a multipart whose boundary the strict parse cannot use (`boundary="B" charset=utf-8`, an unterminated quote, `boundary=B"`, RFC 2231 `boundary*0=`, a gateway-wrapped header) is repaired after the parse: candidate boundaries come from the raw header (first 64 `boundary` words, 16 candidates, 200 characters each) and count only if the body really has a `--B` line, else a boundary is sniffed from the body (a `--X` line that is closed by `--X--` or opened twice); every unsplit multipart is repaired on its own (two parts with the same raw header are independent); at most 4 repair levels | a multipart that stays unsplit gives `Anhänge – nicht importierbar (MIME-Struktur nicht lesbar …)`; an encoded `message/rfc822` that cannot be decoded gives `kodierte E-Mail nicht lesbar`; a named `message/delivery-status` / `partial` / `external-body` part gives `Nachrichtenteil nicht unterstützt` (`message/global` is a forwarded mail like `rfc822`) |
| mail parameter headers | a Content-Type / Content-Disposition above 256 characters with more than 32 semicolons inside quotes (real values: 0-2) is treated like an oversized one: CPython <= 3.12 parses such a value in quadratic time | reduced to type and boundary; no file name is read out of it |
| mail names | the subject is cut at 200 characters and the date at 64; control, bidi and zero-width characters (C0, C1, U+200B-U+200F, U+202A-U+202E, U+2060-U+2069, U+FEFF) become blanks; a `.msg` subject above `MAX_NAME_BYTES` counts as no subject | `E-Mail` |
| mail headers | `_MAX_HEADER_BYTES` = 16 KB per header (exactly 16 KB is kept, one byte more is not) | an oversized Subject/Date/... is dropped (Subject becomes "E-Mail"); the structural headers Content-Type, Content-Disposition, Content-Transfer-Encoding and MIME-Version are not dropped but reduced to type, boundary and token (the multipart structure survives); no file name is read out of a header above the cap |
| `.msg` bodies | `MAX_BODY_BYTES` = 64 MiB per stream; `MAX_PROPS_BYTES` 2 MiB, `MAX_ATTACH_PROPS_BYTES` 1 MiB, `MAX_NAME_BYTES` 64 KiB | `zu groß` |
| `.msg` per file | `MAX_READ_BYTES` = 64 MiB read in total (bodies, properties and names; the same stream twice counts twice; attachment payloads are charged by the importer's byte budget instead) | `zu groß` |
| `.msg` RTF | `MAX_RTF_BYTES` 4 MiB compressed, `MAX_RTF_RAW_BYTES` 8 MiB decompressed per body, `MAX_RTF_TOTAL_BYTES` 16 MiB over all messages of one file, `MAX_DEENCAP_BYTES` 4 MiB for the HTML de-encapsulation | larger RTF is handed over as a raw `.rtf` or degrades |

Accepted, documented behaviour of the mail reader (audit round 6, no action taken):
- **Python >= 3.12** (the CI matrix is 3.12-3.14, like the sibling packages and the host; 3.10/3.11 are no longer claimed).
- **File names are not sanitised by this package.** `../x.pdf`, `\\` or `%00` in a mail attachment name pass through unchanged
  (only zip/tar member *paths* are split into folders); the consuming application must clean names before touching a disk.
  Unquoted junk after a name (`filename=a.pdf size=3`) is kept as part of the name; a quoted name is reduced to the quoted text.
- **No part-count cap while a mail is parsed.** Parsing is the standard library's and costs about 15 us per empty part (about
  0.25 ms for nested multiparts), linear in the mail size (100 000 empty parts: ~1.5 s). The 500-member budget applies to what is
  *emitted*, not to what is parsed; bound the size of a mail before handing it over.

Mail text is decoded with a strict ladder that never replaces characters: a byte-order mark first, then the charset label (and
its aliases), UTF-8, cp1252, latin-1. A latin-1/ASCII-family label (`iso-8859-1`, `latin1`, `us-ascii`, ...) is tried as UTF-8, then
cp1252, because Windows-1252 text under a latin-1 label is the commonest real mislabel; `iso-8859-15` is not part of that family.
The same ladder decodes subjects, RFC 2047 words and RFC 2231 file names. A forwarded mail (`message/rfc822`) becomes a folder
`<subject>.eml` with its own body and attachments.

## Install

```
pip install .                      # from this directory
pip install ".[msg]"               # + .msg support (olefile BSD-2, compressed-rtf MIT - see below)
pip install "belegtool-archives @ git+https://github.com/tobiasheinrichfaska/belegtool-archives.git@<tag>"   # pin a release tag, e.g. v0.2.0
pip install -e .[dev] && pytest    # development
```

## Licensing note - the `.msg` reader (2026-11-26)

`.msg` support is an own reader (`belegtool_archives/msg_reader.py`, `rtf_deencap.py`) on two **permissive** packages, installed by the
extra `msg`: **`olefile` 0.47 - BSD-2-Clause** (PyPI: `License: BSD`, classifier "BSD License", wheel `LICENSE.txt` = two-clause BSD) and
**`compressed-rtf` 1.0.7 - MIT** (PyPI: `license_expression: MIT`). They replace `extract-msg` (GPLv3) and its dependency RTFDE (LGPLv3),
which are no longer imported, listed or bundled (guarded by `tests/test_no_gpl_msg_deps.py` in the main repository). Without the extra,
`.msg` files degrade to "nicht importierbar" and everything else works.

Behaviour notes (pinned in `tests/test_msg_parity.py` / `tests/test_msg_reader.py`): body priority HTML (0x1013, bytes as stored) > HTML
unwrapped from an encapsulated RTF (`\fromhtml1`, simplified de-encapsulation, no RTFDE) > plain text turned into minimal HTML > raw RTF as
`.rtf`; an ordinary (non-encapsulated) RTF is NOT converted. Deliberate deviations from extract-msg: embedded messages are recursed (extract-msg
degraded them), an attachment without data no longer fails the whole mail, unreadable RTF/strings degrade instead of raising.
**Tested with synthetic files only (`tests/msg_fixture.py`) - never with real Outlook mails.**

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE) and [COPYING](COPYING) (full AGPL text) - the same as the main project. As in the main project
([DigitalerUnterlagenOrdner](https://github.com/tobiasheinrichfaska/DigitalerUnterlagenOrdner)), a
**commercial license** is available for closed-source or proprietary use (contact:
tobias.a.w.heinrich@gmail.com; terms in that repository's `LICENSE_COMMERCIAL.md`). Contributions
are subject to the project's **Contributor License Agreement** (see `CONTRIBUTING.md` of the main
repository): you grant the maintainer a perpetual, worldwide, non-exclusive, royalty-free,
irrevocable right to use, modify and redistribute your contribution under any license, including
commercial licenses. The full wording of the CLA is part of this package: [`CONTRIBUTING.md`](CONTRIBUTING.md).
