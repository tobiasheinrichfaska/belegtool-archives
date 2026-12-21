# Changelog

Format: newest first. Behaviour changes that a host can notice are marked **(host-visible)**.

## 0.2.2 - 2026-12-21

Mail cases that the closed PR #2 branch covered and 0.2.1 did not (its tests run against 0.2.1, 2026-12-20). The public API is unchanged.

- **(host-visible)** An `.eml` that starts with a UTF-8 byte-order mark is read; it was refused as `Ungültige MSG-Datei`.
- **(host-visible)** A text part with a file name (`Content-Disposition: inline; filename=r.html`) is an attachment, not the body, when the
  mail has another text part: it took the place of the body, and the real body text was lost without a word.
- **(host-visible)** A second `multipart/alternative` group (after an attachment) no longer vanishes: its preferred rendering follows the
  rules for nameless text parts (a stub `kein Dateiname` after an attachment).
- An attached mail and a re-parsed broken multipart keep their payload bytes: a lone CR in a `binary` attachment became LF, every CRLF
  LF; a broken multipart with 8-bit bytes could not be recovered at all (raw text + `MIME-Struktur nicht lesbar` instead of its parts).
- An attached mail sent quoted-printable is decoded (`3Da.pdf` and `=3D` in the data before), but only when it really is encoded;
  raw text under that label stays unchanged. A quoted transfer-encoding token (`"base64"`) is understood (the converter got the base64 text).
- **(host-visible)** A Content-Type that says multipart but cannot be read as one (`multipart / mixed`, `multipart; boundary=...`, junk in
  front) goes through the boundary recovery when its content holds a boundary line; the whole MIME source used to become the body
  text, the attachments inside it hidden. The value is read in linear time (no regex over runs of blanks).

Mail text quality (charset labels, text split around attachments):

- **(host-visible)** Charset labels of mail text go through a data table (`charsets.py`): a latin-1 label is read as Windows-1252 like
  in every browser (a euro sign or „quotes“ became the C1 controls U+0080 / U+0084 / U+0093); labels Python does not know or reads
  narrower than mailers mean them (`x-mac-roman`, `iso-8859-8-i`, `x-sjis`, `shift_jis`, `gb2312`, `ks_c_5601-1987`, `windows-874`,
  `x-cp1250`, ...) use the equivalent codec instead of being guessed as Windows-1252 (mojibake). A label that cannot be resolved ends
  in visible replacement characters instead of C1 controls; `unicode_escape`, `punycode`, `idna`, the host-locale codecs `mbcs` /
  `oem` / `dbcs` and other non-mail codecs are never applied to mail text. Single-byte Windows code pages (also `iso-8859-9` →
  cp1254, `tis-620` / `iso-8859-11` → cp874) keep their letters beside a byte they leave undefined (browser rule: C1 code point
  or U+FFFD) instead of falling to a Windows-1252 guess.
- **(host-visible, intended)** Superset readings: `shift_jis` / `sjis` → cp932, `gb2312` / `euc-cn` → gbk, `euc-kr` /
  `ks_c_5601-1987` → cp949, `big5` → big5hkscs, `iso-8859-9` → cp1254, `tis-620` / `iso-8859-11` → cp874 (what mailers and browsers
  mean by these labels). Text in the narrower charset decodes the same; text using the extensions no longer becomes mojibake.
- **(host-visible)** A nameless `text/plain` / `text/html` part that is not a rendering of the body is imported as
  `namenloser Anhang <Zeit>.txt` / `.html` (Apple Mail splits the body around attachments; list footers); 0.2.1 gave it the stub
  `kein Dateiname` and its text was lost. A part that only repeats the body (or one of its renderings, or an earlier imported text)
  or is blank adds nothing. Other nameless text types (`text/csv`, `text/rtf`, ...) keep the stub. The comparison streams a SHA-256
  digest of the visible text (memory of one 16 K piece, bounded regexes only) and only looks at sources at most four times the
  part's length plus 1 MiB: a 1-byte part after a 60 MB body costs no more memory than before (measured on a 40 MB body: peak
  216 MB vs 257 MB on main; the first version of this change needed ~1 GB).

Known limits (pre-existing, unchanged by this release):

- A nameless text part can still vanish without a node when the B4 rule takes it for a rendering of the body: a list footer
  (`text/plain`) behind a `multipart/alternative` body; a text of another type than the body before the first attachment; and a
  plain text in front of an attachment when the body chosen is an HTML part behind it (the body is picked HTML first, wherever it
  stands).

## 0.2.1 - 2026-12-13

Audit of 0.2.0 plus the ZIP name fix. The public API is unchanged.

### Resource limits (security)

- TAR: everything `tarfile` reads in front of a member's data (PAX records, GNU long names, sparse maps in extension blocks or in the
  data area, chains of these) is metered on the stream: 256 KiB per member, 16 MiB per import. Global PAX records: 64, 4 KiB together.
  PAX records and sparse segments kept on members: 100 000 per import. A tar beyond that is refused with its reason
  (**host-visible**); formerly a few KB of tar.gz could allocate gigabytes. A member name over 65 535 characters becomes a stub
  (`Name zu lang`).
- TAR: member data is read in 64 KiB pieces. A sparse member with many segments kept the CPU busy for minutes (the stdlib joins one
  large read segment by segment, quadratically). A member whose read fails now counts against the work budget.
- TAR: broken sparse maps and numbers are reported as `Ungültiges TAR-Archiv`.
- MSG: names longer than 8192 characters (subject, file and display names, content id, MIME tag) are cut in the middle. Property
  streams are capped at 256 KiB (message) and 64 KiB (attachment), formerly 4 MiB and 1 MiB.
- MSG: CPU bombs closed (a file of a few hundred KB kept the import busy for minutes). Directory lookups are no longer linear, one
  file may have 100 000 directory entries and hand out twice its size in stream bytes (shared sectors are refused), and header fields
  that made `olefile` allocate without bound are checked first. Directory entries, failed RTF checksums and decoded RTF are
  charged to one cost budget per import that grows with the size of the input, so ordinary mail collections stay below it (see README). New
  reasons: `Rechenaufwand zu hoch`, `zu viele Einträge im Verzeichnis`, `Datenbereiche mehrfach belegt` (**host-visible**). The
  buffers of a `.msg` are released right after its import.
- MSG: **(host-visible)** a body imported without its formatting (RTF or HTML skipped or damaged) now gets a second node
  `<mail name> (Formatierung) – nicht importierbar (<reason>)`; formerly the plain text replaced it without a word.
- ZIP: the entry count is also taken from the central directory itself, so a forged count no longer gets past the early check.
  The end-of-central-directory record is located the way `zipfile` does it, and every place a zip64 record may be read from is
  counted, so a signature inside an offset field or a decoy record cannot hide the directory from that check.

### Behaviour (host-visible)

- **(host-visible)** A mail part with an RFC 2231 file name the stdlib cannot decode (`utf-16''`, `idna''`, `undefined''`) is imported as
  `namenloser Anhang`; formerly the rest of the mail (or its body) was lost. Any other unreadable part becomes a stub
  (`Teil nicht lesbar`) and the mail goes on.
- **(host-visible)** A nameless text part AFTER the first attachment of a `multipart/mixed` is no longer taken for a rendering of the body:
  it gets the stub `kein Dateiname`. An attached mail sent base64 encoded is decoded.
- **(host-visible)** Formerly silent, now a stub: ZIP data in front of the archive (concatenated ZIPs), a ZIP directory entry with data,
  an archive holding only macOS system files, TAR entries of unknown type.
- **(host-visible)** Stubs that had no reason have one now (mail body converter, empty or unreadable `.msg` attachment, unreadable mail).
- **(host-visible)** RTF de-encapsulation keeps `\par`, `\line` and `\tab` in HTML bodies, and quotes, dashes and bullets
  (`\ldblquote`, `\endash`, ...) in HTML and text. Such a word or symbol right after `\uN` is that character's fallback and is skipped,
  so the character appears once.
- **(host-visible)** ZIP members made on Unix/macOS with UTF-8 names but without the UTF-8 flag keep their umlauts (`Beläg.pdf` no longer
  becomes `Bel├ñg.pdf`), also with no-break spaces, soft hyphens or joiners in them. DOS/Windows entries and names that are not valid
  UTF-8 are still read as cp437.

## 0.2.0 - 2026-12-04

Result of the 2026-11-29 audit rounds (12 hardening rounds, then a final audit loop of 4 passes) on top of 0.1.0. The public API is
unchanged and compatible: `extract_zip_to_structure`, `extract_tar_to_structure`, `extract_email_to_structure`; `convert_member` is still
the second positional parameter (everything after it is keyword-only and private).

### Resource limits (security)

- One shared budget over all nesting levels: decoded bytes (500 MB), materialized members (500), nesting depth (10), total folder depth
  (120), and now also a never-refunded **work** counter (4x the byte cap), a **parse-cost** budget (calibrated model of the stdlib header
  parser, per import and per mail), an import-wide **line** budget and a **depth x lines** guard for deeply nested multiparts.
  Invariants and the charging table are in the docstring of `belegtool_archives/budget.py`.
- Top-level **input cap** (2x the decoded cap) before any parsing; any bytes-like input is measured in bytes. Non-regular paths (FIFO,
  directories) are refused.
- Nested containers are charged while they are extracted and refunded only when they open as real containers; compressed tar streams are
  charged once with a per-member credit (sparse members cannot expand uncharged); converter output is charged after conversion.
- ZIP: members refused without reading (unsupported method, encrypted, absurd compression ratio) no longer fail the archive; the declared
  entry count (incl. zip64) is checked before the central directory is built; parser errors become `ValueError`.
- TAR/TGZ: bounded multi-stream handling (<= 1000 streams, per-stream decompressor by magic, xz stream padding accepted, mixed gz/bz2/xz),
  `RecursionError` from chained long-name headers handled, data after the end of the archive is reported (**host-visible**).
- EML: guarded `HeaderRegistry` charges every structured-header fetch against a calibrated cost model; part-count and line-count caps before
  parsing; delivery-status blank-line rule per part; boundary recovery for broken multiparts; RTF decode charged to the work budget and
  refused when too complex.
- MSG: property streams and records bounded; LZFu output bounded; body candidates (HTML/text/RTF) degrade independently.

### Behaviour (host-visible)

- **(host-visible)** Nameless mail attachments (EML and MSG, incl. former `Anhang.<ext>`, `Bild_<cid>.<ext>`, `Bild.<ext>` and the stubs for
  nameless calendar/vCard/text parts) are named `namenloser Anhang <Zeit>.<ext>`; `<Zeit>` = `Date` header of the mail, else the system time at
  import, format `YYYY-MM-DD HH-MM-SS`. Same-second siblings get ` (2)`, ... from the sibling registry. Real names are unchanged.
  The same applies to file names of which the sanitizer leaves nothing (formerly `Anhang.<ext>`), to attached mails without file name and
  subject (formerly `Anhang.eml`) and to embedded messages without file and display name (formerly `Anhang.msg`).
- **Names:** every leaf name is a single sanitized name (no path separators, control/bidi characters; <= 150 characters; reserved Windows
  names prefixed). Mail body names are unchanged (`:` and `/` still become `-`). Attachment names containing `:`, `/` or `\` use `_`.
  Duplicates inside one folder get ` (2)`, ` (3)` (case-insensitive, Unicode-normalised).
- Skipped silently: `__MACOSX/`, `._*`, `.DS_Store`, directory entries, non-regular tar entries (links become a `Verknüpfung` stub),
  nameless signature/delivery-report mail parts.
- New or changed stubs: `Weitere Daten nach Archivende`, `Verknüpfung`, `Kalendereintrag`, `Kontakt (vCard)`, `MIME-Struktur nicht
  lesbar`, `RTF zu komplex`, `Converter-Ausgabe ungültig`, shorter German ZIP error reasons.
- Nameless mail parts are imported as `Anhang.<ext>` (extension from the content type, `.bin` otherwise) instead of being dropped;
  `.msg` attachments use the MIME tag; `.tar.gz`/`.tar.bz2`/`.tar.xz` members are recursed; ANSI `.msg` strings default to Windows-1252.
- A body part without any header is no longer lost (it was imported as an empty body since 0.1.0).
- Ratio guard (from PR #1): a ZIP member declared > 100 MiB and > 200x its compressed size is degraded on its own.

### Packaging and tooling

- Split `archives.py`: `budget.py` (budget class + charging rules), `names.py` (naming helpers), `codepages.py`; typed (`mypy` clean).
- sdist contains the tests; tests that need `olefile`/`compressed-rtf` skip without the `msg` extra; CI runs Python 3.10-3.13, Windows,
  a no-extras job and `mypy`.

## 0.1.0

Initial extraction from DigitalerUnterlagenOrdner (`packages/belegtool-archives`).
