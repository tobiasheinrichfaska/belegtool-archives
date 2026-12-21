# belegtool-archives

Python library (no hard dependencies; `.msg` needs the permissive extra `msg`) that unpacks **ZIP / TAR / TGZ / EML / MSG** containers into a nested
structure (`{"name", "content": BytesIO}` leaves, `{"name", "children": [...]}` folders) with hard
**decompression-bomb guards**. The import name is `belegtool_archives`.

Used by the DigitalerUnterlagenOrdner (BelegTool) project for its import pipeline. It does not import the
host application. Origin: split out with its full history from DigitalerUnterlagenOrdner (`packages/belegtool-archives`) on 2026-11-27.

## What it does

- Recurses into nested containers: `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tgz`, `.tbz`, `.tbz2`, `.txz`, `.eml` and `.msg`,
  inside another container or inside a mail. The top-level container and 10 nested levels are opened; a container found inside the 10th
  nested level becomes the stub `<name> – nicht importierbar (zu tief verschachtelt)`. One budget (decoded bytes, materialized members and total
  work) is shared by all levels of one import.
- ZIP members are read only as stored or deflated (bzip2 and LZMA members are refused), see [ZIP member stubs](#zip-member-stubs). Tar streams
  (gzip, bzip2, xz; multi-stream, the type of each stream is read from its own magic bytes, so gzip, bzip2 and xz streams may be mixed in one
  file) are inflated within the remaining budget.
- Zip ratio guard: a member declared larger than 100 MiB **and** more than 200x its compressed size is degraded individually
  (`<name> – nicht importierbar (ZIP-Archiv enthält einen Eintrag mit unplausibler Kompressionsrate)`); siblings are still extracted.
  It only looks at the declared header sizes, so it is a cheap pre-filter, **not** a security boundary. The real boundary is the
  actual-read budget shared across nesting levels.
- Member paths become folder nodes. `/` and `\` both separate folders; `.`, `..` and drive segments such as `C:` are dropped. See
  [Naming](#naming).
- Mail: body and attachments. EML is read with the standard library. MSG is read by the own reader `msg_reader.py` on `olefile` and
  `compressed-rtf` (extra `msg`). An Outlook message attached to a mail, or a `.msg` attached to a `.msg`, is recursed like any nested
  container.

## Public API

Exported by `belegtool_archives/__init__.py` (`__all__`):

- `extract_zip_to_structure(path_or_bytes, convert_member=None)`: ZIP archive to a list of nodes.
- `extract_tar_to_structure(path_or_bytes, convert_member=None)`: tar archive, optionally gzip, bzip2 or xz compressed.
- `extract_email_to_structure(path_or_bytes, convert_member=None)`: one mail, EML or MSG. The format is decided by the file signature
  (CFB means MSG).
- `ConvertMember`: type alias of that callable, `Callable[[bytes, str], bytes | io.BytesIO]`.
- `unsupported_zip_member(info)`: returns a German reason string when a `zipfile.ZipInfo` uses a refused compression method, and `""` otherwise.
- `BOMB_CAP_BYTES`: the decoded-byte cap of one import, 500 MB.
- `BOMB_CAP_ENTRIES`: the member cap of one import, 500.

`convert_member` is not an export: it is the second parameter of all three `extract_*` functions, positional or keyword; everything after it is
internal and keyword-only. It is the host callable described under [Converter contract](#converter-contract).

Each `path_or_bytes` argument accepts a file path, `bytes`, or a binary file object. Keyword arguments starting with `_` are internal
(used for recursion) and not part of the API. Each `extract_*` function returns a list of nodes: leaves `{"name", "content"}` with a
`BytesIO` of the converted PDF, and folders `{"name", "children"}`.

## Converting members

The library does not convert images, Office files or HTML. The host injects a callable:

```python
import io
import zipfile

from belegtool_archives import extract_zip_to_structure

PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R/Size 4>>\n%%EOF\n"

def convert_member(content: bytes, name: str):   # return PDF bytes or io.BytesIO; raise on failure
    return PDF                                   # a real host renders the image/Office/HTML member here

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("scan.png", b"not really a png")
    z.writestr("invoice.pdf", PDF)

tree = extract_zip_to_structure(buf.getvalue(), convert_member)   # or convert_member=convert_member
print([node["name"] for node in tree])
```

Without `convert_member`, only `.pdf` members pass through (see [Converter contract](#converter-contract) for the PDF check). Every other
member, and every mail body, becomes a stub: a folder node `"<name> – nicht importierbar"`, with the converter's reason in parentheses
when there is one. Without a converter, the reason is `kein Konverter für dieses Format`, which is only shown for ZIP/TAR members and
mail attachments.

## Converter contract

For hosts that inject `convert_member`:

- **Signature:** `convert_member(content: bytes, name: str) -> bytes | io.BytesIO`. It is called only for non-container members. `.zip`,
  `.tar`, `.tar.*`, `.tgz`, `.tbz`, `.tbz2`, `.txz`, `.eml` and `.msg` are recursed instead.
- **Failure:** raise an exception. For ZIP/TAR members and mail attachments, the exception text becomes the stub's reason, so keep it free
  of internal detail. For mail **bodies** the exception text is dropped and the stub has no reason.
- **Stub format:** `<name> – nicht importierbar (<reason>)`. The parentheses are omitted when there is no reason.
- **Result check:** the result must contain `%PDF` within its first 1024 bytes. Otherwise the member becomes a stub with the reason
  `PDF-Inhalt ungültig`. This applies to mail bodies too, and for them the reason is kept.
- **Input budget:** the decoded bytes a member reads count against the byte budget of the whole import (500 MB, `BOMB_CAP_BYTES`), across
  all nesting levels. The total of bytes read or inflated, which is never refunded, may reach 4 times that.
- **Output is charged:** the part of the converter's result that exceeds its input (the input is already charged) counts against the byte
  budget and the work budget. A PDF passed through unchanged costs nothing extra. If the output does not fit, that member becomes a stub
  with the reason `zu groß` (or `Gesamtmenge entpackter Daten überschreitet das Limit` when the work limit, not the byte cap, is
  what refused it); the rest of the archive is still processed. A dropped output is charged to the work budget only up to what
  could still have been retained, so a few oversize outputs do not starve later members. The output is charged only AFTER the
  converter has materialized it: a converter that returns hundreds of MB allocates them transiently, so the host must bound the
  converter's output size and run time itself. The library cannot limit the time or memory the converter itself
  uses, so keep enforcing a time and CPU limit (and a size limit of about 50 MB per converted member) inside `convert_member`.
- **No re-entrancy:** a converter must not call `extract_zip_to_structure`, `extract_tar_to_structure` or `extract_email_to_structure` on
  its input. Such a call starts a fresh budget and a fresh depth counter, so it bypasses every shared limit.
- **Untrusted input:** no external fetches, no macros or active content, and a time limit per conversion. The library enforces none of
  these.
- **Output buffer:** the converter may return `bytes`, a `bytearray`/`memoryview`, an `io.BytesIO` or another binary file object. The leaf's
  `content` is always a plain `io.BytesIO` positioned at 0: a plain `BytesIO` is rewound in place (a converter that wrote into a `BytesIO` and
  returned it without `seek(0)` is fine), anything else is copied (file objects are read from their start). An output that cannot be
  turned into such a buffer (a closed `BytesIO`, an unreadable file object, an object without a buffer interface) gives the fixed reason
  `Converter-Ausgabe ungültig`; an exception raised by the converter itself keeps its own reason.
- **Top-level input:** capped at 1000 MB, twice the byte cap. A larger container is rejected with `ValueError('Container zu groß ...')`
  before it is parsed. The input is read fully into memory, so enforce your own upload limit before calling any `extract_*` function.

## Host coupling

Besides the public API, a host may depend on a few private names (the host application re-exports `_ARCHIVE_MAX_DEPTH`,
`_ARCHIVE_MAX_MEMBERS`, `_ARCHIVE_MAX_UNCOMPRESSED_BYTES`, `_MAX_PATH_DEPTH`, `_MAX_TOTAL_FOLDER_DEPTH`, `_Budget`, `_new_budget`, `_not_importable`
and `_split_member_path` from `belegtool_archives.archives`). `_Budget` lives in `budget.py` since the split and its constructor requires the
keyword `max_work` (`_Budget(max_bytes, max_members, max_depth, convert_member, max_work=...)`). It is private API: a host must build a
budget through `archives._new_budget(convert_member)`, which reads the current caps, and never call `_Budget(...)` itself.

## Naming

- **ZIP name encoding:** a name without the UTF-8 flag is read as cp437 (ZIP specification), except for an entry made on Unix/macOS
  whose bytes are valid UTF-8 and give a printable name (those zippers omit the flag). DOS/Windows entries are never reinterpreted.
- **ZIP/TAR member paths:** split at `/` and `\`. Each folder name and leaf name then goes through the same sanitizing:
  control and format characters are removed, `\`, `/` and `:` become `_`, leading spaces and trailing dots and spaces are removed, Windows
  device names (`CON`, `NUL`, `COM1`, ...) get a `_` prefix, and the result is at most 150 characters with its extension kept.
  Leaf names never contain `/`, `\` or `:`. **Leading dots are stripped:** `.hidden.pdf` becomes `hidden.pdf`; a bare extension such as
  `.pdf` becomes `_.pdf` (so the dispatcher still sees the extension).
- **Folder depth:** a member path has at most 24 segments, that is at most 23 folders plus the file name. Beyond that the remaining segments
  are joined with `_` into the leaf name (`d0/.../d23/x.pdf` becomes `d23_x.pdf` in the 23rd folder). The total folder depth of one import, counting container nesting and member paths together, is capped at 120.
- **EML/MSG leaf names**: a single leaf name, control and format characters are removed, at most 150 characters. In the name built from
  subject and date (the mail body entry), `:` and `/` become `-` exactly as in 0.1.0, so a subject time `09:15:00` still appears as
  `09-15-00`; a backslash becomes `_`. In attachment names `\`, `/` and `:` become `_`. For attachment names
  the email parser unescapes quoted-string backslashes first (a header `filename="a\\b.pdf"` is read as `a\b.pdf`), and that backslash
  then becomes `_` too.
- **Duplicates:** names that clash inside one folder get ` (2)`, ` (3)`, ... before the extension. A clashing folder or nested-container node
  (`x.zip` next to a folder `x.zip/`) gets the suffix at the end (`x.zip (2)`); the name is shortened first, so no name ever exceeds 150 characters. Comparison is case-insensitive and
  Unicode-normalized, so `Bild.png` and `BILD.png` become `Bild.png` and `BILD (2).png`.
- **Nameless mail parts:** every nameless attachment (a part with an attachment disposition, a nameless image with or without
  Content-ID, a nameless non-text part, a nameless MSG data attachment) is a normal LEAF named `namenloser Anhang <Zeit>.<ext>`.
  `<Zeit>` is the mail's `Date` header (wall-clock fields as written, no zone conversion; MSG: the sent time in UTC), else the system time
  at import; format `YYYY-MM-DD HH-MM-SS` (no colon), e.g. `namenloser Anhang 2026-11-29 07-15-42.pdf`. The extension comes from the
  content type (MSG: `PR_ATTACH_MIME_TAG`; `.bin` when the type or tag is missing or unknown). Two nameless attachments of one mail share the
  time and the extension, so the sibling registry makes them `... .pdf` and `... (2).pdf` (a real attachment that happens to carry such a
  name takes part in the same numbering, in order of appearance). A file name of which the sanitizer leaves nothing (`...`, blanks,
  zero-width characters) counts as no name. Nameless `text/plain` / `text/html` parts without an attachment disposition that are
  not a rendering of the body are imported under this name (`.txt` / `.html`, decoded by their own charset, handed to the converter
  as UTF-8) — Apple Mail splits the body text around attachments, mailing lists append a footer part. Such a part is skipped
  without a node when it only repeats the body: the same text as the body, one of the body's own `multipart/alternative`
  renderings or a text imported before (compared as a SHA-256 digest of the visible text: HTML tags of up to 4096 characters
  dropped, character references resolved, whitespace collapsed; an unclosed or longer `<` stays text), or when it is blank. A
  source is only compared when it is at most four times as long as the part plus 1 MiB, so a tiny part after a huge body costs
  no extra memory or time; a repeat outside that bound is imported (a duplicate, never a loss). Other nameless text types become stubs with the same name (`kein Dateiname`, `Kalendereintrag`,
  `Kontakt (vCard)`, see below). A nameless attached mail is named after its subject with `.eml`, without a subject
  `namenloser Anhang <Zeit>.eml` (likewise `.msg` for an embedded message without file and display name). An embedded `.msg` claims only its final
  name (`Bericht` as data plus an embedded `Bericht` give `Bericht` and `Bericht.msg`). An attachment name without any extension gets the content type's
  extension appended. A name whose extension the dispatcher does not know (`Belege.2024`) gets the content type's extension appended
  when that maps to a known type.
- **Host responsibility:** hosts that write to disk must still join paths safely, by resolving the target and checking that it stays
  inside the destination folder.

## Behaviour notes

**Silent skips** (no stub, not counted towards the member limit):

- Nameless signature and delivery-report parts of a mail: `application/pgp-signature`, `application/pkcs7-signature`,
  `application/x-pkcs7-signature`, `message/delivery-status`, `message/disposition-notification` and `message/feedback-report`.
- Mail with `multipart/mixed` (or any multipart) and a NAMELESS `text/plain` / `text/html` part whose type differs from the chosen body: it is
  treated as another rendering of the body and not imported separately (audit finding B4, deliberate). This holds only while no attachment
  has come before it; a later one is imported as `namenloser Anhang <Zeit>.txt/.html` (see Naming). Such a part with a file name or an
  attachment disposition is an attachment as usual.
- A nameless `text/plain` / `text/html` part that only repeats the body (same visible text) or is blank (see Naming).
- **Known limit:** by the same B4 rule a nameless text with its own content still drops without a node in three layouts: a list
  footer (`text/plain`) behind a `multipart/alternative` body, a text of another type than the body before the first attachment,
  and a plain text in front of an attachment when the body is an HTML part behind it (the body is picked HTML first, wherever it stands).
- ZIP directory entries without data, and TAR directories, FIFOs, devices, volume labels and incremental dump directories.
- macOS metadata in ZIP and TAR, also when nested: the `__MACOSX/` tree, AppleDouble sidecars (`._*`) and `.DS_Store`
  (an archive holding nothing else gets the stub `Nur Systemdateien`). Other dotfiles lose their leading dots (`.hidden.pdf` becomes `hidden.pdf`).

**Stub labels** (each one is `<label> – nicht importierbar (<reason>)`):

- Reason `ignoriert`: `Nur Systemdateien`, `<Weitere Daten vor dem Archiv>` (another ZIP in front of this one),
  `<Weitere Daten nach Archivende>` (TAR).
- Reasons `Ordnereintrag mit Daten` (ZIP), `unbekannter Eintragstyp` and `Name zu lang` (TAR, over 65 535 characters),
  `Teil nicht lesbar` (mail part, label `Anhang`).
- `<member name>` with reason `Verknüpfung`: a TAR symbolic or hard link. The stub counts as a member; the link target is never opened or followed.
- `Weitere Anhänge` (MSG) and `Weitere Teile` (EML) with reason `Limit überschritten`: the member limit is reached, and the rest of the
  mail is not read. `Weitere Einträge` (ZIP/TAR) appears only when the SHARED budget runs out inside a nested container. A top-level ZIP or TAR
  with more than 500 entries is refused as a whole (`ValueError`, see [Error messages](#error-messages)).
- `MIME-Struktur` with reason `MIME-Struktur nicht lesbar`: the mail declares `multipart/*` but the boundary is unusable (missing, empty,
  wrong, an RFC-valid token the parser does not read unquoted such as `B1X'`) **and** it cannot be recovered (see
  *Boundary recovery* below). The raw text is imported as the body (`.txt`) and this stub is added; it counts as
  a member. A nested part with the same defect becomes the stub `Anhang – nicht importierbar (MIME-Struktur nicht lesbar)`. A truncated
  multipart without its closing delimiter is still read normally.
- `<mail name>.rtf` with reason `RTF zu komplex` (MSG): the message has no HTML or plain-text body, and its encapsulated RTF was refused for
  its number of braces and control words (more than 2 000 000). The raw RTF is NOT handed to the converter. The stub counts as a member.
  When a text or HTML body exists, that body is imported instead (no stub).
- `zu tief verschachtelt`: the nesting limit or the total folder-depth limit is reached, and the container is not opened.
- `namenloser Anhang <Zeit>.ics` with reason `Kalendereintrag` and `namenloser Anhang <Zeit>.vcf` with reason `Kontakt (vCard)`: nameless calendar or vCard parts WITHOUT an
  attachment disposition (with one they are leaves of the same name). Other nameless text parts that are not plain text or HTML
  (`text/csv`, `text/rtf`, ...) get the reason `kein Dateiname`.
- `zu groß`: the part does not fit the remaining byte budget, or the body is over the cap.
- MSG attachments that carry no data get the reasons `Anhang ohne Daten`, `Verknüpfung statt Datei nicht unterstützt`,
  `Web-Verweis nicht unterstützt` or `benutzerdefinierter Anhang nicht unterstützt`.

**ZIP member stubs:** these reasons are fixed texts; zipfile's own messages (which embed `ZipInfo` reprs) never reach a stub.

- `nicht unterstütztes Komprimierverfahren (<n>)`, `verschlüsselt (Passwort erforderlich)` and the ratio-guard reason are decided from the
  header alone: the member is never opened, and it does not count in the declared-size pre-check of its archive (so a refused huge member
  cannot make its legitimate siblings fail).
- `Archiv beschädigt` (bad CRC, broken deflate stream), `nicht unterstütztes Verfahren` (zipfile raises `NotImplementedError`) or, for any other
  unexpected error, the exception type name only (for example `KeyError`).
- Reasons produced by this library itself (`Limit überschritten`, converter reasons, `PDF-Inhalt ungültig`, ...) are unchanged.

**Mail bodies:**

- EML: the body is chosen by MIME type in the order HTML, plain text, RTF; a text part with a file name (`inline; filename=r.html`) is a
  file, not the body, as long as the mail has another text part (a mail whose only text is named keeps it as its body). Mail text (the body and further
  text parts) is decoded by its charset label (`belegtool_archives/charsets.py`, a data table, never raises):
  - the latin-1 family (`iso-8859-1`, `latin1`, `l1`, `cp819`, ...) and `windows-1252` are read as Windows-1252, the rule of every
    browser (WHATWG): a euro sign or „quotes“ under a latin-1 label survive; the five bytes Windows-1252 leaves undefined keep
    their latin-1 meaning;
  - no label or an ASCII label: UTF-8, else Windows-1252;
  - labels Python does not know under that spelling, or whose real-world meaning is a superset (`x-mac-roman`, `iso-8859-8-i`,
    `x-sjis` / `shift_jis` → cp932, `gb2312` → gbk, `ks_c_5601-1987` / `euc-kr` → cp949, `big5` → big5hkscs, `windows-874`,
    `iso-8859-9` → cp1254, `x-cp1250`, `cp-1252`, ...), go through the table. The superset mappings follow what mailers and
    browsers mean by these labels (shift_jis text carries NEC/IBM characters, gb2312 text gbk characters); a text that
    really is the narrower charset decodes the same;
  - single-byte Windows code pages (cp1250 … cp1258, cp874, also reached via `iso-8859-9`, `tis-620`, `iso-8859-11`): strictly,
    else as UTF-8, else by the browser rule (a byte the code page leaves undefined becomes its C1 code point at 0x80–0x9F,
    U+FFFD above), so one stray byte does not turn the whole text into a Windows-1252 guess;
  - a resolved charset is decoded strictly, else as UTF-8, else as Windows-1252, else with the declared charset and visible
    replacement characters (U+FFFD);
  - an unresolvable label (`x-user-defined`, `unknown-8bit`, a misspelling, over 64 characters), codecs that are no mail charset
    (`unicode_escape`, `punycode`, `idna`, `rot13`, `base64`, ...) and codecs that follow the host's Windows locale (`mbcs`,
    `oem`, `dbcs`): UTF-8, else Windows-1252, else Windows-1252 with U+FFFD —
    no C1 control characters or private-use characters. None of this detects a wrong label: a label that names the wrong
    charset still gives wrong letters.
- EML: only the `multipart/alternative` group that holds the body is "renderings of the body". Another such group (a second message
  text after an attachment) is one text part, its preferred rendering (HTML, plain, RTF), under the rules for nameless text parts above.
- EML: tolerated input: a UTF-8 byte-order mark in front of the mail; a quoted transfer-encoding token (`"base64"`); a Content-Type that
  says multipart but cannot be read as one (`multipart / mixed`, `multipart; boundary=...`, `;` `,` `:` in front), which then goes
  through the boundary recovery below when its content holds a boundary line (otherwise the part stays text); an attached mail
  (`message/rfc822`) sent quoted-printable, decoded only when it really is encoded (every `=` is an escape or a soft line break and a
  header of the inner mail carries `=3D`); raw text under that label is left as it is.
- MSG: the body is chosen in the order HTML (0x1013, bytes as stored), then HTML unwrapped from an encapsulated RTF (`\fromhtml1`),
  then plain text turned into minimal HTML, then the raw RTF as `.rtf`. An ordinary, non-encapsulated RTF is not converted.
- MSG: if the HTML or RTF body is too large for the remaining budget, the plain text is used instead. The same holds for an
  encapsulated RTF with more than 2 000 000 braces and control words (decoding costs about 1 microsecond each): it is not unwrapped. Every RTF decode is also charged to the work budget with 256 work bytes per special (1.9 M specials = ~486 MB of the 2000 MB cap: about 4 such messages per import); a decode the budget cannot pay is refused like the cap (`RTF zu komplex`).
- MSG: a body imported without its formatting is reported by a stub `<mail name> (Formatierung) – nicht importierbar (<reason>)` next to
  it: `Rechenaufwand zu hoch`, `zu groß`, `RTF zu komplex`, `RTF beschädigt`, `HTML beschädigt` or `Datenbereiche mehrfach belegt`.
  This stub does not count as a member, so it never pushes out an attachment.
- MSG: what can multiply a small input is charged to one cost budget per import: directory entries, the pure-Python decoding of compressed
  RTF and checksums that fail. The budget is 32 000 000 units (about 1 microsecond each) plus 32 per byte of the top-level input; RTF
  decoding may use 3/4 of it, so about 48 MB of decoded RTF plus 48 bytes per input byte. Distinct mails stay well below that (measured
  with generated mails only). The exception is a solid-compressed tar (`.tar.xz` etc.) of many near-identical mails, which shrinks like
  a bomb: beyond the 48 MB their formatting is skipped, with the stub. Plain reads are not charged (streams may not share sectors, so
  they are linear in the input). Past the budget an RTF is skipped (stub as above; `Rechenaufwand zu hoch` alone for a mail with no other body).
  Remaining worst case: a crafted input is stopped only by what its own size justifies; from about 40 MB of input on, the work budget
  (2000 MB of decoded RTF, about 10 minutes of CPU) is the bound. A host that needs a hard time limit has to set one itself.

**EML limits:** the first three are checked on the raw bytes before the MIME tree is built, the guarded header factory below while it is built. A mail that exceeds one of them fails as a whole: a
top-level `.eml` raises `ValueError`, and a nested one becomes a stub carrying that message.

- more than 20 times the member limit (10 000) lines that start with `--` (MIME boundaries);
- more than 12 000 000 lines in the whole mail (`\n`, `\r` and `\r\n` each count as one): parsing memory grows with the line count
  (about 70 to 100 bytes per line), so a body of tiny lines needs far more memory than its size. A 500 MB attachment as 76-column base64
  has about 8.9 million lines and passes. The cap is a ceiling, not a typical cost: a mail just below it (tiny lines) can still need about
  0.8 to 1 GB of resident memory (70 to 90 bytes per line), so size the hosts for that peak. The line budget is also **cumulative per import**
  (`_EML_MAX_LINES_TOTAL` = 16 000 000, `_Budget.lines`, never refunded): every parse of a mail charges its line count (top level, a nested
  `message/rfc822` re-parse, an `.eml` in a zip/tar/msg, a boundary-recovery re-parse), so a chain of nested mails around 3 M blank lines or a zip of
  15 mails of 11 M lines cannot parse the same lines again and again (before: 28.8 s and 106 s / 1.1 GB). Text: `E-Mail hat zu viele Zeilen (> 16000000 insgesamt)`;
  a 10-level forward chain of a 1 MB mail and 300 `.eml` of 20 000 lines each in one zip are far below;
- more than 100 open multipart levels (`_EML_MAX_MULTIPART_DEPTH`; a legitimate mail needs about 15; deeper than ~975 levels is still the
  `RecursionError` stub `MIME-Struktur zu tief verschachtelt`), or more than 100 000 000 units of *open levels x lines*
  (`_EML_MAX_DEPTH_LINES`): the standard library's `BufferedSubFile.readline` runs one end-of-part matcher per open level on EVERY line (~58 ns per
  unit, so about 6 s; 950 levels + 400 000 blank lines = 0.45 MB took 21 s). The mail is fed to the parser in 64 KiB chunks cut after a line terminator
  (same result as `parsebytes`), the number of open levels is read after each chunk (private attribute `_input._eofstack`, a test fails loudly if
  a future Python drops it; the fallback is depth 0) and the check fires after the first chunk that exceeds the limit. Texts: `E-Mail zu tief verschachtelt (> 100 Ebenen)`,
  `E-Mail zu tief verschachtelt (Zeilen x Ebenen > 100000000)`;
- a header group longer than its limit. A header group is a line that starts like a header field (`Name:`) plus all following lines that
  start with a space or tab, however the value is folded. The limit depends on the field name: 16 KiB for the fields the importer parses
  itself (names starting with `Content-`, plus `MIME-Version`, `Date`, `Message-ID`), 1 MiB for every other field (and for `Subject` and `Content-ID`, which are truncated, not refused, see below) (long
  `To:`/`Cc:` lists, `References:`, `X-` headers). Body text is only affected when a line there looks like a header field and is longer
  than its limit together with its continuation lines (for example a minified 190 KB line that starts with `Note:` is judged by the
  1 MiB rule). Long pretty-printed bodies and CSV bodies with many short lines pass.

**Guarded header factory (cost model):** the standard library parses structured header values lazily, on **every** fetch (feedparser and the
importer read `Content-Type` about 6 to 10 times per part), and in quadratic time when the value is garbage (runs of `, `, `@ `, `[ `, `> `,
`\ `, `(a)`, `;` tokens: one 60 KB `Content-Type` = 13 s, a 60 KB `Content-Transfer-Encoding` of `@ ` = 58 s). Every mail is parsed with its own
header factory that charges each fetch and refuses a value **before** the standard library parses it. For the fields the importer parses itself
(`Content-*`, `MIME-Version`, `Subject`, `Date`, `Message-ID`):

- cost of one fetch, in microseconds of worst-case parse time on the calibration machine (CPython 3.13): `40 + n/4 + 10*d + q*d*n/1000`, with
  `n` the length, `d` the number of delimiters (`( ) < > [ ] : ; @ \ , . " =`; a RUN of white space counts as ONE) and `q` = 60 for `Content-Type`,
  `Content-Disposition`, `Content-Transfer-Encoding` (nested open `(` comments measure up to 7e-8 s per char squared), 10 for `MIME-Version`, `Message-ID`, 18 for the
  rest (Subject, Date, Content-ID, ...; the unstructured parser with `=?utf-8?q?\udcff?=\udcff` runs was 2.7x over the old coefficient 2); a value with unbalanced
  parentheses additionally costs a flat 4000 per fetch (an unclosed comment spends ~4 ms in error handling even in 256 characters). Worst measured/model ratios of the
  last calibration run (hill-climbed shapes, 20-25 s per field, noisy shared machine): Content-Type 1.2 at 256 characters (0.5 ms absolute), Content-Disposition 0.8,
  Content-Transfer-Encoding 0.85, Subject 0.7, Content-ID 0.3 Garbage has `d ~ n` (quadratic, like the
  parser: measured up to 1.4e-8 s * n^2); a legitimate value has `d/n` of 0.1 to 0.3 (`application/pdf; name="invoice.pdf"` costs ~100,
  measured 46; a 12-continuation RFC 2231 file name ~1.6 ms per fetch);
- one value may have at most 16 KiB (legitimate maxima: a 255-character RFC 2231 name in 12 pieces ~1.5 KB, a boundary 70 characters);
- all fetches of one mail together may cost 9 000 000 (9 s, `_EML_COST_BUDGET_PER_MAIL`), and all fetches of the WHOLE import (every mail, nested
  ones included) together 30 000 000 (30 s, `_EML_COST_BUDGET`, counter `_Budget.parse_cost`, never refunded). Nothing is memoized: a repeated value is charged again, and no parse tree is
  kept. Measured: 5000 parts with `Content-Type` + `Content-Disposition` cost 2.5 M, 500 attachments with 12-piece names ~3 M, a newsletter with 300
  `cid` images or a `Content-Type` with 20 parameters are far below. The worst accepted attack shapes parse for at most about 9 s (table in the
  audit notes: 0.5 to 16 KiB garbage values, all of them below the budget in model and measurement);
- a `Subject` longer than 1024 characters is truncated to 1024 before it is parsed (the name uses at most 150), a `Content-ID` longer than 255
  to 255 (no longer used for a name); neither ever refuses the mail (up to the 1 MiB sanity bound of unparsed fields);
- the library fetches exactly `content-type`, `content-disposition`, `content-transfer-encoding`, `content-id`, `subject` and `date` through the
  factory; `MIME-Version`, `Message-ID`, `Content-Language`, `Content-Location` are never fetched (a future access must be charged; a test pins the set);
- every other field (`To:`, `Cc:`, `References:`, `X-`) only has the 1 MiB size limit above. Re-serialized messages (an embedded `message/rfc822`, a
  part re-parsed by boundary recovery) are written with the header lines **as stored** (no re-folding): the standard library's default would run
  every header line over 78 characters through the structured parser (a 1 MiB unfolded `To:` = 29 s). Only the line separator of the header
  and boundary lines is normalised; payload bytes (a `binary` attachment with lone CR or CRLF in it) are written exactly as they were read.

A header line that nobody reads is never parsed and is not counted. A violation raises the same `ValueError` as the pre-scan limits (top-level `.eml`)
or becomes the stub's reason (nested `.eml`); the texts are in [Error messages](#error-messages). The cost is charged to ONE budget per import (see the charging table in `budget.py`): 500 nested garbage mails cannot cost 500 times 9 s. Once the
import's 30 s are used up, every later nested mail degrades to a stub (reason: the `Parse-Aufwand` text) and the mails that were imported before it stay;
a top-level `.eml` whose nested mails used the budget up is refused as a whole (`ValueError`, same text). The shared budget protects at most about
30 s of MODEL cost per import. **Order matters** (known, accepted): an early crafted mail can use the shared budget up, and every later mail of the
import then becomes a stub; the import stays bounded, but a good mail behind a bad one is lost. Realistic imports are far below: at most 500
members, measured ~0.8 M for 500 members with ordinary headers, i.e. >= 20x headroom, but only WITH the 500-member cap (a legitimate mix costs
11.35 M with the cap lifted, about 2.6x).

**Boundary recovery:** a `multipart/*` whose declared boundary is missing, empty, wrong, or a token the standard library does not read unquoted
(`boundary=B1X'`, `boundary=B/@X`, `=_Part$1`) is not split by the parser. The importer then takes the FIRST line of the body that starts with `--`
and is not a signature separator (`-- ` or a bare `--`); its token (rest of the line without trailing white space and a closing `--`) must be 1 to 70
printable ASCII characters without space (any of them, `@ $ !` included) and consistent: the same token is a delimiter line (`--token`, optional closing
`--`) at least twice, or once as the closing `--token--`. Otherwise recovery is aborted (an inner `--alt` is never picked instead). The boundary is
set (quoted) and the part parsed again; with at least one part the mail is imported normally and **no stub is added**. Any error during recovery (e.g. a
parameter value with a line-breaking character such as form feed, U+0085, U+2028, which are dropped from re-set parameters) falls back to the raw text
body plus the `MIME-Struktur nicht lesbar` stub. Each part is tried once, at most 50 parts per mail, and together the re-parsed parts may not exceed about
four times the size of the mail, and recovery is tried on at most 8 nesting levels. When it gives up on one of these bounds and the mail's own top
level was a broken multipart, the repairs are dropped: raw text body plus the `MIME-Struktur nicht lesbar` stub (never a mail with neither); a broken
part below a sound top level that cannot be recovered stays a stub. After a SUCCESSFUL recovery the text before the first and after the last
delimiter is data, not filler: non-blank preamble / epilogue text becomes the text leaves `Vorspann.txt` / `Nachspann.txt` (member-counted, charged,
converted like a text body). The preamble of a sound multipart (`This is a multi-part message in MIME format.`) stays ignored. A body part
without any header (len 0, e.g. after recovery) is a part like any other and is imported.

**Delivery reports:** the parser creates one sub-message per blank line inside a `message/delivery-status` part (2.9 M blank lines = 25 s and
858 MB). The rule is armed only by a real header `Content-Type: message/delivery-status` (any case, the folded form too; the token in a body text or a file name does
nothing). Per such header the empty lines from the header to the next delimiter line (`\n--` / `\r--`) are counted: more than 20 000 in one part
(`_EML_MAX_DSN_BLANK_LINES`; a legitimate status block has tens) is refused before parsing (`ValueError` for a top-level `.eml`, a stub for a nested one),
and every counted line is charged 45 model microseconds (`_EML_DSN_BLANK_COST`) to the import's shared parse cost, so nested re-parses pay cumulatively. A bounce
with a huge attached original (150 000 empty lines) is accepted. The encoded-word spelling of the type is not seen by this rule; the cost guard covers it.

**Other notes:**

- A nameless inline calendar part (`text/calendar`) gets a "not importable" stub only when the mail carries no other calendar part
  (`text/calendar` or `application/ics`) with a file name or attachment disposition; otherwise the attached copy is the import.
- Attachments are read from MSG only up to the remaining budget. An attachment whose properties cannot be read is kept as data when its
  data stream is readable.
- Tar: data after the first end-of-archive marker (a second tar appended, a tar + NUL block + tar) is not parsed. It shows up as the stub
  `<Weitere Daten nach Archivende> – nicht importierbar (ignoriert)`; a pure NUL tail (block padding) does not. The same holds for a
  compressed tar: non-NUL bytes behind the last gzip/bzip2/xz stream give that stub, NUL padding does not. The xz stream padding the .xz format
  allows between streams (NUL bytes, a multiple of four) is skipped, so later streams are read; padding of another length, or padding followed by
  anything but an xz stream, keeps the old behaviour (stub). An empty first stream of any of the three types is accepted.
- MSG attachments: the MIME tag (`PR_ATTACH_MIME_TAG`, 0x370E) is used like the content type of an EML part, so `Rechnung` with MIME
  `application/pdf` becomes `Rechnung.pdf` and `x.dat` with `application/zip` is opened.
- Paths: a path argument must be a regular file (`ValueError('Pfad ist keine reguläre Datei')` for a FIFO or device); a missing file or a
  directory is a `ValueError` too.
- Names: a ZIP/TAR member named `.tar.gz`, `.tar.bz2` or `.tar.xz` becomes `_.tar.gz` etc. and is recursed, like `.zip` -> `_.zip`.
- Logs contain constants and exception type names only, never names, subjects, payload or exception messages.
- Tar: `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tgz`, `.tbz`, `.tbz2` and `.txz` members are recursed like `.tar`. A bare `.gz` is not.

## Limits

| Limit | Value |
| --- | --- |
| Decoded bytes per import, all nesting levels (`BOMB_CAP_BYTES`) | 500 MB |
| Total work per import: bytes read or inflated, never refunded | 4 times the byte cap (2000 MB) |
| Top-level input container | 2 times the byte cap (1000 MB) |
| Materialized members per import (`BOMB_CAP_ENTRIES`) | 500 |
| Nesting depth | 10 levels |
| Compressed streams per tar (gzip, bzip2 or xz members) | 1000 |
| Path segments per member (folders + file name) / folder depth per import | 24 (23 folders) / 120 |
| Length of one leaf name | 150 characters |
| MSG: body stream read | 64 MB |
| MSG: compressed RTF read / decoded RTF | 32 MB / 32 MB |
| MSG: directory entries (storages and streams) of one file | 100 000 (more: refused, `zu viele Einträge im Verzeichnis`) |
| MSG: stream bytes read from one file | twice its size + 64 KB (more: `Datenbereiche mehrfach belegt`) |
| MSG: processing cost of one import (model microseconds) | 32 000 000 + 32 per input byte (more: `Rechenaufwand zu hoch`); RTF decoding gets 3/4 |
| MSG: properties of a message / of one attachment | 256 KB / 64 KB |
| MSG: one name-like string (subject, file or display name, content id, MIME tag) | 8192 characters (longer: cut in the middle, start and extension stay) |
| TAR: header data of one member (PAX, GNU long names, sparse maps) / of all members of one import | 256 KB / 16 MB |
| TAR: global PAX records / their keys and values together | 64 / 4 KB |
| TAR: PAX records and sparse segments of all members of one import | 100 000 |
| TAR: characters of one member name | 65 535 (longer name: stub) |
| EML: lines in one mail / in all mail parses of an import | 12 000 000 / 16 000 000 |
| EML: open multipart levels / levels x lines | 100 / 100 000 000 |
| MSG: RTF specials (`{`, `}`, `\`) per body | 2 000 000 (more: the plain text body, else the raw `.rtf`, is used); each decode charges 256 work bytes per special |
| EML: parsed header value / header cost per mail / per import | 16 KiB / 9 000 000 / 30 000 000 (model microseconds) |
| EML: empty lines in one `message/delivery-status` part | 20 000 |
| EML: recovery of broken multiparts: nesting levels / re-parsed bytes | 8 / 4 x the mail size |

The TAR header limits count what `tarfile` reads in front of a member's data, whatever its form; a tar beyond one of them is refused as a
whole (`TAR-Archiv: ... Kopfdaten ...`). Within them, header parsing stays below about 150 MB (measured worst case, Python 3.13: 122 MB for
64 paths of 250 KB with 4-byte characters).

Declared sizes (ZIP, TAR) are only a cheap pre-check. The bytes that actually decode are charged to the budget.

## Error messages

`ValueError` texts a host can see from the `extract_*` functions (German; nested containers never raise, they become stubs carrying the text):

- `Ungültiges ZIP-Archiv`, `Ungültiges TAR-Archiv`, `Ungültiges TAR-Archiv (zu viele Datenströme)`,
  `Ungültiges TAR-Archiv (unvollständig komprimiert)`, `Ungültige MSG-Datei`,
  `MSG-Datei: Rechenaufwand zu hoch`, `MSG-Datei: zu viele Einträge im Verzeichnis`.
- `ZIP-Archiv enthält zu viele Einträge (<n> > 500).` and `TAR-Archiv enthält zu viele Einträge (> 500).` (a flat top-level archive with more than
  500 entries is refused; the declared entry count is checked first against 10 times the limit).
- `ZIP-Archiv würde unkomprimiert <size> belegen (Limit: ...)`, `TAR-Archiv würde unkomprimiert ...`, `... überschreitet beim Entpacken das Limit von ...`
  and `... Gesamtmenge entpackter Daten überschreitet das Limit (...)`: declared or actual size over the byte or work cap.
- `Container zu groß (Limit: ...)`: the top-level input is over twice the byte cap.
- `E-Mail hat zu viele Zeilen (> 12000000)`, `E-Mail enthält zu viele Teile (> 10000)`, `E-Mail enthält zu viele Kopfzeilen mit strukturierten Feldern (> 9000 ms Parse-Aufwand)` (the figure is 30000 when the import's shared budget ran out; it was `2048 KiB` before the cost model),
  `E-Mail hat zu viele Zeilen (> 16000000 insgesamt)`, `E-Mail zu tief verschachtelt (> 100 Ebenen)`,
  `E-Mail zu tief verschachtelt (Zeilen x Ebenen > 100000000)`,
  `E-Mail enthält zu viele Leerzeilen in einem Zustellbericht (> 20000)`,
  `E-Mail enthält einen zu langen Kopfzeilenblock (> <n> KiB)`. The text about too many parameters (`> 200`) is gone: the cost model subsumes it.
- `MSG-Unterstützung nicht installiert (optionale Pakete olefile, compressed-rtf)`: a top-level `.msg` without the extra `msg`.
- `Pfad ist keine reguläre Datei`, `Datei nicht gefunden oder nicht lesbar`: path arguments.

## Install

```
pip install .                      # from this directory
pip install ".[msg]"               # + .msg support (olefile + compressed-rtf, both permissive - see below)
pip install "belegtool-archives @ git+https://github.com/tobiasheinrichfaska/belegtool-archives.git"   # pin a commit/tag you tested
pip install -e .[dev] && pytest    # development
```

## Licensing note - the `.msg` reader (2026-11-26)

`.msg` support is an own reader (`belegtool_archives/msg_reader.py`, `rtf_deencap.py`) on two **permissive** packages, installed by the
extra `msg`: **`olefile` 0.47 - BSD-2-Clause** (PyPI: `License: BSD`, classifier "BSD License", wheel `LICENSE.txt` = two-clause BSD) and
**`compressed-rtf` 1.0.7 - MIT** (PyPI: `license_expression: MIT`). They replace `extract-msg` (GPLv3) and its dependency RTFDE (LGPLv3),
which are no longer imported, listed or bundled. `tests/test_msg_reader.py` asserts that neither `extract_msg` nor `RTFDE` is loaded.
Without the extra, a top-level `.msg` input raises `ValueError('MSG-Unterstützung nicht installiert ...')`; a `.msg` nested inside a
ZIP/TAR/EML/MSG degrades to a "nicht importierbar" member, and everything else works.

Deliberate deviations from extract-msg: embedded messages are recursed (extract-msg degraded them), an attachment without data no longer
fails the whole mail, unreadable RTF or strings degrade instead of raising, and ANSI strings are decoded as Windows-1252 (see
[Changelog](#versioningchangelog)). An ordinary, non-encapsulated RTF is not converted to HTML or text, and no RTFDE is used.
Behaviour shared with extract-msg is pinned in `tests/test_msg_parity.py`; the deviations are pinned in `tests/test_msg_reader.py`.
**Tested with synthetic files only (`tests/msg_fixture.py`) - never with real Outlook mails.**

## Versioning/Changelog

The version is `0.2.1` (`pyproject.toml`, `belegtool_archives/__init__.py`); see [CHANGELOG.md](CHANGELOG.md) for everything that
changed compared with 0.1.0, including the host-visible behaviour changes (names, stub labels, limits). A host that pins a tag must
re-run its own tests when moving from `v0.1.0` to `v0.2.0`; the host suite of DigitalerUnterlagenOrdner was run against the 0.2.0 line
without new failures (24 known Windows-only failures on Linux, identical to 0.1.0).

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE) and [COPYING](COPYING) (full AGPL text) - the same as the main project. As in the main project
([DigitalerUnterlagenOrdner](https://github.com/tobiasheinrichfaska/DigitalerUnterlagenOrdner)), a
**commercial license** is available for closed-source or proprietary use (contact:
tobias.a.w.heinrich@gmail.com; terms in that repository's `LICENSE_COMMERCIAL.md`). Contributions
are subject to the project's **Contributor License Agreement** (see `CONTRIBUTING.md` of the main
repository): you grant the maintainer a perpetual, worldwide, non-exclusive, royalty-free,
irrevocable right to use, modify and redistribute your contribution under any license, including
commercial licenses. The full wording of the CLA is part of this package: [`CONTRIBUTING.md`](CONTRIBUTING.md).
