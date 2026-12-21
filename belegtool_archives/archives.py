# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Container extraction: turn a .zip / .tar / .eml / .msg into a nested
structure of importable members.

Converting a member (image / Office / HTML ... -> PDF) is NOT done here: the host
injects a ``convert_member(content: bytes, name: str) -> bytes | io.BytesIO`` callable
(PDF bytes out; raise on failure). Without one, only ``.pdf`` members are accepted
(passed through); everything else degrades to "nicht importierbar".

A member that is itself a container (a nested .zip/.tar/.eml/.msg) is **recursed**
into rather than degraded to "nicht importierbar" (#12). The guards are shared by all
nesting levels of one import through a :class:`_Budget`, so nested containers cannot
compound the caps:

- decoded bytes (``_ARCHIVE_MAX_UNCOMPRESSED_BYTES``) and materialized members (``_ARCHIVE_MAX_MEMBERS``);
- total work (bytes read or inflated, never refunded), ``_ARCHIVE_WORK_FACTOR`` times the byte cap;
- the top-level input container, ``_ARCHIVE_MAX_INPUT_BYTES_FACTOR`` times the byte cap, checked before parsing;
- nesting depth (``_ARCHIVE_MAX_DEPTH``, anti zip-quine) and total folder depth (``_MAX_TOTAL_FOLDER_DEPTH``);
- compressed tar streams per tar (``_MAX_TAR_STREAMS``), extended tar headers and member names (``_TAR_MAX_*``)
  and EML pre-scan limits (``_EML_*``); ``.msg`` name and property streams are bounded in ``msg_reader``.
"""

import base64
import datetime as _datetime
import hashlib
import html.entities as _html_entities
import io
import logging
import mimetypes
import os
import quopri
import re
import stat
import struct
import unicodedata
import zipfile
from email import policy
from email.generator import BytesGenerator
from email.headerregistry import HeaderRegistry
from email.parser import BytesFeedParser
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from . import charsets as _charsets
from . import msg_reader
from . import names as _names
from .budget import ConvertMember, _Budget, _fmt_size  # noqa: F401  (re-exported: tests use archives._Budget)
from .limits import (BOMB_CAP_BYTES, BOMB_CAP_ENTRIES, ZIP_RATIO_REFUSAL,
                     ZIP_SUSPECT_MEMBER_BYTES, ZIP_SUSPECT_RATIO, unsupported_zip_member)
from .tar_guard import open_guarded_tar

logger = logging.getLogger("belegtool_archives")


def _default_convert_member(content: bytes, name: str) -> io.BytesIO:
    """Fallback without a host converter: only PDFs pass through."""
    if os.path.splitext(name or "")[1].lower() != ".pdf":
        raise ValueError("kein Konverter für dieses Format")
    return io.BytesIO(content)


class _OutputTooLarge(ValueError):
    """The converter's output does not fit the remaining budget: THIS member degrades to a stub."""


def _as_bytesio(out: Any) -> io.BytesIO:
    """The converter's result as a plain ``io.BytesIO`` positioned at 0 (a converter that wrote into a BytesIO and
    returned it unrewound would otherwise give an empty leaf). A plain BytesIO is rewound in place, a subclass or any
    other buffer / file-like object is copied (file-likes from their start)."""
    if type(out) is io.BytesIO:
        out.seek(0)
        return out
    if isinstance(out, io.BytesIO):
        return io.BytesIO(out.getvalue())
    if isinstance(out, (bytes, bytearray, memoryview)):
        return io.BytesIO(out)
    if hasattr(out, "read"):
        try:
            if out.seekable():
                out.seek(0)
        except Exception:
            pass
        return io.BytesIO(out.read())
    return io.BytesIO(out)


class _ConverterOutputInvalid(ValueError):
    """The converter returned something that is no usable buffer (closed, unreadable, unsupported type)."""


def _convert(budget: "_Budget", content: bytes, name: str) -> io.BytesIO:
    """Run the converter and charge the output that is retained in the result tree: the part beyond the input
    (which is already charged), so a PDF passed through unchanged costs nothing extra. Work is charged either way."""
    raw = (budget.convert_member or _default_convert_member)(content, name)   # its own errors keep their reason
    try:
        out = _as_bytesio(raw)
        size = out.getbuffer().nbytes
    except (ValueError, TypeError) as e:          # closed / unreadable buffer, no buffer interface at all
        raise _ConverterOutputInvalid("Converter-Ausgabe ungültig") from e
    delta = max(0, size - len(content))
    if delta:
        fits = budget.fits(delta)
        work_binding = not fits and not budget.would_exceed(delta)  # the byte cap alone would have allowed it
        # An output that is dropped pays no more work than could have been retained at this moment, so a few
        # oversize outputs cannot starve their legit siblings of work budget.
        budget.take_work(min(delta, max(0, budget.bytes_remaining), max(0, budget.work_remaining)))
        if not fits:
            raise _OutputTooLarge(_WORK_MSG if work_binding else "zu groß")
        budget.take_bytes(delta)
    return out


def _not_importable(name: str, reason: str = "") -> Dict[str, Any]:
    label = f"{name} – nicht importierbar"
    if reason:
        label += f" ({reason})"
    return {
        "name": label,
        "children": []  # ⬅ macht daraus einen Ordner!
    }


def _report_ignored(result: List[Dict[str, Any]], budget: "_Budget", name: str) -> None:
    """A visible node for input that is left out on purpose (it counts as a member while there is room)."""
    if budget.can_take_member():
        budget.take_member()
    result.append(_not_importable(name, reason="ignoriert"))


# Schutz vor Bomben / riesigen Containern — shared across ALL container paths
# (zip, tar AND email): cap the number of members/parts processed and a running
# total of decoded bytes.
_ARCHIVE_MAX_UNCOMPRESSED_BYTES = BOMB_CAP_BYTES  # 500 MB
_ARCHIVE_MAX_MEMBERS = BOMB_CAP_ENTRIES
# NEVER-refunded work limit: total bytes inflated/read anywhere in the tree may reach
# _ARCHIVE_WORK_FACTOR x the byte cap (refunds of valid nested containers must not let
# SIBLING containers reuse the byte budget over and over).
_ARCHIVE_WORK_FACTOR = 4
# De-encapsulating an RTF costs ~0.75 us per special ('{', '}', '\\') (measured ~1.5 s for 2 million, 3.9 s for '{}'
# shapes); an .msg can carry hundreds of embedded messages. Each decode is charged this many work bytes per special
# (1.9M specials = ~486 MB of the 2000 MB work cap: ~4 such messages per import, ~6 s CPU; a 200k-specials newsletter
# ~51 MB). A decode the work budget cannot pay is refused as 'RTF zu komplex'.
_RTF_WORK_PER_SPECIAL = 256
_WORK_MSG = "Gesamtmenge entpackter Daten überschreitet das Limit"
# Modelled CPU time (~1 us per unit) the .msg path of ONE import may spend (budget.CostMeter): a floor plus a share for
# every byte of the input, so ordinary mail never reaches it while a small file that multiplies itself (archive ratio,
# repeated RTF) is stopped. See msg_reader for the numbers.
_MSG_COST_BUDGET = msg_reader.DEFAULT_COST_BUDGET
_MSG_COST_PER_INPUT_BYTE = msg_reader.COST_PER_INPUT_BYTE

# Cap for the RAW input container (read fully into memory before any guard runs):
# factor x the byte cap, read lazily so a monkeypatched byte cap applies. Enforced at the
# top-level entry only; nested containers are already bounded by the shared budget.
_ARCHIVE_MAX_INPUT_BYTES_FACTOR = 2

# Longest leaf name we ever produce for mail parts (the extension survives truncation).
_MAX_LEAF_NAME = 150
_MAX_KEPT_EXT = _names.MAX_KEPT_EXT

# How deep we follow a container nested inside another container (#12). The
# imported top-level container is depth 0; each level down adds 1. A container
# found at this depth is NOT opened (it lands as "zu tief verschachtelt"),
# bounding zip-quine / mail-loop recursion. The shared _Budget already bounds the
# total bytes and members, so a generous depth costs nothing extra.
_ARCHIVE_MAX_DEPTH = 10

# TOTAL folder depth one import may build, across container nesting AND member
# paths combined. Without this, 10 nesting levels × 23 path folders each could
# exceed the .belegtool loader's _MAX_TREE_DEPTH (200): the save would succeed
# and the REOPEN would refuse the whole document (audit 2026-11-03, M4). Overflow
# folds into the leaf name / a "zu tief verschachtelt" stub, exactly like the
# per-member _MAX_PATH_DEPTH cap. Guarded by tests/test_archive_total_depth.py.
_MAX_TOTAL_FOLDER_DEPTH = 120

# TAR header budgets (see tar_guard.py). A long name needs a few KB, macOS/Linux extended attributes some KB per file
# (Linux caps one attribute at 64 KB; base64 and a second spelling still fit).
_TAR_MAX_EXT_HEADER_BYTES = 256 << 10        # header data of ONE member (PAX, GNU long names, sparse maps)
_TAR_MAX_EXT_HEADER_TOTAL = 16 << 20         # all of it in one import (500 members: 32 KB each)
_TAR_MAX_GLOBAL_RECORDS = 64                 # global records are copied into EVERY member (git archive writes one)
_TAR_MAX_GLOBAL_CHARS = 4096                 # ... and their keys and values together
_TAR_MAX_RECORDS_TOTAL = 100_000             # PAX records + sparse segments kept on members, one import
_TAR_MAX_NAME = 65535                        # characters of one member name: what a ZIP name can hold at most
_TAR_SILENT_TYPES = (b"V", b"D")             # GNU volume label / incremental dump directory: no file content

# Member extensions that are themselves containers — recursed into, not converted.
_NESTABLE_EXTS = {".zip", ".tar", ".tgz", ".tbz2", ".tbz", ".txz", ".eml", ".msg"}
# Multi-part tar names whose last extension ('.gz') alone is NOT a container (a bare .gz is not a tar).
_TAR_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz")


# Guard the folder depth built from a single member path. A crafted member name
# (zip names allow up to 64 KB) like "a/a/.../x.pdf" would otherwise spawn thousands
# of nested folder nodes from ONE member — amplification the byte/member bomb caps
# don't catch — and could blow the recursion limit in from_recursive_array. Beyond
# the cap the overflow collapses back into the leaf name (no data lost, depth bounded).
_MAX_PATH_DEPTH = 24

# --- naming helpers: the logic lives in names.py; the wrappers below hand it the limits, read from THIS
# module at call time (tests monkeypatch _MAX_LEAF_NAME / _MAX_PATH_DEPTH here).
_RESERVED_DEVICE = _names._RESERVED_DEVICE  # noqa: F401
_BARE_EXT = _names._BARE_EXT  # noqa: F401
_STRIP_CATEGORIES = _names._STRIP_CATEGORIES  # noqa: F401
_DRIVE_SEG = _names._DRIVE_SEG  # noqa: F401
_ContainerNode = _names.ContainerNode
_Siblings = _names.Siblings
_sibling_key = _names.sibling_key
_is_os_metadata = _names.is_os_metadata


def _leaf_limit() -> int:
    return _MAX_LEAF_NAME


def _path_depth_limit() -> int:
    return _MAX_PATH_DEPTH


def _safe_leaf_name(name: Any, fallback: str) -> str:
    """One safe LEAF name (see :func:`names.safe_leaf_name`), at most _MAX_LEAF_NAME characters."""
    return _names.safe_leaf_name(name, fallback, _leaf_limit)


def _make_uniq(initial=()):
    """Per-container, case-insensitive name de-duplicator (see :func:`names.make_uniq`)."""
    return _names.make_uniq(initial, _leaf_limit)


def _split_member_path(name: str, max_parts: int = _MAX_PATH_DEPTH):
    """Split a member path into (folder_parts, basename), folder depth <= _MAX_PATH_DEPTH
    (see :func:`names.split_member_path`)."""
    return _names.split_member_path(name, max_parts, _path_depth_limit)


class _MemberNamer(_names.MemberNamer):
    """Sanitizes folder/leaf names of one ZIP/TAR container (see :class:`names.MemberNamer`)."""

    def __init__(self) -> None:
        super().__init__(_leaf_limit, _path_depth_limit)


def _insert_by_path(root_children: List[Dict[str, Any]], folder_parts: List[str],
                    node: Dict[str, Any]) -> None:
    _names.insert_by_path(root_children, folder_parts, node, _leaf_limit)


def _input_cap() -> int:
    return _ARCHIVE_MAX_INPUT_BYTES_FACTOR * _ARCHIVE_MAX_UNCOMPRESSED_BYTES


def _input_too_large() -> ValueError:
    return ValueError(f"Container zu groß (Limit: {_fmt_size(_input_cap())}).")


def _read_input(src: Any, top_level: bool, lenient: bool = False) -> bytes:
    """Container bytes from a path, bytes or file-like. At the top level the input cap is
    enforced BEFORE (path size) or while (read at most cap+1) reading, and on the final ``bytes`` (so an object whose
    ``__bytes__`` differs from its ``__len__`` cannot slip through). A path must be a regular file (a FIFO or device
    would block forever); a missing file or directory is a ValueError too."""
    cap = _input_cap() if top_level else None
    data: Any
    if isinstance(src, str):
        try:
            # O_NONBLOCK: opening a FIFO swapped in after any earlier check must not block; the type is
            # checked on the opened descriptor (no stat/open race).
            fd = os.open(src, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        except OSError as e:
            if os.path.isdir(src):  # Windows refuses os.open on a directory (PermissionError): same message as POSIX
                raise ValueError("Pfad ist keine reguläre Datei") from e
            raise ValueError("Datei nicht gefunden oder nicht lesbar") from e
        try:
            try:
                st = os.fstat(fd)
            except OSError as e:
                raise ValueError("Datei nicht gefunden oder nicht lesbar") from e
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Pfad ist keine reguläre Datei")
            if cap is not None and st.st_size > cap:
                raise _input_too_large()
            f = os.fdopen(fd, "rb")  # takes over fd; closed with f
            fd = -1
            try:
                with f:
                    data = f.read() if cap is None else f.read(cap + 1)
            except OSError as e:
                raise ValueError("Datei nicht gefunden oder nicht lesbar") from e
        finally:
            if fd >= 0:
                os.close(fd)
    elif isinstance(src, (bytes, bytearray, memoryview)):
        data = src
    elif hasattr(src, "read"):
        data = src.read() if cap is None else src.read(cap + 1)
    elif lenient and hasattr(src, "__bytes__"):
        data = src
    else:
        raise TypeError("Pfad, Bytes oder BytesIO erwartet")
    if isinstance(data, (bytes, bytearray, memoryview)) or hasattr(data, "__bytes__"):
        # Convert FIRST, then measure: len() of a memoryview counts items, and a bytes subclass may return
        # something else from __bytes__ than its buffer holds. Every downstream consumer gets plain bytes.
        data = bytes(data)
        if cap is not None and len(data) > cap:
            raise _input_too_large()
        return data
    if cap is not None and hasattr(data, "__len__") and len(data) > cap:
        raise _input_too_large()
    return data


class _ArchiveTooLarge(ValueError):
    """Tatsächlich entpackte Archivgröße überschreitet das Limit (Bomben-Schutz).
    Eigener Typ, damit der Per-Member-Catch ihn nicht verschluckt."""


class _InflateError(Exception):
    """A decompressor failed mid-stream; ``partial`` is what it had inflated by then (to be charged).
    ``__cause__`` is the original decompressor error."""

    def __init__(self, partial: bytes) -> None:
        super().__init__()
        self.partial = partial


class _NotAMail(Exception):
    """Non-CFB input without any RFC 822 header."""


def _new_budget(convert_member: Optional[ConvertMember] = None) -> "_Budget":
    # Read the module constants at call time so monkeypatched caps take effect.
    return _Budget(_ARCHIVE_MAX_UNCOMPRESSED_BYTES, _ARCHIVE_MAX_MEMBERS, _ARCHIVE_MAX_DEPTH,
                   convert_member, max_work=_ARCHIVE_WORK_FACTOR * _ARCHIVE_MAX_UNCOMPRESSED_BYTES,
                   max_parse_cost=_EML_COST_BUDGET, max_lines=_EML_MAX_LINES_TOTAL, max_msg_cost=_MSG_COST_BUDGET)


def _budget_for(budget: Optional["_Budget"], convert_member: Optional[ConvertMember]) -> "_Budget":
    """The shared budget of one import; carries the injected converter to every level."""
    if budget is None:
        return _new_budget(convert_member)
    if convert_member is not None and budget.convert_member is None:
        budget.convert_member = convert_member
    return budget


def _is_nestable(name: str) -> bool:
    low = (name or "").lower()
    return os.path.splitext(low)[1] in _NESTABLE_EXTS or low.endswith(_TAR_SUFFIXES)


# Nameless mail parts of these types carry no document (signature / delivery report): skipped silently.
_TECHNICAL_CTYPES = frozenset({
    "application/pgp-signature", "application/pkcs7-signature", "application/x-pkcs7-signature",
    "message/delivery-status", "message/disposition-notification", "message/feedback-report"})

# Content type -> file extension for mail parts (nameless parts, CID/inline images, no-dot names).
_CTYPE_EXT = {
    "application/pdf": ".pdf", "image/jpeg": ".jpg", "image/jpg": ".jpg", "image/pjpeg": ".jpg",
    "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp", "image/bmp": ".bmp",
    "image/tiff": ".tif",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/zip": ".zip", "application/x-zip-compressed": ".zip", "application/x-zip": ".zip",
    "application/gzip": ".tgz", "application/x-gzip": ".tgz",
    "application/x-tar": ".tar",
    "message/rfc822": ".eml",
    "application/vnd.ms-outlook": ".msg",
    "text/plain": ".txt", "text/html": ".html",
    "text/calendar": ".ics", "text/x-vcard": ".vcf", "text/vcard": ".vcf",
}
# Extensions the dispatcher knows (containers + importable documents): a file name with one of these
# keeps its name; any other extension ('Belege.2024') may be replaced by the content type's.
_KNOWN_EXTS = _NESTABLE_EXTS | set(_CTYPE_EXT.values()) | {
    ".jpeg", ".tiff", ".htm", ".rtf", ".xls", ".xlsx", ".odt", ".ods", ".csv", ".ics", ".vcf", ".gz"}


def _mapped_ext(ctype: str) -> str:
    """Extension for a content type, '' when neither the table nor ``mimetypes`` knows it."""
    ctype = (ctype or "").lower()
    return _CTYPE_EXT.get(ctype) or (mimetypes.guess_extension(ctype) if ctype else None) or ""


def _ext_for_ctype(ctype: str) -> str:
    """File extension for a MIME content type; '.bin' (never '.png') when nothing is known."""
    return _mapped_ext(ctype) or ".bin"


def _system_now() -> "_datetime.datetime":
    return _datetime.datetime.now()


def _mail_stamp(date: Any) -> str:
    """'YYYY-MM-DD HH-MM-SS' for names of nameless attachments: the mail's own date (datetime or a parsed ``Date``
    header, wall-clock fields as written, no zone conversion), else the system time at import. No colon (invalid in
    Windows file names)."""
    d: Any
    try:
        d = date if hasattr(date, "strftime") else getattr(date, "datetime", None)
    except Exception:  # a header the registry cannot parse
        d = None
    if not hasattr(d, "year"):
        d = _system_now()
    return f"{d.year:04d}-{d.month:02d}-{d.day:02d} {d.hour:02d}-{d.minute:02d}-{d.second:02d}"


_KEY_CHUNK = 1 << 14      # characters per piece: the key never holds more words than one piece has
# A text only counts as a repeat of a source when the source is at most 4x its length plus this slack: comparing then
# costs no more than the trailing text itself (which the byte budget pays), never a whole 1 GB body for a 1-byte part.
_REPEAT_SLACK = 1 << 20
# Bounded quantifiers only, no two of them over the same characters: every start position scans at most 4095 (tag) or
# 33 (entity) characters and stops at the next '<' (tag), so a run of '<' or of digits stays linear.
_MAX_TAG = 4096
_TAG_RE = re.compile(r"<[^<>]{0,4094}>")
_MAX_ENTITY = 34
_ENTITY_RE = re.compile(r"&(?:#[0-9]{1,10};?|#[xX][0-9a-fA-F]{1,8};?|[A-Za-z][A-Za-z0-9]{0,31};?)")


def _entity(m: "re.Match[str]") -> str:
    """One HTML character reference (html.unescape's rules, but no int() over an unbounded digit run)."""
    ref = m.group(0)
    if ref[1] == "#":
        hexa = ref[2] in "xX"
        try:
            n = int(ref[3 if hexa else 2:].rstrip(";"), 16 if hexa else 10)
        except ValueError:
            return ref
        if n == 0 or n > 0x10FFFF or 0xD800 <= n <= 0xDFFF:
            return "\ufffd"
        if 0x80 <= n <= 0x9F:
            return bytes([n]).decode("cp1252", "replace")
        return chr(n)
    name = ref[1:]
    if name in _html_entities.html5:
        return _html_entities.html5[name]
    for x in range(len(name.rstrip(";")), 1, -1):   # legacy names without ';' ('&auml' + text)
        if name[:x] in _html_entities.html5:
            return _html_entities.html5[name[:x]] + name[x:]
    return ref


def _visible_pieces(text: str, html: bool, chunk: int):
    """The text in pieces of about ``chunk`` characters, html: tags (``<...>`` up to 4096 characters) as one blank and
    character references resolved. A piece never ends inside a tag or a reference that could still complete, so the
    result does not depend on where the pieces are cut (an unclosed or overlong '<' is text)."""
    n = len(text)
    if not html:
        for a in range(0, n, chunk):
            yield text[a:a + chunk]
        return
    pend = ""
    for a in range(0, n, chunk):
        c = pend + text[a:a + chunk]
        cut = len(c)
        if a + chunk < n:
            i = c.rfind("<")
            if i >= 0 and c.find(">", i) < 0 and len(c) - i <= _MAX_TAG:
                cut = i
            else:
                i = c.rfind("&", c.rfind(">") + 1)
                if i >= 0 and len(c) - i <= _MAX_ENTITY:
                    cut = i
        pend = c[cut:]
        piece = _TAG_RE.sub(" ", c[:cut])
        yield _ENTITY_RE.sub(_entity, piece) if "&" in piece else piece


def _text_key(text: str, ctype: str, chunk: int = _KEY_CHUNK) -> str:
    """Digest of what a reader sees of a mail text, to tell a repeat of the body from new text ('' when blank): html
    tags dropped and references resolved, whitespace collapsed. Streamed: memory stays at one piece whatever the word
    count, and the digest is the same for any piece size."""
    h = hashlib.sha256()
    started = in_word = False
    for piece in _visible_pieces(text, ctype == "text/html", chunk):
        words = piece.split()
        if not words:
            in_word = in_word and not piece
            continue
        if piece[0].isspace():
            in_word = False
        if not in_word and started:
            h.update(b" ")
        started = True
        h.update(" ".join(words).encode("utf-8", "surrogatepass"))
        in_word = not piece[-1].isspace()
    return h.hexdigest() if started else ""


def _part_text(part) -> str:
    """Decoded text of a ``text/*`` mail part by its charset label (``charsets.decode_text``: never raises)."""
    raw: Any = part.get_payload(decode=True) or b""
    if not isinstance(raw, bytes):
        raw = b""
    try:
        label = part.get_content_charset()
    except Exception:  # a parameter the stdlib cannot decode: treat as unlabelled
        label = None
    return _charsets.decode_text(raw, label if isinstance(label, str) else None)


def _nameless_name(stamp: str, ctype: str) -> str:
    """Name of an attachment that carries none; the registry (``uniq``) adds ' (2)' for same-second siblings."""
    return f"namenloser Anhang {stamp}{_ext_for_ctype(ctype)}"


def _has_name(raw: Any) -> bool:
    """False for a missing name and for one of which the sanitizer leaves nothing ('...', blanks, zero-width)."""
    return bool(raw) and bool(_safe_leaf_name(raw, ""))


def _name_for_ctype(fname: str, ctype: str) -> str:
    """Make an attachment name dispatchable: no dot at all -> append the content type's extension;
    an extension the dispatcher does not know ('Belege.2024') -> append it when the content type
    maps to a known/nestable type. Names with a known extension are never renamed."""
    ext = os.path.splitext(fname)[1].lower()
    if "." not in fname:
        return fname + _ext_for_ctype(ctype)
    if ext not in _KNOWN_EXTS:
        mapped = _mapped_ext(ctype)
        if mapped in _KNOWN_EXTS:
            return fname + mapped
    return fname


class _InvalidPdf(ValueError):
    pass


def _check_pdf(data: io.BytesIO) -> io.BytesIO:
    # '%PDF' anywhere in the first KB (BOM / leading junk allowed, like PDF readers); only the head
    # is copied, never the whole buffer.
    with data.getbuffer() as buf:
        ok = bytes(buf[:1024]).find(b"%PDF") >= 0
    if not ok:
        raise _InvalidPdf("PDF-Inhalt ungültig")
    return data


def _extract_nested(content: bytes, name: str, depth: int, budget: "_Budget",
                    folder_depth: int = 0) -> Dict[str, Any]:
    """A member that is itself a container → recurse into it (#12).

    Returns a folder dict ``{"name", "children"}``. Beyond the depth limit — the
    nesting cap OR the TOTAL folder-depth cap — or on any failure (corrupt/
    oversized nested container), degrades to a ``_not_importable`` folder so one
    bad inner container never aborts the import. The shared ``budget`` is
    threaded in so nested decoding can't compound the caps; ``folder_depth`` is
    the folder depth already above this container's own folder node.
    """
    if depth + 1 > budget.max_depth or folder_depth + 1 >= _MAX_TOTAL_FOLDER_DEPTH:
        return _not_importable(name, reason="zu tief verschachtelt")
    ext = os.path.splitext(name)[1].lower()
    try:
        if ext == ".zip":
            children = extract_zip_to_structure(content, _depth=depth + 1, _budget=budget,
                                                _folder_depth=folder_depth + 1)
        elif ext in (".tar", ".tgz", ".tbz2", ".tbz", ".txz") or name.lower().endswith(_TAR_SUFFIXES):
            children = extract_tar_to_structure(content, _depth=depth + 1, _budget=budget,
                                                _folder_depth=folder_depth + 1)
        else:  # .eml / .msg
            children = extract_email_to_structure(content, _depth=depth + 1, _budget=budget,
                                                  _folder_depth=folder_depth + 1)
    except Exception as e:  # corrupt/oversized nested container — degrade, don't abort
        return _not_importable(name, reason=str(e) or "Container nicht lesbar")
    return _ContainerNode(name=name, children=children)


def _extract_nested_refunding(content: bytes, name: str, depth: int, budget: "_Budget",
                              folder_depth: int, charged: int) -> Dict[str, Any]:
    """Nested extract of a container member whose bytes (``charged``) are ALREADY charged
    and stay charged while it runs (container + its parts <= cap). Only when it opened
    as a real container is that charge given back; a stub / failure keeps it (junk named
    like a container must not bypass the budget)."""
    node = _extract_nested(content, name, depth, budget, folder_depth)
    if node.get("name") == name:  # stubs are renamed "<name> – nicht importierbar ..."
        budget.refund(charged)
    return node


def _member_result(content: bytes, name: str, depth: int, budget: "_Budget",
                   folder_depth: int = 0, charged: int = 0) -> Dict[str, Any]:
    """Convert a freshly-read member to a PDF leaf, OR recurse if it is a nested
    container (#12). Conversion failures degrade to a ``_not_importable`` folder."""
    if _is_nestable(name):
        return _extract_nested_refunding(content, name, depth, budget, folder_depth, charged)
    try:
        data = _check_pdf(_convert(budget, content, name))
        return {"name": name, "content": data}
    except Exception as e:
        # Show the WHY (workspace rule: errors reach the user with their reason) —
        # the mail-attachment path already does; zip/tar members must too.
        return _not_importable(name, reason=str(e) or "Konvertierung fehlgeschlagen")


def _find_eocd(data: bytes) -> int:
    """Offset of the End-Of-Central-Directory record, located exactly as ``zipfile`` does (-1: none): first a record
    without comment at the very end (its fields may themselves contain the signature), only then the last signature in
    the comment window."""
    size = len(data)
    if size >= 22 and data[-22:-18] == b"PK\x05\x06" and data[-2:] == b"\0\0":
        return size - 22
    i = data.rfind(b"PK\x05\x06", max(0, size - (1 << 16) + 1 - 22))
    return i if 0 <= i <= size - 22 else -1


def _declared_zip_entries(data: bytes) -> Optional[int]:
    """Entry count of the central directory, read BEFORE ``ZipFile`` builds one ZipInfo per entry: the larger of the
    count declared by the End-Of-Central-Directory record (zip64 aware) and the records in the directory itself.
    None when no EOCD is found."""
    i = _find_eocd(data)
    if i < 0:
        return None
    total = struct.unpack_from("<H", data, i + 10)[0]
    classic = i - struct.unpack_from("<I", data, i + 12)[0]  # start of the directory the classic record declares
    starts = []
    # ``zipfile`` versions differ in where they look for the zip64 record when a locator sits right before the EOCD
    # (at the locator's offset, or 56 bytes before the locator, else the classic record): cover every candidate, so
    # a decoy at one place cannot shrink what another version reads.
    if i >= 20 and data[i - 20:i - 16] == b"PK\x06\x07":
        adjacent = i - 76
        for rec in (adjacent, struct.unpack_from("<Q", data, i - 12)[0]):
            if 0 <= rec <= len(data) - 56 and data[rec:rec + 4] == b"PK\x06\x06":
                total = max(total, struct.unpack_from("<Q", data, rec + 32)[0])
                size = struct.unpack_from("<Q", data, rec + 40)[0]
                starts += [rec - size, i - 76 - size]
        if not (adjacent >= 0 and data[adjacent:adjacent + 4] == b"PK\x06\x06"):
            starts.append(classic)
    else:
        starts.append(classic)
    # The count fields can be forged; CPython reads the central directory by its SIZE. Count its record signatures.
    return max(total, data.count(b"PK\x01\x02", max(0, min(starts)), i))


_ZIP_ENCRYPTED_REASON = "verschlüsselt (Passwort erforderlich)"

_ZIP_UTF8_FLAG = 0x800
_ZIP_UNIX_SYSTEMS = (3, 19)  # "version made by": Unix, OS X


def _member_name(info: zipfile.ZipInfo) -> str:
    """The member's name. macOS and Unix zippers write UTF-8 without the UTF-8 flag, which zipfile reads as cp437
    ("Beläg" -> "Bel├ñg"). Reinterpreted only when ALL hold: flag not set, entry made on a Unix system (DOS/Windows
    entries really are code page names), the bytes are valid UTF-8 and the result holds no control characters."""
    name = info.filename
    if info.flag_bits & _ZIP_UTF8_FLAG or info.create_system not in _ZIP_UNIX_SYSTEMS or name.isascii():
        return name
    try:
        decoded = name.encode("cp437").decode("utf-8")
    except UnicodeError:
        return name
    return name if any(unicodedata.category(c) == "Cc" for c in decoded) else decoded


def _member_refusal(info: zipfile.ZipInfo) -> Optional[str]:
    """Stub reason when a ZIP member is refused WITHOUT being read (None when it is read). The single source for the
    declared-size pre-check and the member loop, so a refused member never counts against the declared sum and can
    never be inflated: unsupported compression method, encrypted flag, ratio-guard suspect (declared sizes only)."""
    if info.filename.endswith("/"):  # only listed when it carries data (see the member filter)
        return "Ordnereintrag mit Daten"
    unsafe = unsupported_zip_member(info)
    if unsafe:
        return unsafe
    if info.flag_bits & 0x1:
        return _ZIP_ENCRYPTED_REASON
    # S-5: huge declared member + absurd ratio. Cheap pre-filter on the DECLARED sizes only; the real bound is the
    # actual-read budget. Thresholds are read at call time.
    if (info.file_size > ZIP_SUSPECT_MEMBER_BYTES
            and info.file_size > ZIP_SUSPECT_RATIO * max(info.compress_size, 1)):
        return ZIP_RATIO_REFUSAL
    return None


def _zip_error_reason(exc: BaseException) -> str:
    """Short fixed stub reason for an error zipfile raised while reading ONE member: never ``str(exc)`` (stdlib
    messages embed ZipInfo reprs and file names)."""
    import zlib
    if isinstance(exc, NotImplementedError):  # a RuntimeError subclass: test first
        return "nicht unterstütztes Verfahren"
    if isinstance(exc, RuntimeError):
        text = str(exc).lower()
        return _ZIP_ENCRYPTED_REASON if ("encrypted" in text or "password" in text) else type(exc).__name__
    if isinstance(exc, (zipfile.BadZipFile, zlib.error, EOFError)):
        return "Archiv beschädigt"
    return type(exc).__name__


def extract_zip_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO], convert_member: Optional[ConvertMember] = None,
                             *, _depth: int = 0, _budget: Optional["_Budget"] = None,
                             _folder_depth: int = 0) -> List[Dict[str, Any]]:
    """Extract a ZIP (path, bytes or file-like) into the nested member structure.

    Returns the nested structure: a list of nodes, each either a leaf ``{"name", "content": io.BytesIO}`` (a PDF) or
    a folder ``{"name", "children": [...]}``. A member that cannot be imported (unsupported, corrupt, too large)
    becomes a folder node "<name> – nicht importierbar (<reason>)" instead of aborting the import.

    ``convert_member`` is the host's converter (see :data:`ConvertMember`); without one only ``.pdf`` members pass.
    ``_depth``, ``_budget`` and ``_folder_depth`` are internal (recursion into nested containers): leave them unset.

    Raises ``ValueError`` (German message) for an invalid archive or when the whole archive exceeds the bomb caps
    (declared or actual size, entry count, work, input size).
    """
    result = _Siblings()
    budget = _budget_for(_budget, convert_member)

    namer = _MemberNamer()
    data = _read_input(path_or_bytes, _budget is None)
    if _budget is None:
        budget.credit_input(len(data) * _MSG_COST_PER_INPUT_BYTE)

    declared = _declared_zip_entries(data)
    if declared is not None and declared > 10 * budget.max_members:
        raise ValueError(
            f"ZIP-Archiv enthält zu viele Einträge ({declared} > {10 * budget.max_members})."
        )
    try:
        # Only these two calls are guarded broadly (our own ValueErrors further down must pass through).
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            try:
                infos = zf.infolist()
            except BaseException:
                zf.close()
                raise
        except (zipfile.BadZipFile, NotImplementedError, RecursionError):
            raise
        except (UnicodeError, struct.error, OverflowError, EOFError, ValueError) as e:
            raise ValueError("Ungültiges ZIP-Archiv") from e
        with zf:
            content_infos = [info for info in infos if not info.filename.endswith("/") or info.file_size]
            members = [info for info in content_infos if not _is_os_metadata(info.filename)]

            # Per-container cheap pre-checks against ZIP-Bomben (declared sizes).
            if len(members) > budget.max_members:
                raise ValueError(
                    f"ZIP-Archiv enthält zu viele Einträge ({len(members)} > {budget.max_members})."
                )
            # Members the loop refuses without reading (_member_refusal) are never inflated: not part of the sum.
            total_uncompressed = sum(info.file_size for info in members if _member_refusal(info) is None)
            if total_uncompressed > budget.read_room:
                # Declared sizes are forgeable: reject only THIS archive, never drain
                # the shared budget (that would fail unrelated siblings).
                if budget.work_bound:
                    raise ValueError(f"ZIP-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
                raise ValueError(
                    f"ZIP-Archiv würde unkomprimiert {_fmt_size(total_uncompressed)} belegen "
                    f"(Limit: {_fmt_size(budget.max_bytes)})."
                )

            # Tatsächlich entpackte Bytes deckeln (shared budget) — die deklarierte
            # file_size oben ist nur ein billiger Vorab-Check; ein Eintrag kann eine
            # kleine Größe angeben und beim Lesen trotzdem aufblähen.
            for info in members:
                # A member path like "ordner/datei.pdf" becomes a folder node + leaf,
                # not a leaf literally named "ordner/datei.pdf"; siblings merge. The
                # per-member path cap shrinks as the TOTAL depth budget runs out.
                folders, base = namer.name(
                    _member_name(info), _MAX_TOTAL_FOLDER_DEPTH - _folder_depth)
                if not budget.can_take_member():
                    result.append(_not_importable("Weitere Einträge", reason="Limit überschritten"))
                    break
                budget.take_member()
                # Budget already spent (e.g. an earlier nested container overflowed and
                # was charged): degrade THIS member visibly — reading on would raise
                # _ArchiveTooLarge at the top level and abort the whole import.
                if budget.read_room <= 0:
                    _insert_by_path(result, folders, _not_importable(base, reason="Limit überschritten"))
                    continue
                # bzip2/LZMA members decompress UNBOUNDED before any read cap applies, encrypted ones cannot be read,
                # ratio-suspect ones are not worth inflating: refused up front, never opened.
                refusal = _member_refusal(info)
                if refusal:
                    _insert_by_path(result, folders, _not_importable(base, reason=refusal))
                    continue
                # One bad member (encrypted, corrupt stream) degrades WITH its reason
                # instead of aborting the whole archive — mirrors the tar loop.
                try:
                    # Open by the ZipInfo, NOT the name string: duplicate member names are
                    # legal in a zip, and zf.open(name) resolves every read to the LAST such
                    # entry (earlier duplicates would import the wrong bytes).
                    with zf.open(info) as f:
                        remaining = budget.read_room
                        work_bound = budget.work_bound
                        # Reserve BEFORE decoding: a member that fails mid-stream (bad CRC /
                        # zlib error) must still count what it inflated, else nested zips of
                        # corrupt members inflate far beyond the cap for free.
                        reserve = min(info.file_size, remaining)
                        budget.take_bytes(reserve)
                        got = 0
                        chunks = []
                        try:
                            try:
                                while got <= remaining:
                                    chunk = f.read(min(1 << 16, remaining + 1 - got))
                                    if not chunk:
                                        break
                                    chunks.append(chunk)
                                    got += len(chunk)
                            finally:
                                budget.take_work(got)  # never refunded, failed reads included
                        except BaseException as exc:
                            # A CRC failure (BadZipFile) is detected only AFTER the whole
                            # member was inflated: keep the reservation. Any other failure
                            # (zlib error mid-stream) refunds what was never inflated.
                            if not isinstance(exc, zipfile.BadZipFile):
                                budget.take_bytes(got - reserve)
                            raise
                        if got > remaining:
                            chunks = []
                            if work_bound:
                                budget.take_bytes(-reserve)  # do not drain the byte budget
                                raise _ArchiveTooLarge(
                                    f"ZIP-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
                            budget.take_bytes(remaining - reserve)
                            raise _ArchiveTooLarge(
                                f"ZIP-Archiv überschreitet beim Entpacken das Limit von "
                                f"{_fmt_size(budget.max_bytes)}."
                            )
                        budget.take_bytes(got - reserve)  # settle reservation to actual size
                        charged = got
                        content = b"".join(chunks)
                        chunks = []  # drop the pieces before the next member is read
                except _ArchiveTooLarge:
                    raise
                except Exception as e:
                    _insert_by_path(result, folders, _not_importable(base, reason=_zip_error_reason(e)))
                    continue
                node = _member_result(
                    content, base, _depth, budget, _folder_depth + len(folders), charged)
                content = b""  # a refunded container must not stay alive
                _insert_by_path(result, folders, node)

            if content_infos and not members:
                _report_ignored(result, budget, "Nur Systemdateien")
            # Another complete ZIP in front of this one (concatenated files): zipfile only sees the last one.
            first = min((info.header_offset for info in infos), default=0)
            if first > 0 and data.find(b"PK\x03\x04", 0, first) >= 0 and data.find(b"PK\x05\x06", 0, first) >= 0:
                _report_ignored(result, budget, "<Weitere Daten vor dem Archiv>")
    except (zipfile.BadZipFile, NotImplementedError, RecursionError) as e:
        raise ValueError("Ungültiges ZIP-Archiv") from e

    return result


def _tar_decompressor_factory(head: bytes, empty_stream: bool = False):
    """Factory for the matching decompressor, or None for plain tar. The bz2 check
    is STRICT (level digit + block magic "1AY&SY"): a plain tar whose first member
    is named "BZh9_…" must not be mistaken for bzip2. ``empty_stream`` (a stream that FOLLOWS another one) also
    accepts the end-of-stream magic of an EMPTY bzip2 stream (what pbzip2 may append)."""
    if head.startswith(b"\x1f\x8b"):
        import zlib
        return lambda: zlib.decompressobj(wbits=47)  # gzip container
    if (head.startswith(b"BZh") and head[3:4].isdigit() and head[3:4] != b"0"
            and (head[4:10] == b"1AY&SY" or (empty_stream and head[4:10] == b"\x17rE8P\x90"))):
        import bz2
        return bz2.BZ2Decompressor
    if head.startswith(b"\xfd7zXZ\x00"):
        import lzma
        return lzma.LZMADecompressor
    return None


_RE_NON_NUL = re.compile(rb"[^\0]")
_STREAM_FEED = 1 << 16  # input fed per call: unused_data stays <= this, never the whole rest
_MAX_TAR_STREAMS = 1000  # concatenated gzip/bz2/xz members per tar (pigz/pbzip2 use few)
_STREAM_WORK_COST = 1024  # work charged per stream, so empty members are not free
_XZ_MAGIC = b"\xfd7zXZ\x00"


def _skip_xz_padding(data: bytes, pos: int) -> int:
    """The .xz format allows stream padding (NUL bytes, a multiple of four) between concatenated streams; Python's
    LZMADecompressor does not skip it. Returns the offset of the next stream when ``data[pos:]`` is such padding
    followed by an xz stream, else ``pos`` (padding at the very end, a length that is no multiple of four, or
    anything else behind it keeps its old treatment). Free of charge: padding inflates nothing."""
    m = _RE_NON_NUL.search(data, pos)
    if m is None:
        return pos
    run = m.start() - pos
    if run and run % 4 == 0 and data.startswith(_XZ_MAGIC, m.start()):
        return m.start()
    return pos


def _inflate_one_stream(dec, mv, start: int, room: int):
    """Inflate ONE compressed stream from ``mv[start:]``, never materialising more than
    ``room + 1`` bytes and never copying the remaining input (it is fed in slices of
    ``_STREAM_FEED``). Returns ``(bytes, truncated, end)``: ``truncated`` means the input ended
    before the stream did, ``end`` is the offset just behind the stream. Handles both
    input-styles: zlib re-feeds ``unconsumed_tail``, bz2/lzma buffer internally and continue
    on ``decompress(b"", n)``."""
    out = bytearray()
    pos = start
    n = len(mv)
    while True:
        space = room + 1 - len(out)
        if space <= 0:
            return bytes(out), False, pos  # over the cap — the caller raises
        piece = mv[pos:pos + _STREAM_FEED]
        try:
            chunk = dec.decompress(piece, min(space, 1 << 20))
        except Exception as e:
            # so the caller can charge what was already inflated
            raise _InflateError(bytes(out)) from e
        out += chunk
        if dec.eof:
            return bytes(out), False, pos + len(piece) - len(dec.unused_data)
        tail = getattr(dec, "unconsumed_tail", None)
        pos += len(piece) - (len(tail) if tail else 0)
        if not chunk and pos >= n and not tail:
            return bytes(out), True, pos  # no progress, nothing pending → truncated


def _inflate_tar_stream(data: bytes, budget: "_Budget"):
    """A gz/bz2/xz-compressed tar stream, inflated bounded by the remaining
    budget. Returns ``(tar_bytes, compressed, trailing)``; ``trailing`` is True when non-NUL bytes follow the last
    compressed stream. A compressed stream is charged ONCE
    here (len of the inflated tar, padding included); its members are slices of that
    and are NOT charged again. A plain tar passes through uncharged and its members
    are charged when read.

    ``tarfile.open`` with auto-detection walks the WHOLE stream in ``getmembers``
    BEFORE any declared-size pre-check can run — so the inflation itself must be
    bounded (by the REMAINING budget, and charged, or nested retries redo the work
    for free). Multi-stream archives (pigz/pbzip2 concatenate streams) are drained
    stream by stream; plain tar passes through untouched (members are charged on
    read as before). The result is parsed as PLAIN tar only (mode "r:"), so a
    double-compressed gz(bz2(tar)) cannot re-open the unbounded tarfile path."""
    make = _tar_decompressor_factory(data[:10], empty_stream=True)   # the first stream may be an empty one, too
    if make is None:
        return data, False, False
    work_bound = budget.work_bound
    out = bytearray()
    mv = memoryview(data)
    pos = 0
    streams = 0
    while True:
        streams += 1
        if streams > _MAX_TAR_STREAMS:  # cap first: the stream that is refused is not charged
            budget.take_bytes(len(out))
            raise ValueError("Ungültiges TAR-Archiv (zu viele Datenströme)")
        # empty members inflate 0 bytes: charge per stream, but never beyond the work that is left. What was inflated
        # so far (``out``) is charged only at the end, so it is still part of the work that is spoken for: the room is
        # re-evaluated per stream, and the final work value never exceeds ``max_work``.
        cost = min(_STREAM_WORK_COST, max(0, budget.work_remaining - len(out)))
        budget.take_work(cost)
        if cost < _STREAM_WORK_COST:
            raise _ArchiveTooLarge(f"TAR-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
        limit = budget.read_room            # total output allowed for this tar from here on (nothing of ``out`` charged)
        was_xz = mv[pos:pos + 6] == _XZ_MAGIC
        dec = make()
        try:
            part, truncated, pos = _inflate_one_stream(dec, mv, pos, limit - len(out))
        except _ArchiveTooLarge:
            raise
        except Exception as e:
            # Charge the work already done before failing (else N corrupt .tgz inflate for free).
            partial = e.partial if isinstance(e, _InflateError) else b""
            done = min(len(out) + len(partial), limit)
            budget.take_bytes(done)
            budget.take_work(done)
            raise ValueError("Ungültiges TAR-Archiv") from (e.__cause__ if isinstance(e, _InflateError) else e)
        out += part
        if len(out) > limit:
            # Overflow: the inflation work counts, but must not fill the BYTE budget
            # (later tiny valid members would degrade); only the work counter pays.
            budget.take_work(min(len(out), max(0, budget.work_remaining)))   # never beyond max_work
            if work_bound:
                raise _ArchiveTooLarge(f"TAR-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
            raise _ArchiveTooLarge(
                f"TAR-Archiv überschreitet beim Entpacken das Limit von "
                f"{_fmt_size(budget.max_bytes)}.")
        if truncated:
            budget.take_bytes(len(out))
            budget.take_work(len(out))
            raise ValueError("Ungültiges TAR-Archiv (unvollständig komprimiert)")
        if was_xz and pos < len(mv):
            pos = _skip_xz_padding(data, pos)
        # The NEXT stream picks its own decompressor from its own magic bytes (gzip, bzip2 and xz may be mixed).
        make = _tar_decompressor_factory(bytes(mv[pos:pos + 10]), empty_stream=True) if pos < len(mv) else None
        if make is None:
            break  # drained
    # Success: charge the inflated stream once (nested tgz with zero padding must
    # not inflate beyond the cap for free); members are then not charged again.
    budget.take_bytes(len(out))
    budget.take_work(len(out))
    # Non-NUL bytes behind the last stream are no stream: reported like data behind a plain tar's end marker.
    return bytes(out), True, _RE_NON_NUL.search(data, pos) is not None


def extract_tar_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO], convert_member: Optional[ConvertMember] = None,
                             *, _depth: int = 0, _budget: Optional["_Budget"] = None,
                             _folder_depth: int = 0) -> List[Dict[str, Any]]:
    """Extract a TAR (also .tar.gz / .tar.bz2 / .tar.xz, incl. multi-stream) into the nested member structure.

    Returns the nested structure: a list of nodes, each either a leaf ``{"name", "content": io.BytesIO}`` (a PDF) or
    a folder ``{"name", "children": [...]}``. A member that cannot be imported (unsupported, corrupt, too large)
    becomes a folder node "<name> – nicht importierbar (<reason>)" instead of aborting the import.

    ``convert_member`` is the host's converter (see :data:`ConvertMember`); without one only ``.pdf`` members pass.
    ``_depth``, ``_budget`` and ``_folder_depth`` are internal (recursion into nested containers): leave them unset.

    Raises ``ValueError`` (German message) for an invalid archive or when the whole archive exceeds the bomb caps.
    Links become "Verknüpfung" stubs and are never followed.
    """
    import tarfile
    result = _Siblings()
    budget = _budget_for(_budget, convert_member)

    namer = _MemberNamer()
    data = _read_input(path_or_bytes, _budget is None, lenient=True)
    if _budget is None:
        budget.credit_input(len(data) * _MSG_COST_PER_INPUT_BYTE)

    try:
        data, compressed, trailing = _inflate_tar_stream(data, budget)
    except _ArchiveTooLarge as e:
        raise ValueError(str(e)) from e

    try:
        # PLAIN tar only: the stream above is already inflated; auto-detection
        # ("r:*") would inflate a still-compressed inner layer UNBOUNDED again.
        with open_guarded_tar(data, budget, max_member=_TAR_MAX_EXT_HEADER_BYTES,
                              max_total=_TAR_MAX_EXT_HEADER_TOTAL, max_global_records=_TAR_MAX_GLOBAL_RECORDS,
                              max_global_chars=_TAR_MAX_GLOBAL_CHARS, max_records=_TAR_MAX_RECORDS_TOTAL) as tf:
            # Only regular files count toward max_members (like zip, which skips
            # directories); a separate, larger walk guard bounds non-file entries.
            file_members = []
            system_files = 0
            seen = 0
            walk_limit = 10 * budget.max_members
            while True:
                m = tf.next()
                if m is None:
                    break
                seen += 1
                if seen > walk_limit:
                    raise ValueError(
                        f"TAR-Archiv enthält zu viele Einträge (> {walk_limit})."
                    )
                # links and unknown types become a visible stub below (never opened or followed); dirs/FIFOs/devices
                # stay skipped. An over-long name is not even split into its path (cost grows with its length).
                unknown = m.type not in tarfile.SUPPORTED_TYPES and m.type not in _TAR_SILENT_TYPES
                if m.isfile() or m.islnk() or m.issym() or unknown:
                    if len(m.name) <= _TAR_MAX_NAME and _is_os_metadata(m.name):
                        system_files += 1
                        continue
                    file_members.append(m)
                    if len(file_members) > budget.max_members:
                        raise ValueError(
                            f"TAR-Archiv enthält zu viele Einträge (> {budget.max_members})."
                        )

            # Per-container cheap pre-checks against TAR-Bomben (declared sizes).
            total_uncompressed = sum(m.size for m in file_members if m.isfile())
            # Compressed: the inflated stream was charged once and covers members up to
            # its size (sparse members expand beyond it and are charged for the excess).
            stream_credit = len(data) if compressed else 0
            if total_uncompressed > budget.read_room + stream_credit:
                if budget.work_bound:
                    raise ValueError(f"TAR-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
                raise ValueError(
                    f"TAR-Archiv würde unkomprimiert {_fmt_size(total_uncompressed)} belegen "
                    f"(Limit: {_fmt_size(budget.max_bytes)})."
                )

            for member in file_members:
                # Keep the tar's own subfolders as folder nodes (and distinct basenames
                # across folders) instead of flattening every member to its basename.
                too_long = len(member.name) > _TAR_MAX_NAME
                folders, base = namer.name(
                    member.name[-_MAX_LEAF_NAME:].rsplit("/", 1)[-1] if too_long else member.name,
                    _MAX_TOTAL_FOLDER_DEPTH - _folder_depth)
                if not budget.can_take_member():
                    result.append(_not_importable("Weitere Einträge", reason="Limit überschritten"))
                    break
                budget.take_member()
                if too_long:
                    _insert_by_path(result, folders, _not_importable(base, reason="Name zu lang"))
                    continue
                if not member.isfile():  # hard / symbolic link: placeholder only, the target is never touched
                    why = "Verknüpfung" if member.islnk() or member.issym() else "unbekannter Eintragstyp"
                    _insert_by_path(result, folders, _not_importable(base, reason=why))
                    continue
                if budget.read_room + stream_credit <= 0:  # spent budget degrades, never aborts
                    _insert_by_path(result, folders, _not_importable(base, reason="Limit überschritten"))
                    continue
                try:
                    f = tf.extractfile(member)
                    if f is None:
                        _insert_by_path(result, folders, _not_importable(base, reason="nicht lesbar"))
                        continue
                    remaining = budget.read_room + stream_credit
                    work_bound = budget.work_bound
                    # In chunks: for a sparse member tarfile joins one request segment by segment with ``buf +=``,
                    # which is quadratic in segments x request size.
                    got = 0
                    chunks = []
                    try:
                        while got <= remaining:
                            chunk = f.read(min(1 << 16, remaining + 1 - got))
                            if not chunk:
                                break
                            chunks.append(chunk)
                            got += len(chunk)
                    except Exception:
                        # A read that fails late is not free: the work counts, and the stream credit it used is spent.
                        stream_credit -= min(got, stream_credit)
                        budget.take_work(min(got, max(0, budget.work_remaining)))
                        raise
                    content = b"".join(chunks)
                    chunks = []
                    if len(content) > remaining:
                        # Charge what was decoded BEFORE failing (parity with the zip
                        # loop): nested retries must not redo budget-sized work free.
                        budget.take_work(max(0, len(content) - stream_credit))
                        if work_bound:
                            raise _ArchiveTooLarge(
                                f"TAR-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
                        budget.take_bytes(max(0, budget.bytes_remaining))
                        raise _ArchiveTooLarge(
                            f"TAR-Archiv überschreitet beim Entpacken das Limit von "
                            f"{_fmt_size(budget.max_bytes)}."
                        )
                    # Bytes beyond what the inflated stream already paid for are charged
                    # (every member, nestable or not); a nestable one is refunded only
                    # after a successful nested extract, and only this charge.
                    covered = min(len(content), stream_credit)
                    stream_credit -= covered
                    charged = len(content) - covered
                    budget.take_bytes(charged)
                    budget.take_work(charged)  # covered part was counted with the stream
                    node = _member_result(
                        content, base, _depth, budget, _folder_depth + len(folders), charged)
                    content = b""
                    _insert_by_path(result, folders, node)
                except _ArchiveTooLarge:
                    raise
                except Exception as e:
                    _insert_by_path(result, folders, _not_importable(base, reason=str(e) or "nicht lesbar"))

            if system_files and not file_members:
                _report_ignored(result, budget, "Nur Systemdateien")

            # Data behind the first end-of-archive marker (a second tar appended, tar + NUL block + tar) is
            # never parsed: say so instead of dropping it silently. A pure-NUL tail is normal block padding.
            if trailing or _RE_NON_NUL.search(data, tf.offset) is not None:
                _report_ignored(result, budget, "<Weitere Daten nach Archivende>")
    except (tarfile.TarError, RecursionError, RuntimeError) as e:
        # RecursionError (hundreds of chained LongLink/PAX headers make tf.next() recurse)
        # is a RuntimeError subclass; nested containers degrade through _extract_nested.
        raise ValueError("Ungültiges TAR-Archiv") from e

    return result


# The stdlib structured-header parser (``email._header_value_parser``) is quadratic in the size of a header value whose
# content is garbage (a run of tokens it cannot place: ', ', '@ ', '[ ', '> ', '\\ ', '(a)', ';' ... each one re-scans the
# rest of the value), however the value is folded, but only for the fields our code reads structurally (names below).
# It runs when the parser or our code FETCHES such a header, so the guard sits exactly there: a per-mail header factory
# (``_GuardedHeaderRegistry``) charges a COST for every fetch and refuses a value before it is parsed. No guess about
# where header blocks are (multipart/digest sub-parts, message/* parts, delivery-status chains ...): a header that is
# never fetched is never parsed and costs nothing. Address lists (To/Cc/From) and References are never read by us (and
# never re-folded, see ``_VerbatimPolicy``): they only get a sanity bound.
#
# COST MODEL (calibrated on measurement, python 3.13, this machine; scratch script ``calib.py``/``fuzz.py``): the unit is
# one microsecond of worst-case stdlib parse time. A fetch of a value of n chars of which d are delimiters (the RFC 5322
# specials ``( ) < > [ ] : ; @ \\ , . "`` plus '=' and white space) costs
#     BASE + n // CHAR_DIV + LINEAR * d + QUAD[field] * d * n // 1000     (integers: exact, deterministic)
# Garbage tokens are made of delimiters (d ~ n), so the model is ~quadratic where the stdlib is (measured
# 1.2e-8 s * n^2 for '(a)' runs / 1.4e-8 for ';' or '@ ' runs in Content-Transfer-Encoding at 32 KiB, ~5.5 us per
# garbage char below 128 chars); a legitimate header (d/n ~ 0.2) costs ~150 us for 70 bytes (measured 46 us), ~1 ms
# for a 12-continuation RFC2231 file name (measured 2 ms for 4 KiB). The model was checked to be >= the measured
# time for every shape x size of the calibration (see README). The stdlib parses a value on EVERY fetch (feedparser
# and our accessors fetch Content-Type ~6-10 times per part): the registry counts every fetch, it memoizes nothing
# (a memo held the parse trees, ~2000x the value size).
_EML_MAX_HEADER_GROUP = 16 * 1024           # one parsed value / header group: legit maxima are ~1.5 KB (12-continuation RFC2231 name)
_EML_MAX_OTHER_HEADER_GROUP = 1024 * 1024   # every other field
_EML_SUBJECT_PARSE_MAX = 1024               # a longer Subject is truncated (not refused) before it is parsed; the name uses <= 150 characters
_EML_CONTENT_ID_PARSE_MAX = 255             # same for Content-ID (only used for the 'Bild_<cid>' name); never refuses the mail
_EML_PARSED_PREFIXES = (b"content-", b"mime-version", b"subject", b"date", b"message-id")
_EML_PARSED_PREFIXES_STR = tuple(p.decode("ascii") for p in _EML_PARSED_PREFIXES)
_EML_PARSED_FIRST = frozenset(p[0] for p in _EML_PARSED_PREFIXES)
_EML_COST_BUDGET = 30_000_000               # per IMPORT (shared by every nested mail, see _Budget.parse_cost): ~30 s of MODEL cost at most;
#                                             legit imports cost < 1.5M WITH the 500-member cap (20x headroom); without that cap a legit mix
#                                             costs 11.35M (2.6x). Order matters: an early crafted mail can exhaust the shared budget and
#                                             every later mail of the import becomes a stub (known, documented in the README)
_EML_COST_BUDGET_PER_MAIL = 9_000_000       # per mail: 9 s; one mail cannot eat the whole import
_EML_COST_BASE = 40                         # per fetch (a legit tiny header measures 10-46 us)
_EML_COST_CHAR_DIV = 4                      # 1 per 4 chars = 0.25 us/char (MIME-Version of punctuation measures 0.22 us/char; long atoms 0.013)
_EML_COST_LINEAR = 10                       # per delimiter (garbage measures 5-10 us/char below 128 chars)
# The quadratic coefficients are in 1/1000 us per (d * n):
_EML_COST_QUAD_HEAVY = 60                   # Content-Type / -Disposition: nested open '(a(b' comments measure up to 7e-8 s/char^2 at 256-512 chars
_EML_COST_QUAD_MEDIUM = 10                  # MIME-Version, Message-ID (measured max 4.8e-9)
_EML_COST_QUAD_CTE = 60                     # Content-Transfer-Encoding: nested open '(' comments measure 1.9x the heavy coefficient
_EML_COST_QUAD_LIGHT = 18                   # Subject, Date, Content-ID/-Description/-Language/-Location (the unstructured parser with
#                                             '=?utf-8?q?\udcff?=\udcff' runs measures up to 2.7x the old coefficient 2)
_EML_COST_UNBALANCED = 4000                 # per fetch of a value with unbalanced parentheses (hill-climbed worst case: 4.2 ms at n=256)
_EML_HEAVY_FIELDS = frozenset({"content-type", "content-disposition", "content-transfer-encoding"})
_EML_MEDIUM_FIELDS = frozenset({"mime-version", "message-id"})
_EML_NON_WS_DELIMITERS = '()<>[]:;@\\,."='
_RE_WS_RUN = re.compile(r"[ \t\r\n]+")


def _header_cost(lname: str, value: str) -> int:
    """Model cost (microseconds of worst-case stdlib parse time) of ONE fetch of ``value`` of the field ``lname``."""
    n = len(value)
    # delimiters (C speed); a run of white space is ONE delimiter (6000 spaces parse in ~1 ms)
    d = sum(map(value.count, _EML_NON_WS_DELIMITERS)) + len(_RE_WS_RUN.findall(value))
    quad = (_EML_COST_QUAD_CTE if lname == "content-transfer-encoding"
            else _EML_COST_QUAD_HEAVY if lname in _EML_HEAVY_FIELDS
            else _EML_COST_QUAD_MEDIUM if lname in _EML_MEDIUM_FIELDS else _EML_COST_QUAD_LIGHT)
    cost = _EML_COST_BASE + n // _EML_COST_CHAR_DIV + _EML_COST_LINEAR * d + quad * d * n // 1000
    if value.count("(") != value.count(")"):     # an unclosed comment costs a fixed ~4 ms of error handling per parse, even in 256 chars
        cost += _EML_COST_UNBALANCED
    return cost


_EML_MAX_LINES = 12_000_000                 # total lines ('\n', '\r', '\r\n') of ONE mail (memory ~ line count)
_EML_MAX_LINES_TOTAL = 16_000_000           # lines of ALL mail parses of one import (nested rfc822 re-parses, .eml in zip/tar,
#                                             recovery re-parses; _Budget.lines, never refunded); read in _new_budget at call time
_EML_MAX_MULTIPART_DEPTH = 100              # open multipart levels while feeding (a legit mail needs <= ~15); the RecursionError stub
#                                             path ('MIME-Struktur zu tief verschachtelt', > ~975 levels) stays for everything deeper
_EML_MAX_DEPTH_LINES = 100_000_000          # sum over fed chunks of (open multipart levels x lines): feedparser runs EVERY pushed
#                                             eof matcher on EVERY line (~58 ns per unit, so ~6 s); read at call time
_EML_FEED_CHUNK = 64 * 1024                 # bytes per feed() call (cut after a line terminator, a CRLF is never split)
_EML_MAX_RECOVERIES = 50                    # boundary recoveries (see _recover_multipart) per mail
_EML_MAX_RECOVERY_DEPTH = 8                 # nesting levels of broken multiparts that recovery is tried on (top level = level 0)
_EML_RECOVERY_REPARSE_FACTOR = 4            # total bytes re-parsed by recovery <= this x the mail size
# feedparser creates and parses one sub-message PER BLANK LINE inside a message/delivery-status part (~40 us and ~300 B
# each: 2.9M blank lines = 25 s / 858 MB). Legit status blocks have tens of blank lines (the attached original, even of
# 150k lines, is a separate part). The rule is armed only by a REAL ``Content-Type: message/delivery-status`` header
# (the token in a body or a file name does nothing) and counts the empty lines of that part only (header to the next
# delimiter line); every counted line is also charged to the shared parse cost, so nested re-parses pay cumulatively.
_EML_MAX_DSN_BLANK_LINES = 20_000           # empty lines of ONE message/delivery-status part
_EML_DSN_BLANK_COST = 45                    # model us per counted blank line (measured ~40 us)
_DELIVERY_STATUS = b"message/delivery-status"
_CONTENT_TYPE_COLON = b"content-type:"
_RE_BLANK_LINE = re.compile(rb"(?:\r\n|\n|\r(?!\n))(?=\r\n|\n|\r)")   # a terminator followed by a terminator = one empty line
# stdlib header start (field name = printable ASCII without ':'; anchored at a line start), then the rest of the line
# and every following line that starts with space/tab. Linear: the group is consumed once, no nested backtracking;
# the name is matched atomically ((?=(..))\1: a line without ':' costs one pass, not one backtrack per column).
# Group 1 is the field name = the line start. The line start is found by CONSUMING the preceding terminator (the
# engine then skips to the next '\r'/'\n' instead of testing a lookbehind at every byte: ~2x faster on base64 bodies).
_HEADER_GROUP_TAIL = rb"[^\r\n]*(?:(?:\r\n|\n|\r)[ \t][^\r\n]*)*"
_RE_HEADER_GROUP = re.compile(rb"[\r\n](?=([\041-\071\073-\176]+))\1:" + _HEADER_GROUP_TAIL)
_RE_HEADER_GROUP_FIRST = re.compile(rb"(?=([\041-\071\073-\176]+))\1:" + _HEADER_GROUP_TAIL)


def _header_groups(data: bytes, start: int = 0, end: Optional[int] = None):
    """Yield ``(group_start, group_end, name)`` for every header group whose line starts in ``data[start:end]``
    (``start`` must be 0 or just after a line terminator)."""
    end = len(data) if end is None else end
    pos = start
    if start == 0:
        m = _RE_HEADER_GROUP_FIRST.match(data, 0, end)
        if m:
            yield 0, m.end(), m.group(1)
            pos = m.end()
    elif start > 0:
        pos = start - 1  # the terminator in front of the first line is part of the pattern
    for m in _RE_HEADER_GROUP.finditer(data, pos, end):
        yield m.start(1), m.end(), m.group(1)


class _EmlHeaderTooComplex(ValueError):
    """A header value the stdlib parser must not be given (size / per-mail cost budget)."""


# An RFC 2231 parameter ('name*=', 'filename*0*='). With some charsets (utf-16, idna, undefined) the stdlib raises a
# UnicodeError while parsing the header, on every access to the part.
_RE_EXT_PARAM = re.compile(r";\s*[^;=\s]+\*(?:\d+\*?)?\s*=[^;]*")


class _GuardedHeaderRegistry(HeaderRegistry):
    """Per-mail ``header_factory``: charges every fetch of a structured field and refuses an over-complex value BEFORE
    the stdlib parses it, wherever the parser or our code fetches it (the stdlib calls the factory lazily, on every
    ``get_content_type()`` / ``msg[name]``, and parses on every call).

    Names we read structurally (content-*, mime-version, subject, date, message-id): a value over
    ``_EML_MAX_HEADER_GROUP`` is refused; a Subject over ``_EML_SUBJECT_PARSE_MAX`` and a Content-ID over
    ``_EML_CONTENT_ID_PARSE_MAX`` are truncated to that before they are parsed (never refused). The library fetches ONLY
    content-type, content-disposition, content-transfer-encoding, content-id, subject and date through this registry
    (MIME-Version, Message-ID, Content-Language, Content-Location are never fetched: a future access must be charged,
    a test pins the set); every fetch adds ``_header_cost`` to the mail's own ``cost`` AND to the import's shared
    ``budget.parse_cost`` (never refunded, nested mails included: 500 nested garbage mails must not cost 500 mails'
    worth). The fetch that takes the shared sum over ``budget.max_parse_cost`` (``_EML_COST_BUDGET``) is refused, and
    so is every later fetch of any mail of the import (a nested mail degrades to a stub, the top-level mail raises);
    the fetch that takes the mail's own ``cost`` over ``_EML_COST_BUDGET_PER_MAIL`` is refused too, so one mail cannot
    eat the whole import. Nothing is memoized (each fetch costs what the stdlib really spends; a memo held the parse
    trees, ~2000x the value size). Every other name: only the ``_EML_MAX_OTHER_HEADER_GROUP`` size bound.
    One instance per ``extract_email_to_structure`` call; ``budget`` is the import's shared one (a standalone private
    budget when omitted)."""

    def __init__(self, budget: Optional["_Budget"] = None) -> None:
        super().__init__()
        self.budget = budget if budget is not None else _new_budget()
        self.cost = 0        # summed model cost of all structured fetches of this mail
        self.fetches = 0     # number of structured fetches (parses) of this mail

    def __call__(self, name: str, value: str) -> Any:
        lname = name.lower()
        if not lname.startswith(_EML_PARSED_PREFIXES_STR):
            if len(value) > _EML_MAX_OTHER_HEADER_GROUP:
                raise _EmlHeaderTooComplex(
                    f"E-Mail enthält einen zu langen Kopfzeilenblock (> {_EML_MAX_OTHER_HEADER_GROUP // 1024} KiB)")
            return super().__call__(name, value)
        if lname == "subject" and len(value) > _EML_SUBJECT_PARSE_MAX:
            value = value[:_EML_SUBJECT_PARSE_MAX]
        elif lname == "content-id" and len(value) > _EML_CONTENT_ID_PARSE_MAX:
            value = value[:_EML_CONTENT_ID_PARSE_MAX]
        if len(value) > _EML_MAX_HEADER_GROUP:
            raise _EmlHeaderTooComplex(
                f"E-Mail enthält einen zu langen Kopfzeilenblock (> {_EML_MAX_HEADER_GROUP // 1024} KiB)")
        cost = _header_cost(lname, value)
        self.cost += cost
        self.fetches += 1
        self.budget.take_parse_cost(cost)
        shared = self.budget.parse_cost > self.budget.max_parse_cost
        if shared or self.cost > _EML_COST_BUDGET_PER_MAIL:
            limit = self.budget.max_parse_cost if shared else _EML_COST_BUDGET_PER_MAIL
            raise _EmlHeaderTooComplex(
                f"E-Mail enthält zu viele Kopfzeilen mit strukturierten Feldern (> {limit // 1000} ms Parse-Aufwand)")
        try:
            return super().__call__(name, value)
        except RecursionError:
            raise
        except Exception:
            if lname not in ("content-type", "content-disposition"):
                raise
        try:
            return super().__call__(name, _RE_EXT_PARAM.sub("", value))
        except RecursionError:
            raise
        except Exception:
            return super().__call__(name, value.split(";", 1)[0])


class _VerbatimPolicy(policy.Compat32):
    """Serialization policy for messages we re-emit (an embedded message/rfc822, a part re-parsed by boundary
    recovery): the header lines go out exactly as they were stored. The stdlib policies re-FOLD every header line
    over 78 chars through the structured parser (a 1 MiB unfolded ``To:`` costs ~30 s of address parsing, headers we
    never read); this one is linear and byte-for-byte (original folds, 8-bit bytes) apart from the line separator."""

    def fold(self, name, value):
        return f"{name}: {value}{self.linesep}"

    def fold_binary(self, name, value):
        return f"{name}: {value}{self.linesep}".encode("utf-8", "surrogateescape")


_VERBATIM = _VerbatimPolicy(verify_generated_headers=False)


class _VerbatimGenerator(BytesGenerator):
    """Writes every parsed payload (body, unsplit multipart, preamble, epilogue) exactly as the parser stored it. The
    stdlib generator re-splits payload text into lines and joins them with the policy's separator: a lone CR in a
    ``binary`` attachment became LF, every CRLF LF; an unsplit multipart with 8-bit bytes could not be written at all
    (``get_payload()`` hands back U+FFFD there), so its boundary recovery failed."""

    def _write_lines(self, lines):
        if lines:
            self.write(lines)

    def _handle_text(self, msg):
        if isinstance(msg._payload, str):
            self.write(msg._payload)
        else:
            super()._handle_text(msg)

    def _handle_multipart(self, msg):
        if isinstance(msg._payload, str):
            self.write(msg._payload)
        else:
            super()._handle_multipart(msg)


def _verbatim_bytes(msg) -> bytes:
    """``msg`` serialized for a re-parse: header lines as stored (``_VERBATIM``), payload bytes unchanged."""
    fp = io.BytesIO()
    _VerbatimGenerator(fp, mangle_from_=False, policy=_VERBATIM).flatten(msg, unixfrom=False)
    return fp.getvalue()


_KNOWN_CTE = ("base64", "quoted-printable")
_RE_QP_RAW_EQUALS = re.compile(rb"=(?![0-9A-Fa-f]{2}|\r\n|\n|\r|\Z)")    # an '=' that QP would have encoded


def _looks_quoted_printable(inner, content: bytes) -> bool:
    """An attached mail labelled quoted-printable is decoded only when it really is: every '=' is an escape or a soft
    line break, AND a header of the inner mail carries an encoded '=' (``boundary=3D...``, ``charset=3D...``). Raw text
    under the label stays as it is (``a=3D b`` was turned into ``a= b``); in doubt nothing is changed."""
    if _RE_QP_RAW_EQUALS.search(content):
        return False
    return any("=3D" in str(v).upper() for _, v in inner.raw_items())


def _normalize_transfer_encodings(msg) -> None:
    """A quoted transfer-encoding token (``"base64"``, ``'base64'``) is not recognised by the stdlib, which then hands
    the still-encoded text over as the content: rewrite it to the bare token. Reads the raw header values (no parse)."""
    for part in msg.walk():
        for name, value in part.raw_items():
            if name.lower() != "content-transfer-encoding":
                continue
            if isinstance(value, str):
                token = value.strip().strip("\"'").strip().lower()
                if token in _KNOWN_CTE and value.strip().lower() != token:
                    part.replace_header("Content-Transfer-Encoding", token)
            break


# A Content-Type that still says multipart but that the stdlib cannot read as one ('multipart / mixed', 'multipart;
# boundary=...', junk in front): the stdlib falls back to text/plain and the whole MIME source became the body text.
_RE_MIME_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*")
_BLANKS = " \t\r\n"


def _read_sloppy_multipart(raw: str) -> Optional[Tuple[str, str]]:
    """``(subtype, parameters)`` of such a value (subtype ``mixed`` when it names none), else None. Linear: strip()
    and one token match only (a regex with two adjacent ``\\s*`` was quadratic in a run of blanks, 3.3 s for 15 000)."""
    s = raw.lstrip(_BLANKS + ";,:")
    if s[:9].lower() != "multipart":
        return None
    s = s[9:].lstrip(_BLANKS)
    sub = "mixed"
    if s.startswith("/"):
        s = s[1:].lstrip(_BLANKS)
        m = _RE_MIME_TOKEN.match(s)
        if m is None:
            return None
        sub = m.group(0).lower()
        s = s[m.end():].lstrip(_BLANKS)
    if s and s[0] not in ";,":
        return None
    return sub, s


def _sloppy_multipart_subtype(raw: str) -> Optional[str]:
    found = _read_sloppy_multipart(raw)
    return found[0] if found else None


def _fix_sloppy_multipart(part, not_multipart: bool = False) -> bool:
    """Rewrite such a Content-Type to ``multipart/<subtype>``, keeping its parameters, when a boundary line can be found
    in the content; the part is then a broken multipart for the boundary recovery. True when it was rewritten. Without
    a boundary line the part stays as it was (plain text under a 'multipart; charset=...' label keeps its text)."""
    # not_multipart: the caller already fetched the type (each fetch is charged to the header budget)
    if part.is_multipart() or (not not_multipart and part.get_content_maintype() == "multipart"):
        return False
    raw = next((v for k, v in part.raw_items() if k.lower() == "content-type"), None)
    if not isinstance(raw, str):
        return False
    found = _read_sloppy_multipart(raw)
    if found is None:
        return False
    payload = part.get_payload()
    if not isinstance(payload, str) or _find_boundary(payload) is None:
        return False
    sub, params = found
    rest = _strip_line_breakers(params).lstrip(" \t;,")
    try:
        part.replace_header("Content-Type", "multipart/%s%s" % (sub, "; " + rest if rest else ""))
    except (_EmlHeaderTooComplex, RecursionError):
        raise
    except Exception:
        return False
    return part.get_content_maintype() == "multipart"


def _body_candidates(part, prefs):
    """Like ``email.message.MIMEPart._find_body``, yielding ``(priority, has a file name, part)``: a text part with a
    file name is the body only when there is no other (an inline ``r.html`` took the place of the real body, which then
    vanished)."""
    if part.is_attachment():
        return
    maintype, _, subtype = part.get_content_type().partition("/")
    if maintype == "text":
        if subtype in prefs:
            yield prefs.index(subtype), bool(part.get_filename()), part
        return
    if maintype != "multipart" or not part.is_multipart():
        return
    if subtype != "related":
        for sub in part.iter_parts():
            yield from _body_candidates(sub, prefs)
        return
    candidate = None
    start = part.get_param("start")
    if start:
        for sub in part.iter_parts():
            if sub["content-id"] == start:
                candidate = sub
                break
    if candidate is None:
        subs = part.get_payload()
        candidate = subs[0] if subs else None
    if candidate is not None:
        yield from _body_candidates(candidate, prefs)


def _pick_body(msg, prefs=("html", "plain", "rtf")):
    """The body part; a mail whose only text is a named part keeps that part as its body (as before)."""
    best, body = len(prefs), None
    named_best, named_body = len(prefs), None
    for prio, named, part in _body_candidates(msg, prefs):
        if named:
            if prio < named_best:
                named_best, named_body = prio, part
        elif prio < best:
            best, body = prio, part
            if prio == 0:
                break
    return body if body is not None else named_body


def _scan_eml_bytes(data: bytes) -> None:
    """O(n) raw-bytes pre-scan before the stdlib parses anything: a header group (a 'Name: value' line plus its folded
    continuation lines) longer than ``_EML_MAX_HEADER_GROUP`` (fields we parse structurally, except Subject and Content-ID, which are
    truncated instead) or ``_EML_MAX_OTHER_HEADER_GROUP`` (all others) is refused wherever it stands in the data (the
    stdlib is linear-to-quadratic per group and a 100 MB single header line should not even reach it). The per-mail
    cost is NOT decided here but by ``_GuardedHeaderRegistry``, where the parser really parses.
    Normal mails (long base64 bodies, long To:/References: lists, many short lines) pass."""
    for start, gend, name in _header_groups(data):
        size = gend - start
        if size <= _EML_MAX_HEADER_GROUP:
            continue
        # the first byte rules out almost every long group before the (slower) prefix check
        parsed = (data[start] | 0x20 in _EML_PARSED_FIRST and name.lower().startswith(_EML_PARSED_PREFIXES)
                  and not name.lower().startswith((b"subject", b"content-id")))
        limit = _EML_MAX_HEADER_GROUP if parsed else _EML_MAX_OTHER_HEADER_GROUP
        if size > limit:
            raise ValueError(f"E-Mail enthält einen zu langen Kopfzeilenblock (> {limit // 1024} KiB)")


# A boundary token as RFC 2046 allows it: 1..70 printable ASCII characters without space (bchars plus the characters
# some mailers use unquoted, e.g. '@', '$', '!'). Used to RECOVER the boundary of a multipart whose declared one is
# missing/unusable.
_RE_BOUNDARY_TOKEN = re.compile(r"[\x21-\x7e]{1,70}")
_RE_LINE_START_DASHES = re.compile(r"(?:\A|[\r\n])--([^\r\n]*)")
_RE_LINE_BREAKERS = re.compile(r"[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")   # everything str.splitlines() splits on


def _find_boundary(payload: str) -> Optional[str]:
    """The boundary of a multipart body whose declared boundary is unusable, or ``None``.

    Candidate = the FIRST line of the body that starts with ``--`` and is no signature separator (``-- `` or a bare
    ``--``); its token is the rest of the line without trailing whitespace and without a closing ``--``. It is accepted
    only when consistent: 1..70 printable non-space ASCII characters, and the same token is a delimiter line
    (``--token``, optionally with a closing ``--``) at least twice, or once as the closing ``--token--``. A boundary
    that contains characters the stdlib refuses unquoted (``@ $ !``), or that an inner multipart's delimiters
    (``--alt``) would shadow, is thus found by position, not by the characters it is made of."""
    cand = None
    for m in _RE_LINE_START_DASHES.finditer(payload):
        rest = m.group(1).rstrip(" \t")
        if not rest or m.group(1)[:1] in " \t":      # '--' alone / '-- ' / '--  text': a signature separator
            continue
        cand = rest
        break
    if cand is None:
        return None
    token = cand[:-2] if cand.endswith("--") else cand
    if _RE_BOUNDARY_TOKEN.fullmatch(token) is None:
        return None
    pat = re.compile(r"(?:\A|[\r\n])--" + re.escape(token) + r"(--)?[ \t]*(?=[\r\n]|\Z)")
    delimiters = 0
    for m in pat.finditer(payload):
        if m.group(1) or delimiters >= 1:
            return token
        delimiters += 1
    return None


def _strip_line_breakers(v: str) -> str:
    return _RE_LINE_BREAKERS.sub("", v)


def _is_broken_multipart(part) -> bool:
    return part.get_content_maintype() == "multipart" and not part.is_multipart()


def _recover_multipart(part, pol):
    """Re-parse ``part`` (``multipart/*`` that the stdlib could not split: the declared boundary is missing, empty,
    wrong, or an RFC-valid token the stdlib does not read unquoted, e.g. ``B1X'``) with the boundary found in its own
    body (``_find_boundary``). Returns the new, really multipart message with at least one part, or ``None`` (``part``
    then stays as it was, apart from its boundary parameter). Anything unexpected (a parameter value the header API
    refuses, ...) is ``None`` too: the caller's stub path, never the whole mail lost. Refusals of the header guard and
    RecursionError propagate."""
    try:
        payload = part.get_payload()
        if not isinstance(payload, str):
            return None
        cand = _find_boundary(payload)
        if cand is None:
            return None
        # The Content-Type is rebuilt (not ``set_param``: that cannot replace a ``boundary=""`` the header object has
        # normalised away); the boundary is quoted, other string parameters are kept (line-breaking characters are
        # dropped: the header API refuses a value that ``splitlines()`` would split).
        def q(v: str) -> str:
            return '"%s"' % _strip_line_breakers(v).replace("\\", "\\\\").replace('"', '\\"')
        extra = "".join("; %s=%s" % (_strip_line_breakers(k), q(v))
                        for k, v in part.get_params()[1:] if k.lower() != "boundary" and isinstance(v, str) and k)
        part.replace_header("Content-Type", '%s%s; boundary=%s' % (part.get_content_type(), extra, q(cand)))
        fixed = _parse_eml(_verbatim_bytes(part), pol)
        if fixed.is_multipart() and fixed.get_payload():
            setattr(fixed, "_gwg_recovered", True)      # its preamble / epilogue are imported (extract_email_to_structure)
            return fixed
        return None
    except (_EmlHeaderTooComplex, RecursionError):
        raise
    except Exception:
        return None


def _is_dsn_header_at(data: bytes, p: int) -> bool:
    """True when the ``message/delivery-status`` token at ``p`` is the value of a real ``Content-Type:`` header: the line
    (or its folded continuation line) holds nothing but the field name, ``:`` and white space in front of it. Scans
    backwards over the white space only (each run belongs to one hit: linear in total)."""
    j = p
    while j > 0 and data[j - 1] in (0x20, 0x09):
        j -= 1
    if j < p and j > 0 and data[j - 1] in (0x0A, 0x0D):     # folded: the value starts on a continuation line
        j -= 1
        if data[j] == 0x0A and j > 0 and data[j - 1] == 0x0D:
            j -= 1
        while j > 0 and data[j - 1] in (0x20, 0x09):
            j -= 1
    k = j - len(_CONTENT_TYPE_COLON)
    return (k >= 0 and data[k:j].lower() == _CONTENT_TYPE_COLON and (k == 0 or data[k - 1] in (0x0A, 0x0D))
            and not (p + len(_DELIVERY_STATUS) < len(data) and data[p + len(_DELIVERY_STATUS)] in _TOKEN_CHARS))


_TOKEN_CHARS = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.+-")


def _dsn_header_positions(data: bytes):
    """Start offsets of every real ``Content-Type: message/delivery-status`` value. Linear and fast on big bodies:
    lower-cases 1 MiB windows (a case-insensitive regex search costs ~6x more on a 48 MiB base64 mail)."""
    step = 1 << 20
    overlap = len(_DELIVERY_STATUS) - 1
    for i in range(0, len(data), step):
        win = data[i:i + step + overlap].lower()
        j = win.find(_DELIVERY_STATUS)
        while j != -1 and i + j < i + step:
            if _is_dsn_header_at(data, i + j):
                yield i + j
            j = win.find(_DELIVERY_STATUS, j + 1)


def _count_blank_lines(data: bytes, limit: int) -> int:
    """Number of empty lines ('\\n', '\\r', '\\r\\n' terminators) in ``data``, linear; stops as soon as ``limit`` is
    exceeded (the result is then ``limit + 1``)."""
    n = 0
    for _ in _RE_BLANK_LINE.finditer(data):
        n += 1
        if n > limit:
            break
    return n


def _check_delivery_status(data: bytes, budget: "_Budget") -> None:
    """Blank-line flood guard (see ``_EML_MAX_DSN_BLANK_LINES``): for every real ``Content-Type: message/delivery-status``
    header count the empty lines from that header to the next delimiter line (``\\n--`` / ``\\r--``); more than
    ``_EML_MAX_DSN_BLANK_LINES`` in one part is refused, and ``_EML_DSN_BLANK_COST`` per counted line is charged to the
    import's shared parse cost (a nested re-parse of the same part pays again; refused when that is exhausted)."""
    covered = 0
    for p in _dsn_header_positions(data):
        if p < covered:
            continue
        end = data.find(b"\n--", p)
        end2 = data.find(b"\r--", p, end if end >= 0 else len(data))
        end = len(data) if end < 0 and end2 < 0 else (end2 if end2 >= 0 else end)
        covered = end
        n = _count_blank_lines(data[p:end], _EML_MAX_DSN_BLANK_LINES)
        budget.take_parse_cost(n * _EML_DSN_BLANK_COST)
        if n > _EML_MAX_DSN_BLANK_LINES:
            raise _EmlHeaderTooComplex(
                f"E-Mail enthält zu viele Leerzeilen in einem Zustellbericht (> {_EML_MAX_DSN_BLANK_LINES})")
        if budget.parse_cost > budget.max_parse_cost:
            raise _EmlHeaderTooComplex(
                f"E-Mail enthält zu viele Kopfzeilen mit strukturierten Feldern (> {budget.max_parse_cost // 1000} ms Parse-Aufwand)")


def _count_lines(data: bytes) -> int:
    """Lines of ``data`` as the stdlib parser splits them: '\\n', '\\r' and '\\r\\n' terminate one line each."""
    return data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")


def _chunk_end(data: bytes, pos: int, limit: int) -> int:
    """End of the next chunk: after the last line terminator in ``data[pos:limit]`` (after the next one when the window holds
    none), never between the '\\r' and the '\\n' of a CRLF."""
    n = len(data)
    if limit >= n:
        return n
    cut = max(data.rfind(b"\n", pos, limit), data.rfind(b"\r", pos, limit))
    if cut < 0:                                              # one line longer than the window: take it whole
        nl = data.find(b"\n", limit)
        cr = data.find(b"\r", limit)
        cut = min(x for x in (nl, cr) if x >= 0) if (nl >= 0 or cr >= 0) else n - 1
    end = cut + 1
    if data[cut] == 0x0D and end < n and data[end] == 0x0A:
        end += 1
    return end


def _parse_eml(data: bytes, pol, lines: Optional[int] = None):
    """Parse ``data`` like ``BytesParser(policy=pol).parsebytes(data)`` (same result), but fed in chunks so the work the
    stdlib really does can be bounded: its ``BufferedSubFile.readline`` runs EVERY pushed eof matcher (one per open
    multipart level) on EVERY line, so the cost is ~ lines x depth x 58 ns. After each chunk the number of open levels
    (``_eofstack``, a private attribute: ``getattr`` with a fallback, a test pins its existence) is read and
    ``depth x lines of the chunk`` summed; more than ``_EML_MAX_MULTIPART_DEPTH`` levels or more than
    ``_EML_MAX_DEPTH_LINES`` units are refused (``_EmlHeaderTooComplex``, a ValueError). The line count of the data is
    charged to the import's cumulative line budget first (``_Budget.lines``; the budget is the one of ``pol``'s
    guarded header registry)."""
    budget = getattr(pol.header_factory, "budget", None)
    if lines is None:
        lines = _count_lines(data)
    if budget is not None:
        budget.take_lines(lines)
        if budget.lines_exhausted:
            raise _EmlHeaderTooComplex(f"E-Mail hat zu viele Zeilen (> {budget.max_lines} insgesamt)")
    parser = BytesFeedParser(policy=pol)
    max_work = _EML_MAX_DEPTH_LINES
    max_depth = _EML_MAX_MULTIPART_DEPTH
    chunk = max(1, _EML_FEED_CHUNK)
    n = len(data)
    pos = 0
    depth = 0
    work = 0
    while pos < n:
        end = _chunk_end(data, pos, pos + chunk)
        piece = data[pos:end]
        parser.feed(piece)
        pos = end
        now = len(getattr(getattr(parser, "_input", None), "_eofstack", ()))
        level = max(depth, now)          # levels opened and closed inside one chunk count for the whole chunk
        depth = now
        if level > max_depth:
            raise _EmlHeaderTooComplex(f"E-Mail zu tief verschachtelt (> {max_depth} Ebenen)")
        work += level * _count_lines(piece)
        if work > max_work:
            raise _EmlHeaderTooComplex(f"E-Mail zu tief verschachtelt (Zeilen x Ebenen > {max_work})")
    return parser.close()


def _repair_multiparts(msg, pol, data_len: int):
    """Boundary recovery for the message and every multipart below it (message/* parts are no multipart here: a nested
    mail is re-parsed, and repaired, by its own extract call). Returns ``(msg, top_broken)``: ``top_broken`` is True
    when ``msg`` itself is a multipart that could not be repaired (the caller imports its raw text + a stub).
    Bounded: at most ``_EML_MAX_RECOVERIES`` attempts per mail, at most ``_EML_MAX_RECOVERY_DEPTH`` nesting levels, and
    about ``_EML_RECOVERY_REPARSE_FACTOR`` re-parses of the mail's size in total (the bytes of the parts that are
    re-parsed are summed); each part is tried once.

    When recovery GIVES UP on one of those bounds (not when a part simply has no recoverable boundary) and the mail's
    own top level was a broken multipart, the repairs are dropped and the original is returned as ``top_broken``: the
    raw text + stub of the pre-recovery behaviour, never a mail with neither. A broken part below a sound top level
    that cannot be recovered stays a stub (``MIME-Struktur nicht lesbar``)."""
    attempts = 0
    spent = 0
    gave_up = False

    def attempt(part, level):
        nonlocal attempts, spent, gave_up
        payload = part.get_payload()
        if not isinstance(payload, str):
            return None
        if (attempts >= _EML_MAX_RECOVERIES or level >= _EML_MAX_RECOVERY_DEPTH
                or spent + len(payload) > _EML_RECOVERY_REPARSE_FACTOR * data_len):
            gave_up = True
            return None
        attempts += 1
        spent += len(payload)
        return _recover_multipart(part, pol)

    original = msg
    top_broken = False
    _fix_sloppy_multipart(msg)
    if _is_broken_multipart(msg):
        fixed = attempt(msg, 0)
        if fixed is None:
            top_broken = True
        else:
            msg = fixed
    stack = [(msg, 0)] if msg.get_content_maintype() == "multipart" and msg.is_multipart() else []
    while stack:
        parent, level = stack.pop()
        parts = parent.get_payload()
        for i, sub in enumerate(parts):
            if sub.get_content_maintype() != "multipart" and not _fix_sloppy_multipart(sub, not_multipart=True):
                continue
            if not sub.is_multipart():
                fixed = attempt(sub, level + 1)
                if fixed is None:
                    continue
                parts[i] = sub = fixed
            stack.append((sub, level + 1))
    if gave_up and _is_broken_multipart(original):
        return original, True
    return msg, top_broken


def extract_email_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO], convert_member: Optional[ConvertMember] = None,
                               *, _depth: int = 0, _budget: Optional["_Budget"] = None,
                               _folder_depth: int = 0) -> List[Dict[str, Any]]:
    """Extract an .eml (RFC 822) or Outlook .msg into the nested member structure: the body first, then attachments.

    Returns the nested structure: a list of nodes, each either a leaf ``{"name", "content": io.BytesIO}`` (a PDF) or
    a folder ``{"name", "children": [...]}``. A member that cannot be imported (unsupported, corrupt, too large)
    becomes a folder node "<name> – nicht importierbar (<reason>)" instead of aborting the import.

    ``convert_member`` is the host's converter (see :data:`ConvertMember`); without one only ``.pdf`` members pass.
    ``_depth``, ``_budget`` and ``_folder_depth`` are internal (recursion into nested containers): leave them unset.

    Raises ``ValueError`` (German message) for unreadable input or when a header/part limit is exceeded;
    .msg needs the optional packages olefile and compressed-rtf.
    """
    budget = _budget_for(_budget, convert_member)

    def _build_base_name(subject: Optional[str], date) -> str:
        subject = (subject or "E-Mail").strip()
        if hasattr(date, 'strftime'):
            date = date.strftime("%Y-%m-%d")
        date = str(date or "").strip()
        # ':' and '/' become '-' exactly as in 0.1.0, so mail names stay stable for hosts;
        # everything else (backslash, control/bidi characters, device names, length) is left
        # to the sanitizer.
        return _safe_leaf_name(f"{subject} {date}".replace(":", "-").replace("/", "-"), "Mail")

    def _convert_mail_body(content: Union[str, bytes], filename: str) -> Dict[str, Any]:
        try:
            if isinstance(content, str):
                content = content.encode("utf-8")
            elif not isinstance(content, bytes):
                content = str(content).encode("utf-8")
            return {"name": filename, "content": _check_pdf(_convert(budget, content, filename))}
        except (_InvalidPdf, _OutputTooLarge, _ConverterOutputInvalid) as e:
            return _not_importable(filename, reason=str(e))
        except Exception as e:
            return _not_importable(filename, reason=str(e) or "Konvertierung fehlgeschlagen")

    def _member_for_attachment(content: bytes, name: str, depth: int = _depth,
                               folder_depth: int = _folder_depth, charged: int = 0) -> Dict[str, Any]:
        # #12: a nested container attachment is recursed; otherwise convert to PDF.
        if _is_nestable(name):
            return _extract_nested_refunding(content, name, depth, budget, folder_depth, charged)
        try:
            return {"name": name, "content": _check_pdf(_convert(budget, content, name))}
        except Exception as e:
            logger.warning("Anhang nicht importierbar (%s)", type(e).__name__)  # never names or messages (PII)
            return _not_importable(name, reason=str(e) or "Konvertierung fehlgeschlagen")

    def _charge_rtf(specials: int) -> bool:
        """Work charge for decoding an RTF with ``specials`` tokens (~0.75 us each in pure Python); False when the
        work budget cannot pay it (the RTF is then 'zu komplex', nothing is charged)."""
        work = specials * _RTF_WORK_PER_SPECIAL
        if work > budget.work_remaining:
            return False
        budget.take_work(work)
        return True

    def _msg_children(message, depth: int, folder_depth: int) -> List[Dict[str, Any]]:
        """Body + attachments of one Outlook message (the file itself or an embedded message)."""
        out: List[Dict[str, Any]] = []
        base_name = _build_base_name(message.subject, message.date)
        att_stamp = _mail_stamp(message.date)
        uniq = _make_uniq()

        def _counted_stub(name: str, reason: str = "") -> None:
            # Stubs count as members like on the EML path (a node that exists is a member).
            if budget.can_take_member():
                budget.take_member()
            out.append(_not_importable(name, reason=reason))

        room = budget.read_room
        work_bound = budget.work_bound
        try:
            message.rtf_charge = _charge_rtf     # the de-encapsulation of an RTF is charged to the work budget
        except AttributeError:
            pass
        try:
            body = message.main_body(cap=room)
        except msg_reader.MsgTooCostly as e:      # refused BEFORE the work: nothing to charge to the work budget
            body = None
            _counted_stub(base_name, str(e))
        except msg_reader.MsgTooLarge:
            body = None
            # The failed read did decode up to the cap: charge that (bounded by the remaining work),
            # else repeated oversized bodies cost nothing.
            budget.take_work(min(max(0, room), max(0, budget.work_remaining)))
            _counted_stub(base_name, _WORK_MSG if work_bound else "zu groß")
        if body:
            ext, body_bytes = body
            # An RTF that failed to decode (too large) on the way to this body was still decoded up to the cap: charge once.
            overflow = getattr(message, "rtf_overflow", lambda: 0)()
            if overflow:
                budget.take_work(min(overflow, max(0, budget.work_remaining)))
            budget.take_work(len(body_bytes) + (getattr(message, "rtf_size", lambda: 0)() if ext != ".rtf" else 0))
            file_name = uniq(_safe_leaf_name(f"{base_name}{ext}", "Mail"))
            if not budget.can_take_member():  # member cap first (parity with zip/tar)
                out.append(_not_importable(file_name, reason="Limit überschritten"))
            elif ext == ".rtf" and getattr(message, "rtf_too_complex", lambda: False)():
                # No other body, and the de-encapsulation was refused for complexity: the raw RTF would only give the
                # converter a document it cannot make sense of (a stub without a reason): say why instead.
                budget.take_member()
                out.append(_not_importable(file_name, reason="RTF zu komplex"))
            else:
                budget.take_member()
                if not budget.would_exceed(len(body_bytes)):
                    budget.take_bytes(len(body_bytes))
                    out.append(_convert_mail_body(body_bytes, file_name))
                else:
                    out.append(_not_importable(file_name, reason="zu groß"))
        elif not out:
            _counted_stub(base_name)

        # A body was imported without its formatting: say so (not counted, so it never pushes out an attachment).
        lost = getattr(message, "formatting_lost", lambda: None)()
        if body and lost and body[0] != ".rtf":
            out.append(_not_importable(uniq(_safe_leaf_name(f"{base_name} (Formatierung)", "Mail")), reason=lost))

        # Anhänge
        for att in message.attachments():
            if not budget.can_take_member():
                out.append(_not_importable("Weitere Anhänge", reason="Limit überschritten"))
                break
            budget.take_member()  # every attachment node counts, stubs included
            fname = "Anhang"  # gebunden, bevor att-Zugriffe werfen können
            try:
                raw_name = att.name
                ctype = (getattr(att, "mime_type", None) or "").split(";")[0].strip().lower()
                if att.kind == "data":
                    # PR_ATTACH_MIME_TAG: same dispatch rules as the EML path; nameless: 'namenloser Anhang <Zeit>.<ext>' ('.bin' when
                    # the tag is missing or unknown), never a bare 'Anhang' that no dispatcher could recognise.
                    if not _has_name(raw_name):
                        raw_name = _nameless_name(att_stamp, ctype)
                    elif ctype:
                        raw_name = _name_for_ctype(raw_name, ctype)
                if att.kind == "embedded":
                    # Only the FINAL name is claimed ('Bericht' + embedded 'Bericht' -> 'Bericht', 'Bericht.msg').
                    cand = _safe_leaf_name(raw_name, "Anhang")
                    if not _is_nestable(cand):
                        display = att.display_name
                        if _has_name(display):
                            cand = _safe_leaf_name(display, "Anhang") + ".msg"
                        elif _has_name(raw_name):
                            cand += ".msg"
                        else:
                            cand = _nameless_name(att_stamp, "application/vnd.ms-outlook")
                    fname = uniq(cand)
                    out.append(_embedded_message(att, fname, depth, folder_depth))
                    continue
                fname = uniq(_safe_leaf_name(raw_name, "Anhang"))
                if att.kind != "data":
                    out.append(_not_importable(fname, reason=att.reason))
                elif att.size:
                    if not budget.fits(att.size):
                        out.append(_not_importable(fname, reason="zu groß"))
                    else:
                        data_att = att.read(cap=budget.read_room)
                        budget.take_work(len(data_att))
                        budget.take_bytes(len(data_att))  # nestable too; refunded only after a successful nested extract
                        out.append(_member_for_attachment(data_att, fname, depth, folder_depth,
                                                          len(data_att)))
                else:
                    out.append(_not_importable(fname, reason="leer"))
            except msg_reader.MsgTooCostly as e:
                out.append(_not_importable(fname, reason=str(e)))
            except Exception as e:
                logger.warning("MSG-Anhang konnte nicht gelesen werden (%s)", type(e).__name__)
                out.append(_not_importable(fname if fname else "Anhang", reason="nicht lesbar"))
        return out

    def _embedded_message(att, fname: str, depth: int, folder_depth: int) -> Dict[str, Any]:
        """An attached Outlook message is recursed into a folder of ITS body + attachments (extract-msg
        degraded it to "nicht importierbar"); same depth/budget rules as every nested container."""
        if depth + 1 > budget.max_depth or folder_depth + 1 >= _MAX_TOTAL_FOLDER_DEPTH:
            return _not_importable(fname, reason="zu tief verschachtelt")
        try:
            children = _msg_children(att.message(), depth + 1, folder_depth + 1)
        except Exception as e:
            return _not_importable(fname, reason=str(e) or "Nachricht nicht lesbar")
        return {"name": fname, "children": children}

    result = []

    data = _read_input(path_or_bytes, _budget is None)
    if _budget is None:
        budget.credit_input(len(data) * _MSG_COST_PER_INPUT_BYTE)

    # Routing: ein .msg ist ein CFB-Container — dessen Signatur entscheidet ZUERST.
    # Der Marker-Schnüffler allein leitete ein .msg fehl, sobald irgendwo in den
    # rohen Bytes b"From:" steht (z. B. "<b>From:</b>" im HTML-Rumpf einer
    # englischen Outlook-Antwort) — BytesParser erzeugt dann Müll statt der Mail.
    is_cfb = data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")

    # .eml
    if not is_cfb:
        if data.startswith(b"\xef\xbb\xbf"):   # a UTF-8 byte-order mark written by an editor: the header starts behind it
            data = data[3:]
        # Cheap pre-scan BEFORE the MIME tree is built: every part costs a boundary line
        # ('--...'); 100k parts are 0.5 MB of input but ~45 s of parsing.
        max_boundaries = 20 * budget.max_members
        # The parser splits lines on '\n', '\r' and '\r\n': count '\n--' and '\r--' ('\r\n--' has no '\r--').
        if data.count(b"\n--") + data.count(b"\r--") + data.startswith(b"--") > max_boundaries:
            raise ValueError(f"E-Mail enthält zu viele Teile (> {max_boundaries})")
        # Memory grows with the LINE count (stdlib parse + payload decode cost ~70-100 bytes per line, so tiny-line
        # bodies need 30-90x the input): bound it before parsing. 76-column base64 of 500 MB decoded is ~8.9M lines.
        lines = _count_lines(data)
        if lines > _EML_MAX_LINES:
            raise ValueError(f"E-Mail hat zu viele Zeilen (> {_EML_MAX_LINES})")
        _scan_eml_bytes(data)
        # The header guard sits where the stdlib parses: this mail's own header factory (and counter).
        pol = policy.default.clone(header_factory=_GuardedHeaderRegistry(budget))
        try:
            # Blank-line flood in a delivery-status part (armed by the real header only, charged to the shared cost).
            _check_delivery_status(data, budget)
            msg = _parse_eml(data, pol, lines)
            if not msg.keys():  # no header at all: not a mail (and not CFB) → garbage
                raise _NotAMail("Ungültige MSG-Datei")

            # multipart/* whose boundary the parser could not use (missing/empty/wrong/unquoted-special boundary,
            # start delimiter absent): the stdlib returns a NON-multipart message with the raw body as string payload.
            # First try to RECOVER the boundary from the delimiter lines in the body (no stub when that works);
            # otherwise deliver the raw text as the body (+ a stub) instead of an empty result.
            msg, mime_broken = _repair_multiparts(msg, pol, len(data))
            if mime_broken:
                msg.set_type("text/plain")
            _normalize_transfer_encodings(msg)

            # Kein From/Subject ins Log (PII) — nur dass das Parsing lief.
            logger.debug("EML-Parsing abgeschlossen")

            subject, date_header = msg["subject"], msg["date"]
            base_name = _build_base_name(subject, date_header)
            att_stamp = _mail_stamp(date_header)

            # Body extrahieren
            logger.debug("Suche Mail-Body mit Priorität (html, plain, rtf)")
            body_part = _pick_body(msg)
            if body_part is not None:     # NOT truthiness: a part without headers has len 0
                logger.debug("Body gefunden: Content-Type = %s", body_part.get_content_type())
            else:
                logger.warning("Kein Body gefunden")

            content_type = body_part.get_content_type() if body_part is not None else "text/plain"
            extension = {
                "text/html": ".html",
                "text/plain": ".txt",
                "text/rtf": ".rtf"
            }.get(content_type, ".txt")
            body_content = ""
            if body_part is not None:
                # The charset ladder of charsets.decode_text (get_content() would silently replace bad bytes).
                body_content = _part_text(body_part)

            # Nur Struktur protokollieren, nie den Mail-Inhalt (PII).
            logger.debug("Body-Länge: %d Zeichen", len(body_content))

            file_name = _safe_leaf_name(f"{base_name}{extension}", "Mail")

            logger.debug("Aufruf _convert_mail_body")

            # Bomb budget (shared): the body counts as a member + against the byte cap
            # (an oversized body alone can be a DoS). Check the member cap FIRST —
            # like zip/tar/attachments — so nested mails can't overshoot it.
            body_bytes = body_content.encode("utf-8") if isinstance(body_content, str) else (body_content or b"")
            if body_part is None:
                pass  # no body part: no phantom body node (attachments follow below)
            elif not budget.can_take_member():
                result.append(_not_importable(file_name, reason="Limit überschritten"))
            else:
                budget.take_member()
                if not budget.would_exceed(len(body_bytes)):
                    budget.take_bytes(len(body_bytes))
                    result.append(_convert_mail_body(body_content, file_name))
                else:
                    result.append(_not_importable(file_name, reason="zu groß"))

            alt_ids = set()  # text leaves of a multipart/alternative: other renderings of the body
            body_renderings: List[Any] = []  # the body's own alternative group, as _leaves meets it
            text_keys: set = set()  # _text_key of the body, its renderings and every text imported (filled lazily)
            keyed = [False]  # body keyed yet
            keyed_renderings: set = set()  # indexes into body_renderings already keyed
            body_path = set()  # ids of the body part and of every multipart above it
            if body_part is not None:
                parents: Dict[int, Any] = {}
                stack = [msg]
                while stack:
                    q = stack.pop()
                    if q.is_multipart():      # the payload list only: no header fetch, nothing charged twice
                        for sub in q.get_payload():
                            parents[id(sub)] = q
                            stack.append(sub)
                q = body_part
                while q is not None:
                    body_path.add(id(q))
                    q = parents.get(id(q))

            def _leaves(p):
                # Like walk(), but a message/rfc822 part is ONE leaf: its inner parts
                # must not be flattened into the top level.
                if p.get_content_maintype() == "multipart" and p.is_multipart():
                    if p.get_content_subtype() == "alternative":
                        texts = [s for s in p.iter_parts()
                                 if s.get_content_type() in ("text/plain", "text/html", "text/rtf")]
                        if id(p) in body_path:
                            alt_ids.update(id(s) for s in texts)
                            body_renderings.extend(s for s in texts if id(s) != id(body_part))
                        elif texts:
                            # Another group (a second message text after an attachment): its preferred rendering is
                            # a text part like any other, the rest are renderings of it. It used to vanish whole.
                            keep = min(texts, key=lambda s: ("text/html", "text/plain", "text/rtf").index(
                                s.get_content_type()))
                            alt_ids.update(id(s) for s in texts if s is not keep)
                    for sub in p.iter_parts():
                        yield from _leaves(sub)
                else:
                    yield p

            def _is_repeat(key: str, size: int) -> bool:
                """Is this text (``size`` characters) the body again, one of the body's renderings or a text imported
                before? A source is keyed once, and only when it is not far larger than the text (_REPEAT_SLACK)."""
                room = 4 * size + _REPEAT_SLACK
                if not keyed[0] and body_part is not None and len(body_content) <= room:
                    keyed[0] = True
                    text_keys.add(_text_key(body_content, content_type))
                for idx, r in enumerate(body_renderings):
                    if idx in keyed_renderings:
                        continue
                    try:
                        enc = r.get_payload()
                        if not isinstance(enc, (str, bytes)) or len(enc) > room:
                            continue
                        keyed_renderings.add(idx)
                        text_keys.add(_text_key(_part_text(r), r.get_content_type()))
                    except (_EmlHeaderTooComplex, RecursionError):
                        raise
                    except Exception:
                        keyed_renderings.add(idx)  # an unreadable rendering repeats nothing
                return key in text_keys

            def _is_cal_file(p):
                return (p.get_content_type() in ("text/calendar", "application/ics")
                        and bool(p.get_filename() or "attachment" in (p.get("Content-Disposition") or "").lower()))

            has_cal_file = None  # lazily: does the mail carry the invite as a real attachment?

            _uniq = _make_uniq({file_name} if body_part is not None else ())

            def _decoded(part):
                """(payload bytes, stub reason when there are none): undecodable parts degrade to a stub."""
                try:
                    return part.get_payload(decode=True), "leer"
                except (_EmlHeaderTooComplex, RecursionError):
                    raise      # a refused CTE fetch would be repeated by every further part: end the mail
                except Exception:
                    return None, "nicht lesbar"

            def _add_leaf(content, fname: str, empty_reason: str = "leer") -> None:
                fname = _uniq(fname)
                budget.take_member()
                if not content:  # zero-byte / undecodable: stub instead of vanishing
                    result.append(_not_importable(fname, reason=empty_reason))
                # Refuse before converting: an oversized part must not push the
                # running total past the cap (mirrors the zip/tar early-abort).
                elif not budget.fits(len(content)):
                    result.append(_not_importable(fname, reason="zu groß"))
                else:
                    budget.take_work(len(content))
                    # Charged BEFORE any nested extract (refunded only after it opened
                    # as a real container), so junk named like a container pays.
                    budget.take_bytes(len(content))
                    result.append(_member_for_attachment(content, fname, charged=len(content)))

            # After a SUCCESSFUL boundary recovery the text before the first and after the last delimiter is data, not
            # the usual 'This is a multi-part message' filler of a sound multipart: non-blank text becomes a leaf.
            recovered = [q for q in msg.walk() if getattr(q, "_gwg_recovered", False)]

            def _add_recovered_text(attr: str, fname: str) -> None:
                for q in recovered:
                    text = getattr(q, attr, None)
                    if isinstance(text, str) and text.strip():
                        if not budget.can_take_member():
                            result.append(_not_importable("Weitere Teile", reason="Limit überschritten"))
                            return
                        _add_leaf(text.strip().encode("utf-8", "surrogateescape"), fname)

            _add_recovered_text("preamble", "Vorspann.txt")

            # Anhänge + eingebettete Bilder
            after_attachment = False
            for part in _leaves(msg):
                try:
                    if part is body_part:
                        continue
                    # Content-free technical parts (signatures, delivery reports) without a file name
                    # are no documents: no stub, no member.
                    if not part.get_filename() and part.get_content_type() in _TECHNICAL_CTYPES:
                        continue
                    if not budget.can_take_member():
                        result.append(_not_importable("Weitere Teile", reason="Limit überschritten"))
                        break

                    disp = (part.get("Content-Disposition") or "").lower()
                    fname = part.get_filename()
                    # routing follows 'a file name is declared', naming follows 'something usable is left of it'
                    named = _has_name(fname)
                    if fname:
                        fname = _safe_leaf_name(fname, "Anhang")
                    maintype = part.get_content_maintype()
                    ctype = part.get_content_type()

                    after_attachment = (after_attachment or maintype not in ("text", "multipart")
                                        or bool(fname) or "attachment" in disp)
                    if ctype == "message/rfc822":
                        # Attached mail: hand the inner message over as a nested .eml container.
                        inner = part.get_payload(0) if part.is_multipart() else None
                        try:
                            content = _verbatim_bytes(inner) if inner is not None else None
                        except Exception:
                            content = None
                        cte = str(part.get("Content-Transfer-Encoding") or "").strip().lower()
                        if content is not None and inner is not None and not inner.keys() and cte == "base64":
                            try:
                                content = base64.b64decode(content)
                            except ValueError:
                                pass  # not base64 after all: hand it over as it is
                        elif content is not None and cte == "quoted-printable" and _looks_quoted_printable(inner, content):
                            # RFC 2046 forbids it, some gateways do it: the parser read the still-encoded text
                            # ('=3D' in every parameter, soft line breaks).
                            content = quopri.decodestring(content)
                        if not named:
                            subj = str(inner["subject"] or "") if inner is not None else ""
                            fname = (_safe_leaf_name(subj, "Anhang") if _has_name(subj)
                                     else _nameless_name(att_stamp, ctype))
                        if not fname.lower().endswith(".eml"):
                            fname += ".eml"
                        _add_leaf(content, fname)
                    elif "attachment" in disp or (fname and not (maintype == "image" and "inline" in disp)):
                        content, why = _decoded(part)
                        _add_leaf(content, _name_for_ctype(fname, ctype) if named
                                  else _nameless_name(att_stamp, ctype), why)
                    elif maintype == "image":
                        cid = (part.get("Content-ID") or "").strip("<>")
                        if named:
                            fname = _name_for_ctype(fname, ctype)
                        else:
                            fname = _nameless_name(att_stamp, ctype)
                        content, why = _decoded(part)
                        _add_leaf(content, fname, why)
                    elif maintype not in ("multipart", "text"):
                        # No filename, no disposition (e.g. bare application/pdf): an attachment named
                        # after its content type; stubbed only when empty / undecodable.
                        content, why = _decoded(part)
                        _add_leaf(content, _nameless_name(att_stamp, ctype), why)
                    elif maintype == "multipart":
                        # nested multipart whose boundary is unusable (is_multipart() False): a stub, not silence
                        budget.take_member()
                        result.append(_not_importable(_uniq("Anhang"), reason="MIME-Struktur nicht lesbar"))
                    elif maintype == "text" and not (
                            id(part) in alt_ids
                            or (ctype in ("text/plain", "text/html", "text/rtf") and ctype != content_type
                                and not after_attachment)):
                        # Nameless text leaf: renderings of the body are the text leaves of a multipart/alternative,
                        # and plain/html/rtf of another type than the body that stand before the first attachment
                        # (mailers that use multipart/mixed for it). Further plain/html text (Apple Mail splits the body
                        # around attachments, list footers) is imported unless it only repeats the body or is blank;
                        # other text types (calendar, vCard, csv, rtf ...) get a stub.
                        if ctype in ("text/plain", "text/html"):
                            text = _part_text(part)
                            key = _text_key(text, ctype)
                            if not key or _is_repeat(key, len(text)):
                                continue  # blank or the body again: nothing is lost
                            text_keys.add(key)
                            _add_leaf(text.encode("utf-8", "surrogateescape"), _nameless_name(att_stamp, ctype))
                            continue
                        if ctype == "text/calendar":
                            if has_cal_file is None:
                                has_cal_file = any(_is_cal_file(q) for q in _leaves(msg))
                            if has_cal_file:
                                continue  # the invite is also attached as a real file: no phantom stub
                        budget.take_member()
                        why_nameless = ("Kalendereintrag" if ctype == "text/calendar"
                                        else "Kontakt (vCard)" if ctype in ("text/vcard", "text/x-vcard")
                                        else "kein Dateiname")
                        result.append(_not_importable(
                            _uniq(_nameless_name(att_stamp, ctype)), reason=why_nameless))
                except (_EmlHeaderTooComplex, RecursionError):
                    raise
                except Exception as e:
                    logger.warning("Mail-Teil nicht lesbar (%s)", type(e).__name__)
                    budget.take_member()
                    result.append(_not_importable(_uniq("Anhang"), reason="Teil nicht lesbar"))
            _add_recovered_text("epilogue", "Nachspann.txt")
            if mime_broken and budget.can_take_member():
                budget.take_member()
                result.append(_not_importable(_uniq("MIME-Struktur"), reason="MIME-Struktur nicht lesbar"))
        except _NotAMail as e:
            raise ValueError("Ungültige MSG-Datei") from e
        except _EmlHeaderTooComplex as e:
            raise ValueError(str(e)) from e
        except RecursionError:
            logger.warning("[extract_email_to_structure] MIME-Struktur zu tief verschachtelt")
            result.append(_not_importable("Unbekannte E-Mail", reason="MIME-Struktur zu tief verschachtelt"))
        except Exception as e:
            # Type only: exception messages and tracebacks can carry names/payload (PII).
            logger.error("[extract_email_to_structure] Ausnahme beim Parsen der EML (%s)", type(e).__name__)
            result.append(_not_importable("Unbekannte E-Mail", reason="nicht lesbar"))

    # .msg
    else:
        try:
            message = msg_reader.open_msg(data, meter=budget.msg_meter)
            try:
                result.extend(_msg_children(message, _depth, _folder_depth))
            finally:
                getattr(message, "close", lambda: None)()
        except msg_reader.MsgTooCostly as e:       # the reason reaches the user (a stub when nested)
            logger.warning("MSG-Datei abgelehnt (%s)", type(e).__name__)
            raise ValueError(f"MSG-Datei: {e}") from e
        except Exception as e:
            # Ursache mitgeben (Log + __cause__) — "Ungültige MSG-Datei" allein ließ
            # den eigentlichen Fehler (defekter CFB, Reader-Bug) unsichtbar.
            logger.warning("MSG-Parsing fehlgeschlagen (%s)", type(e).__name__)
            if not msg_reader.AVAILABLE:
                raise ValueError("MSG-Unterstützung nicht installiert (optionale Pakete olefile, compressed-rtf)") from e
            raise ValueError("Ungültige MSG-Datei") from e

    return result
