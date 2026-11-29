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
- compressed tar streams per tar (``_MAX_TAR_STREAMS``) and EML pre-scan limits (``_EML_*``).
"""

import io
import logging
import mimetypes
import os
import re
import stat
import struct
import unicodedata
import zipfile
from email import policy
from email.parser import BytesParser
from typing import Any, Callable, Dict, List, Optional, Union

from . import msg_reader
from .limits import (BOMB_CAP_BYTES, BOMB_CAP_ENTRIES, ZIP_RATIO_REFUSAL,
                     ZIP_SUSPECT_MEMBER_BYTES, ZIP_SUSPECT_RATIO, unsupported_zip_member)

logger = logging.getLogger("belegtool_archives")

#: ``convert_member(content, name) -> PDF bytes | io.BytesIO``; raises on failure.
ConvertMember = Callable[[bytes, str], Union[bytes, io.BytesIO]]


def _default_convert_member(content: bytes, name: str) -> io.BytesIO:
    """Fallback without a host converter: only PDFs pass through."""
    if os.path.splitext(name or "")[1].lower() != ".pdf":
        raise ValueError("kein Konverter für dieses Format")
    return io.BytesIO(content)


class _OutputTooLarge(ValueError):
    """The converter's output does not fit the remaining budget: THIS member degrades to a stub."""


def _convert(budget: "_Budget", content: bytes, name: str) -> io.BytesIO:
    """Run the converter and charge the output that is retained in the result tree: the part beyond the input
    (which is already charged), so a PDF passed through unchanged costs nothing extra. Work is charged either way."""
    out = (budget.convert_member or _default_convert_member)(content, name)
    out = out if isinstance(out, io.BytesIO) else io.BytesIO(out)
    delta = max(0, out.getbuffer().nbytes - len(content))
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


# Schutz vor Bomben / riesigen Containern — shared across ALL container paths
# (zip, tar AND email): cap the number of members/parts processed and a running
# total of decoded bytes.
_ARCHIVE_MAX_UNCOMPRESSED_BYTES = BOMB_CAP_BYTES  # 500 MB
_ARCHIVE_MAX_MEMBERS = BOMB_CAP_ENTRIES
# NEVER-refunded work limit: total bytes inflated/read anywhere in the tree may reach
# _ARCHIVE_WORK_FACTOR x the byte cap (refunds of valid nested containers must not let
# SIBLING containers reuse the byte budget over and over).
_ARCHIVE_WORK_FACTOR = 4
_WORK_MSG = "Gesamtmenge entpackter Daten überschreitet das Limit"

# Cap for the RAW input container (read fully into memory before any guard runs):
# factor x the byte cap, read lazily so a monkeypatched byte cap applies. Enforced at the
# top-level entry only; nested containers are already bounded by the shared budget.
_ARCHIVE_MAX_INPUT_BYTES_FACTOR = 2

# Longest leaf name we ever produce for mail parts (the extension survives truncation).
_MAX_LEAF_NAME = 150
_MAX_KEPT_EXT = 10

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

# Member extensions that are themselves containers — recursed into, not converted.
_NESTABLE_EXTS = {".zip", ".tar", ".tgz", ".tbz2", ".tbz", ".txz", ".eml", ".msg"}
# Multi-part tar names whose last extension ('.gz') alone is NOT a container (a bare .gz is not a tar).
_TAR_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz")


def _fmt_size(n: int) -> str:
    """Human unit for limit messages (small test/host caps must not read "0 MB")."""
    if n >= 1024 * 1024:
        return f"{n // (1024 * 1024)} MB"
    if n >= 1024:
        return f"{n // 1024} KB"
    return f"{n} Bytes"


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


def _cap_name(name: str, extra: int = 0) -> str:
    """Cap ``name`` at _MAX_LEAF_NAME - ``extra`` characters, keeping a short extension."""
    limit = max(1, _MAX_LEAF_NAME - extra)
    if len(name) <= limit:
        return name
    stem, ext = os.path.splitext(name)
    if not stem or not ext or len(ext) > _MAX_KEPT_EXT or len(ext) >= limit:
        return name[:limit].rstrip(" .") or name[:limit]
    return stem[:limit - len(ext)].rstrip(" .") + ext


_RESERVED_DEVICE = re.compile(r"^(CON|PRN|AUX|NUL|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3])$", re.IGNORECASE)
# a bare extension, incl. the multi-part archive extensions that dispatch as containers ('.tar.gz' -> '_.tar.gz')
_BARE_EXT = re.compile(r"^\.+((?i:tar\.(?:gz|bz2|xz))|[A-Za-z0-9]{1,10})$")
_STRIP_CATEGORIES = {"Cc", "Cf", "Zl", "Zp"}


def _safe_leaf_name(name: Any, fallback: str) -> str:
    """One safe LEAF name (EML/MSG/ZIP/TAR): no control/format characters (Cc, Cf incl. bidi
    overrides and zero-width, Zl, Zp), no path separators or ':' (replaced by '_', never turned
    into folders), no trailing dots/spaces or leading spaces, at most _MAX_LEAF_NAME characters;
    a bare extension ('.zip') becomes ``fallback`` + extension so dispatch keeps working
    (EML/MSG pass 'Anhang' -> 'Anhang.zip'; ZIP/TAR members pass '_' -> '_.zip'); lone
    surrogates (tarfile surrogateescape names) become '_';
    Windows device names (CON, NUL, COM1, COM¹ ...) get a '_' prefix; unusable -> ``fallback``."""
    text = "" if name is None else str(name)
    text = "".join(("_" if "\ud800" <= c <= "\udfff" else c) for c in text
                   if unicodedata.category(c) not in _STRIP_CATEGORIES and c != "\x85")
    text = re.sub(r"[/\\:]", "_", text).lstrip(" ").rstrip(" .")
    m = _BARE_EXT.match(text)
    if m:
        text = f"{fallback}.{m.group(1)}"
    else:
        text = text.lstrip(".").lstrip(" ")
    if not text:
        return fallback
    if _RESERVED_DEVICE.match(text.split(".", 1)[0].rstrip(" ")):
        text = "_" + text
    return _cap_name(text) or fallback


def _make_uniq(initial=()):
    """Per-container name de-duplicator: case-insensitive, Unicode-normalised (NFC), first
    spelling wins: 'Bild.png' + 'BILD.png' -> 'Bild.png', 'BILD (2).png'. Always a safe leaf."""
    def key(n: str) -> str:
        return unicodedata.normalize("NFC", n).casefold()

    used = {key(u) for u in initial}

    def uniq(name: str) -> str:
        name = _safe_leaf_name(name, "Anhang")
        if key(name) not in used:
            used.add(key(name))
            return name
        i = 2
        while True:
            suffix = f" ({i})"
            stem, ext = os.path.splitext(_cap_name(name, len(suffix)))
            cand = f"{stem}{suffix}{ext}"
            if key(cand) not in used:
                break
            i += 1
        used.add(key(cand))
        return cand
    return uniq


class _ArchiveTooLarge(ValueError):
    """Tatsächlich entpackte Archivgröße überschreitet das Limit (Bomben-Schutz).
    Eigener Typ, damit der Per-Member-Catch ihn nicht verschluckt."""


class _NotAMail(Exception):
    """Non-CFB input without any RFC 822 header."""


class _Budget:
    """Bomb budget shared across every nesting level of one import.

    Tracks actually-decoded bytes and the number of materialized members so that
    nested containers add to the SAME running totals instead of each getting a
    fresh cap (which would let a tree of small archives compound far past the
    intended limit). Constructed once at the top level from the current module
    constants (so the bomb-guard tests' monkeypatching still applies) and threaded
    unchanged into every recursive call.
    """

    def __init__(self, max_bytes: int, max_members: int, max_depth: int,
                 convert_member: Optional[ConvertMember] = None):
        self.convert_member = convert_member
        self.max_bytes = max_bytes
        self.max_members = max_members
        self.max_depth = max_depth
        self.bytes = 0
        self.members = 0
        # Read lazily from the module (monkeypatchable) at construction, like max_bytes.
        self.max_work = _ARCHIVE_WORK_FACTOR * max_bytes
        self.work = 0  # total inflated/read bytes, never refunded

    @property
    def bytes_remaining(self) -> int:
        return self.max_bytes - self.bytes

    @property
    def work_remaining(self) -> int:
        return self.max_work - self.work

    @property
    def read_room(self) -> int:
        """Cap for ONE read: the smaller of the byte budget and the work budget."""
        return min(self.bytes_remaining, self.work_remaining)

    @property
    def work_bound(self) -> bool:
        """True when the work limit (not the byte budget) is the binding one."""
        return self.work_remaining < self.bytes_remaining

    def take_work(self, n: int) -> None:
        self.work += max(0, n)

    def fits(self, n: int) -> bool:
        return not self.would_exceed(n) and self.work + n <= self.max_work

    def can_take_member(self) -> bool:
        return self.members < self.max_members

    def take_member(self) -> None:
        self.members += 1

    def would_exceed(self, n: int) -> bool:
        return self.bytes + n > self.max_bytes

    def take_bytes(self, n: int) -> None:
        # Negative n refunds (a failed read settles to what was really inflated).
        self.bytes = max(0, self.bytes + n)

    def refund(self, charged: int) -> None:
        """Give back what ONE member was charged (never more than that, never below 0)."""
        self.bytes = max(0, self.bytes - max(0, charged))


def _new_budget(convert_member: Optional[ConvertMember] = None) -> "_Budget":
    # Read the module constants at call time so monkeypatched caps take effect.
    return _Budget(_ARCHIVE_MAX_UNCOMPRESSED_BYTES, _ARCHIVE_MAX_MEMBERS, _ARCHIVE_MAX_DEPTH,
                   convert_member)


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


class _ContainerNode(dict):
    """Folder node that stands for a nested container member ('x.zip'); a plain dict for every
    consumer, but never a merge target for a same-named path folder ('x.zip/a.pdf')."""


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


# Guard the folder depth built from a single member path. A crafted member name
# (zip names allow up to 64 KB) like "a/a/.../x.pdf" would otherwise spawn thousands
# of nested folder nodes from ONE member — amplification the byte/member bomb caps
# don't catch — and could blow the recursion limit in from_recursive_array. Beyond
# the cap the overflow collapses back into the leaf name (no data lost, depth bounded).
_MAX_PATH_DEPTH = 24

# A bare drive-letter path segment ("C:", "d:") — dropped when building folder nodes.
_DRIVE_SEG = re.compile(r"^[A-Za-z]:$")


def _is_os_metadata(name: str) -> bool:
    """macOS archive noise: the __MACOSX resource-fork tree, AppleDouble '._*' sidecars, .DS_Store."""
    parts = [p for p in re.split(r"[/\\]+", str(name)) if p]
    if not parts:
        return False
    return "__MACOSX" in parts or parts[-1].startswith("._") or parts[-1] == ".DS_Store"


def _split_member_path(name: str, max_parts: int = _MAX_PATH_DEPTH):
    """Split an archive member path into (folder_parts, basename). Honors both
    POSIX and Windows separators. ``"rechnungen/2024/beleg.pdf"`` →
    ``(["rechnungen", "2024"], "beleg.pdf")``; a bare name → ``([], name)``.
    Folder depth is capped at ``max_parts`` (≤ ``_MAX_PATH_DEPTH``; the caller
    lowers it when the TOTAL import depth budget runs low — overflow folds into
    the name).
    Traversal-style segments from a hostile member name (``.``, ``..``, a bare drive
    letter like ``C:``) are dropped so they can't become folder nodes named ``..``;
    the tree is in-memory only, so this is cosmetic hardening, not a path-write fix."""
    parts = [p for p in (name or "").replace("\\", "/").split("/")
             if p and p not in (".", "..") and not _DRIVE_SEG.match(p)]
    if not parts:
        # Nothing usable survived sanitizing ('..', 'C:', '') → a safe placeholder leaf so
        # the member still imports under some name instead of vanishing.
        return [], "_"
    cap = max(1, min(_MAX_PATH_DEPTH, max_parts))
    if len(parts) > cap:
        return parts[:cap - 1], "_".join(parts[cap - 1:])
    return parts[:-1], parts[-1]


class _MemberNamer:
    """Sanitizes folder/leaf names of one ZIP/TAR container and de-duplicates leaves per folder."""

    def __init__(self) -> None:
        self._per_folder: Dict[tuple, Callable[[str], str]] = {}
        self._spelling: Dict[tuple, str] = {}  # folder path key -> first spelling wins

    def name(self, raw: str, max_parts: int):
        folders, base = _split_member_path(raw, max_parts)
        folders = [_safe_leaf_name(f, "_") for f in folders]
        key = tuple(unicodedata.normalize("NFC", f).casefold() for f in folders)
        # Same NFC+casefold key as the leaf de-dup: 'A/x.pdf' + 'a/y.pdf' share ONE folder
        # (first spelling), so leaves of one logical folder are de-duplicated together.
        folders = [self._spelling.setdefault(key[:i + 1], f) for i, f in enumerate(folders)]
        uniq = self._per_folder.get(key)
        if uniq is None:
            uniq = self._per_folder[key] = _make_uniq()
        return folders, uniq(_safe_leaf_name(base, "_"))


def _sibling_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


class _Siblings(list):
    """Children list of one parent that indexes its names (NFC+casefold) so sibling names stay
    unique in O(1) per insert: ``keys`` = every claimed name, ``plain`` = merge-target folders
    (also under the name they were first requested with, after a rename)."""

    def __init__(self) -> None:
        super().__init__()
        self.keys: set = set()
        self.plain: Dict[str, Dict[str, Any]] = {}


def _claim_name(children: List[Dict[str, Any]], name: str, leaf: bool) -> str:
    """A name free among the siblings (second arrival gets ' (2)'; leaves keep their extension)."""
    keys = children.keys if isinstance(children, _Siblings) else {_sibling_key(c.get("name", "")) for c in children}
    cand, i = name, 1
    while _sibling_key(cand) in keys:
        i += 1
        if leaf:
            stem, ext = os.path.splitext(_cap_name(name, len(f" ({i})")))
            cand = f"{stem} ({i}){ext}"
        else:
            cand = f"{name} ({i})"
    if isinstance(children, _Siblings):
        children.keys.add(_sibling_key(cand))
    return cand


def _ensure_folder(children: List[Dict[str, Any]], folder_name: str) -> Dict[str, Any]:
    """Find an existing PLAIN folder dict named ``folder_name`` in ``children`` (so siblings
    merge under one folder), else create and append one. Nested-container nodes and leaves are
    never merge targets: a colliding folder gets a distinct name ('x.zip (2)'), whichever of the
    two arrived first. Returns the folder."""
    if isinstance(children, _Siblings):
        found = children.plain.get(_sibling_key(folder_name))
        if found is not None:
            return found
        name = _claim_name(children, folder_name, False)
        folder = {"name": name, "children": _Siblings()}
        children.append(folder)
        children.plain[_sibling_key(folder_name)] = folder
        children.plain[_sibling_key(name)] = folder
        return folder
    name = folder_name
    i = 1
    while True:
        for c in children:
            if "children" in c and c.get("name") == name and not isinstance(c, _ContainerNode):
                return c
        if not any(c.get("name") == name for c in children):
            break
        i += 1
        name = f"{folder_name} ({i})"
    folder = {"name": name, "children": []}
    children.append(folder)
    return folder


def _insert_by_path(root_children: List[Dict[str, Any]], folder_parts: List[str],
                    node: Dict[str, Any]) -> None:
    """Place ``node`` under the nested folders named by ``folder_parts`` (created /
    merged on demand), so an archive's own subfolders become real folder nodes
    instead of a path baked into the leaf name. The node's name is made unique among its
    siblings (folders, containers and leaves alike)."""
    cur = root_children
    for part in folder_parts:
        cur = _ensure_folder(cur, part)["children"]
    if isinstance(cur, _Siblings):
        node["name"] = _claim_name(cur, node["name"], "content" in node)
    cur.append(node)


def _declared_zip_entries(data: bytes) -> Optional[int]:
    """Total entry count declared by the End-Of-Central-Directory record (zip64 aware), read
    BEFORE ``ZipFile`` builds one ZipInfo per entry. None when no EOCD is found."""
    tail_start = max(0, len(data) - (1 << 16) - 22)
    i = data.rfind(b"PK\x05\x06", tail_start)
    if i < 0 or i + 22 > len(data):
        return None
    total = struct.unpack_from("<H", data, i + 10)[0]
    # CPython's zipfile uses the zip64 record whenever a zip64 locator sits right before the EOCD,
    # whatever the classic count says: so do we (the larger of both is the declared count).
    if i >= 20 and data[i - 20:i - 16] == b"PK\x06\x07":
        rec = struct.unpack_from("<Q", data, i - 20 + 8)[0]  # offset of the zip64 EOCD record
        if 0 <= rec <= len(data) - 56 and data[rec:rec + 4] == b"PK\x06\x06":
            total = max(total, struct.unpack_from("<Q", data, rec + 32)[0])
    return total


def extract_zip_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO], convert_member: Optional[ConvertMember] = None,
                             *, _depth: int = 0, _budget: Optional["_Budget"] = None,
                             _folder_depth: int = 0) -> List[Dict[str, Any]]:
    result = _Siblings()
    budget = _budget_for(_budget, convert_member)

    namer = _MemberNamer()
    data = _read_input(path_or_bytes, _budget is None)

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
            members = [info for info in infos if not info.filename.endswith("/")
                       and not _is_os_metadata(info.filename)]

            # Per-container cheap pre-checks against ZIP-Bomben (declared sizes).
            if len(members) > budget.max_members:
                raise ValueError(
                    f"ZIP-Archiv enthält zu viele Einträge ({len(members)} > {budget.max_members})."
                )
            total_uncompressed = sum(info.file_size for info in members)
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
                    info.filename, _MAX_TOTAL_FOLDER_DEPTH - _folder_depth)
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
                # bzip2/LZMA members decompress UNBOUNDED before any read cap applies
                # (CPython zipfile) — refuse them instead of trusting the declared size.
                unsafe = unsupported_zip_member(info)
                if unsafe:
                    _insert_by_path(result, folders, _not_importable(base, reason=unsafe))
                    continue
                # S-5: huge declared member + absurd ratio -> degrade THIS member (nothing
                # is inflated). Cheap pre-filter on the DECLARED sizes only; the real bound
                # is the actual-read budget below. Thresholds are read at call time.
                if (info.file_size > ZIP_SUSPECT_MEMBER_BYTES
                        and info.file_size > ZIP_SUSPECT_RATIO * max(info.compress_size, 1)):
                    _insert_by_path(result, folders, _not_importable(base, reason=ZIP_RATIO_REFUSAL))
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
                            chunks = None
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
                        chunks = None  # drop the pieces before the next member is read
                except _ArchiveTooLarge:
                    raise
                except Exception as e:
                    _insert_by_path(result, folders, _not_importable(base, reason=str(e)))
                    continue
                node = _member_result(
                    content, base, _depth, budget, _folder_depth + len(folders), charged)
                content = None  # a refunded container must not stay alive
                _insert_by_path(result, folders, node)
    except (zipfile.BadZipFile, NotImplementedError, RecursionError) as e:
        raise ValueError("Ungültiges ZIP-Archiv") from e

    return result


def _tar_decompressor_factory(head: bytes):
    """Factory for the matching decompressor, or None for plain tar. The bz2 check
    is STRICT (level digit + block magic "1AY&SY"): a plain tar whose first member
    is named "BZh9_…" must not be mistaken for bzip2."""
    if head.startswith(b"\x1f\x8b"):
        import zlib
        return lambda: zlib.decompressobj(wbits=47)  # gzip container
    if (head.startswith(b"BZh") and head[3:4].isdigit() and head[3:4] != b"0"
            and head[4:10] == b"1AY&SY"):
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
            e.partial = bytes(out)  # so the caller can charge what was already inflated
            raise
        out += chunk
        if dec.eof:
            return bytes(out), False, pos + len(piece) - len(dec.unused_data)
        tail = getattr(dec, "unconsumed_tail", None)
        pos += len(piece) - (len(tail) if tail else 0)
        if not chunk and pos >= n and not tail:
            return bytes(out), True, pos  # no progress, nothing pending → truncated


def _inflate_tar_stream(data: bytes, budget: "_Budget"):
    """A gz/bz2/xz-compressed tar stream, inflated bounded by the remaining
    budget. Returns ``(tar_bytes, compressed)``. A compressed stream is charged ONCE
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
    make = _tar_decompressor_factory(data[:10])
    if make is None:
        return data, False
    limit = budget.read_room
    work_bound = budget.work_bound
    out = bytearray()
    mv = memoryview(data)
    pos = 0
    streams = 0
    while True:
        streams += 1
        budget.take_work(_STREAM_WORK_COST)  # empty members inflate 0 bytes: charge per stream
        if streams > _MAX_TAR_STREAMS:
            budget.take_bytes(len(out))
            raise ValueError("Ungültiges TAR-Archiv (zu viele Datenströme)")
        dec = make()
        try:
            part, truncated, pos = _inflate_one_stream(dec, mv, pos, limit - len(out))
        except _ArchiveTooLarge:
            raise
        except Exception as e:
            # Charge the work already done before failing (else N corrupt .tgz inflate for free).
            done = min(len(out) + len(getattr(e, "partial", b"")), limit)
            budget.take_bytes(done)
            budget.take_work(done)
            raise ValueError("Ungültiges TAR-Archiv") from e
        out += part
        if len(out) > limit:
            # Overflow: the inflation work counts, but must not fill the BYTE budget
            # (later tiny valid members would degrade); only the work counter pays.
            budget.take_work(len(out))
            if work_bound:
                raise _ArchiveTooLarge(f"TAR-Archiv: {_WORK_MSG} ({_fmt_size(budget.max_work)}).")
            raise _ArchiveTooLarge(
                f"TAR-Archiv überschreitet beim Entpacken das Limit von "
                f"{_fmt_size(budget.max_bytes)}.")
        if truncated:
            budget.take_bytes(len(out))
            budget.take_work(len(out))
            raise ValueError("Ungültiges TAR-Archiv (unvollständig komprimiert)")
        if pos >= len(mv) or _tar_decompressor_factory(bytes(mv[pos:pos + 10])) is None:
            break  # drained (trailing bytes, if any, are the tar parser's problem)
    # Success: charge the inflated stream once (nested tgz with zero padding must
    # not inflate beyond the cap for free); members are then not charged again.
    budget.take_bytes(len(out))
    budget.take_work(len(out))
    return bytes(out), True


def extract_tar_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO], convert_member: Optional[ConvertMember] = None,
                             *, _depth: int = 0, _budget: Optional["_Budget"] = None,
                             _folder_depth: int = 0) -> List[Dict[str, Any]]:
    import tarfile
    result = _Siblings()
    budget = _budget_for(_budget, convert_member)

    namer = _MemberNamer()
    data = _read_input(path_or_bytes, _budget is None, lenient=True)

    try:
        data, compressed = _inflate_tar_stream(data, budget)
    except _ArchiveTooLarge as e:
        raise ValueError(str(e)) from e

    try:
        # PLAIN tar only: the stream above is already inflated; auto-detection
        # ("r:*") would inflate a still-compressed inner layer UNBOUNDED again.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            # Only regular files count toward max_members (like zip, which skips
            # directories); a separate, larger walk guard bounds non-file entries.
            file_members = []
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
                # links become a visible stub below (never opened or followed); dirs/FIFOs/devices stay skipped
                if (m.isfile() or m.islnk() or m.issym()) and not _is_os_metadata(m.name):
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
                folders, base = namer.name(
                    member.name, _MAX_TOTAL_FOLDER_DEPTH - _folder_depth)
                if not budget.can_take_member():
                    result.append(_not_importable("Weitere Einträge", reason="Limit überschritten"))
                    break
                budget.take_member()
                if not member.isfile():  # hard / symbolic link: placeholder only, the target is never touched
                    _insert_by_path(result, folders, _not_importable(base, reason="Verknüpfung"))
                    continue
                if budget.read_room + stream_credit <= 0:  # spent budget degrades, never aborts
                    _insert_by_path(result, folders, _not_importable(base, reason="Limit überschritten"))
                    continue
                try:
                    f = tf.extractfile(member)
                    if f is None:
                        _insert_by_path(result, folders, _not_importable(base))
                        continue
                    remaining = budget.read_room + stream_credit
                    work_bound = budget.work_bound
                    content = f.read(remaining + 1)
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
                    content = None
                    _insert_by_path(result, folders, node)
                except _ArchiveTooLarge:
                    raise
                except Exception as e:
                    _insert_by_path(result, folders, _not_importable(base, reason=str(e)))

            # Data behind the first end-of-archive marker (a second tar appended, tar + NUL block + tar) is
            # never parsed: say so instead of dropping it silently. A pure-NUL tail is normal block padding.
            if _RE_NON_NUL.search(data, tf.offset) is not None:
                if budget.can_take_member():
                    budget.take_member()
                result.append(_not_importable("<Weitere Daten nach Archivende>", reason="ignoriert"))
    except (tarfile.TarError, RecursionError, RuntimeError) as e:
        # RecursionError (hundreds of chained LongLink/PAX headers make tf.next() recurse)
        # is a RuntimeError subclass; nested containers degrade through _extract_nested.
        raise ValueError("Ungültiges TAR-Archiv") from e

    return result


# One header group (a 'Name: value' line plus its folded continuation lines). The stdlib header parser is quadratic in
# the size of a group (parameter lists, folded values, whitespace-only continuation lines), however the group is
# folded, but only for the fields our code parses structurally (names below). Address lists (To/Cc/From) and
# References are never parsed by us: they only get a sanity bound.
_EML_MAX_HEADER_GROUP = 64 * 1024           # parsed fields: content-*, mime-version, subject, date, message-id
_EML_MAX_OTHER_HEADER_GROUP = 1024 * 1024   # every other field
_EML_PARSED_PREFIXES = (b"content-", b"mime-version", b"subject", b"date", b"message-id")
# The stdlib structured-header parser is quadratic in the number of ';' parameters, and the per-group size cap does
# not bound the TOTAL cost over many parts. Legit Content-Type/Disposition values have < 20 ';' (an RFC2231-split
# 255-char filename about 10), so a parsed group above this is rejected; the summed size of all parsed groups of one
# message is bounded as well.
_EML_PARSED_FIRST = frozenset(p[0] for p in _EML_PARSED_PREFIXES)
_EML_MAX_PARSED_SEMICOLONS = 200
_EML_MAX_PARSED_TOTAL = 2 * 1024 * 1024
# stdlib header start (field name = printable ASCII without ':'; anchored at a line start), then the rest of the line
# and every following line that starts with space/tab. Linear: the group is consumed once, no nested backtracking.
_RE_HEADER_GROUP = re.compile(
    rb"(?<![^\r\n])([\041-\071\073-\176]+):[^\r\n]*(?:(?:\r\n|\n|\r)[ \t][^\r\n]*)*")


def _scan_eml_bytes(data: bytes) -> None:
    """O(n) raw-bytes pre-scan before the stdlib header parser. Raises ValueError when a header group is longer
    than its limit: ``_EML_MAX_HEADER_GROUP`` for fields we parse structurally, ``_EML_MAX_OTHER_HEADER_GROUP`` for
    all others; normal mails (long base64 bodies, long To:/References: lists, pretty-printed 7bit/8bit bodies,
    many short lines) pass."""
    parsed_total = 0
    for m in _RE_HEADER_GROUP.finditer(data):
        start = m.start()
        size = m.end() - start
        # the first byte rules out almost every short group before the (slower) prefix check
        parsed = data[start] | 0x20 in _EML_PARSED_FIRST and m.group(1).lower().startswith(_EML_PARSED_PREFIXES)
        if parsed:
            parsed_total += size
            if parsed_total > _EML_MAX_PARSED_TOTAL:
                raise ValueError(
                    f"E-Mail enthält zu viele Kopfzeilen mit strukturierten Feldern (> {_EML_MAX_PARSED_TOTAL // 1024} KiB)")
            if size > 256 and data.count(b";", start, m.end()) > _EML_MAX_PARSED_SEMICOLONS:
                raise ValueError(f"E-Mail enthält eine Kopfzeile mit zu vielen Parametern (> {_EML_MAX_PARSED_SEMICOLONS})")
        if size <= _EML_MAX_HEADER_GROUP:
            continue
        limit = _EML_MAX_HEADER_GROUP if parsed else _EML_MAX_OTHER_HEADER_GROUP
        if size > limit:
            raise ValueError(f"E-Mail enthält einen zu langen Kopfzeilenblock (> {limit // 1024} KiB)")


def extract_email_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO], convert_member: Optional[ConvertMember] = None,
                               *, _depth: int = 0, _budget: Optional["_Budget"] = None,
                               _folder_depth: int = 0) -> List[Dict[str, Any]]:
    budget = _budget_for(_budget, convert_member)

    def _build_base_name(subject: Optional[str], date) -> str:
        subject = (subject or "E-Mail").strip()
        if hasattr(date, 'strftime'):
            date = date.strftime("%Y-%m-%d")
        date = str(date or "").strip()
        return _safe_leaf_name(f"{subject} {date}", "Mail")

    def _convert_mail_body(content: Union[str, bytes], filename: str) -> Dict[str, Any]:
        try:
            if isinstance(content, str):
                content = content.encode("utf-8")
            elif not isinstance(content, bytes):
                content = str(content).encode("utf-8")
            return {"name": filename, "content": _check_pdf(_convert(budget, content, filename))}
        except (_InvalidPdf, _OutputTooLarge) as e:
            return _not_importable(filename, reason=str(e))
        except Exception:
            return _not_importable(filename)

    def _member_for_attachment(content: bytes, name: str, depth: int = _depth,
                               folder_depth: int = _folder_depth, charged: int = 0) -> Dict[str, Any]:
        # #12: a nested container attachment is recursed; otherwise convert to PDF.
        if _is_nestable(name):
            return _extract_nested_refunding(content, name, depth, budget, folder_depth, charged)
        try:
            return {"name": name, "content": _check_pdf(_convert(budget, content, name))}
        except Exception as e:
            logger.warning("Anhang nicht importierbar (%s)", type(e).__name__)  # never names or messages (PII)
            return _not_importable(name, reason=str(e))

    def _msg_children(message, depth: int, folder_depth: int) -> List[Dict[str, Any]]:
        """Body + attachments of one Outlook message (the file itself or an embedded message)."""
        out: List[Dict[str, Any]] = []
        base_name = _build_base_name(message.subject, message.date)
        uniq = _make_uniq()

        def _counted_stub(name: str, reason: str = "") -> None:
            # Stubs count as members like on the EML path (a node that exists is a member).
            if budget.can_take_member():
                budget.take_member()
            out.append(_not_importable(name, reason=reason))

        room = budget.read_room
        work_bound = budget.work_bound
        try:
            body = message.main_body(cap=room)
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
            else:
                budget.take_member()
                if not budget.would_exceed(len(body_bytes)):
                    budget.take_bytes(len(body_bytes))
                    out.append(_convert_mail_body(body_bytes, file_name))
                else:
                    out.append(_not_importable(file_name, reason="zu groß"))
        elif not out:
            _counted_stub(base_name)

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
                if att.kind == "data" and ctype:  # PR_ATTACH_MIME_TAG: same dispatch rules as the EML path
                    raw_name = _name_for_ctype(raw_name, ctype) if raw_name else "Anhang" + _ext_for_ctype(ctype)
                fname = uniq(_safe_leaf_name(raw_name, "Anhang"))
                if att.kind == "embedded":
                    out.append(_embedded_message(att, fname, depth, folder_depth, uniq))
                elif att.kind != "data":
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
                    out.append(_not_importable(fname))
            except Exception as e:
                logger.warning("MSG-Anhang konnte nicht gelesen werden (%s)", type(e).__name__)
                out.append(_not_importable(fname if fname else "Anhang"))
        return out

    def _embedded_message(att, fname: str, depth: int, folder_depth: int, uniq) -> Dict[str, Any]:
        """An attached Outlook message is recursed into a folder of ITS body + attachments (extract-msg
        degraded it to "nicht importierbar"); same depth/budget rules as every nested container."""
        if not _is_nestable(fname):
            fname = uniq(_safe_leaf_name(att.display_name or fname, "Anhang") + ".msg")
        if depth + 1 > budget.max_depth or folder_depth + 1 >= _MAX_TOTAL_FOLDER_DEPTH:
            return _not_importable(fname, reason="zu tief verschachtelt")
        try:
            children = _msg_children(att.message(), depth + 1, folder_depth + 1)
        except Exception as e:
            return _not_importable(fname, reason=str(e) or "Nachricht nicht lesbar")
        return {"name": fname, "children": children}

    result = []

    data = _read_input(path_or_bytes, _budget is None)

    # Routing: ein .msg ist ein CFB-Container — dessen Signatur entscheidet ZUERST.
    # Der Marker-Schnüffler allein leitete ein .msg fehl, sobald irgendwo in den
    # rohen Bytes b"From:" steht (z. B. "<b>From:</b>" im HTML-Rumpf einer
    # englischen Outlook-Antwort) — BytesParser erzeugt dann Müll statt der Mail.
    is_cfb = data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")

    # .eml
    if not is_cfb:
        # Cheap pre-scan BEFORE the MIME tree is built: every part costs a boundary line
        # ('--...'); 100k parts are 0.5 MB of input but ~45 s of parsing.
        max_boundaries = 20 * budget.max_members
        # The parser splits lines on '\n', '\r' and '\r\n': count '\n--' and '\r--' ('\r\n--' has no '\r--').
        if data.count(b"\n--") + data.count(b"\r--") + data.startswith(b"--") > max_boundaries:
            raise ValueError(f"E-Mail enthält zu viele Teile (> {max_boundaries})")
        _scan_eml_bytes(data)
        try:
            msg = BytesParser(policy=policy.default).parsebytes(data)
            if not msg.keys():  # no header at all: not a mail (and not CFB) → garbage
                raise _NotAMail("Ungültige MSG-Datei")

            # Kein From/Subject ins Log (PII) — nur dass das Parsing lief.
            logger.debug("EML-Parsing abgeschlossen")

            base_name = _build_base_name(msg["subject"], msg["date"])

            # Body extrahieren
            logger.debug("Suche Mail-Body mit Priorität (html, plain, rtf)")
            body_part = msg.get_body(preferencelist=("html", "plain", "rtf"))
            if body_part:
                logger.debug("Body gefunden: Content-Type = %s", body_part.get_content_type())
            else:
                logger.warning("Kein Body gefunden")

            content_type = body_part.get_content_type() if body_part else "text/plain"
            extension = {
                "text/html": ".html",
                "text/plain": ".txt",
                "text/rtf": ".rtf"
            }.get(content_type, ".txt")
            body_content = ""
            if body_part:
                # Declared charset decoded STRICTLY (get_content() would silently
                # replace bad bytes); else strict utf-8, else cp1252.
                raw = body_part.get_payload(decode=True) or b""
                try:
                    body_content = raw.decode(body_part.get_content_charset() or "us-ascii")
                except (LookupError, UnicodeError, TypeError):
                    try:
                        body_content = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        body_content = raw.decode("cp1252", "replace")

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

            def _leaves(p):
                # Like walk(), but a message/rfc822 part is ONE leaf: its inner parts
                # must not be flattened into the top level.
                if p.get_content_maintype() == "multipart":
                    for sub in p.iter_parts():
                        if (p.get_content_subtype() == "alternative"
                                and sub.get_content_type() in ("text/plain", "text/html", "text/rtf")):
                            alt_ids.add(id(sub))
                        yield from _leaves(sub)
                else:
                    yield p

            def _is_cal_file(p):
                return (p.get_content_type() in ("text/calendar", "application/ics")
                        and bool(p.get_filename() or "attachment" in (p.get("Content-Disposition") or "").lower()))

            has_cal_file = None  # lazily: does the mail carry the invite as a real attachment?

            _uniq = _make_uniq({file_name} if body_part is not None else ())

            def _decoded(part):
                """(payload bytes, stub reason when there are none): undecodable parts degrade to a stub."""
                try:
                    return part.get_payload(decode=True), "leer"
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

            # Anhänge + eingebettete Bilder
            for part in _leaves(msg):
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
                if fname:
                    fname = _safe_leaf_name(fname, "Anhang")
                maintype = part.get_content_maintype()
                ctype = part.get_content_type()

                if ctype == "message/rfc822":
                    # Attached mail: hand the inner message over as a nested .eml container.
                    inner = part.get_payload(0) if part.is_multipart() else None
                    try:
                        content = inner.as_bytes() if inner is not None else None
                    except Exception:
                        content = None
                    if not fname:
                        subj = str(inner["subject"] or "") if inner is not None else ""
                        fname = _safe_leaf_name(subj, "Anhang")
                    if not fname.lower().endswith(".eml"):
                        fname += ".eml"
                    _add_leaf(content, fname)
                elif "attachment" in disp or (fname and not (maintype == "image" and "inline" in disp)):
                    content, why = _decoded(part)
                    _add_leaf(content, _name_for_ctype(fname, ctype) if fname
                              else "Anhang" + _ext_for_ctype(ctype), why)
                elif maintype == "image":
                    cid = (part.get("Content-ID") or "").strip("<>")
                    if fname:
                        fname = _name_for_ctype(fname, ctype)
                    else:
                        base = f"Bild_{cid}" if cid else ("Bild_inline" if "inline" in disp else "Bild")
                        fname = _safe_leaf_name(base + _ext_for_ctype(ctype), "Bild")
                    content, why = _decoded(part)
                    _add_leaf(content, fname, why)
                elif maintype not in ("multipart", "text"):
                    # No filename, no disposition (e.g. bare application/pdf): an attachment named
                    # after its content type; stubbed only when empty / undecodable.
                    content, why = _decoded(part)
                    _add_leaf(content, "Anhang" + _ext_for_ctype(ctype), why)
                elif maintype == "text" and not (
                        id(part) in alt_ids
                        or (ctype in ("text/plain", "text/html", "text/rtf") and ctype != content_type)):
                    # Nameless text leaf (calendar/vcard ...): only plain/html/rtf of another type than the
                    # body (or any text leaf of a multipart/alternative) are renderings of it; the rest
                    # gets a stub.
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
                        _uniq("Anhang" + _ext_for_ctype(ctype)), reason=why_nameless))
        except _NotAMail as e:
            raise ValueError("Ungültige MSG-Datei") from e
        except RecursionError:
            logger.warning("[extract_email_to_structure] MIME-Struktur zu tief verschachtelt")
            result.append(_not_importable("Unbekannte E-Mail", reason="MIME-Struktur zu tief verschachtelt"))
        except Exception as e:
            # Type only: exception messages and tracebacks can carry names/payload (PII).
            logger.error("[extract_email_to_structure] Ausnahme beim Parsen der EML (%s)", type(e).__name__)
            result.append(_not_importable("Unbekannte E-Mail"))

    # .msg
    else:
        try:
            message = msg_reader.open_msg(data)
            result.extend(_msg_children(message, _depth, _folder_depth))
        except Exception as e:
            # Ursache mitgeben (Log + __cause__) — "Ungültige MSG-Datei" allein ließ
            # den eigentlichen Fehler (defekter CFB, Reader-Bug) unsichtbar.
            logger.warning("MSG-Parsing fehlgeschlagen (%s)", type(e).__name__)
            if not msg_reader.AVAILABLE:
                raise ValueError("MSG-Unterstützung nicht installiert (optionale Pakete olefile, compressed-rtf)") from e
            raise ValueError("Ungültige MSG-Datei") from e

    return result
