# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Container extraction: turn a .zip / .tar / .eml / .msg into a nested
structure of importable members. Carries the zip/tar bomb guards (member-count +
uncompressed-size caps).

Converting a member (image / Office / HTML ... -> PDF) is NOT done here: the host
injects a ``convert_member(content: bytes, name: str) -> bytes | io.BytesIO`` callable
(PDF bytes out; raise on failure). Without one, only ``.pdf`` members are accepted
(passed through); everything else degrades to "nicht importierbar".

A member that is itself a container (a nested .zip/.tar/.eml/.msg) is **recursed**
into rather than degraded to "nicht importierbar" (#12). Recursion is
**depth-bounded** (``_ARCHIVE_MAX_DEPTH`` — anti zip-quine) and the bomb budget
(decoded bytes + member count) is **shared across all nesting levels** via a
:class:`_Budget` so nested containers cannot compound the per-container caps.
"""

import io
import logging
import os
import re
import zipfile
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from typing import Any, Callable, Dict, List, Optional, Union

from . import msg_reader
from .limits import BOMB_CAP_BYTES, BOMB_CAP_ENTRIES, unsupported_zip_member

logger = logging.getLogger("belegtool_archives")

#: ``convert_member(content, name) -> PDF bytes | io.BytesIO``; raises on failure.
ConvertMember = Callable[[bytes, str], Union[bytes, io.BytesIO]]


def _default_convert_member(content: bytes, name: str) -> io.BytesIO:
    """Fallback without a host converter: only PDFs pass through."""
    if os.path.splitext(name or "")[1].lower() != ".pdf":
        raise ValueError("kein Konverter für dieses Format")
    return io.BytesIO(content)


def _convert(budget: "_Budget", content: bytes, name: str) -> io.BytesIO:
    """Run the (injected) converter and validate its result — in ONE place, so every path
    (zip, tar, mail body, mail attachment, .msg) refuses a non-PDF result with the same reason."""
    out = (budget.convert_member or _default_convert_member)(content, name)
    out = out if isinstance(out, io.BytesIO) else io.BytesIO(out)
    # Look at the head only: getvalue() would copy the whole (possibly huge) PDF.
    if not bytes(out.getbuffer()[:1024]).lstrip().startswith(b"%PDF"):
        raise ValueError("PDF-Inhalt ungültig")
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

# Upper bound on the TOTAL number of tar headers (files + directories + links) walked per container.
_MAX_TAR_HEADERS = 20_000

# Member extensions that are themselves containers — recursed into, not converted.
_ZIP_EXTS = (".zip",)
_TAR_EXTS = (".tar", ".tgz", ".tar.gz", ".tbz2", ".tbz", ".tar.bz2", ".txz", ".tar.xz")
_NESTABLE_EXTS = _ZIP_EXTS + _TAR_EXTS + (".eml", ".msg")


class _ArchiveTooLarge(ValueError):
    """Tatsächlich entpackte Archivgröße überschreitet das Limit (Bomben-Schutz).
    Eigener Typ, damit der Per-Member-Catch ihn nicht verschluckt."""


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

    @property
    def bytes_remaining(self) -> int:
        return self.max_bytes - self.bytes

    def can_take_member(self) -> bool:
        return self.members < self.max_members

    def take_member(self) -> None:
        self.members += 1

    def would_exceed(self, n: int) -> bool:
        return self.bytes + n > self.max_bytes

    def take_bytes(self, n: int) -> None:
        self.bytes += n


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
    # endswith, not splitext: "x.tar.gz" has the extension ".gz", which on its own is no container.
    return (name or "").lower().endswith(_NESTABLE_EXTS)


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
    lowered = name.lower()
    try:
        if lowered.endswith(_ZIP_EXTS):
            children = extract_zip_to_structure(content, _depth=depth + 1, _budget=budget,
                                                _folder_depth=folder_depth + 1)
        elif lowered.endswith(_TAR_EXTS):  # the decompressor is chosen by magic bytes, not by name
            children = extract_tar_to_structure(content, _depth=depth + 1, _budget=budget,
                                                _folder_depth=folder_depth + 1)
        else:  # .eml / .msg
            children = extract_email_to_structure(content, _depth=depth + 1, _budget=budget,
                                                  _folder_depth=folder_depth + 1)
    except Exception as e:  # corrupt/oversized nested container — degrade, don't abort
        return _not_importable(name, reason=str(e) or "Container nicht lesbar")
    return {"name": name, "children": children}


def _member_result(content: bytes, name: str, depth: int, budget: "_Budget",
                   folder_depth: int = 0) -> Dict[str, Any]:
    """Convert a freshly-read member to a PDF leaf, OR recurse if it is a nested
    container (#12). Conversion failures degrade to a ``_not_importable`` folder."""
    if _is_nestable(name):
        return _extract_nested(content, name, depth, budget, folder_depth)
    try:
        return {"name": name, "content": _convert(budget, content, name)}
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
        # Nothing usable survived sanitizing → fall back to the raw basename so the
        # member still imports under some name instead of vanishing.
        raw = (name or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        return [], (raw or (name or ""))
    cap = max(1, min(_MAX_PATH_DEPTH, max_parts))
    if len(parts) > cap:
        return parts[:cap - 1], "/".join(parts[cap - 1:])
    return parts[:-1], parts[-1]


def _ensure_folder(children: List[Dict[str, Any]], folder_name: str) -> Dict[str, Any]:
    """Find an existing folder dict named ``folder_name`` in ``children`` (so siblings
    merge under one folder), else create and append one. Returns the folder dict."""
    for c in children:
        if "children" in c and c.get("name") == folder_name:
            return c
    folder = {"name": folder_name, "children": []}
    children.append(folder)
    return folder


def _insert_by_path(root_children: List[Dict[str, Any]], folder_parts: List[str],
                    node: Dict[str, Any]) -> None:
    """Place ``node`` under the nested folders named by ``folder_parts`` (created /
    merged on demand), so an archive's own subfolders become real folder nodes
    instead of a path baked into the leaf name."""
    cur = root_children
    for part in folder_parts:
        cur = _ensure_folder(cur, part)["children"]
    cur.append(node)


def extract_zip_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO],
                             _depth: int = 0, _budget: Optional["_Budget"] = None,
                             _folder_depth: int = 0,
                             convert_member: Optional[ConvertMember] = None) -> List[Dict[str, Any]]:
    result = []
    budget = _budget_for(_budget, convert_member)

    if isinstance(path_or_bytes, str):
        with open(path_or_bytes, 'rb') as f:
            data = f.read()
    elif isinstance(path_or_bytes, (bytes, io.BytesIO)):
        data = path_or_bytes.read() if isinstance(path_or_bytes, io.BytesIO) else path_or_bytes
    else:
        raise TypeError("Pfad, Bytes oder BytesIO erwartet")

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            members = [info for info in zf.infolist() if not info.filename.endswith("/")]

            # Per-container cheap pre-checks against ZIP-Bomben (declared sizes).
            if len(members) > budget.max_members:
                raise ValueError(
                    f"ZIP-Archiv enthält zu viele Einträge ({len(members)} > {budget.max_members})."
                )
            total_uncompressed = sum(info.file_size for info in members)
            if total_uncompressed > budget.max_bytes:
                raise ValueError(
                    f"ZIP-Archiv würde unkomprimiert {total_uncompressed // (1024*1024)} MB belegen "
                    f"(Limit: {budget.max_bytes // (1024*1024)} MB)."
                )

            # Tatsächlich entpackte Bytes deckeln (shared budget) — die deklarierte
            # file_size oben ist nur ein billiger Vorab-Check; ein Eintrag kann eine
            # kleine Größe angeben und beim Lesen trotzdem aufblähen.
            for info in members:
                # A member path like "ordner/datei.pdf" becomes a folder node + leaf,
                # not a leaf literally named "ordner/datei.pdf"; siblings merge. The
                # per-member path cap shrinks as the TOTAL depth budget runs out.
                folders, base = _split_member_path(
                    info.filename, _MAX_TOTAL_FOLDER_DEPTH - _folder_depth)
                if not budget.can_take_member():
                    result.append(_not_importable("Weitere Einträge", reason="Limit überschritten"))
                    break
                budget.take_member()
                # Budget already spent (e.g. an earlier nested container overflowed and
                # was charged): degrade THIS member visibly — reading on would raise
                # _ArchiveTooLarge at the top level and abort the whole import.
                if budget.bytes_remaining <= 0:
                    _insert_by_path(result, folders, _not_importable(base, reason="Limit überschritten"))
                    continue
                # bzip2/LZMA members decompress UNBOUNDED before any read cap applies
                # (CPython zipfile) — refuse them instead of trusting the declared size.
                unsafe = unsupported_zip_member(info)
                if unsafe:
                    _insert_by_path(result, folders, _not_importable(base, reason=unsafe))
                    continue
                # One bad member (encrypted, corrupt stream) degrades WITH its reason
                # instead of aborting the whole archive — mirrors the tar loop.
                try:
                    # Open by the ZipInfo, NOT the name string: duplicate member names are
                    # legal in a zip, and zf.open(name) resolves every read to the LAST such
                    # entry (earlier duplicates would import the wrong bytes).
                    with zf.open(info) as f:
                        remaining = budget.bytes_remaining
                        content = f.read(remaining + 1)
                        if len(content) > remaining:
                            # Charge what was decoded BEFORE failing, so repeated nested
                            # attempts cannot redo ~budget-sized work for free (the nested
                            # caller degrades this error and carries on).
                            budget.take_bytes(remaining)
                            raise _ArchiveTooLarge(
                                f"ZIP-Archiv überschreitet beim Entpacken das Limit von "
                                f"{budget.max_bytes // (1024 * 1024)} MB."
                            )
                        budget.take_bytes(len(content))
                except _ArchiveTooLarge:
                    raise
                except Exception as e:
                    _insert_by_path(result, folders, _not_importable(base, reason=str(e)))
                    continue
                _insert_by_path(result, folders, _member_result(
                    content, base, _depth, budget, _folder_depth + len(folders)))
    except (zipfile.BadZipFile, NotImplementedError) as e:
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


def _inflate_one_stream(dec, buf: bytes, room: int):
    """Inflate ONE compressed stream, never materialising more than ``room + 1``
    bytes. Returns ``(bytes, truncated)`` — truncated means the input ended before
    the stream did. Handles both input-styles: zlib re-feeds ``unconsumed_tail``,
    bz2/lzma buffer internally and continue on ``decompress(b"", n)``."""
    out = bytearray()
    data = buf
    while True:
        space = room + 1 - len(out)
        if space <= 0:
            return bytes(out), False  # over the cap — the caller raises
        chunk = dec.decompress(data, min(space, 1 << 20))
        out += chunk
        if dec.eof:
            return bytes(out), False
        data = getattr(dec, "unconsumed_tail", b"")
        if not data and not chunk:
            return bytes(out), True  # no progress, nothing pending → truncated
        if not getattr(dec, "unconsumed_tail", b""):
            data = b""


# A gz/bz2/xz tar is charged TWICE against the shared budget: once for the inflated stream and once for each member
# read from it (audit AR-7: a 300 MB .tar.gz of one 300 MB PDF fails under the 500 MB limit). That is conservative on
# purpose (the same double count applies to every nested container); only the wording must not hide it.
_TAR_DOUBLE_CHARGE_HINT = " (ein komprimiertes TAR zählt doppelt: entpackt und je Eintrag)"


def _tar_limit_message(budget: "_Budget", compressed: bool) -> str:
    return (f"TAR-Archiv überschreitet beim Entpacken das Limit von {budget.max_bytes // (1024 * 1024)} MB"
            + (_TAR_DOUBLE_CHARGE_HINT if compressed else "") + ".")


def _inflate_tar_stream(data: bytes, budget: "_Budget") -> bytes:
    """A gz/bz2/xz-compressed tar stream, inflated bounded and CHARGED to the
    shared budget.

    ``tarfile.open`` with auto-detection walks the WHOLE stream in ``getmembers``
    BEFORE any declared-size pre-check can run — so the inflation itself must be
    bounded (by the REMAINING budget, and charged, or nested retries redo the work
    for free). Multi-stream archives (pigz/pbzip2 concatenate streams) are drained
    stream by stream; plain tar passes through untouched (members are charged on
    read as before). The result is parsed as PLAIN tar only (mode "r:"), so a
    double-compressed gz(bz2(tar)) cannot re-open the unbounded tarfile path."""
    make = _tar_decompressor_factory(data[:10])
    if make is None:
        return data
    limit = budget.bytes_remaining
    out = bytearray()
    buf = data
    while True:
        dec = make()
        try:
            part, truncated = _inflate_one_stream(dec, buf, limit - len(out))
        except _ArchiveTooLarge:
            raise
        except Exception as e:
            raise ValueError("Ungültiges TAR-Archiv") from e
        out += part
        if len(out) > limit:
            budget.take_bytes(limit)  # charge the inflation work before failing
            raise _ArchiveTooLarge(_tar_limit_message(budget, True))
        if truncated:
            raise ValueError("Ungültiges TAR-Archiv (unvollständig komprimiert)")
        buf = dec.unused_data
        if not buf or _tar_decompressor_factory(buf[:10]) is None:
            break  # drained (trailing bytes, if any, are the tar parser's problem)
    budget.take_bytes(len(out))
    return bytes(out)


def extract_tar_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO],
                             _depth: int = 0, _budget: Optional["_Budget"] = None,
                             _folder_depth: int = 0,
                             convert_member: Optional[ConvertMember] = None) -> List[Dict[str, Any]]:
    import tarfile
    result = []
    budget = _budget_for(_budget, convert_member)

    if isinstance(path_or_bytes, str):
        with open(path_or_bytes, "rb") as f:
            data = f.read()
    elif isinstance(path_or_bytes, io.BytesIO):
        data = path_or_bytes.read()
    else:
        data = path_or_bytes

    compressed = _tar_decompressor_factory(data[:10]) is not None
    try:
        data = _inflate_tar_stream(data, budget)
    except _ArchiveTooLarge as e:
        raise ValueError(str(e)) from e

    try:
        # PLAIN tar only: the stream above is already inflated; auto-detection
        # ("r:*") would inflate a still-compressed inner layer UNBOUNDED again.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            # Iterate LAZILY and enforce the entry cap while doing so: getmembers() builds a TarInfo
            # for EVERY header first (audit: 600k empty headers = a 1.3 MB .tar.gz -> 13.8 s, 900 MB RSS
            # before the cap was even looked at). Non-file headers (dirs, links) cost the same, so they
            # are bounded too.
            file_members = []
            headers = 0
            max_headers = max(_MAX_TAR_HEADERS, 40 * budget.max_members)
            for m in tf:
                headers += 1
                counts = m.isfile() or m.islnk() or m.issym()   # links become a visible placeholder below
                if headers > max_headers or (counts and len(file_members) >= budget.max_members):
                    if headers > max_headers:
                        raise ValueError(f"TAR-Archiv enthält zu viele Einträge (mehr als {max_headers} Kopfblöcke "
                                         f"insgesamt, Verzeichnisse und Verknüpfungen eingeschlossen).")
                    raise ValueError(f"TAR-Archiv enthält zu viele Einträge (> {budget.max_members}).")
                if counts:
                    file_members.append(m)
            # tarfile ENDS the listing at a damaged header without an error; an intact archive has only NUL
            # padding where the iteration stopped (a truncated one raised above).
            damaged = bool(data[tf.offset:tf.offset + 512].strip(b"\0"))

            # Per-container cheap pre-checks against TAR-Bomben (declared sizes).
            total_uncompressed = sum(m.size for m in file_members if m.isfile())
            if total_uncompressed > budget.max_bytes:
                raise ValueError(
                    f"TAR-Archiv würde unkomprimiert {total_uncompressed // (1024*1024)} MB belegen "
                    f"(Limit: {budget.max_bytes // (1024*1024)} MB)."
                )

            for member in file_members:
                # Keep the tar's own subfolders as folder nodes (and distinct basenames
                # across folders) instead of flattening every member to its basename.
                folders, base = _split_member_path(
                    member.name, _MAX_TOTAL_FOLDER_DEPTH - _folder_depth)
                if not budget.can_take_member():
                    result.append(_not_importable("Weitere Einträge", reason="Limit überschritten"))
                    break
                budget.take_member()
                if not member.isfile():  # hard / symbolic link: no data of its own in the archive
                    _insert_by_path(result, folders, _not_importable(base, reason="Verknüpfung"))
                    continue
                if budget.bytes_remaining <= 0:  # spent budget degrades, never aborts
                    _insert_by_path(result, folders, _not_importable(base, reason="Limit überschritten"))
                    continue
                try:
                    f = tf.extractfile(member)
                    if f is None:
                        _insert_by_path(result, folders, _not_importable(base))
                        continue
                    remaining = budget.bytes_remaining
                    content = f.read(remaining + 1)
                    if len(content) > remaining:
                        # Charge what was decoded BEFORE failing (parity with the zip
                        # loop): nested retries must not redo budget-sized work free.
                        budget.take_bytes(remaining)
                        raise _ArchiveTooLarge(_tar_limit_message(budget, compressed))
                    budget.take_bytes(len(content))
                    _insert_by_path(result, folders, _member_result(
                        content, base, _depth, budget, _folder_depth + len(folders)))
                except _ArchiveTooLarge:
                    raise
                except Exception as e:
                    _insert_by_path(result, folders, _not_importable(base, reason=str(e)))
            if damaged:
                result.append(_not_importable("Weitere Einträge", reason="Archiv beschädigt"))
    except tarfile.TarError as e:
        raise ValueError("Ungültiges TAR-Archiv") from e

    return result


# --- e-mail header caps -----------------------------------------------------------------------------------------------
# The stdlib header parser is QUADRATIC in memory for a header made of many RFC 2047 encoded words (280 KB -> 2.7 GB,
# 700 KB -> the host is OOM-killed) and CPU-quadratic for Content-Type parameters, the latter already while PARSING
# (audit r2 R2-1). No real header is anywhere near 16 KB, so a larger one is dropped after parsing.
_MAX_HEADER_BYTES = 16 * 1024

# Headers the MIME parser itself reads while building the part tree. They are read as plain strings and never
# RFC-2047-decoded (so a long one costs no memory), but dropping one would silently turn a multipart mail into one
# text body (audit r3 R3-5): they are REDUCED instead when they exceed the cap (``_MailPolicy``).
_STRUCTURE_HEADERS = frozenset({"content-type", "content-disposition", "content-transfer-encoding", "mime-version"})
_BOUNDARY_PARAM = re.compile(r'(?:^|[;\s])boundary\s*=\s*(?:"([^"\r\n]{1,200})"|([^\s;"]{1,200}))', re.IGNORECASE)


def _quoted_semicolons(value: str) -> int:
    """Semicolons inside a quoted string (an unterminated quote runs to the end). ``email.message._parseparam`` (CPython
    <= 3.12.x) re-counts the whole prefix for every one of them: ~92 ms for a 16 KB header of ``"`` + 16 000 ``;``
    (audit r4 R4-2, measured: ``str.count`` called once per semicolon). Linear, C-speed."""
    parts = value.replace('\\"', "").split('"')
    return sum(parts[i].count(";") for i in range(1, len(parts), 2))


#: A parameter header above this many characters is only handed to the stdlib parameter parser when it holds at most
#: ``_MAX_QUOTED_SEMICOLONS`` semicolons inside quotes (real values: 0-2).
_PARAM_SAFE_CHARS = 256
_MAX_QUOTED_SEMICOLONS = 32


def _param_hazard(value: str) -> bool:
    return len(value) > _PARAM_SAFE_CHARS and _quoted_semicolons(value) > _MAX_QUOTED_SEMICOLONS


def _reduced_structure_header(value: str) -> str:
    """What the parser gets of a structural header above the cap: its leading ``type/subtype`` (or disposition /
    encoding token) and, for a Content-Type, the boundary found by a LINEAR scan. The stdlib's own parameter parser
    is quadratic on unbalanced quotes in some Python versions (3.12.3: 800 KB of ``;`` after one ``"`` runs for
    minutes), so it must never see the full value."""
    head = value[:200].split(";", 1)[0].strip()
    found = _BOUNDARY_PARAM.search(value) if head.lower().startswith("multipart") else None    # only a multipart needs one
    if found:
        head += '; boundary="%s"' % (found.group(1) or found.group(2))
    return head


_CTE_TOKEN = re.compile(r'\A[\s"\']*([A-Za-z0-9][A-Za-z0-9_.-]*)')


def _clean_cte(value: str) -> str:
    """The encoding token of a Content-Transfer-Encoding value: ``base64;`` / ``base64 (comment)`` / ``"base64"`` /
    ``base64 base64`` are all ``base64`` (``policy.default`` tokenised the header like this; compat32 compares the
    whole string: audit r4 R4-1b). A value without a leading token is returned unchanged."""
    found = _CTE_TOKEN.match(value)
    return found.group(1) if found else value.strip()


class _MailPolicy(policy.Compat32):
    """compat32 (plain-string headers: ``Message.get_content_type`` & co. split the string, linear; ``policy.default``
    re-ran the structured-header parser ~11x per part, 150 ms for a 15 KB header — audit r3 R3-1), with oversized or
    quote-hazardous structural headers reduced at fetch time and a tolerant Content-Transfer-Encoding. (A multipart whose
    boundary the strict parse could not use is repaired PER PART by ``_parse_mail``.)"""

    def header_fetch_parse(self, name, value):
        if isinstance(value, str):
            lname = name.lower()
            if lname == "content-transfer-encoding":
                value = _clean_cte(value)
            elif lname in _STRUCTURE_HEADERS:
                if len(value) > _MAX_HEADER_BYTES or _param_hazard(value):
                    value = _reduced_structure_header(value)
        return super().header_fetch_parse(name, value)


class _MailPart(EmailMessage):
    """``EmailMessage`` (for ``get_body``) over raw string headers: the stdlib reads ``is_attachment`` off a PARSED
    Content-Disposition header, which compat32 does not produce."""

    def is_attachment(self):
        return self.get_content_disposition() == "attachment"


_MAIL_POLICY = _MailPolicy(message_factory=_MailPart)


def _drop_oversized_headers(msg) -> None:
    """Remove every header above the cap from ``msg`` and all its parts (``raw_items`` is the unparsed value, so the
    check itself costs nothing). The part stays importable: a dropped Subject becomes "E-Mail", a dropped
    Date its absence. The STRUCTURAL headers (Content-Type & co.) are reduced at fetch time instead (``_MailPolicy``)."""
    for part in msg.walk():
        for key in {k for k, v in part.raw_items()
                    if isinstance(v, str) and len(v) > _MAX_HEADER_BYTES and k.lower() not in _STRUCTURE_HEADERS}:
            del part[key]


# --- tolerant multipart boundary (audit r4 R4-1) ------------------------------------------------------------------------
# compat32 splits Content-Type parameters on ``;`` only, so ``boundary="B" charset=utf-8`` (missing ``;``), ``boundary="B"x``,
# an unterminated quote, ``boundary=B"`` ... yield a boundary that never occurs in the body and the parser returns ONE
# text part: every attachment gone, silently. ``policy.default`` tokenised such headers tolerantly. Layered, strict first:
#   1. the strict compat32 parse (as before);
#   2. a multipart whose payload is still one string (``_repair_for``): candidate boundaries from the RAW header
#      (quoted / unterminated / unquoted / RFC 2231), each VERIFIED against the body (a ``--<boundary>`` line must
#      exist); else a boundary sniffed from the body itself (an opener line with its ``--X--`` closer);
#   3. still unsplit: ``_eml_children`` adds a visible placeholder instead of dropping the attachments.
# A repair re-parses only THAT part's payload with the corrected header and grafts the result onto it (nested sloppy
# multiparts need further passes; two parts with the same raw header are repaired independently).
_MAX_REPAIR_PASSES = 4
_MAX_BOUNDARY_CANDIDATES = 16
_LAX_MULTIPART = re.compile(r"\A[\s;,:]*multipart\s*(?:/\s*([A-Za-z0-9.+-]+))?", re.IGNORECASE)
_BOUNDARY_NAME = re.compile(r"(?:^|[;,\s])boundary(\*\d*\*?)?\s*=\s*", re.IGNORECASE)
_QUOTED = re.compile(r'"((?:[^"\\\r\n]|\\.){1,200})"')
_TOKEN = re.compile(r'[^\s;,"]{1,200}')
_SNIFF_LINE = re.compile(r"(?<![^\r\n])--([0-9A-Za-z'()+_,./:=?-][0-9A-Za-z'()+_,./:=? -]{0,71})[ \t]*(?=[\r\n]|\Z)")


def _unfold(value: str) -> str:
    return re.sub(r"\r?\n(?=[ \t])", "", value)


def _boundary_candidates(raw: str) -> List[str]:
    """Plausible boundaries named by a RAW Content-Type value, in the order a tolerant reader would try them. Linear:
    the value is scanned in place (never sliced per match) and only the first 64 ``boundary`` words count."""
    from itertools import islice
    from urllib.parse import unquote
    raw = _unfold(raw)
    out: List[str] = []
    segments: Dict[int, str] = {}
    for m in islice(_BOUNDARY_NAME.finditer(raw), 64):
        pos, star = m.end(), m.group(1)
        quoted = raw.startswith('"', pos)
        if star:                                           # RFC 2231: boundary*=cs'lang'v%41  /  boundary*0*=...
            tok = _QUOTED.match(raw, pos) if quoted else _TOKEN.match(raw, pos)
            if tok:
                val = tok.group(1) if quoted else tok.group(0)
                if star.endswith("*"):
                    val = unquote(re.sub(r"\A[^']*'[^']*'", "", val, count=1), encoding="latin-1")
                digits = star.strip("*")
                if digits and len(digits) < 4:
                    segments[int(digits)] = val
                elif not digits:
                    out.append(val)
            continue
        if quoted:
            closed = _QUOTED.match(raw, pos)
            if closed:
                out.append(re.sub(r"\\(.)", r"\1", closed.group(1)))
            unterminated = _TOKEN.match(raw, pos + 1)      # boundary="B  (no closing quote): up to ; or white space
            if unterminated:
                out.append(unterminated.group(0))
        else:
            tok = _TOKEN.match(raw, pos)
            if tok:
                out.append(tok.group(0))
    if segments:
        out.insert(0, "".join(segments[k] for k in sorted(segments)))
    return list(dict.fromkeys(b for b in out if b))[:_MAX_BOUNDARY_CANDIDATES]


_LINE_END = re.compile(r"[ \t]*(?:\r\n|\r|\n|\Z)")


def _has_boundary_line(body: str, boundary: str) -> bool:
    """The test ``email.feedparser`` applies: a line ``--boundary`` or ``--boundary--`` (trailing blanks allowed; lines end
    with CRLF, CR or LF). Plain ``str.find`` plus one precompiled tail pattern: a regular expression built per candidate
    thrashed the ``re`` cache (5000 parts x 20 candidates: 35 s of ``re.compile``) and every candidate is hostile input."""
    marker = "--" + boundary
    at = body.find(marker)
    while at >= 0:
        if at == 0 or body[at - 1] in "\r\n":
            end = at + len(marker)
            if body.startswith("--", end):
                end += 2
            if _LINE_END.match(body, end):
                return True
        at = body.find(marker, at + 1)
    return False


def _sniff_boundary(body: str) -> Optional[str]:
    """Last resort for a header that names no usable boundary (e.g. a gateway wrapped it onto an unindented line): an
    opener line ``--X`` of the body that is also closed by ``--X--`` (or repeated)."""
    seen: Dict[str, int] = {}
    closed = set()
    order: List[str] = []
    for n, m in enumerate(_SNIFF_LINE.finditer(body)):
        if n >= 100_000:
            break
        name = m.group(1)
        if name.endswith("--") and len(name) > 2:
            closed.add(name[:-2])
        else:
            if name not in seen:
                order.append(name)
            seen[name] = seen.get(name, 0) + 1
    for name in order:
        if name in closed or seen[name] >= 2:
            return name
    return None


def _first_content_type(part) -> Optional[str]:
    for key, value in part.raw_items():
        if key.lower() == "content-type" and isinstance(value, str):
            return value
    return None


def _repair_for(part) -> Optional[str]:
    """The ``Content-Type`` value that makes the multipart ``part`` (still one string) splittable, or None."""
    raw = _first_content_type(part)
    if raw is None:
        return None
    lax = _LAX_MULTIPART.match(raw)
    if part.get_content_maintype() != "multipart" and not lax:
        return None
    body = part._payload
    if not body.strip():
        return None
    boundary = next((b for b in _boundary_candidates(raw) if _has_boundary_line(body, b)), None) or _sniff_boundary(body)
    if boundary is None:
        return None
    sub = (part.get_content_subtype() if part.get_content_maintype() == "multipart" else (lax.group(1) or "mixed"))
    if not re.fullmatch(r"[A-Za-z0-9.+-]{1,40}", sub or ""):
        sub = "mixed"
    return 'multipart/%s; boundary="%s"' % (sub, boundary.replace("\\", "\\\\").replace('"', '\\"'))


def _is_unsplit_multipart(part) -> bool:
    """A part declared multipart whose body is still one string (nothing to split on): its content is unreachable."""
    if not isinstance(part._payload, str) or not part._payload.strip():
        return False
    raw = _first_content_type(part)
    return part.get_content_maintype() == "multipart" or bool(raw and _LAX_MULTIPART.match(raw))


def _parse_mail(data: bytes):
    msg = BytesParser(policy=_MAIL_POLICY).parsebytes(data)
    tried = set()
    for _ in range(_MAX_REPAIR_PASSES):
        todo = [p for p in msg.walk() if isinstance(p._payload, str) and id(p) not in tried]
        grafted = False
        for part in todo:
            tried.add(id(part))
            value = _repair_for(part)
            if value is None:
                continue
            sub = BytesParser(policy=_MAIL_POLICY).parsebytes(
                ("Content-Type: %s\r\n\r\n" % value).encode("ascii", "surrogateescape")
                + part._payload.encode("ascii", "surrogateescape"))
            if not isinstance(sub._payload, list):
                continue
            part.replace_header("Content-Type", value)
            part._payload, part.preamble, part.epilogue = sub._payload, sub.preamble, sub.epilogue
            grafted = True
        if not grafted:
            break
    _drop_oversized_headers(msg)
    return msg


# --- e-mail text decoding ---------------------------------------------------------------------------------------------
# Charset labels seen in real mail that Python's codec registry does not know under that spelling.
_CHARSET_ALIASES = {
    "iso-8859-8-i": "iso-8859-8", "iso-8859-6-i": "iso-8859-6", "iso-8859-8-e": "iso-8859-8",
    "x-sjis": "shift_jis", "x-mac-roman": "mac_roman", "x-macroman": "mac_roman",
    "x-euc-jp": "euc_jp", "x-gbk": "gbk", "x-big5": "big5", "ks_c_5601-1987": "cp949",
    "utf8": "utf-8", "us-ascii": "ascii", "ansi_x3.4-1968": "ascii",
}
_NO_CHARSET_GUESS = re.compile(r"^(?:unknown|default|x-unknown|unknown-8bit|x-user-defined|3d-ascii)$")


def _charset_candidates(label: Optional[str]) -> List[str]:
    """Codec names to try for a (possibly odd) charset label, best guess first."""
    name = (label or "").strip().strip("\"'").lower()
    if not name or _NO_CHARSET_GUESS.match(name):
        return []
    out = [name]
    if name in _CHARSET_ALIASES:
        out.append(_CHARSET_ALIASES[name])
    bare = name[2:] if name.startswith("x-") else name
    bare = re.sub(r"^(cp|windows|ibm)-(\d+)$", r"\1\2", bare)       # cp-1252 -> cp1252
    out.append(_CHARSET_ALIASES.get(bare, bare))
    return list(dict.fromkeys(out))


# Labels that real mail puts on Windows-1252 text (browsers/WHATWG decode them as windows-1252 as well). A label that
# cannot fail (latin-1) must not decide before UTF-8 and cp1252 have been tried: "€" / „…“ in a Windows mail labelled
# iso-8859-1 would otherwise arrive as the C1 controls U+0080 / U+0084 / U+0093.
_LATIN1_FAMILY = frozenset({"iso-8859-1", "iso8859-1", "iso_8859-1", "latin-1", "latin1", "l1", "cp819", "ibm819",
                            "us-ascii", "ascii", "ansi_x3.4-1968"})
_BOMS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xef\xbb\xbf", "utf-8-sig"),
         (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))


def _decode_text(raw: bytes, label: Optional[str]) -> str:
    """Decode mail text whose charset label may be wrong, unknown or oddly spelled. NEVER raises and NEVER
    replaces: a STRICT ladder — a byte-order mark first (UTF-16/32 text labelled "utf-8" or not at all), then the
    label (and its aliases), UTF-8, cp1252, latin-1 (cannot fail). For a latin-1/ASCII-family label the order is
    UTF-8, cp1252, latin-1: a mislabelled "us-ascii"/"iso-8859-1" over UTF-8 or Windows-1252 bytes is the common
    real-world case; ``errors="replace"`` turned it into U+FFFD, a trusted latin-1 label into C1 controls. (cp1252
    leaves 0x81/0x8D/0x8F/0x90/0x9D undefined: such bytes fall through to latin-1 like before.)"""
    for bom, codec in _BOMS:
        if raw.startswith(bom):
            try:
                return raw.decode(codec)
            except UnicodeError:
                break
    candidates = _charset_candidates(label)
    if candidates and candidates[0] in _LATIN1_FAMILY:
        candidates = ["utf-8", "cp1252"]
    for codec in candidates + ["utf-8", "cp1252"]:
        try:
            return raw.decode(codec)
        except (LookupError, UnicodeError, ValueError):
            continue
    return raw.decode("latin-1")


def _text_of(part) -> str:
    """Text of a ``text/*`` mail part; an unknown or wrong charset must not cost the mail (the attachments —
    the invoices — would be lost with it) nor turn letters into U+FFFD."""
    return _decode_text(part.get_payload(decode=True) or b"", part.get_content_charset())


def _latin1_view(value: str) -> str:
    """A raw header value as one char per ORIGINAL byte (8-bit header bytes arrive as surrogate escapes)."""
    try:
        return value.encode("ascii", "surrogateescape").decode("latin-1")
    except UnicodeEncodeError:
        return value.encode("utf-8", "replace").decode("latin-1")


def _raw_header(part, name: str) -> Optional[str]:
    for key, value in part.raw_items():
        if key.lower() == name and isinstance(value, str):
            return _latin1_view(re.sub(r"\r?\n(?=[ \t])", "", value)).strip()
    return None


def _decode_header_words(value: str) -> str:
    """RFC 2047 text (``value`` = one char per byte) through the strict ladder, chunk by chunk."""
    from email.header import decode_header
    out = []
    for chunk, charset in decode_header(value):
        raw = chunk if isinstance(chunk, bytes) else chunk.encode("latin-1", "replace")
        out.append(_decode_text(raw, charset))
    return "".join(out)


def _header_text(part, name: str) -> Optional[str]:
    """A text header (Subject) decoded with the strict ladder instead of the stdlib's ``errors="replace"``."""
    raw = _raw_header(part, name)
    return None if raw is None else _decode_header_words(raw)


def _decode_encoded_message(inner, cte: str):
    """The mail inside a ``message/rfc822`` part that carries a base64/quoted-printable Content-Transfer-Encoding:
    the stdlib parses the encoded text as if it were the mail (RFC 2046 forbids the combination, some gateways emit it:
    audit r3 R3-4). Re-serialise without folding, decode, parse again (None when it is not decodable: the part is then
    handled as an ordinary attachment)."""
    import binascii
    import quopri
    try:
        text = inner.as_bytes(policy=_MAIL_POLICY.clone(max_line_length=0))     # no re-folding of long lines
        raw = binascii.a2b_base64(text) if cte == "base64" else quopri.decodestring(text)
        return _parse_mail(raw)
    except Exception:
        return None


def _tidy_quotes(value: str) -> str:
    """Stray quotes left after ``get_params`` unquoted a well-formed value: ``"x.pdf" size=3`` (missing ``;``) -> ``x.pdf``,
    ``"x.pdf`` / ``x.pdf"`` -> ``x.pdf``, ``'x.pdf'`` -> ``x.pdf``. Only quote characters are removed, never anything else;
    an apostrophe inside a name (``O'Brien.pdf``) stays."""
    value = value.strip()
    if value.startswith('"') or value.endswith('"'):
        closed = re.match(r'"((?:[^"\\]|\\.)*)"(?:\s|\Z)', value)
        value = closed.group(1) if closed else value.replace('"', "")
    elif len(value) > 2 and value[0] == value[-1] == "'":
        value = value[1:-1]
    return value


_NO_CACHE = object()


def _filename_of(part) -> Optional[str]:
    """Memoised on the part (one mail parse = one set of part objects): the body choice, the text-part search and the
    attachment walk all ask, and parsing a large parameter header is the dominant cost of a mail with many parts."""
    cached = getattr(part, "_beleg_fname", _NO_CACHE)
    if cached is _NO_CACHE:
        cached = _filename_uncached(part)
        try:
            part._beleg_fname = cached
        except Exception:
            pass
    return cached


def _filename_uncached(part) -> Optional[str]:
    """``Content-Disposition: filename`` else ``Content-Type: name`` (like ``get_filename``), RFC 2047 words and
    RFC 2231 values decoded with the strict ladder; an unknown charset keeps its letters."""
    from email.message import Message
    try:
        probe = Message()                                  # compat32: no header parsing that replaces bytes
        for header in ("content-disposition", "content-type"):
            raw = _raw_header(part, header)
            if raw is not None and len(raw) <= _MAX_HEADER_BYTES and not _param_hazard(raw):   # absurd/hazardous: no name
                probe[header] = raw
        for header, key in (("content-disposition", "filename"), ("content-type", "name")):
            values = [v for k, v in (probe.get_params(header=header) or []) if k.lower() == key]
            values.sort(key=lambda v: not isinstance(v, tuple))       # RFC 2231 / 6266: filename* beats the ASCII fallback
            for v in values:
                if isinstance(v, tuple):                   # RFC 2231: (charset, language, value)
                    text = _decode_text(v[2].encode("latin-1", "replace"), v[0] or None)
                else:
                    text = _decode_header_words(_tidy_quotes(v))
                if text.strip():                           # an empty filename*= must not hide a usable fallback
                    return text.strip()
        return None
    except Exception:
        return part.get_filename()


# Extensions for an attachment without a usable name (by content type, else by the first bytes).
_CTYPE_EXT = {
    "application/pdf": ".pdf", "image/jpeg": ".jpg", "image/jpg": ".jpg", "image/png": ".png", "image/gif": ".gif",
    "image/tiff": ".tif", "image/webp": ".webp", "image/heic": ".heic", "image/bmp": ".bmp",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/zip": ".zip", "message/rfc822": ".eml", "audio/mpeg": ".mp3",
    "text/plain": ".txt", "text/html": ".html",
    # R11-2: data-like text that is an attachment even without a name (machine text such as text/calendar stays out)
    "text/csv": ".csv", "text/xml": ".xml", "text/markdown": ".md", "text/x-markdown": ".md",
    "text/vcard": ".vcf", "text/x-vcard": ".vcf", "text/tab-separated-values": ".tsv",
}
_DATA_TEXT_TYPES = frozenset({"text/csv", "text/xml", "text/markdown", "text/x-markdown", "text/vcard", "text/x-vcard",
                              "text/tab-separated-values"})
_PLACEHOLDER_MESSAGE_TYPES = frozenset({"message/partial", "message/external-body"})   # unnamed: a visible "not supported" entry
_MAGIC_EXT = ((b"%PDF", ".pdf"), (b"\xff\xd8\xff", ".jpg"), (b"\x89PNG\r\n\x1a\n", ".png"))
# Signature / encryption control parts of S/MIME and PGP/MIME: no payload of their own (a NAMED one is still listed).
_CONTROL_TYPES = frozenset({"application/pgp-signature", "application/pgp-encrypted",
                            "application/pkcs7-signature", "application/x-pkcs7-signature"})
_DESCRIPTION_NAME = re.compile(r'[^\s\\/:*?"<>|]{1,100}\.[A-Za-z0-9]{1,8}')


def _description_name(part) -> Optional[str]:
    """A nameless part sometimes carries its file name in ``Content-Description`` ("Rechnung.pdf"); a sentence does not count."""
    try:
        text = _decode_header_words(_unfold(_raw_header(part, "content-description") or "")).strip()
    except Exception:
        return None
    return text if _DESCRIPTION_NAME.fullmatch(text) else None


_BODY_TYPES = ("text/html", "text/plain", "text/rtf")      # body preference (html first, like get_body below)
_MAX_TEXT_SCAN = 5000                                       # parts looked at / nesting depth when searching text parts
_MAX_TEXT_DEPTH = 40
_MAX_EXTRA_TEXTS = 50                                         # further text parts imported per mail (more: one placeholder)


def _text_leaves(part, out=None, depth=0):
    """Unnamed, non-attachment ``text/html|plain|rtf`` leaves of a multipart tree (message/* parts are their own folder)."""
    out = [] if out is None else out
    if depth > _MAX_TEXT_DEPTH or len(out) > _MAX_TEXT_SCAN:
        return out
    if part.get_content_maintype() == "multipart":
        subs = part.get_payload()
        for sub in subs if isinstance(subs, list) else ():
            _text_leaves(sub, out, depth + 1)
    elif (part.get_content_type() in _BODY_TYPES and part.get_content_disposition() != "attachment"
          and not _filename_of(part)):
        out.append(part)
    return out


def _unnamed_body(msg):
    """R10-2c: the preferred text part that is not a named file (an inline ``r.html`` must not win over the plain body)."""
    leaves = _text_leaves(msg)
    for ctype in _BODY_TYPES:
        for leaf in leaves:
            if leaf.get_content_type() == ctype:
                return leaf
    return None


def _extra_text_parts(part, body_part, depth=0, deep=None):
    """R10-2a: unnamed text parts that are NOT the body and NOT an alternative of it (Apple Mail: text / inline PDF / text;
    a second ``multipart/alternative`` group contributes its preferred text). Machine text (calendar, headers ...) stays out."""
    if depth > _MAX_TEXT_DEPTH:
        if deep is not None:
            deep.append(part)                               # R11-2: the caller says so if text hides below the search depth
        return []
    if part.get_content_maintype() != "multipart":
        return [part] if part is not body_part and _text_leaves(part) else []
    subs = part.get_payload()
    if not isinstance(subs, list):
        return []
    if part.get_content_subtype() == "alternative":
        leaves = _text_leaves(part)
        if not leaves or any(leaf is body_part for leaf in leaves) or _contains(part, body_part):
            return []
        return [_unnamed_body(part)]
    found = []
    for sub in subs:
        found.extend(_extra_text_parts(sub, body_part, depth + 1, deep))
    return found


def _has_hidden_text(root) -> bool:
    """R11-2: does an unnamed, non-blank html/plain/rtf leaf hide in a subtree below the text search depth?"""
    try:
        return any(p.get_content_maintype() != "multipart" and p.get_content_type() in _BODY_TYPES
                   and p.get_content_disposition() != "attachment" and not _filename_of(p) and _text_of(p).strip()
                   for p in root.walk())
    except Exception:
        return True                                          # unreadable: better a placeholder than silence


def _contains(part, target, depth=0):
    if part is target:
        return True
    subs = part.get_payload() if part.get_content_maintype() == "multipart" else None
    return depth <= _MAX_TEXT_DEPTH and isinstance(subs, list) and any(_contains(s, target, depth + 1) for s in subs)


# A mail starts with a header field ("Name:" — RFC 5322 field-name characters, any case) or an mbox "From " line.
_HEADER_LIKE = re.compile(rb"\A(?:\xef\xbb\xbf)?\s*(?:[!-9;-~]+:|From )")


def _fail_reason(e: BaseException) -> str:
    if isinstance(e, RecursionError):
        return "zu tief verschachtelt"
    return str(e) or e.__class__.__name__


# Control characters (C0/C1), zero-width and bidirectional formatting characters: invisible, and a right-to-left
# override turns "gnp.exe" into "exe.png" in a file list.
_UNSAFE_NAME_CHARS = "\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff"


_MAX_SUBJECT_CHARS = 200
_MAX_DATE_CHARS = 64


def _plain_name(text: str, limit: int = 120) -> str:
    """A subject as a folder/file name: no separators, control or bidi characters."""
    text = re.sub("[" + _UNSAFE_NAME_CHARS + "/\\\\:]+", " ", text or "").strip()
    return text[:limit].strip()


def extract_email_to_structure(path_or_bytes: Union[str, bytes, io.BytesIO],
                               _depth: int = 0, _budget: Optional["_Budget"] = None,
                               _folder_depth: int = 0,
                             convert_member: Optional[ConvertMember] = None) -> List[Dict[str, Any]]:
    budget = _budget_for(_budget, convert_member)

    def _build_base_name(subject: Optional[str], date) -> str:
        subject = re.sub("[" + _UNSAFE_NAME_CHARS + "]+", " ", subject or "").replace("\\", "-").strip()[:_MAX_SUBJECT_CHARS].strip() or "E-Mail"
        if hasattr(date, 'strftime'):
            date = date.strftime("%Y-%m-%d")
        date = re.sub("[" + _UNSAFE_NAME_CHARS + "]+", " ", str(date or "")).strip()[:_MAX_DATE_CHARS].strip()
        return f"{subject} {date}".strip().replace(":", "-").replace("/", "-")

    def _convert_mail_body(content: Union[str, bytes], filename: str) -> Dict[str, Any]:
        try:
            if isinstance(content, str):
                content = content.encode("utf-8")
            elif not isinstance(content, bytes):
                content = str(content).encode("utf-8")
            return {"name": filename, "content": _convert(budget, content, filename)}
        except Exception as e:
            return _not_importable(filename, reason=_fail_reason(e))

    def _member_for_attachment(content: bytes, name: str, depth: int = _depth,
                               folder_depth: int = _folder_depth) -> Dict[str, Any]:
        # #12: a nested container attachment is recursed; otherwise convert to PDF.
        if _is_nestable(name):
            return _extract_nested(content, name, depth, budget, folder_depth)
        try:
            return {"name": name, "content": _convert(budget, content, name)}
        except Exception as e:
            logger.warning("Anhang '%s' nicht importierbar: %s", name, e)
            return _not_importable(name, reason=str(e))

    def _msg_children(message, depth: int, folder_depth: int) -> List[Dict[str, Any]]:
        """Body + attachments of one Outlook message (the file itself or an embedded message)."""
        out: List[Dict[str, Any]] = []
        base_name = _build_base_name(message.subject, message.date)

        try:
            body = message.main_body()
        except msg_reader.MsgTooLarge:
            body = None
            out.append(_not_importable(base_name, reason="zu groß"))
        except msg_reader.MsgError as e:       # e.g. a damaged RTF body: say why instead of an empty folder
            body = None
            out.append(_not_importable(base_name, reason=str(e)))
        if body:
            ext, body_bytes = body
            file_name = f"{base_name}{ext}"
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
            out.append(_not_importable(base_name))

        # Anhänge
        for att in message.attachments():
            if not budget.can_take_member():
                out.append(_not_importable("Weitere Anhänge", reason="Limit überschritten"))
                break
            budget.take_member()  # EVERY attachment kind counts (links/unsupported ones used to bypass the cap)
            fname = "Anhang"  # gebunden, bevor att-Zugriffe werfen können
            try:
                fname = att.name or "Anhang"
                if att.kind == "embedded":
                    out.append(_embedded_message(att, fname, depth, folder_depth))
                elif att.kind != "data":
                    out.append(_not_importable(fname, reason=att.reason))
                elif att.size:
                    if budget.would_exceed(att.size):
                        out.append(_not_importable(fname, reason="zu groß"))
                    else:
                        data_att = att.read(cap=budget.bytes_remaining)
                        budget.take_bytes(len(data_att))
                        out.append(_member_for_attachment(data_att, fname, depth, folder_depth))
                else:
                    out.append(_not_importable(fname))
            except Exception as e:
                logger.warning("MSG-Anhang konnte nicht gelesen werden: %s", e)
                out.append(_not_importable(fname if fname else "Anhang"))
        return out

    def _embedded_message(att, fname: str, depth: int, folder_depth: int) -> Dict[str, Any]:
        """An attached Outlook message is recursed into a folder of ITS body + attachments (extract-msg
        degraded it to "nicht importierbar"); same depth/budget rules as every nested container.
        (The member was already counted by the attachment loop.)"""
        if not _is_nestable(fname):
            fname = (att.display_name or fname) + ".msg"
        if depth + 1 > budget.max_depth or folder_depth + 1 >= _MAX_TOTAL_FOLDER_DEPTH:
            return _not_importable(fname, reason="zu tief verschachtelt")
        try:
            children = _msg_children(att.message(), depth + 1, folder_depth + 1)
        except Exception as e:
            return _not_importable(fname, reason=str(e) or "Nachricht nicht lesbar")
        return {"name": fname, "children": children}

    def _eml_from_bytes(data: bytes) -> List[Dict[str, Any]]:
        try:
            msg = _parse_mail(data)
        except Exception as e:
            logger.exception("[extract_email_to_structure] Ausnahme beim Parsen der EML:")
            return [_not_importable("Unbekannte E-Mail", reason=_fail_reason(e))]
        return _eml_children(msg, _depth, _folder_depth)

    def _eml_children(msg, depth: int, folder_depth: int) -> List[Dict[str, Any]]:
        """Body + attachments of one parsed RFC 822 message (the file itself or an attached forwarded mail, walked
        in-process). Every stage fails on its own: a broken body, an odd charset or one bad part never costs the other
        parts (the invoices are usually attachments)."""
        out: List[Dict[str, Any]] = []

        # Kein From/Subject ins Log (PII) — nur dass das Parsing lief.
        logger.debug("EML-Parsing abgeschlossen")
        try:
            subject = _header_text(msg, "subject")
        except Exception:
            subject = None
        try:
            date = _raw_header(msg, "date")
        except Exception:
            date = None
        base_name = _build_base_name(subject, date)

        def _add_text_entry(body_content: str, file_name: str) -> None:
            # Nur Struktur protokollieren, nie den Mail-Inhalt (PII).
            logger.debug("Body-Länge: %d Zeichen", len(body_content))
            # Bomb budget (shared): the body counts as a member + against the byte cap
            # (an oversized body alone can be a DoS). Check the member cap FIRST —
            # like zip/tar/attachments — so nested mails can't overshoot it.
            body_bytes = body_content.encode("utf-8", "replace")
            if not budget.can_take_member():
                out.append(_not_importable(file_name, reason="Limit überschritten"))
            else:
                budget.take_member()
                if not budget.would_exceed(len(body_bytes)):
                    budget.take_bytes(len(body_bytes))
                    out.append(_convert_mail_body(body_content, file_name))
                else:
                    out.append(_not_importable(file_name, reason="zu groß"))

        # Body extrahieren
        try:
            body_part = msg.get_body(preferencelist=("html", "plain", "rtf"))
        except Exception:
            body_part = None
        try:
            if body_part is not None and _filename_of(body_part):
                body_part = _unnamed_body(msg) or body_part    # R10-2c: an inline file named r.html is not "the body"
            deep_roots: List[Any] = []
            extra_parts = [p for p in _extra_text_parts(msg, body_part, deep=deep_roots) if p is not None and _text_of(p).strip()]
            deep_text = any(_has_hidden_text(r) for r in deep_roots)
        except Exception:
            extra_parts = []
            deep_text = False
        extra_no = {id(p): i + 2 for i, p in enumerate(extra_parts[:_MAX_EXTRA_TEXTS])}
        if not body_part:
            logger.warning("Kein Body gefunden")
        content_type = body_part.get_content_type() if body_part else "text/plain"
        extension = {
            "text/html": ".html",
            "text/plain": ".txt",
            "text/rtf": ".rtf"
        }.get(content_type, ".txt")
        file_name = f"{base_name}{extension}"
        # R12-1: ONE registry of the final entry names of this folder (lower-cased keys, so "Anhang.pdf" and "anhang.PDF"
        # count as equal). The body's own name and every real part name (in the FINAL form it gets, extension included)
        # are claimed before the first generated name is chosen; a generated name (Anhang…, Bild_…, "(Teil n)") is
        # allocated at the moment its part is processed, from a counter per stem+extension (O(1) amortised, no rescan).
        # Real names are never changed: two REAL parts with the same name stay two entries (the README says so).
        taken = {file_name.lower()}
        counters: Dict[str, int] = {}    # per stem+extension: the last number tried ("Anhang.pdf" = 1, "Anhang 2.pdf" = 2, ...)
        reserved = False

        def _reserve_real_names() -> None:
            """Once, on the first generated name: the names of ALL parts of this mail are off limits, whichever comes first
            in the walk. A real name without an extension receives one later (``_one_part``), so its FINAL form is
            claimed too, resolved exactly like there (content type, else the first bytes)."""
            nonlocal reserved
            reserved = True
            try:
                for p in msg.walk():
                    real = _filename_of(p)
                    if not real:
                        continue
                    taken.add(real.lower())
                    ct = p.get_content_type()
                    if ct in ("message/rfc822", "message/global"):
                        taken.add((real + ".eml").lower())
                    if "." not in real:
                        ext = _CTYPE_EXT.get(ct)
                        if ext is None:
                            try:
                                head = (p.get_payload(decode=True) or b"")[:8]
                            except Exception:
                                head = b""
                            ext = next((e for sig, e in _MAGIC_EXT if head.startswith(sig)), "")
                        taken.add((real + ext).lower())
            except Exception:                          # absurd nesting: the names seen so far are still reserved
                pass

        def _fresh(stem: str, ext: str) -> str:
            """The first free ``stem + ext``, ``stem 2 + ext``, ... of this folder; the name is claimed."""
            if not reserved:
                _reserve_real_names()
            key = (stem + ext).lower()
            n = counters.get(key, 0)
            while True:
                n += 1
                name = stem + ("" if n == 1 else f" {n}") + ext
                if name.lower() not in taken:
                    taken.add(name.lower())
                    counters[key] = n
                    return name

        def _anhang(ext: str, described: Optional[str] = None) -> str:
            """A collision-free name for a part without one (a name from its Content-Description wins when it is free)."""
            if not reserved:
                _reserve_real_names()
            if described and described.lower() not in taken:
                taken.add(described.lower())
                return described
            return _fresh("Anhang", ext)
        try:
            body_content = _text_of(body_part) if body_part else ""
        except Exception as e:
            out.append(_not_importable(file_name, reason=_fail_reason(e)))
        else:
            _add_text_entry(body_content, file_name)

        if len(extra_parts) > _MAX_EXTRA_TEXTS and budget.can_take_member():
            budget.take_member()
            out.append(_not_importable("Weitere Textteile", reason="Limit überschritten"))
        if deep_text and budget.can_take_member():          # R11-2: text below the search depth is reported, not dropped
            budget.take_member()
            out.append(_not_importable("Tief verschachtelte Textteile", reason="zu tief verschachtelt"))


        skip = set()  # ids of the parts of an attached message: they belong to ITS folder, not to this level

        def _add_bytes(content: bytes, name: str) -> None:
            budget.take_member()
            # Refuse before converting: an oversized part must not push the
            # running total past the cap (mirrors the zip/tar early-abort).
            if budget.would_exceed(len(content)):
                out.append(_not_importable(name, reason="zu groß"))
            else:
                budget.take_bytes(len(content))
                out.append(_member_for_attachment(content, name, depth, folder_depth))

        def _one_part(part) -> None:
            disp = (_raw_header(part, "content-disposition") or "").lower()
            fname = _filename_of(part)
            maintype = part.get_content_maintype()

            # A forwarded mail ("als Anhang weiterleiten"): its body AND attachments go into a folder, like
            # every nested container (#12) — walk() would otherwise flatten its attachments to this level
            # and drop its body.
            if part.get_content_type() in ("message/rfc822", "message/global"):     # RFC 6532: rfc822 with UTF-8 headers
                payload = part.get_payload()
                inner = payload[0] if isinstance(payload, list) and payload else None
                cte = _clean_cte(_raw_header(part, "content-transfer-encoding") or "").lower()
                if inner is not None and cte in ("base64", "quoted-printable"):
                    # RFC-illegal but sent by some gateways: the stdlib parsed the still-ENCODED text as a message.
                    skip.update(id(p) for p in inner.walk())
                    inner = _decode_encoded_message(inner, cte)
                    if inner is None:                      # not decodable: say so (it has no name/disposition, so it would vanish)
                        budget.take_member()
                        out.append(_not_importable(fname or "Weitergeleitete E-Mail.eml", reason="kodierte E-Mail nicht lesbar"))
                        return
                if inner is not None:
                    skip.update(id(p) for p in inner.walk())
                    if fname:
                        name = fname if _is_nestable(fname) else fname + ".eml"
                    else:
                        try:
                            subject = _plain_name(_header_text(inner, "subject") or "")
                        except Exception:
                            subject = ""
                        name = (subject or "Weitergeleitete E-Mail") + ".eml"
                    # In-process: no re-serialisation (it altered binary/8bit attachments) and no double charge;
                    # the container itself costs one member, only its decoded attachments cost bytes.
                    budget.take_member()
                    if depth + 1 > budget.max_depth or folder_depth + 1 >= _MAX_TOTAL_FOLDER_DEPTH:
                        out.append(_not_importable(name, reason="zu tief verschachtelt"))
                    else:
                        try:
                            out.append({"name": name, "children": _eml_children(inner, depth + 1, folder_depth + 1)})
                        except Exception as e:
                            out.append(_not_importable(name, reason=_fail_reason(e)))
                    return

            # An inline part with a filename is an attachment unless it is text (a signature), an image (handled
            # below, embedded images keep their own branch) or a multipart container: Apple Mail and several
            # mobile clients send PDFs as "Content-Disposition: inline; filename=Rechnung.pdf" (R9-3).
            explicit = "attachment" in disp or bool(fname and ("inline" not in disp or maintype not in ("image", "multipart")))
            ctype = part.get_content_type()
            cid = (_raw_header(part, "content-id") or "").strip("<>")
            # R10-1: a binary leaf with neither a filename nor a disposition (python MIMEApplication without add_header,
            # a PDF inline in multipart/related with only a Content-ID, a single-part PDF mail) is still the sender's
            # payload; so is an image that is neither inline nor referenced. Only the control parts of signatures and
            # PGP/MIME (no payload of their own) stay out; an EMPTY unnamed part leaves no entry at all.
            loose = not explicit and ctype not in _CONTROL_TYPES and (
                maintype not in ("text", "image", "multipart", "message") or ctype in _DATA_TEXT_TYPES
                or ctype in _PLACEHOLDER_MESSAGE_TYPES or (maintype == "image" and "inline" not in disp and not cid))
            if explicit or loose:
                content = part.get_payload(decode=True)
                if not content and maintype != "message" and (loose or not str(part.get_payload() or "").strip()):
                    return                                  # nothing to import and nothing to report: no entry, and no name used up
                if not fname or "." not in fname:
                    ext = _CTYPE_EXT.get(ctype) or next((e for sig, e in _MAGIC_EXT if (content or b"").startswith(sig)), "")
                    if not fname:
                        fname = _anhang(ext, loose and _description_name(part))
                    else:
                        fname += ext
                if content:
                    _add_bytes(content, fname)
                elif maintype == "message":                # delivery-status / partial / external-body ...: a list payload
                    skip.update(id(p) for p in part.walk())
                    budget.take_member()
                    out.append(_not_importable(fname, reason="Nachrichtenteil nicht unterstützt"))
                elif explicit and str(part.get_payload() or "").strip():
                    # R10-3: text that decodes to nothing (invalid base64) must leave a trace; a truly empty body stays
                    # silent (pinned by test_an_empty_ordinary_attachment_stays_silent)
                    budget.take_member()
                    out.append(_not_importable(fname, reason="Inhalt nicht dekodierbar"))
            elif maintype == "image":
                if "inline" in disp or cid:
                    content = part.get_payload(decode=True)
                    if content:
                        if not fname:                  # R11-3: the extension follows the CONTENT (the host checks the bytes)
                            sniffed = next((e for sig, e in _MAGIC_EXT if content.startswith(sig)), None)
                            fname = _fresh(f"Bild_{cid or 'inline'}", sniffed or _CTYPE_EXT.get(ctype) or ".png")
                        _add_bytes(content, fname)

        # Anhänge + eingebettete Bilder — walk() durchläuft auch verschachtelte MIME-Strukturen
        try:
            for part in msg.walk():
                if _is_unsplit_multipart(part) and id(part) not in skip:
                    # r4 R4-1: no usable boundary even after the tolerant search - say so, never drop the attachments silently
                    if budget.can_take_member():
                        budget.take_member()
                        out.append(_not_importable("Anhänge", reason="MIME-Struktur nicht lesbar (Multipart ohne gültige Grenze)"))
                    else:
                        out.append(_not_importable("Weitere Teile", reason="Limit überschritten"))
                        break
                    continue
                if part.get_content_maintype() == "multipart" or part is body_part or id(part) in skip:
                    continue
                if not budget.can_take_member():
                    out.append(_not_importable("Weitere Teile", reason="Limit überschritten"))
                    break
                try:
                    if id(part) in extra_no:                # R10-2a: a further text part becomes "<name> (Teil n)"
                        ctype = part.get_content_type()
                        _add_text_entry(_text_of(part), _fresh(f"{base_name} (Teil {extra_no[id(part)]})",
                                                               {"text/html": ".html", "text/rtf": ".rtf"}.get(ctype, ".txt")))
                        continue
                    _one_part(part)
                except Exception as e:
                    logger.warning("Mail-Teil nicht importierbar: %s", e)
                    try:
                        label = _filename_of(part) or "Anhang"
                    except Exception:
                        label = "Anhang"
                    out.append(_not_importable(label, reason=_fail_reason(e)))
        except Exception as e:  # the MIME tree itself is unusable (e.g. absurd nesting)
            out.append(_not_importable("Weitere Teile", reason=_fail_reason(e)))
        return out

    result = []

    if isinstance(path_or_bytes, str):
        with open(path_or_bytes, "rb") as f:
            data = f.read()
    elif isinstance(path_or_bytes, (bytes, io.BytesIO)):
        data = path_or_bytes.read() if isinstance(path_or_bytes, io.BytesIO) else path_or_bytes
    else:
        raise TypeError("Pfad, Bytes oder BytesIO erwartet")

    # Routing: ein .msg ist ein CFB-Container — dessen Signatur entscheidet ZUERST.
    # Der Marker-Schnüffler allein leitete ein .msg fehl, sobald irgendwo in den
    # rohen Bytes b"From:" steht (z. B. "<b>From:</b>" im HTML-Rumpf einer
    # englischen Outlook-Antwort) — BytesParser erzeugt dann Müll statt der Mail.
    is_cfb = data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")

    # .eml: everything that is not a CFB container and starts like a mail (header names are case-insensitive).
    # (``is_cfb`` is redundant for the regex - 0xD0 can never match it - and kept as the explicit rule: a CFB
    # container is NEVER read as a mail, whatever its bytes contain.)
    if not is_cfb and _HEADER_LIKE.match(data[:8192]):
        result.extend(_eml_from_bytes(data))

    # Neither a CFB container nor header-like: say so instead of blaming a ".msg" nobody claimed to have.
    elif not is_cfb:
        raise ValueError("Keine gültige E-Mail oder MSG-Datei")

    # .msg
    else:
        try:
            message = msg_reader.open_msg(data)
            result.extend(_msg_children(message, _depth, _folder_depth))
        except Exception as e:
            # Ursache mitgeben (Log + __cause__) — "Ungültige MSG-Datei" allein ließ
            # den eigentlichen Fehler (defekter CFB, Reader-Bug) unsichtbar.
            logger.warning("MSG-Parsing fehlgeschlagen: %s", e)
            if not msg_reader.AVAILABLE:
                raise ValueError("MSG-Unterstützung nicht installiert (optionale Pakete olefile, compressed-rtf)") from e
            raise ValueError("Ungültige MSG-Datei") from e

    return result
