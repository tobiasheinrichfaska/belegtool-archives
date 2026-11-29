# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Pure naming and path helpers for extracted container members.

Sanitizing leaf names, splitting member paths into folders, de-duplicating siblings and
inserting nodes into the result tree. No I/O, no budget.

The limits (``_MAX_LEAF_NAME``, ``_MAX_PATH_DEPTH``) live in ``archives.py`` because tests
monkeypatch them there. This module therefore never owns a copy: every function takes the
limit as a zero-argument *getter* (``max_leaf`` / ``max_path_depth``) that ``archives.py``
supplies and that reads the module constant at CALL time. Do not import ``archives`` here.
"""

import os
import re
import unicodedata
from typing import Any, Callable, Dict, List

#: Zero-argument callable returning the current limit (read at call time).
Limit = Callable[[], int]

MAX_KEPT_EXT = 10  # longest extension that survives name truncation

# A bare drive-letter path segment ("C:", "d:") — dropped when building folder nodes.
_DRIVE_SEG = re.compile(r"^[A-Za-z]:$")

_RESERVED_DEVICE = re.compile(r"^(CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³])$", re.IGNORECASE)
# a bare extension, incl. the multi-part archive extensions that dispatch as containers ('.tar.gz' -> '_.tar.gz')
_BARE_EXT = re.compile(r"^\.+((?i:tar\.(?:gz|bz2|xz))|[A-Za-z0-9]{1,10})$")
_STRIP_CATEGORIES = {"Cc", "Cf", "Zl", "Zp"}


def cap_name(name: str, extra: int, max_leaf: Limit) -> str:
    """Cap ``name`` at ``max_leaf()`` - ``extra`` characters, keeping a short extension."""
    limit = max(1, max_leaf() - extra)
    if len(name) <= limit:
        return name
    stem, ext = os.path.splitext(name)
    if not stem or not ext or len(ext) > MAX_KEPT_EXT or len(ext) >= limit:
        return name[:limit].rstrip(" .") or name[:limit]
    return stem[:limit - len(ext)].rstrip(" .") + ext


def safe_leaf_name(name: Any, fallback: str, max_leaf: Limit) -> str:
    """One safe LEAF name (EML/MSG/ZIP/TAR): no control/format characters (Cc, Cf incl. bidi
    overrides and zero-width, Zl, Zp), no path separators or ':' (replaced by '_', never turned
    into folders), no trailing dots/spaces or leading spaces, at most ``max_leaf()`` characters;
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
    return cap_name(text, 0, max_leaf) or fallback


def make_uniq(initial, max_leaf: Limit):
    """Per-container name de-duplicator: case-insensitive, Unicode-normalised (NFC), first
    spelling wins: 'Bild.png' + 'BILD.png' -> 'Bild.png', 'BILD (2).png'. Always a safe leaf."""
    def key(n: str) -> str:
        return unicodedata.normalize("NFC", n).casefold()

    used = {key(u) for u in initial}

    def uniq(name: str) -> str:
        name = safe_leaf_name(name, "Anhang", max_leaf)
        if key(name) not in used:
            used.add(key(name))
            return name
        i = 2
        while True:
            suffix = f" ({i})"
            stem, ext = os.path.splitext(cap_name(name, len(suffix), max_leaf))
            cand = f"{stem}{suffix}{ext}"
            if key(cand) not in used:
                break
            i += 1
        used.add(key(cand))
        return cand
    return uniq


def is_os_metadata(name: str) -> bool:
    """macOS archive noise: the __MACOSX resource-fork tree, AppleDouble '._*' sidecars, .DS_Store."""
    parts = [p for p in re.split(r"[/\\]+", str(name)) if p]
    if not parts:
        return False
    return "__MACOSX" in parts or parts[-1].startswith("._") or parts[-1] == ".DS_Store"


def split_member_path(name: str, max_parts: int, max_path_depth: Limit):
    """Split an archive member path into (folder_parts, basename). Honors both
    POSIX and Windows separators. ``"rechnungen/2024/beleg.pdf"`` →
    ``(["rechnungen", "2024"], "beleg.pdf")``; a bare name → ``([], name)``.
    Folder depth is capped at ``max_parts`` (≤ ``max_path_depth()``; the caller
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
    cap = max(1, min(max_path_depth(), max_parts))
    if len(parts) > cap:
        return parts[:cap - 1], "_".join(parts[cap - 1:])
    return parts[:-1], parts[-1]


class MemberNamer:
    """Sanitizes folder/leaf names of one ZIP/TAR container and de-duplicates leaves per folder."""

    def __init__(self, max_leaf: Limit, max_path_depth: Limit) -> None:
        self._max_leaf = max_leaf
        self._max_path_depth = max_path_depth
        self._per_folder: Dict[tuple, Callable[[str], str]] = {}
        self._spelling: Dict[tuple, str] = {}  # folder path key -> first spelling wins

    def name(self, raw: str, max_parts: int):
        folders, base = split_member_path(raw, max_parts, self._max_path_depth)
        folders = [safe_leaf_name(f, "_", self._max_leaf) for f in folders]
        key = tuple(unicodedata.normalize("NFC", f).casefold() for f in folders)
        # Same NFC+casefold key as the leaf de-dup: 'A/x.pdf' + 'a/y.pdf' share ONE folder
        # (first spelling), so leaves of one logical folder are de-duplicated together.
        folders = [self._spelling.setdefault(key[:i + 1], f) for i, f in enumerate(folders)]
        uniq = self._per_folder.get(key)
        if uniq is None:
            uniq = self._per_folder[key] = make_uniq((), self._max_leaf)
        return folders, uniq(safe_leaf_name(base, "_", self._max_leaf))


class ContainerNode(dict):
    """Folder node that stands for a nested container member ('x.zip'); a plain dict for every
    consumer, but never a merge target for a same-named path folder ('x.zip/a.pdf')."""


def sibling_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


class Siblings(list):
    """Children list of one parent that indexes its names (NFC+casefold) so sibling names stay
    unique in O(1) per insert: ``keys`` = every claimed name, ``plain`` = merge-target folders
    (also under the name they were first requested with, after a rename)."""

    def __init__(self) -> None:
        super().__init__()
        self.keys: set = set()
        self.plain: Dict[str, Dict[str, Any]] = {}


def claim_name(children: List[Dict[str, Any]], name: str, leaf: bool, max_leaf: Limit) -> str:
    """A name free among the siblings (second arrival gets ' (2)'; leaves keep their extension)."""
    keys = children.keys if isinstance(children, Siblings) else {sibling_key(c.get("name", "")) for c in children}
    cand, i = name, 1
    while sibling_key(cand) in keys:
        i += 1
        if leaf:
            stem, ext = os.path.splitext(cap_name(name, len(f" ({i})"), max_leaf))
            cand = f"{stem} ({i}){ext}"
        else:
            cand = f"{name} ({i})"
    if isinstance(children, Siblings):
        children.keys.add(sibling_key(cand))
    return cand


def ensure_folder(children: List[Dict[str, Any]], folder_name: str, max_leaf: Limit) -> Dict[str, Any]:
    """Find an existing PLAIN folder dict named ``folder_name`` in ``children`` (so siblings
    merge under one folder), else create and append one. Nested-container nodes and leaves are
    never merge targets: a colliding folder gets a distinct name ('x.zip (2)'), whichever of the
    two arrived first. Returns the folder."""
    if isinstance(children, Siblings):
        found = children.plain.get(sibling_key(folder_name))
        if found is not None:
            return found
        name = claim_name(children, folder_name, False, max_leaf)
        folder = {"name": name, "children": Siblings()}
        children.append(folder)
        children.plain[sibling_key(folder_name)] = folder
        children.plain[sibling_key(name)] = folder
        return folder
    name = folder_name
    i = 1
    while True:
        for c in children:
            if "children" in c and c.get("name") == name and not isinstance(c, ContainerNode):
                return c
        if not any(c.get("name") == name for c in children):
            break
        i += 1
        name = f"{folder_name} ({i})"
    folder = {"name": name, "children": []}
    children.append(folder)
    return folder


def insert_by_path(root_children: List[Dict[str, Any]], folder_parts: List[str],
                   node: Dict[str, Any], max_leaf: Limit) -> None:
    """Place ``node`` under the nested folders named by ``folder_parts`` (created /
    merged on demand), so an archive's own subfolders become real folder nodes
    instead of a path baked into the leaf name. The node's name is made unique among its
    siblings (folders, containers and leaves alike)."""
    cur = root_children
    for part in folder_parts:
        cur = ensure_folder(cur, part, max_leaf)["children"]
    if isinstance(cur, Siblings):
        node["name"] = claim_name(cur, node["name"], "content" in node, max_leaf)
    cur.append(node)
