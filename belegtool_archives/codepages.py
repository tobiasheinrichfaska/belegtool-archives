# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Windows code page id -> Python codec name, shared by the .msg reader and the RTF de-encapsulation.

Pure stdlib and free of imports from the other modules of the package, so both can use it without a cycle.
"""
import codecs

_SPECIAL = {65001: "utf-8", 1200: "utf-16-le", 1201: "utf-16-be", 12000: "utf-32-le", 12001: "utf-32-be",
            20127: "ascii", 20866: "koi8-r", 21866: "koi8-u", 20932: "euc_jp", 50220: "iso2022_jp",
            10000: "mac-roman", 51932: "euc-jp", 54936: "gb18030", 936: "gbk", 950: "big5"}


def codec_for(cp: int, fallback: str = "latin-1") -> str:
    """Python codec name for a Windows code page id; ``fallback`` when Python knows no codec for it."""
    if cp in _SPECIAL:
        name = _SPECIAL[cp]
    elif 28591 <= cp <= 28599 or 28603 <= cp <= 28605:
        name = "iso-8859-%d" % (cp - 28590)
    else:
        name = "cp%d" % cp
    try:
        codecs.lookup(name)
        return name
    except LookupError:
        return fallback
