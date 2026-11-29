# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Windows code page id -> Python codec name, shared by the .msg reader and the RTF de-encapsulation.

Pure stdlib and free of imports from the other modules of the package, so both can use it without a cycle.
"""
import codecs

_SPECIAL = {65001: "utf-8", 1200: "utf-16-le", 1201: "utf-16-be", 12000: "utf-32-le", 12001: "utf-32-be",
            20127: "ascii", 20866: "koi8-r", 21866: "koi8-u", 20932: "euc_jp", 50220: "iso2022_jp",
            10000: "mac-roman", 51932: "euc-jp", 54936: "gb18030", 936: "gbk", 950: "big5",
            20936: "gb2312", 51936: "gb2312", 51949: "euc_kr", 20949: "euc_kr", 52936: "hz",
            50221: "iso2022_jp", 50222: "iso2022_jp", 37: "cp037", 65000: "utf_7",
            10004: "mac_arabic", 10006: "mac_greek", 10007: "mac_cyrillic", 10010: "mac_romanian",
            10029: "mac_latin2", 10079: "mac_iceland", 10081: "mac_turkish", 10082: "mac_croatian"}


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
