# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Charset label of a mail text part -> Python codec, and a decode that never raises.

Data first: ``ALIASES`` holds the labels real mail carries that Python does not know under that spelling, and the
labels whose browser (WHATWG Encoding Standard) reading is a superset of Python's codec of the same name (gb2312 is
read as gbk, shift_jis as cp932 ...). No regex, every step linear in the label and in the text."""
import codecs
from typing import Optional

# label (lower case, stripped) -> Python codec
ALIASES = {
    # Apple
    "x-mac-roman": "mac_roman", "x-mac-cyrillic": "mac_cyrillic", "x-mac-ukrainian": "mac_cyrillic",
    "x-mac-greek": "mac_greek", "x-mac-turkish": "mac_turkish", "x-mac-icelandic": "mac_iceland",
    "x-mac-ce": "mac_latin2", "x-mac-centraleurroman": "mac_latin2", "x-mac-croatian": "mac_croatian",
    "x-mac-romanian": "mac_romanian",
    # visual / logical Hebrew and Arabic (same bytes as the plain part)
    "iso-8859-8-i": "iso8859_8", "iso-8859-8-e": "iso8859_8", "csiso88598i": "iso8859_8", "logical": "iso8859_8",
    "visual": "iso8859_8", "iso-8859-6-i": "iso8859_6", "iso-8859-6-e": "iso8859_6",
    # East Asian supersets (what every mailer and browser actually means)
    "shift_jis": "cp932", "shift-jis": "cp932", "sjis": "cp932", "x-sjis": "cp932", "ms_kanji": "cp932",
    "windows-31j": "cp932", "csshiftjis": "cp932", "x-euc-jp": "euc_jp",
    "gb2312": "gbk", "gb_2312-80": "gbk", "csgb2312": "gbk", "chinese": "gbk", "iso-ir-58": "gbk", "x-gbk": "gbk",
    "x-gb2312": "gbk", "euc-cn": "gbk",
    "ks_c_5601-1987": "cp949", "ks_c_5601-1989": "cp949", "ksc5601": "cp949", "ksc_5601": "cp949", "euc-kr": "cp949",
    "x-euc-kr": "cp949", "windows-949": "cp949", "x-windows-949": "cp949", "korean": "cp949", "csksc56011987": "cp949",
    "big5": "big5hkscs", "x-big5": "big5hkscs", "cn-big5": "big5hkscs", "csbig5": "big5hkscs",
    # Thai, Turkish (WHATWG reads the ISO labels as the Windows code page)
    "windows-874": "cp874", "x-cp874": "cp874", "dos-874": "cp874", "tis-620": "cp874", "iso-8859-11": "cp874",
    "iso-8859-9": "cp1254", "latin5": "cp1254", "l5": "cp1254",
    # Windows code pages under odd spellings
    "x-cp1250": "cp1250", "x-cp1251": "cp1251", "x-cp1253": "cp1253", "x-cp1254": "cp1254", "x-cp1255": "cp1255",
    "x-cp1256": "cp1256", "x-cp1257": "cp1257", "x-cp1258": "cp1258",
    "cp-1250": "cp1250", "cp-1251": "cp1251", "cp-1253": "cp1253", "cp-1254": "cp1254", "cp-1255": "cp1255",
    "cp-1256": "cp1256", "cp-1257": "cp1257", "cp-1258": "cp1258",
    # UTF-8 spellings
    "utf8": "utf-8", "unicode-1-1-utf-8": "utf-8", "x-unicode20utf8": "utf-8", "unicode-2-0-utf-8": "utf-8",
}

# Read as windows-1252 by every browser; bytes windows-1252 leaves undefined keep their latin-1 meaning (C1 control).
WINDOWS_1252 = frozenset({
    "windows-1252", "cp1252", "x-cp1252", "cp-1252", "iso-8859-1", "iso8859-1", "iso_8859-1", "iso_8859-1:1987",
    "latin1", "latin-1", "l1", "cp819", "ibm819", "csisolatin1", "iso-ir-100", "x-ansi", "ansi",
})
# RFC 2045's default; 8-bit bytes under it are mislabelled UTF-8 or Windows text.
ASCII = frozenset({"us-ascii", "ascii", "ansi_x3.4-1968", "iso646-us", "us", "csascii", "iso-ir-6", "cp367", "ibm367"})

# Codecs Python knows that are no mail charset: escape decoders would rewrite the text, the rest raise or mangle.
# mbcs/oem/dbcs follow the Windows locale of the host: the same mail would read differently per machine.
_REFUSED = frozenset({"unicode-escape", "raw-unicode-escape", "punycode", "idna", "undefined", "unicode-internal",
                      "mbcs", "oem", "dbcs"})
_MAX_LABEL = 64          # longer labels are no charset name (IANA names are at most 40 characters)

# Single-byte Windows code pages with the browser rule for bytes they leave undefined (WHATWG index: 0x80-0x9F the C1
# code point, above that U+FFFD). ISO labels mapped onto them (iso-8859-9 -> cp1254, tis-620 -> cp874) keep their letters.
WINDOWS_SINGLE_BYTE = frozenset({"cp874", "cp1250", "cp1251", "cp1253", "cp1254", "cp1255", "cp1256", "cp1257", "cp1258"})
_UNDEFINED = {0xDC00 + b: (b if b < 0xA0 else 0xFFFD) for b in range(0x80, 0x100)}


def _windows_single_byte(raw: bytes, codec: str) -> str:
    """WHATWG reading of a single-byte Windows code page: never fails."""
    try:
        return raw.decode(codec)
    except UnicodeDecodeError:
        return raw.decode(codec, "surrogateescape").translate(_UNDEFINED)


def _windows_1252(raw: bytes) -> str:
    return _windows_single_byte(raw, "cp1252")


def resolve(label: Optional[str]) -> Optional[str]:
    """Python codec for a charset label; '' for an unresolvable label, None when there is none (RFC default)."""
    if label is None:
        return None
    name = label.strip().strip("\"'").strip().lower()
    if not name:
        return None
    if len(name) > _MAX_LABEL:
        return ""
    if name in WINDOWS_1252:
        return "windows-1252"
    if name in ASCII:
        return "ascii"
    if name in ALIASES:
        return ALIASES[name]
    try:
        info = codecs.lookup(name)
    except (LookupError, ValueError):
        return ""
    if not getattr(info, "_is_text_encoding", True) or info.name in _REFUSED:
        return ""
    if info.name == "cp1252" or info.name == "iso8859-1":
        return "windows-1252"
    if info.name == "ascii":
        return "ascii"
    return info.name


def decode_text(raw: bytes, label: Optional[str]) -> str:
    """Text of a mail part. Never raises; a byte no step can read ends as a C1 code point (browser rule for the
    Windows code pages) or U+FFFD. A wrong label can still give wrong letters (that is a guess, not detection):

    - windows-1252 family (latin-1 labels included, the browser rule): windows-1252;
    - no label or an ASCII label: UTF-8, else windows-1252;
    - another single-byte Windows code page (also iso-8859-9, tis-620 ...): strict, else UTF-8, else the browser rule;
    - a resolved codec: that codec, else UTF-8, else windows-1252 (strict), else that codec with U+FFFD;
    - an unresolvable label: UTF-8, else windows-1252 (strict), else windows-1252 with U+FFFD."""
    codec = resolve(label)
    if codec == "windows-1252":
        return _windows_1252(raw)
    if codec in WINDOWS_SINGLE_BYTE:
        for c in (codec, "utf-8"):
            try:
                return raw.decode(c)
            except UnicodeDecodeError:
                continue
        return _windows_single_byte(raw, codec)
    if codec is None or codec == "ascii":
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return _windows_1252(raw)
    for c in ([codec] if codec else []) + ["utf-8", "cp1252"]:
        try:
            return raw.decode(c)
        except (UnicodeError, LookupError, ValueError):
            continue
    try:
        return raw.decode(codec or "cp1252", "replace")
    except (UnicodeError, LookupError, ValueError):
        return raw.decode("utf-8", "replace")
