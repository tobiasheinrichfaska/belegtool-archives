# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Small RTF de-encapsulation (MS-OXRTFEX) for the .msg reader — pure stdlib, no host imports.

Outlook stores a mail body as *compressed RTF* (property 0x1009). That RTF is either an ordinary RTF document
(``\\rtf1 ... Hello \\b world``) or an **encapsulated** body: the original HTML (``\\fromhtml1``) or plain text
(``\\fromtext``) wrapped into RTF control words. :func:`deencapsulate` unwraps the two encapsulated flavours and
returns ``None`` for everything else (an ordinary RTF is NOT converted to HTML/text — that is what the LGPL
package RTFDE did lazily and what this reader deliberately does not reproduce; the caller then falls back to
the plain text body or hands the RTF over as ``.rtf``).

It is a *simplified* reading of the spec (htmltag groups + text outside ``\\htmlrtf`` runs): no mhtml tags, no
nested-object handling. Hostile input is bounded: group nesting is capped and tokenizing is a single linear regex
pass. In HTML mode the output is at most about twice the input (a ``\\uN`` control word becomes a ``&#N;`` reference).
"""
import codecs
import re
from typing import Any, Callable, List, Optional, Tuple, Union

from . import codepages

_MAX_DEPTH = 500

# CPU bound: the tokenizer below costs ~1 us per token in pure Python, and a token starts at '{', '}' or '\\' (plus at most
# one text run between two of them). Those bytes are counted at C speed before the loop. Real Outlook bodies have
# 30-300 per KB; 2 million allow a 10 MB body with 200 per KB and cost a few seconds at most.
_MAX_RTF_SPECIALS = 2_000_000


def count_specials(rtf: bytes) -> int:
    """Number of bytes that start an RTF token ('{', '}', '\\'), counted at C speed: the CPU bound of the decode and
    the base of the work a caller charges for it."""
    return rtf.count(b"{") + rtf.count(b"}") + rtf.count(b"\\")


class RtfTooComplex(ValueError):
    """More braces/control words than the CPU bound allows; the caller falls back to the text body / raw RTF."""

_TOKEN = re.compile(
    rb"(?P<open>\{)|(?P<close>\})"
    rb"|\\(?P<word>[A-Za-z]{1,32})(?P<param>-?\d{1,10})? ?"
    rb"|\\'(?P<hex>[0-9A-Fa-f]{2})"
    rb"|\\(?P<sym>[^A-Za-z0-9\r\n])"
    rb"|\\(?P<nl>\r\n|\r|\n)"
    rb"|(?P<text>[^\\{}]+)")

# Groups whose content is never body text.
_SKIP_DESTINATIONS = {b"fonttbl", b"colortbl", b"stylesheet", b"info", b"pict", b"object", b"header", b"footer",
                      b"listtable", b"listoverridetable", b"rsidtbl", b"generator", b"themedata", b"datastore"}

# Control words that stand for text (MS-OXRTFEX): line ends and tabs, typographic characters.
_BREAK_WORDS = {b"par": "\r\n", b"line": "\r\n", b"tab": "\t"}
_CHAR_WORDS = {b"lquote": 0x2018, b"rquote": 0x2019, b"ldblquote": 0x201C, b"rdblquote": 0x201D,
               b"endash": 0x2013, b"emdash": 0x2014, b"bullet": 0x2022}

_CTRL_SYMBOLS = {b"\\": b"\\", b"{": b"{", b"}": b"}", b"~": b"\xa0", b"_": b"-", b"-": b""}


def _codec(cp: int) -> str:
    return codepages.codec_for(cp, fallback="cp1252")


class _State:
    # fb: pending \uc fallback characters to skip after a \uN. Part of the group state: a group starts with 0
    # and the parent's value comes back when the group closes, so a fallback never leaks across a brace.
    __slots__ = ("htmlrtf", "skip", "tag", "star", "uc", "fb")

    def __init__(self, htmlrtf=False, skip=False, tag=False, star=False, uc=1, fb=0):
        self.htmlrtf, self.skip, self.tag, self.star, self.uc, self.fb = htmlrtf, skip, tag, star, uc, fb

    def copy(self):
        return _State(self.htmlrtf, self.skip, self.tag, False, self.uc, 0)


def _kind(rtf: bytes, default_cp: Optional[int] = None) -> Tuple[Optional[str], int]:
    """('html' | 'text' | None, ANSI code page) from the RTF header control words.

    The code page is ``\\ansicpg`` from the header; without one, ``default_cp`` (the message's code page) or 1252.
    """
    head = rtf[:2048]
    cp = 1252 if default_cp is None else default_cp
    m = re.search(rb"\\ansicpg(\d{1,5})", head)
    if m:
        cp = int(m.group(1))
    if not head.lstrip().startswith(b"{\\rtf"):
        return None, cp
    if re.search(rb"\\fromhtml(?!0)\d*", head):
        return "html", cp
    if re.search(rb"\\fromtext\b", head):
        return "text", cp
    return None, cp


def deencapsulate(rtf: bytes, default_cp: Optional[int] = None,
                  charge: Optional[Callable[[int], bool]] = None) -> Optional[Tuple[str, Union[bytes, str]]]:
    """``("html", bytes)`` / ``("text", str)`` for an encapsulated RTF body, else ``None``.

    The HTML bytes keep the RTF's own code page (``\\'e4`` becomes the single byte 0xE4, exactly as the
    ``<meta charset>`` inside the encapsulated tags says); the plain text is decoded. The code page is the RTF's
    ``\\ansicpg`` if it has one, else ``default_cp`` (Outlook's PidTagMessageCodepage), else cp1252.

    ``charge(specials)`` (optional) is asked once, after the RTF proved to be encapsulated and under the specials cap
    and before anything is decoded; it returns False when the caller's work budget refuses the decode, which is
    reported like the cap: :class:`RtfTooComplex`.
    """
    kind, cp = _kind(rtf, default_cp)
    if kind is None:
        return None
    specials = count_specials(rtf)
    if specials > _MAX_RTF_SPECIALS or (charge is not None and not charge(specials)):
        raise RtfTooComplex("RTF enthält zu viele Steuerzeichen")
    codec = _codec(cp)
    dec = codecs.getincrementaldecoder(codec)("replace")
    html = kind == "html"
    out: Any = bytearray() if html else []
    stack: List[_State] = []
    st = _State()
    pending = bytearray()          # consecutive \'hh bytes, decoded together (multibyte codepages)
    hi = None                      # pending UTF-16 high surrogate from \uN

    def emit_bytes(b: bytes):
        if html:
            out.extend(b)
        else:
            out.append(dec.decode(b))

    def flush_bytes():
        if pending:
            emit_bytes(bytes(pending))
            pending.clear()

    def brk():
        # Output that is not decoded bytes (\par, \tab, \u, \~): a half-read multibyte sequence before it is
        # invalid by now, so it becomes U+FFFD in place. The decoder's shift state (ISO-2022) is kept.
        if not html:
            out.append(dec.decode(b"", True))

    def emit_cp(cp: int):
        if html:
            out.extend(b"&#%d;" % cp)
        else:
            brk()
            out.append(chr(cp))

    def visible() -> bool:
        return not st.skip and (not html or st.tag or not st.htmlrtf)

    def emit_break(s: str):
        if html:
            out.extend(s.encode("ascii"))
        else:
            brk()
            out.append(s)

    def flush_hi():
        nonlocal hi
        if hi is not None:
            emit_cp(0xFFFD)
            hi = None

    n_rtf = len(rtf)
    pos = 0
    while pos < n_rtf:
        m = _TOKEN.match(rtf, pos)
        if m is None:                  # a lone backslash at the very end: nothing to read
            pos += 1
            continue
        pos = m.end()
        kind_ = "word" if m.group("word") is not None else m.lastgroup   # lastgroup would say "param"
        if kind_ != "hex":
            flush_bytes()
            # Braces do not end a surrogate pair (\u55357?{}\u56832? is one code point), and a \uc fallback token
            # belongs to the pending \u: keep the high surrogate for both.
            fallback_text = kind_ == "text" and (st.fb > 0 or not m.group("text").strip(b"\r\n"))
            # A character-producing control word or symbol counts as ONE \uc fallback character (RTF spec). State
            # words (\htmlrtf0, \uc, ...) keep their effect.
            fallback_ctrl = st.fb > 0 and (
                (kind_ == "word" and (m.group("word") in _CHAR_WORDS or m.group("word") in _BREAK_WORDS))
                or (kind_ == "sym" and m.group("sym") != b"*") or kind_ == "nl")
            if fallback_ctrl:
                st.fb -= 1
                st.star = False
                continue
            if not (kind_ == "word" and m.group("word") == b"u") and not fallback_text and kind_ not in ("open", "close"):
                flush_hi()
        # A starred destination (\*) applies to the very next token only: any token other than a control word
        # (or the \* itself) ends it, so a later \par is not swallowed.
        if not (kind_ == "word" or (kind_ == "sym" and m.group("sym") == b"*")):
            st.star = False
        if kind_ == "open":
            if len(stack) >= _MAX_DEPTH:
                return None
            stack.append(st)
            st = st.copy()
        elif kind_ == "close":
            if not stack:
                break
            st = stack.pop()
        elif kind_ == "word":
            word, param = m.group("word"), m.group("param")
            if word == b"bin":
                # \binN: N raw bytes follow the single delimiter space (already part of this match). They are
                # skipped verbatim, braces and backslashes included; a truncated payload ends at the input.
                if st.star:
                    st.star, st.skip = False, True
                count = max(0, int(param)) if param is not None else 0
                pos = min(n_rtf, pos + count)
                continue
            if st.star:
                st.star = False
                # "\*\htmltag64 <body>" lexes as word "htmltag" + param 64; "mhtmltag" and every other
                # starred destination is dropped.
                if html and word == b"htmltag":
                    st.tag = True
                else:
                    st.skip = True
                continue
            if word in _SKIP_DESTINATIONS:
                st.skip = True
            elif word == b"htmlrtf":
                st.htmlrtf = param is None or int(param) != 0
            elif word == b"uc" and param is not None:
                st.uc = min(max(0, int(param)), 32)
            elif word == b"u" and param is not None:
                if not st.skip and (not html or st.tag or not st.htmlrtf):
                    value = int(param)
                    # RTF writes a UTF-16 unit as signed 16 bit: -32768..65535 is valid; anything else is not a unit
                    # (masking would turn 65536 into U+0000).
                    code = value & 0xFFFF if -32768 <= value <= 65535 else 0xFFFD
                    if 0xD800 <= code <= 0xDBFF:          # high surrogate: wait for its low half
                        flush_hi()
                        hi = code
                    elif 0xDC00 <= code <= 0xDFFF:        # low surrogate: join with pending high
                        if hi is not None:
                            emit_cp(0x10000 + ((hi - 0xD800) << 10) + (code - 0xDC00))
                            hi = None
                        else:
                            emit_cp(0xFFFD)
                    else:
                        flush_hi()          # a lone high surrogate before a BMP character becomes U+FFFD first
                        emit_cp(code)
                st.fb = st.uc
            elif word in _BREAK_WORDS and visible():
                emit_break(_BREAK_WORDS[word])
            elif word in _CHAR_WORDS and visible():
                emit_cp(_CHAR_WORDS[word])
        elif kind_ == "hex":
            if st.fb:
                st.fb -= 1
            elif not st.skip and (not html or st.tag or not st.htmlrtf):
                flush_hi()          # a pending high surrogate precedes the bytes that follow it
                pending.append(int(m.group("hex"), 16))
        elif kind_ == "sym":
            sym = m.group("sym")
            if sym == b"*":
                st.star = True
            elif not st.skip and (not html or st.tag or not st.htmlrtf):
                if sym == b"~" and not html:
                    brk()
                    out.append("\xa0")
                else:
                    emit_bytes(_CTRL_SYMBOLS.get(sym, b""))
        elif kind_ == "nl":
            # A backslash before a line break is \par (a bare CR, CRLF or LF all count).
            if visible():
                emit_break("\r\n")
        elif kind_ == "text":
            text = m.group("text").replace(b"\r", b"").replace(b"\n", b"")
            if st.fb:
                take = min(st.fb, len(text))
                st.fb -= take
                text = text[take:]
            if text:
                flush_hi()          # real text after a \u: the lone high surrogate comes first
            if text and not st.skip and (not html or st.tag or not st.htmlrtf):
                emit_bytes(text)
    flush_bytes()
    flush_hi()
    if html:
        return ("html", bytes(out)) if out else None
    if not html:
        out.append(dec.decode(b"", True))
    text = "".join(out)
    return ("text", text) if text else None
