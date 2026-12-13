# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Own Outlook ``.msg`` reader on ``olefile`` (BSD-2-Clause) + ``compressed-rtf`` (MIT). Reads only what the
importer needs: subject, sent date, the body in the order HTML > plain text > RTF, and the attachments (by
value, embedded message). It imports no host code.

Format references: MS-OXMSG (message layout, property streams), MS-OXPROPS (tags), MS-OXRTFCP (compressed
RTF), MS-CFB (via olefile). Behaviour shared with the earlier extract-msg based reader is pinned in
``tests/test_msg_parity.py``; deliberate differences are commented where they are made and listed in the README.

Robustness: every failure of the container surfaces as :class:`MsgError` (a ``ValueError``); nothing here loops
on file-controlled data without a bound (olefile detects FAT/directory cycles itself), stream sizes are read
from the directory and checked BEFORE a stream is loaded, and compressed RTF is bounded on both sides: its input
by ``MAX_RTF_BYTES`` and its decoded output by ``MAX_RTF_OUTPUT_BYTES``, which is checked while decoding.
"""
import datetime as _dt
import html as _html
import io
import struct
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

try:  # optional extra "msg": without it .msg degrades to "nicht importierbar"
    import olefile
    import compressed_rtf
    from compressed_rtf.crc32 import crc32 as _lzfu_crc32  # the CRC the library (and every earlier version) checks
    AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by test_msg_optional
    olefile = None
    compressed_rtf = None
    AVAILABLE = False

from . import codepages, rtf_deencap

#: Largest single stream the reader loads without being told otherwise (bodies; the importer passes the
#: remaining byte budget for attachments).
MAX_BODY_BYTES = 64 * 1024 * 1024
#: Largest name-like string (subject, file and display names, content id, MIME tag): Windows names have 255 characters.
#: Such strings are cleaned character by character and many attachments may point at the same sectors.
MAX_NAME_BYTES = 8 * 1024
#: Largest ``__properties_version1.0`` stream of a root or embedded message (real ones are a few KB).
MAX_PROPS_BYTES = 256 * 1024
#: Largest ``__properties_version1.0`` stream of one attachment storage (a larger one counts as unknown properties).
MAX_ATTACHMENT_PROPS_BYTES = 64 * 1024
#: Most property records read from one message stream; further records are ignored.
MAX_PROPS_RECORDS = 100_000
#: Largest compressed RTF stream (PidTagRtfCompressed) that is read: the input side of the RTF guard.
MAX_RTF_BYTES = 32 * 1024 * 1024
#: Largest decompressed RTF. Enforced WHILE decoding, so a lying ``raw_size`` header cannot bypass it.
MAX_RTF_OUTPUT_BYTES = 32 * 1024 * 1024

_UNSENT = 0x8                      # PidTagMessageFlags MSGFLAG_UNSENT
_STORE_UNICODE_OK = 0x00040000     # PidTagStoreSupportMask
_FILETIME_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)

_PT_INT32, _PT_TIME = 0x0003, 0x0040


class MsgError(ValueError):
    """The file is not a readable Outlook message (corrupt/truncated container, not a .msg at all)."""


class MsgTooLarge(MsgError):
    """A stream is larger than the caller allows."""


class _RtfOverflow(MsgTooLarge):
    """The RTF decoder ran and hit its output cap after ``decoded`` bytes (work a caller may charge)."""

    def __init__(self, message: str, decoded: int) -> None:
        super().__init__(message)
        self.decoded = decoded


# LZFu dictionary preset of MS-OXRTFCP 2.1.3.1 (the 207 bytes before the first free slot); same as compressed_rtf.
_LZFU_INIT_DICT = (b'{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor '
                   b'MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0'
                   b'\\fs20\\b\\i\\u\\tab\\tx')
_LZFU_DICT_SIZE = 4096


def _rtf_overflow(decoded: int) -> MsgTooLarge:
    """The decoder hit its output cap after ``decoded`` bytes: that is the work a caller may charge."""
    return _RtfOverflow("RTF größer als erlaubt", decoded)


def _lzfu_decompress(data: bytes, cap: int) -> bytes:
    """Decompress a PidTagRtfCompressed container (LZFu or MELA, MS-OXRTFCP). Same results as
    ``compressed_rtf.decompress`` for valid input, but the output is bounded by ``cap``: the header's ``raw_size``
    is checked first, and the decoder raises :class:`MsgTooLarge` as soon as the output would exceed ``cap``
    (a bomb cannot expand past it, whatever the header claims)."""
    if len(data) < 16:
        raise MsgError("RTF-Container zu kurz")
    comp_size, raw_size, kind, crc = struct.unpack_from("<II4sI", data, 0)
    if raw_size > cap:
        raise MsgTooLarge("RTF größer als erlaubt")
    n = comp_size - 12
    body = data[16:] if n < 0 else data[16:16 + n]      # like BytesIO.read(negative): the rest of the data
    if kind == b"MELA":
        if crc != 0:
            raise MsgError("RTF-Container: CRC ungültig")
        return body[:raw_size]
    if kind != b"LZFu":
        raise MsgError("RTF-Container: unbekannte Kompression")
    if _lzfu_crc32(body) != crc:
        raise MsgError("RTF-Container: CRC ungültig")

    dic = bytearray(_LZFU_INIT_DICT) + b" " * (_LZFU_DICT_SIZE - len(_LZFU_INIT_DICT))
    write = len(_LZFU_INIT_DICT)
    out = bytearray()
    i = 0
    while i < len(body):
        control = body[i]
        i += 1
        for bit in range(8):                               # LSB first; 1 = 16-bit reference, 0 = literal byte
            if control >> bit & 1:
                if i + 2 > len(body):
                    return bytes(out)                       # truncated: keep what was decoded
                token = (body[i] << 8) | body[i + 1]
                i += 2
                offset, length = (token >> 4) & 0xFFF, token & 0xF
                if offset == write:                         # end marker
                    return bytes(out)
                for step in range(length + 2):
                    if len(out) >= cap:
                        raise _rtf_overflow(len(out))
                    ch = dic[(offset + step) % _LZFU_DICT_SIZE]
                    out.append(ch)
                    dic[write] = ch
                    write = (write + 1) % _LZFU_DICT_SIZE
            else:
                if i >= len(body):
                    return bytes(out)
                if len(out) >= cap:
                    raise _rtf_overflow(len(out))
                ch = body[i]
                i += 1
                out.append(ch)
                dic[write] = ch
                write = (write + 1) % _LZFU_DICT_SIZE
    return bytes(out)


_FALLBACK_CODEC = "cp1252"   # Outlook writes ANSI strings as Windows-1252 (0x80-0x9F are printable, not C1 controls)


def _codec_for(codepage: int) -> str:
    """Python codec name of a Windows code page id; unknown ids fall back to cp1252 (decoding never raises)."""
    return codepages.codec_for(codepage, fallback=_FALLBACK_CODEC)


def _parse_props(stream: Optional[bytes], header: int) -> dict:
    """{(tag_id, prop_type): 8 value bytes} of a ``__properties_version1.0`` stream (fixed-size values only
    are interpreted; variable-length ones live in their own ``__substg1.0_`` streams)."""
    props: dict = {}
    if not stream:
        return props
    for n, off in enumerate(range(header, len(stream) - 15, 16)):
        if n >= MAX_PROPS_RECORDS:
            break
        tag, _flags, value = struct.unpack_from("<II8s", stream, off)
        props[(tag >> 16, tag & 0xFFFF)] = value
    return props


def _int32(props: dict, tag_id: int) -> Optional[int]:
    v = props.get((tag_id, _PT_INT32))
    return None if v is None else struct.unpack("<I", v[:4])[0]


class MsgAttachment:
    """One ``__attach_version1.0_#…`` storage."""

    def __init__(self, owner: "MsgMessage", storage: str):
        self._owner = owner
        self._path = owner._prefix + [storage]
        ole = owner._ole
        try:
            props = _parse_props(owner._stream_path(self._path + ["__properties_version1.0"],
                                                    cap=MAX_ATTACHMENT_PROPS_BYTES), 8)
        except MsgError:                              # truncated or oversized: props unknown, the data stream decides
            props = {}
        self._method = (_int32(props, 0x3705) or 0) & 7
        self.long_name = owner._meta_string("3707", self._path)
        self.short_name = owner._meta_string("3704", self._path)
        self.display_name = owner._meta_string("3001", self._path)
        self.content_id = owner._meta_string("3712", self._path)
        self.mime_type = owner._meta_string("370E", self._path)   # PR_ATTACH_MIME_TAG
        data_path = self._path + ["__substg1.0_37010102"]
        emb_path = self._path + ["__substg1.0_3701000D"]
        self.kind, self.reason, self.size = "unsupported", "", 0
        if ole.exists(data_path) and ole.get_type(data_path) == olefile.STGTY_STREAM:
            self.kind, self.size = "data", ole.get_size(data_path)   # a storage of that name is no data (no size)
        elif ole.exists(emb_path) and ole.get_type(emb_path) == olefile.STGTY_STORAGE:
            if self._method == 5 or ole.exists(emb_path + ["__properties_version1.0"]):
                self.kind = "embedded"
            else:
                self.reason = "benutzerdefinierter Anhang nicht unterstützt"
        elif self._method in (2, 3, 4):
            self.reason = "Verknüpfung statt Datei nicht unterstützt"
        elif self._method == 7:
            self.reason = "Web-Verweis nicht unterstützt"
        else:
            self.reason = "Anhang ohne Daten"

    @classmethod
    def _unreadable(cls, owner: "MsgMessage", storage: str) -> "MsgAttachment":
        """Placeholder for an attachment storage whose properties cannot be read: never data, never embedded."""
        att = cls.__new__(cls)
        att._owner, att._path, att._method = owner, owner._prefix + [storage], 0
        att.long_name = att.short_name = att.display_name = att.content_id = att.mime_type = None
        att.kind, att.reason, att.size = "unsupported", "Anhang nicht lesbar", 0
        return att

    @property
    def name(self) -> str:
        """Long file name, else 8.3 name (same priority as before; may be empty)."""
        return self.long_name or self.short_name or ""

    def read(self, cap: Optional[int] = None) -> Optional[bytes]:
        """Bytes of a ``data`` attachment; raises :class:`MsgTooLarge` (without loading) above ``cap``."""
        return self._owner._stream_path(self._path + ["__substg1.0_37010102"], cap=cap)

    def message(self) -> "MsgMessage":
        """The embedded message of an ``embedded`` attachment (a view on its sub-storage, no copy)."""
        return MsgMessage(self._owner._ole, self._path + ["__substg1.0_3701000D"], parent=self._owner)


class MsgMessage:
    """A message: the root of a .msg file or an embedded message (sub-storage)."""

    def __init__(self, ole, prefix: List[str], parent: Optional["MsgMessage"] = None):
        self._ole = ole
        self._prefix = prefix
        self._parent = parent
        self._depth: int = 0 if parent is None else parent._depth + 1
        self._cache: Dict[str, Any] = {}
        header = 32 if parent is None else 24
        self._props = _parse_props(self._stream_path(prefix + ["__properties_version1.0"], cap=MAX_PROPS_BYTES), header)
        if not self._props and not ole.exists(prefix + ["__properties_version1.0"]):
            raise MsgError("keine Nachrichten-Eigenschaften (kein Outlook-.msg)")

    # -- low level ---------------------------------------------------------------------------------------------------
    def _stream_path(self, path: List[str], cap: Optional[int]) -> Optional[bytes]:
        ole = self._ole
        if not ole.exists(path) or ole.get_type(path) != olefile.STGTY_STREAM:
            return None
        declared = ole.get_size(path)
        if cap is not None and declared > cap:
            raise MsgTooLarge("Stream größer als erlaubt")
        data = ole.openstream(path).read()
        if len(data) != declared:                     # broken FAT chain: olefile returns the sectors it found
            raise MsgError("Stream abgeschnitten")
        return data

    def _body_cap(self, default: Optional[int] = None) -> int:
        """Cap for one body read: the caller's ``main_body(cap=...)`` if given (never above the constant)."""
        default = MAX_BODY_BYTES if default is None else default
        override = self._cache.get("_cap")
        return default if override is None else min(default, override)

    def _stream(self, name: str, cap: Optional[int] = -1) -> Optional[bytes]:
        return self._stream_path(self._prefix + [name], self._body_cap() if cap == -1 else cap)

    @property
    def strings_unicode(self) -> bool:
        if "unicode" not in self._cache:
            mask = _int32(self._props, 0x340D)
            if mask is not None:
                value = bool(mask & _STORE_UNICODE_OK)
            elif self._parent is not None:
                value = self._parent.strings_unicode
            else:
                value = any(e[-1].upper().endswith("001F") for e in self._ole.listdir(True, False)
                            if e[:len(self._prefix)] == self._prefix)
            self._cache["unicode"] = value
        return self._cache["unicode"]

    @property
    def _encoding(self) -> str:
        """Code page of ANSI (…001E) strings: PidTagMessageCodepage, else the parent's, else Windows-1252.

        Deliberate deviation from extract-msg (which used ISO-8859-15): Outlook's ANSI strings are Windows-1252,
        and ISO-8859-15 would turn the bytes 0x80-0x9F into C1 control characters instead of e.g. quotes or €."""
        cp = _int32(self._props, 0x3FFD)
        if cp:
            return _codec_for(cp)
        return self._parent._encoding if self._parent is not None else _FALLBACK_CODEC

    def _string(self, tag: str, path: Optional[List[str]] = None, limit: Optional[int] = None) -> Optional[str]:
        base = (self._prefix if path is None else path) + ["__substg1.0_" + tag]
        uni, ansi = (base[:-1] + [base[-1] + "001F"]), (base[:-1] + [base[-1] + "001E"])
        order = (uni, ansi) if self.strings_unicode else (ansi, uni)
        too_large = empty = False
        for p in order:                               # the other type is a fallback for sloppy writers
            try:
                raw = self._stream_path(p, cap=self._body_cap() if limit is None else min(limit, self._body_cap()))
            except MsgTooLarge:                       # remember it: the other type may still be usable
                too_large = True
                continue
            except MsgError:                          # truncated stream: never decode a partial string
                raw = None
            if raw:                                   # an empty stream is no value: the other type may have one
                enc = "utf-16-le" if p is uni else self._encoding
                return raw.decode(enc, "replace")
            if raw is not None:
                empty = True
        if too_large:                                 # nothing usable and at least one candidate was oversized
            raise MsgTooLarge("Stream größer als erlaubt")
        return "" if empty else None                  # every candidate that exists is empty

    def _meta_string(self, tag: str, path: Optional[List[str]] = None) -> Optional[str]:
        """A name-like string (subject, attachment names): ``None`` instead of :class:`MsgTooLarge`, so an
        oversized name cannot make the whole message unreadable. Bodies keep using ``_string`` and its errors."""
        try:
            return self._string(tag, path, limit=MAX_NAME_BYTES)
        except MsgTooLarge:
            return None

    # -- content ------------------------------------------------------------------------------------------------------
    @property
    def subject(self) -> Optional[str]:
        return self._meta_string("0037")

    @property
    def date(self) -> Optional[_dt.datetime]:
        """Client submit time (UTC) — only for a sent message, like before."""
        if (_int32(self._props, 0x0E07) or 0) & _UNSENT:
            return None
        raw = self._props.get((0x0039, _PT_TIME))
        if raw is None:
            return None
        ticks = struct.unpack("<Q", raw)[0]
        if not ticks:
            return None
        try:
            return _FILETIME_EPOCH + _dt.timedelta(microseconds=ticks // 10)
        except OverflowError:
            return None

    @property
    def rtf_body(self) -> Optional[bytes]:
        """Decompressed RTF (PidTagRtfCompressed 0x1009, LZFu/MELA); ``None`` if absent or unreadable.

        An RTF over the cap raises :class:`MsgTooLarge` — every time, but it is decoded (and fails) at most ONCE
        per cap value: the outcome is cached, so the html/text/rtf accessors never redo the work."""
        key = (self._body_cap(MAX_RTF_BYTES), self._body_cap(MAX_RTF_OUTPUT_BYTES))
        outcomes = self._cache.setdefault("rtf_outcomes", {})
        if key not in outcomes:
            value, too_large, decoded = None, False, 0
            try:
                raw = self._stream("__substg1.0_10090102", cap=self._body_cap(MAX_RTF_BYTES))
                if raw:
                    value = _lzfu_decompress(raw, self._body_cap(MAX_RTF_OUTPUT_BYTES))
            except MsgTooLarge as e:
                too_large = True
                decoded = e.decoded if isinstance(e, _RtfOverflow) else 0    # only a decoder that ran and hit the cap has decoded anything
            except Exception:                         # bad CRC / truncated container: body just absent
                value = None
            outcomes[key] = (value, too_large, decoded)
            if not too_large:
                self._cache["rtf"] = value
        value, too_large, decoded = outcomes[key]
        if too_large:
            if decoded:
                self._cache["rtf_overflow"] = decoded
            raise MsgTooLarge("RTF größer als erlaubt")
        return value

    # Optional ``charge(specials) -> bool`` of the caller's work budget, asked before an RTF is de-encapsulated (see
    # ``rtf_deencap.deencapsulate``); False = refused, reported like the complexity cap (``rtf_too_complex``).
    rtf_charge: Optional[Callable[[int], bool]] = None

    def rtf_overflow(self) -> int:
        """Bytes an RTF decode produced before it hit its output cap (0 if none did, also when the size checks
        refused it before any decoding) — work the caller may charge, once."""
        return self._cache.get("rtf_overflow", 0)

    @property
    def _message_codepage(self) -> Optional[int]:
        """PidTagMessageCodepage of this message, else of its parent (as for _encoding); None if absent."""
        msg: Optional["MsgMessage"] = self
        while msg is not None:
            cp = _int32(msg._props, 0x3FFD)
            if cp:
                return cp
            msg = msg._parent
        return None

    @property
    def _deencapsulated(self):
        if "deencap" not in self._cache:
            rtf = self.rtf_body
            try:
                # An RTF without \ansicpg takes the message's code page, not cp1252.
                self._cache["deencap"] = (rtf_deencap.deencapsulate(rtf, default_cp=self._message_codepage,
                                                                    charge=self.rtf_charge)
                                          if rtf else None)
            except rtf_deencap.RtfTooComplex:
                self._cache["deencap"] = None
                self._cache["rtf_too_complex"] = True     # refused for its size, not "not encapsulated"
            except Exception:
                self._cache["deencap"] = None
        return self._cache["deencap"]

    def rtf_too_complex(self) -> bool:
        """True when the RTF body was refused by the de-encapsulation's complexity cap (so ``main_body`` can only
        offer it raw). Meaningful after ``main_body``/``html_body``/``text_body`` ran."""
        return bool(self._cache.get("rtf_too_complex"))

    @property
    def text_body(self) -> Optional[str]:
        """Plain text body (0x1000); without one, text unwrapped from a ``\\fromtext`` RTF."""
        if "text" not in self._cache:
            body = self._string("1000")
            if body is None:
                d = self._deencapsulated
                body = d[1] if d and d[0] == "text" else None
            self._cache["text"] = body
        return self._cache["text"]

    @property
    def html_body(self) -> Optional[bytes]:
        """HTML body: the 0x1013 stream as stored (not re-coded); else HTML unwrapped from the RTF; else the
        plain text body turned into minimal HTML (same markup as before)."""
        if "html" not in self._cache:
            try:
                html = self._stream("__substg1.0_10130102")
            except MsgTooLarge:
                raise
            except MsgError:                          # truncated: treat as absent, fall back to text/RTF
                html = None
            rtf_too_large = False
            if html is None:
                try:
                    d = self._deencapsulated
                except MsgTooLarge:
                    ov = self._cache.get("_cap")
                    if ov is not None and ov < MAX_RTF_OUTPUT_BYTES:
                        raise                         # the caller's budget binds: report it (text wins in main_body)
                    d, rtf_too_large = None, True     # the module cap binds: the plain text may still do
                if d and d[0] == "html":
                    html = d[1]
            text = None
            if not html:
                try:
                    text = self.text_body
                except MsgTooLarge:
                    rtf_too_large = True
            if not html and not text and rtf_too_large:
                raise MsgTooLarge("RTF größer als erlaubt")
            if not html and text:
                escaped = _html.escape(text).replace("\r", "").replace("\n", "<br />")
                html = f"<html><body>{escaped}</body></html>".encode("ascii", "xmlcharrefreplace")
            self._cache["html"] = html
        return self._cache["html"]

    def rtf_size(self) -> int:
        """Size of the RTF that was decompressed so far (0 if none) — work the caller may charge."""
        return len(self._cache.get("rtf") or b"")

    def main_body(self, cap: Optional[int] = None) -> Optional[Tuple[str, bytes]]:
        """``(extension, bytes)`` of the body to import — HTML, else text, else the raw RTF — or ``None``.

        ``cap`` (bytes) bounds every body read/decompression of this call (never above the module constants);
        exceeding it raises :class:`MsgTooLarge` before the stream is loaded."""
        self._cache["_cap"] = cap
        too_large = False
        try:
            # Each candidate on its own: an oversized one must not hide a smaller usable one.
            for kind in ("html", "text", "rtf"):
                try:
                    if kind == "html":
                        html_b = self.html_body
                        found = (".html", html_b) if html_b else None
                    elif kind == "text":
                        text_b = self.text_body
                        found = (".txt", text_b.encode("utf-8")) if text_b else None
                    else:
                        rtf_b = self.rtf_body
                        found = (".rtf", rtf_b) if rtf_b else None
                    if found:
                        # Results are cached by name, not by cap: enforce the caller's cap on every return.
                        if cap is not None and len(found[1]) > cap:
                            raise MsgTooLarge("Stream größer als erlaubt")
                        return found
                except MsgTooLarge:
                    too_large = True
            if too_large:
                raise MsgTooLarge("Stream größer als erlaubt")
            return None
        finally:
            self._cache.pop("_cap", None)

    def attachments(self) -> Iterator[MsgAttachment]:
        """Attachments in directory order, created lazily (a hostile file with thousands of them costs only
        what the caller consumes). An attachment storage that cannot be read is yielded as ``unsupported``."""
        seen = set()
        n = len(self._prefix)
        for entry in self._ole.listdir(False, True):
            if len(entry) <= n or entry[:n] != self._prefix:
                continue
            name = entry[n]
            if not name.startswith("__attach") or name in seen:
                continue
            seen.add(name)
            try:
                att = MsgAttachment(self, name)
            except Exception:                         # one broken attachment must not take the whole message down
                att = MsgAttachment._unreadable(self, name)
            yield att


def open_msg(data: bytes) -> MsgMessage:
    """Parse ``data`` as an Outlook .msg. Raises :class:`MsgError` for anything that is not a readable one."""
    if not AVAILABLE:
        raise MsgError("MSG-Unterstützung nicht installiert (optionale Pakete olefile, compressed-rtf)")
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))   # BytesIO: bytes < 1536 would be taken as a file NAME
    except Exception as e:
        raise MsgError(str(e) or "kein OLE-Container") from e
    try:
        return MsgMessage(ole, [])
    except MsgError:
        ole.close()
        raise
    except Exception as e:
        ole.close()
        raise MsgError(str(e) or "Nachricht nicht lesbar") from e
