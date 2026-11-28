# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Own Outlook ``.msg`` reader on ``olefile`` (BSD-2) + ``compressed-rtf`` (MIT) — replaces ``extract-msg``
(GPLv3) and its LGPL dependency RTFDE. Reads only what the importer needs: subject, sent date, the body in
the order HTML > plain text > RTF, and the attachments (by value, embedded message). Never imports the host.

Format references: MS-OXMSG (message layout, property streams), MS-OXPROPS (tags), MS-OXRTFCP (compressed
RTF), MS-CFB (via olefile). Behaviour deliberately mirrors what the extract-msg based importer produced — see
``tests/test_msg_parity.py``; where it differs on purpose see ``tests/test_msg_reader.py`` and the README.

Robustness: every failure of the container surfaces as :class:`MsgError` (a ``ValueError``); nothing here loops
on file-controlled data without a bound (olefile detects FAT/directory cycles itself), stream sizes are read
from the directory and checked BEFORE a stream is loaded, and compressed RTF is bounded by its input size.
"""
import datetime as _dt
import codecs
import html as _html
import io
import logging
import struct
import zlib
from typing import Iterator, List, Optional, Tuple

try:  # optional extra "msg": without it .msg degrades to "nicht importierbar"
    import olefile
    import compressed_rtf
    AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by test_msg_optional
    olefile = None
    compressed_rtf = None
    AVAILABLE = False

from . import rtf_deencap

logger = logging.getLogger("belegtool_archives")

#: Largest single stream the reader loads without being told otherwise (bodies; the importer passes the
#: remaining byte budget for attachments).
MAX_BODY_BYTES = 64 * 1024 * 1024
#: A property table (``__properties_version1.0``) is a few KB in real mail (16 bytes per entry). Audit: a 61 MB one
#: (2 M entries) cost 2.5 s and ~800 MB per message, repeated for every embedded message.
MAX_PROPS_BYTES = 2 * 1024 * 1024
#: Same for an attachment's property table.
MAX_ATTACH_PROPS_BYTES = 1024 * 1024
#: Attachment name / content-id / display-name streams: file names, never megabytes.
MAX_NAME_BYTES = 64 * 1024
#: RTF is decoded in pure Python (~0.6 MB of hostile compressed input per second, ~5 s of CPU per MB at the old 32 MB
#: cap = >160 s per message, GIL-bound and uncancellable), so the limits are about TIME, not memory:
#: compressed input per body ...
MAX_RTF_BYTES = 4 * 1024 * 1024
#: ... decompressed size per body (the header's ``raw_size`` is enforced — compressed_rtf ignored it) ...
MAX_RTF_RAW_BYTES = 8 * 1024 * 1024
#: ... decompressed bytes over ALL messages of one file (an embedded message repeats the work otherwise) ...
MAX_RTF_TOTAL_BYTES = 16 * 1024 * 1024
#: ... and the de-encapsulation pass (0.2-0.5 s per MB) only runs up to this size; larger RTF is handed over as .rtf.
MAX_DEENCAP_BYTES = 4 * 1024 * 1024
# Bytes of bodies, properties and names read per FILE (attachment payloads are charged by the importer's own budget).
# Embedded messages may share sector chains in a hostile CFB, so every read counts, the same stream twice counts twice.
MAX_READ_BYTES = 64 * 1024 * 1024

_UNSENT = 0x8                      # PidTagMessageFlags MSGFLAG_UNSENT
_STORE_UNICODE_OK = 0x00040000     # PidTagStoreSupportMask
_FILETIME_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)

_PT_INT32, _PT_TIME = 0x0003, 0x0040


class MsgError(ValueError):
    """The file is not a readable Outlook message (corrupt/truncated container, not a .msg at all)."""


class MsgTooLarge(MsgError):
    """A stream is larger than the caller allows."""


def _codec_for(codepage: int) -> str:
    """Python codec name of a Windows code page id (fallback: latin-1, decoding never raises)."""
    special = {65001: "utf-8", 1200: "utf-16-le", 20127: "ascii", 20866: "koi8-r", 21866: "koi8-u",
               10000: "mac-roman", 51932: "euc-jp", 54936: "gb18030", 936: "gbk", 950: "big5"}
    if codepage in special:
        name = special[codepage]
    elif 28591 <= codepage <= 28599 or 28603 <= codepage <= 28605:
        name = "iso-8859-%d" % (codepage - 28590)
    else:
        name = "cp%d" % codepage
    try:
        codecs.lookup(name)
        return name
    except LookupError:
        return "latin-1"


_ZEROS = bytes(1 << 20)


def _rtf_crc(src: bytes) -> int:
    """MS-OXRTFCP CRC: CRC-32 with initial value 0 and no final inversion — equal to ``compressed_rtf.crc32.crc32``
    but computed by zlib (4 MiB: 3 ms instead of 0.7 s in pure Python, audit r3 R3-3). CRC-32 is affine in its
    initial value, so ``F(0, d) = zlib.crc32(d) ^ zlib.crc32(zeros(len(d)))`` (the zero run is fed in 1 MiB chunks,
    no ``len(d)``-sized temporary)."""
    zeros = 0
    for _ in range(len(src) >> 20):
        zeros = zlib.crc32(_ZEROS, zeros)
    zeros = zlib.crc32(_ZEROS[:len(src) & 0xFFFFF], zeros)
    return zlib.crc32(src) ^ zeros


def decompress_rtf(data: bytes, max_raw: int) -> bytes:
    """Decompress a compressed-RTF container (MS-OXRTFCP) — LZFu or stored (MELA).

    The header's ``raw_size`` is informational (every reader, ``compressed_rtf`` included, ignores it; a writer that is
    off by a byte must not cost the body), so the WORK is bounded by the ACTUAL output instead: more than ``max_raw``
    bytes raise :class:`MsgTooLarge` while decoding. A declared size above ``max_raw`` is refused up front without any
    work. The CRC stays strict. Raises :class:`MsgError` for anything malformed (bad CRC, short container)."""
    return _decode_rtf(data, max_raw, [0])


def _decode_rtf(data: bytes, max_raw: int, produced: list) -> bytes:
    """:func:`decompress_rtf`; ``produced[0]`` receives the number of bytes decoded, also when it raises (the caller
    charges the work that was done to its budget)."""
    from compressed_rtf.compressed_rtf import INIT_DICT
    if len(data) < 16:
        raise MsgError("RTF-Container zu kurz")
    comp_size, raw_size, kind, crc = struct.unpack("<II4sI", data[:16])
    if raw_size > max_raw:
        raise MsgTooLarge("RTF-Text größer als erlaubt")
    if comp_size < 12:
        raise MsgError("RTF-Container beschädigt")
    src = data[16:4 + comp_size]
    if kind == b"MELA":
        if crc != 0 or len(src) < raw_size:
            raise MsgError("RTF-Container beschädigt")
        produced[0] = raw_size
        return bytes(src[:raw_size])
    if kind != b"LZFu":
        raise MsgError("unbekannte RTF-Komprimierung")
    if _rtf_crc(src) != crc:
        raise MsgError("RTF-Prüfsumme ungültig")
    window = bytearray(INIT_DICT) + b" " * (4096 - len(INIT_DICT))
    write = len(INIT_DICT)
    out = bytearray()
    i, n = 0, len(src)
    try:
        while i < n:
            control = src[i]
            i += 1
            if len(out) > max_raw:                       # the stream really expands beyond the cap: stop the work
                raise MsgTooLarge("RTF-Text größer als erlaubt")
            for bit in range(8):
                if i >= n:
                    break
                if control >> bit & 1:
                    if i + 1 >= n:
                        i = n
                        break
                    token = (src[i] << 8) | src[i + 1]
                    i += 2
                    offset, length = token >> 4, (token & 15) + 2
                    if offset == write:                  # end marker
                        i = n
                        break
                    for _ in range(length):
                        ch = window[offset]
                        offset = (offset + 1) & 4095
                        out.append(ch)
                        window[write] = ch
                        write = (write + 1) & 4095
                else:
                    ch = src[i]
                    i += 1
                    out.append(ch)
                    window[write] = ch
                    write = (write + 1) & 4095
        if len(out) > max_raw:
            raise MsgTooLarge("RTF-Text größer als erlaubt")
    finally:
        produced[0] = len(out)
    return bytes(out)


def _parse_props(stream: Optional[bytes], header: int) -> dict:
    """{(tag_id, prop_type): 8 value bytes} of a ``__properties_version1.0`` stream (fixed-size values only
    are interpreted; variable-length ones live in their own ``__substg1.0_`` streams)."""
    props = {}
    if not stream:
        return props
    for off in range(header, len(stream) - 15, 16):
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
                                                    cap=MAX_ATTACH_PROPS_BYTES), 8)
        except MsgTooLarge:
            props = {}
        self._method = (_int32(props, 0x3705) or 0) & 7

        def short_string(tag: str) -> Optional[str]:
            try:
                return owner._string(tag, self._path, cap=MAX_NAME_BYTES)
            except MsgTooLarge:                       # a "name" of megabytes is not a name: ignore it
                return None
        self.long_name = short_string("3707")
        self.short_name = short_string("3704")
        self.display_name = short_string("3001")
        self.content_id = short_string("3712")
        data_path = self._path + ["__substg1.0_37010102"]
        emb_path = self._path + ["__substg1.0_3701000D"]
        self.kind, self.reason, self.size = "unsupported", "", 0
        if ole.exists(data_path):
            self.kind, self.size = "data", ole.get_size(data_path)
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

    @property
    def name(self) -> str:
        """Long file name, else 8.3 name (same priority as before; may be empty)."""
        return self.long_name or self.short_name or ""

    def read(self, cap: Optional[int] = None) -> bytes:
        """Bytes of a ``data`` attachment; raises :class:`MsgTooLarge` (without loading) above ``cap``."""
        return self._owner._stream_path(self._path + ["__substg1.0_37010102"], cap=cap, charge=False)

    def message(self) -> "MsgMessage":
        """The embedded message of an ``embedded`` attachment (a view on its sub-storage, no copy)."""
        return MsgMessage(self._owner._ole, self._path + ["__substg1.0_3701000D"], parent=self._owner)


class MsgMessage:
    """A message: the root of a .msg file or an embedded message (sub-storage)."""

    def __init__(self, ole, prefix: List[str], parent: Optional["MsgMessage"] = None):
        self._ole = ole
        self._prefix = prefix
        self._parent = parent
        self._depth = 0 if parent is None else parent._depth + 1
        self._cache = {}
        # One decompressed-RTF budget per FILE: embedded messages draw from their parent's.
        self._attach_index = {} if parent is None else parent._attach_index      # one directory walk per FILE (r4 R4-3)
        self._rtf_left = [MAX_RTF_TOTAL_BYTES] if parent is None else parent._rtf_left
        self._read_left = [MAX_READ_BYTES] if parent is None else parent._read_left
        header = 32 if parent is None else 24
        self._props = _parse_props(self._stream_path(prefix + ["__properties_version1.0"], cap=MAX_PROPS_BYTES), header)
        if not self._props and not ole.exists(prefix + ["__properties_version1.0"]):
            raise MsgError("keine Nachrichten-Eigenschaften (kein Outlook-.msg)")

    # -- low level ---------------------------------------------------------------------------------------------------
    def _stream_path(self, path: List[str], cap: Optional[int], charge: bool = True) -> Optional[bytes]:
        ole = self._ole
        if not ole.exists(path) or ole.get_type(path) != olefile.STGTY_STREAM:
            return None
        size = ole.get_size(path)
        if cap is not None and size > cap:
            raise MsgTooLarge("Stream größer als erlaubt")
        if charge:
            if size > self._read_left[0]:
                raise MsgTooLarge("Lese-Budget der Datei erschöpft")
            self._read_left[0] -= size
        return ole.openstream(path).read()

    def _stream(self, name: str, cap: Optional[int] = -1) -> Optional[bytes]:
        return self._stream_path(self._prefix + [name], MAX_BODY_BYTES if cap == -1 else cap)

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
        """Code page of ANSI (…001E) strings: PidTagMessageCodepage, else the parent's, else ISO-8859-15."""
        cp = _int32(self._props, 0x3FFD)
        if cp:
            return _codec_for(cp)
        return self._parent._encoding if self._parent is not None else "iso-8859-15"

    def _string(self, tag: str, path: Optional[List[str]] = None, cap: int = MAX_BODY_BYTES) -> Optional[str]:
        base = (self._prefix if path is None else path) + ["__substg1.0_" + tag]
        uni, ansi = (base[:-1] + [base[-1] + "001F"]), (base[:-1] + [base[-1] + "001E"])
        order = (uni, ansi) if self.strings_unicode else (ansi, uni)
        for p in order:                               # the other type is a fallback for sloppy writers
            raw = self._stream_path(p, cap=cap)
            if raw is not None:
                enc = "utf-16-le" if p is uni else self._encoding
                return raw.decode(enc, "replace")
        return None

    # -- content ------------------------------------------------------------------------------------------------------
    @property
    def subject(self) -> Optional[str]:
        try:
            return self._string("0037", cap=MAX_NAME_BYTES)
        except MsgTooLarge:                           # a "subject" of megabytes is not one (it became the file name: r4 R4-5c)
            return None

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
        """Decompressed RTF (PidTagRtfCompressed 0x1009, LZFu/MELA); ``None`` if absent, unreadable or over the
        size/budget limits (then :meth:`main_body` reports it as too large when nothing else is importable)."""
        if "rtf" not in self._cache:
            value = None
            produced = [0]
            try:
                raw = self._stream("__substg1.0_10090102", cap=MAX_RTF_BYTES)
                if raw:
                    limit = min(MAX_RTF_RAW_BYTES, self._rtf_left[0])
                    if limit <= 0:
                        raise MsgTooLarge("RTF-Budget erschöpft")
                    value = _decode_rtf(raw, limit, produced)
            except MsgTooLarge:
                self._cache["rtf_limited"] = True
            except Exception as e:                    # bad CRC / truncated container: the body is absent, with a reason
                logger.warning("RTF-Text nicht lesbar: %s", e)
                self._cache["rtf_error"] = str(e) or "unlesbar"
            finally:
                # Charge the ACTUAL work (also of a failed or refused decode), not the header's claim: otherwise the
                # shared budget could be dodged by lying headers and each embedded message would redo the work.
                self._rtf_left[0] -= produced[0]
            self._cache["rtf"] = value
        return self._cache["rtf"]

    @property
    def _deencapsulated(self):
        if "deencap" not in self._cache:
            rtf = self.rtf_body
            try:
                self._cache["deencap"] = (rtf_deencap.deencapsulate(rtf)
                                          if rtf and len(rtf) <= MAX_DEENCAP_BYTES else None)
            except Exception:
                self._cache["deencap"] = None
        return self._cache["deencap"]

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
            html = self._stream("__substg1.0_10130102")
            if html is None:
                d = self._deencapsulated
                if d and d[0] == "html":
                    html = d[1]
            if not html and self.text_body:
                escaped = _html.escape(self.text_body).replace("\r", "").replace("\n", "<br />")
                html = f"<html><body>{escaped}</body></html>".encode("ascii", "xmlcharrefreplace")
            self._cache["html"] = html
        return self._cache["html"]

    def main_body(self) -> Optional[Tuple[str, bytes]]:
        """``(extension, bytes)`` of the body to import — HTML, else text, else the raw RTF — or ``None``."""
        if self.html_body:
            return ".html", self.html_body
        if self.text_body:
            return ".txt", self.text_body.encode("utf-8")
        if self.rtf_body:
            return ".rtf", self.rtf_body
        if self._cache.get("rtf_limited"):
            raise MsgTooLarge("RTF-Text größer als erlaubt")
        if self._cache.get("rtf_error"):
            detail = self._cache["rtf_error"]
            raise MsgError(detail if "beschädigt" in detail else "RTF-Text beschädigt (%s)" % detail)
        return None

    def _attachment_storages(self) -> List[str]:
        """``__attach…`` storage names directly under this message. ``olefile.listdir`` walks the WHOLE directory: it runs
        once per file (index prefix -> names) instead of once per embedded message — 300 embedded messages in a 40 000
        storage file took 5.7 s (audit r4 R4-3)."""
        index = self._attach_index
        if "built" not in index:
            index["built"] = True
            for entry in self._ole.listdir(False, True):
                for k, part in enumerate(entry):
                    if part.startswith("__attach"):
                        names = index.setdefault(tuple(entry[:k]), {})
                        names[part] = None                # insertion-ordered set
        return list(index.get(tuple(self._prefix), ()))

    def attachments(self) -> Iterator[MsgAttachment]:
        """Attachments in directory order, created lazily (a hostile file with thousands of them costs only
        what the caller consumes). An attachment storage that cannot be read is yielded as ``unsupported``."""
        for name in self._attachment_storages():
            try:
                yield MsgAttachment(self, name)
            except GeneratorExit:
                raise
            except Exception:                         # unreadable storage: the importer shows it, the rest goes on
                stub = MsgAttachment.__new__(MsgAttachment)
                stub._owner, stub._path, stub._method = self, self._prefix + [name], 0
                stub.long_name = stub.short_name = stub.display_name = stub.content_id = None
                stub.kind, stub.reason, stub.size = "unsupported", "Anhang nicht lesbar", 0
                yield stub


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
