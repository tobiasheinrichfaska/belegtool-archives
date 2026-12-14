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

CPU bound: olefile's linear directory lookup is not used, the header fields that size olefile's allocations are
checked before it parses, the number of directory entries is capped and the stream bytes of one file are limited to a
small multiple of its size (streams must not share sectors), so reading is linear in the input and costs nothing extra.
What can multiply a small input is charged to one :class:`~.budget.CostMeter` shared by the whole import: directory
entries, decoded compressed RTF and failed CRCs. The importer grows that budget with the size of its
input, and a body whose formatting is left out says why (:meth:`MsgMessage.formatting_lost`).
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
from .budget import CostMeter

#: Largest single stream the reader loads without being told otherwise (bodies; the importer passes the
#: remaining byte budget for attachments).
MAX_BODY_BYTES = 64 * 1024 * 1024
#: Longest name-like string kept (characters; subject, file and display names, content id, MIME tag): a longer one is
#: cut in the middle, so its start and extension survive. Windows names have 255 characters; the importer cleans names
#: character by character, hence the bound.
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
#: Largest number of directory entries (storages and streams) of one .msg file. A message has ~100, an attachment
#: ~15 more, a recipient ~10.
MAX_DIR_ENTRIES = 100_000
#: Floor of the cost budget (units of about 1 us): what any input may spend. The importer adds
#: ``COST_PER_INPUT_BYTE`` for every byte of its input, and RTF decoding may use 3/4 of the sum: about 48 MB of
#: decoded RTF for nothing plus 48 bytes per input byte (real mail needs less than 24).
DEFAULT_COST_BUDGET = 32_000_000
COST_PER_INPUT_BYTE = 32
# Measured costs in units (Python 3.13): see the charges at their call sites.
_COST_ENTRY, _CRC_BYTES_PER_UNIT, _DECODED_BYTES_PER_UNIT = 12, 5, 2
# Stream bytes one file may hand out: its streams do not share sectors (MS-CFB), so their sizes add up to less than the
# file; the factor leaves room for a stream that is read twice.
_READ_FACTOR, _READ_SLACK = 2, 64 * 1024

COST_REASON = "Rechenaufwand zu hoch"
ENTRIES_REASON = "zu viele Einträge im Verzeichnis"
SHARED_REASON = "Datenbereiche mehrfach belegt"

_UNSENT = 0x8                      # PidTagMessageFlags MSGFLAG_UNSENT
_STORE_UNICODE_OK = 0x00040000     # PidTagStoreSupportMask
_FILETIME_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)

_PT_INT32, _PT_TIME = 0x0003, 0x0040


class MsgError(ValueError):
    """The file is not a readable Outlook message (corrupt/truncated container, not a .msg at all)."""


class MsgTooLarge(MsgError):
    """A stream is larger than the caller allows."""


class MsgTooCostly(MsgTooLarge):
    """Refused for the CPU time it would take (cost budget, directory entries, shared sectors); the message is the
    visible reason."""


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


def _charge(meter: CostMeter, units: int) -> None:
    if not meter.charge(units):
        raise MsgTooCostly(COST_REASON)


def _decompress_charged(data: bytes, cap: int, meter: CostMeter) -> bytes:
    """:func:`_lzfu_decompress` paid from ``meter``: the output, bounded by what the meter can still pay, and the CRC
    only when it is work without a result (a wrong one, a broken container). A checksum that matches is linear work
    on bytes the input really holds."""
    if not meter.decode_room:
        raise MsgTooCostly(COST_REASON)
    bound = min(cap, meter.decode_room * _DECODED_BYTES_PER_UNIT)
    try:
        out = _lzfu_decompress(data, bound)
    except MsgTooLarge as e:
        decoded = e.decoded if isinstance(e, _RtfOverflow) else 0
        meter.charge(decoded // _DECODED_BYTES_PER_UNIT)
        if bound < cap:
            raise MsgTooCostly(COST_REASON) from e
        raise
    except Exception:
        meter.charge(min(len(data) // _CRC_BYTES_PER_UNIT, meter.decode_room))
        raise
    meter.charge(len(out) // _DECODED_BYTES_PER_UNIT)
    return out


_SECTOR_SHIFTS, _MINI_SECTOR_SHIFT = (9, 12), 6


def _check_header(data: bytes) -> None:
    """Refuse header fields olefile trusts when it sizes its tables (it only records them as defects): sector sizes,
    and FAT/MiniFAT sector counts far beyond what the file can hold."""
    if len(data) < 512:
        raise MsgError("kein OLE-Container")
    shift, mini_shift = struct.unpack_from("<HH", data, 30)
    if shift not in _SECTOR_SHIFTS or mini_shift != _MINI_SECTOR_SHIFT:
        raise MsgError("ungültige Sektorgröße")
    sectors = len(data) >> shift
    fat_sectors, = struct.unpack_from("<I", data, 44)
    mini_fat_sectors, = struct.unpack_from("<I", data, 64)
    if fat_sectors > max(109, 2 * (sectors // ((1 << shift) // 4) + 1)) or mini_fat_sectors > sectors:
        raise MsgError("ungültige Größenangaben im Kopf")


if olefile is not None:
    class _BoundedOle(olefile.OleFileIO):
        """olefile with a capped, charged directory and without its quadratic duplicate list."""

        def __init__(self, fp, meter: CostMeter):
            self._meter, self._entries = meter, 0
            self._minifat_error: Optional[Exception] = None
            self.stream_bytes = 0                      # declared sizes of all streams read from this file
            super().__init__(fp)

        def _load_direntry(self, sid):
            self._entries += 1
            if self._entries > MAX_DIR_ENTRIES:
                raise MsgTooCostly(ENTRIES_REASON)
            _charge(self._meter, _COST_ENTRY)
            return super()._load_direntry(sid)

        def _check_duplicate_stream(self, first_sect, minifat=False):
            """olefile only records "referenced twice" (not fatal), in a list it searches for every stream."""

        def loadminifat(self):
            if self._minifat_error is not None:        # a broken MiniFAT is read once, not once per stream
                raise MsgError("Stream abgeschnitten")
            try:
                super().loadminifat()
            except Exception as e:
                self._minifat_error = e
                raise


def _entry(ole, path: List[str]):
    """Directory entry at ``path`` or ``None``; one dictionary lookup per level (olefile's own search is linear)."""
    node = ole.root
    for name in path:
        node = node.kids_dict.get(name.lower())
        if node is None:
            return None
    return node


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
        except MsgTooCostly:
            raise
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
        stored, embedded = _entry(ole, data_path), _entry(ole, emb_path)
        if stored is not None and stored.entry_type == olefile.STGTY_STREAM:
            self.kind, self.size = "data", stored.size   # a storage of that name is no data (no size)
        elif embedded is not None and embedded.entry_type == olefile.STGTY_STORAGE:
            if self._method == 5 or _entry(ole, emb_path + ["__properties_version1.0"]) is not None:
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
    def _unreadable(cls, owner: "MsgMessage", storage: str, reason: str = "Anhang nicht lesbar") -> "MsgAttachment":
        """Placeholder for an attachment storage whose properties cannot be read: never data, never embedded."""
        att = cls.__new__(cls)
        att._owner, att._path, att._method = owner, owner._prefix + [storage], 0
        att.long_name = att.short_name = att.display_name = att.content_id = att.mime_type = None
        att.kind, att.reason, att.size = "unsupported", reason, 0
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

    def __init__(self, ole, prefix: List[str], parent: Optional["MsgMessage"] = None,
                 meter: Optional[CostMeter] = None):
        self._ole = ole
        if meter is None:
            meter = parent._meter if parent is not None else CostMeter(DEFAULT_COST_BUDGET)
        self._meter: CostMeter = meter
        self._prefix = prefix
        self._parent = parent
        self._depth: int = 0 if parent is None else parent._depth + 1
        self._cache: Dict[str, Any] = {}
        header = 32 if parent is None else 24
        self._props = _parse_props(self._stream_path(prefix + ["__properties_version1.0"], cap=MAX_PROPS_BYTES), header)
        if not self._props and _entry(ole, prefix + ["__properties_version1.0"]) is None:
            raise MsgError("keine Nachrichten-Eigenschaften (kein Outlook-.msg)")

    def close(self) -> None:
        """Free the file buffers now: olefile's directory entries point back at it, so without this every .msg of a
        container stays in memory until the garbage collector finds the cycle. Call on the top-level message only."""
        ole = self._ole
        for buffer in (ole.fp, ole.ministream, ole.directory_fp):
            if buffer is not None:
                buffer.close()
        ole.ministream = ole.directory_fp = ole.direntries = ole.root = None

    # -- low level ---------------------------------------------------------------------------------------------------
    def _stream_path(self, path: List[str], cap: Optional[int]) -> Optional[bytes]:
        ole = self._ole
        entry = _entry(ole, path)
        if entry is None or entry.entry_type != olefile.STGTY_STREAM:
            return None
        declared = entry.size
        if cap is not None and declared > cap:
            raise MsgTooLarge("Stream größer als erlaubt")
        if declared > ole._filesize:                  # only a looping or broken chain could deliver that much
            raise MsgError("Stream abgeschnitten")
        total = getattr(ole, "stream_bytes", 0) + declared
        if total > _READ_FACTOR * ole._filesize + _READ_SLACK:
            raise MsgTooCostly(SHARED_REASON)
        ole.stream_bytes = total                      # a refused read costs the later, smaller ones nothing
        data = ole._open(entry.isectStart, declared).read()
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
                storage = _entry(self._ole, self._prefix)      # own streams only: listdir builds every path
                value = any(e.name.upper().endswith("001F") and e.entry_type == olefile.STGTY_STREAM
                            for e in (storage.kids if storage is not None else ()))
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

    def _string(self, tag: str, path: Optional[List[str]] = None) -> Optional[str]:
        base = (self._prefix if path is None else path) + ["__substg1.0_" + tag]
        uni, ansi = (base[:-1] + [base[-1] + "001F"]), (base[:-1] + [base[-1] + "001E"])
        order = (uni, ansi) if self.strings_unicode else (ansi, uni)
        too_large = empty = False
        for p in order:                               # the other type is a fallback for sloppy writers
            try:
                raw = self._stream_path(p, cap=self._body_cap())
            except MsgTooCostly:
                raise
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
        """A name-like string (subject, attachment names), cut in the middle above ``MAX_NAME_BYTES`` characters.
        ``None`` instead of :class:`MsgTooLarge`, so an oversized name cannot make the whole message unreadable
        (:class:`MsgTooCostly` still surfaces: its reason has to reach the user). Bodies keep using ``_string``."""
        try:
            value = self._string(tag, path)
        except MsgTooCostly:
            raise
        except MsgTooLarge:
            return None
        if value is not None and len(value) > MAX_NAME_BYTES:
            half = MAX_NAME_BYTES // 2
            value = value[:half] + value[-half:]
        return value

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
                    value = _decompress_charged(raw, self._body_cap(MAX_RTF_OUTPUT_BYTES), self._meter)
            except MsgTooLarge as e:
                too_large = True
                self._cache["lost"] = "zu groß"
                if isinstance(e, MsgTooCostly):
                    self._cache["rtf_costly"] = self._cache["lost"] = str(e)   # not the exception: it pins the data
                decoded = e.decoded if isinstance(e, _RtfOverflow) else 0    # only a decoder that ran and hit the cap has decoded anything
            except Exception:                         # bad CRC / truncated container: body just absent
                value = None
                self._cache["lost"] = "RTF beschädigt"
            outcomes[key] = (value, too_large, decoded)
            if not too_large:
                self._cache["rtf"] = value
        value, too_large, decoded = outcomes[key]
        if too_large:
            if decoded:
                self._cache["rtf_overflow"] = decoded
            costly = self._cache.get("rtf_costly")
            if costly is not None:
                raise MsgTooCostly(costly)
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
                self._cache["lost"] = "RTF zu komplex"
            except Exception:
                self._cache["deencap"] = None
                self._cache["lost"] = "RTF beschädigt"
        return self._cache["deencap"]

    def rtf_too_complex(self) -> bool:
        """True when the RTF body was refused by the de-encapsulation's complexity cap (so ``main_body`` can only
        offer it raw). Meaningful after ``main_body``/``html_body``/``text_body`` ran."""
        return bool(self._cache.get("rtf_too_complex"))

    def formatting_lost(self) -> Optional[str]:
        """Why a formatted body (HTML or RTF) was left out, else ``None``. Meaningful after ``main_body``."""
        return self._cache.get("lost")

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
                self._cache["lost"] = "HTML beschädigt"
            rtf_too_large = False
            costly: Optional[str] = None
            if html is None:
                try:
                    d = self._deencapsulated
                except MsgTooLarge as e:
                    costly = str(e) if isinstance(e, MsgTooCostly) else None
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
                except MsgTooLarge as e:
                    rtf_too_large = True
                    costly = str(e) if isinstance(e, MsgTooCostly) else costly
            if not html and not text and rtf_too_large:
                raise MsgTooCostly(costly) if costly else MsgTooLarge("RTF größer als erlaubt")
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
        costly: Optional[str] = None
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
                        if too_large:
                            self._cache.setdefault("lost", costly or "zu groß")
                        return found
                except MsgTooLarge as e:
                    too_large = True
                    costly = str(e) if isinstance(e, MsgTooCostly) else costly
            if costly is not None:
                raise MsgTooCostly(costly)
            if too_large:
                raise MsgTooLarge("Stream größer als erlaubt")
            return None
        finally:
            self._cache.pop("_cap", None)

    def attachments(self) -> Iterator[MsgAttachment]:
        """Attachments in directory order, created lazily (a hostile file with thousands of them costs only
        what the caller consumes). An attachment storage that cannot be read is yielded as ``unsupported``."""
        storage = _entry(self._ole, self._prefix)      # only this message's children, not the whole directory
        for entry in storage.kids if storage is not None else ():
            name = entry.name
            if entry.entry_type != olefile.STGTY_STORAGE or not name.startswith("__attach"):
                continue
            try:
                att = MsgAttachment(self, name)
            except MsgTooCostly as e:
                att = MsgAttachment._unreadable(self, name, str(e))
            except Exception:                         # one broken attachment must not take the whole message down
                att = MsgAttachment._unreadable(self, name)
            yield att


def open_msg(data: bytes, meter: Optional[CostMeter] = None) -> MsgMessage:
    """Parse ``data`` as an Outlook .msg. Raises :class:`MsgError` for anything that is not a readable one and
    :class:`MsgTooCostly` when ``meter`` (the import's cost budget; one of its own by default) refuses it."""
    if not AVAILABLE:
        raise MsgError("MSG-Unterstützung nicht installiert (optionale Pakete olefile, compressed-rtf)")
    meter = CostMeter(DEFAULT_COST_BUDGET) if meter is None else meter
    _check_header(data)
    try:
        ole = _BoundedOle(io.BytesIO(data), meter)   # BytesIO: bytes < 1536 would be taken as a file NAME
    except MsgError:
        raise
    except Exception as e:
        raise MsgError(str(e) or "kein OLE-Container") from e
    try:
        if ole.root.size > len(data):              # the mini stream lies inside the file; olefile loads it whole
            raise MsgError("ungültiger Mini-Datenstrom")
        return MsgMessage(ole, [], meter=meter)
    except MsgError:
        ole.close()
        raise
    except Exception as e:
        ole.close()
        raise MsgError(str(e) or "Nachricht nicht lesbar") from e
