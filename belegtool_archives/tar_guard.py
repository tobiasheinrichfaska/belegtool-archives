# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Bounds what ``tarfile`` can be made to allocate while it reads the headers of a member.

Everything in front of a member's data (PAX ``x``/``g`` records, GNU long names, GNU sparse maps in extension blocks
or in the data area, chains of all of these) is read through ``fileobj.read`` inside ``TarFile.next()`` and turned into
Python objects there. So the bound is set on the STREAM, not per header type: while ``next()`` runs, the stream hands
out only ``max_member`` bytes beyond the member's own header block. A header form this module has never heard of is
covered too. What one member may cost is therefore fixed; on top of it, three things are bounded that add up over
members: the header bytes of the whole import, the global PAX records (``tarfile`` copies them into every following
member) and the PAX records and sparse segments that stay on the members.

The limits are passed in by ``archives.py``, which reads its constants at call time.
"""
import io
import tarfile
from typing import Optional, Type

from .budget import _Budget, _fmt_size

_BLOCK = tarfile.BLOCKSIZE
#: ``next()`` always reads this much for an ordinary member: its header block and the one-byte end probe.
_PLAIN_MEMBER_READ = _BLOCK + 1


class TarHeaderLimit(ValueError):
    """A header the stdlib must not be given. A ValueError, not a ``tarfile.HeaderError``: tarfile lets it through."""


class _MeteredStream(io.BytesIO):
    """``BytesIO`` whose reads are limited while ``room`` is set (bytes still allowed; None: reading member data).

    ``tarfile`` parses headers with ``read`` only; the other read methods are closed while metering, so a stdlib that
    starts using one fails loudly instead of slipping past the meter.
    """
    room: Optional[int] = None
    refusal = ""

    def read(self, size: Optional[int] = -1) -> bytes:
        if self.room is not None:
            if size is None or size < 0 or size > self.room:
                raise TarHeaderLimit(self.refusal)
            self.room -= size
        return super().read(size)

    def _unmetered(self) -> None:
        if self.room is not None:
            raise TarHeaderLimit(self.refusal)

    def read1(self, size: Optional[int] = -1) -> bytes:
        self._unmetered()
        return super().read1(size)

    def readline(self, size: Optional[int] = -1) -> bytes:
        self._unmetered()
        return super().readline(size)

    def readinto(self, buffer) -> int:
        self._unmetered()
        return super().readinto(buffer)


def open_guarded_tar(data: bytes, budget: _Budget, *, max_member: int, max_total: int, max_global_records: int,
                     max_global_chars: int, max_records: int) -> tarfile.TarFile:
    """Open ``data`` as a PLAIN tar whose ``next()`` is bounded.

    ``max_member``: header bytes of one member beyond its 512-byte block; ``max_total``: the same summed over the whole
    import (``budget.tar_header_bytes``); ``max_global_records`` / ``max_global_chars``: the global PAX records;
    ``max_records``: PAX records and sparse segments kept on members, whole import (``budget.tar_records``).
    Both counters are never refunded.
    """

    def check_globals(tar: tarfile.TarFile) -> None:
        records = tar.pax_headers
        if len(records) > max_global_records:
            raise TarHeaderLimit(f"TAR-Archiv: zu viele globale Kopfdaten (> {max_global_records} Einträge)")
        if sum(len(k) + len(v) for k, v in records.items()) > max_global_chars:
            raise TarHeaderLimit(f"TAR-Archiv: globale Kopfdaten zu groß (> {_fmt_size(max_global_chars)})")

    class _GuardedTarInfo(tarfile.TarInfo):
        def _proc_member(self, tar):
            check_globals(tar)     # before this header (also a chained one) gets its own copy of them
            return super()._proc_member(tar)  # type: ignore[misc]

    class _GuardedTarFile(tarfile.TarFile):
        tarinfo: Type[tarfile.TarInfo] = _GuardedTarInfo

        def next(self):
            if self.firstmember is not None:
                return super().next()          # already read and charged while opening
            stream = self.fileobj
            left = max(0, max_total - budget.tar_header_bytes)
            if left < max_member:
                allowed, what = left, f"insgesamt zu groß (> {_fmt_size(max_total)})"
            else:
                allowed, what = max_member, f"zu groß (> {_fmt_size(max_member)})"
            stream.refusal = f"TAR-Archiv: erweiterte Kopfdaten {what}"
            stream.room = room = _PLAIN_MEMBER_READ + allowed
            try:
                member = super().next()
            except (ValueError, IndexError, KeyError, OverflowError) as e:
                if isinstance(e, TarHeaderLimit):
                    raise
                raise tarfile.ReadError("invalid header") from e     # broken sparse maps and numbers
            finally:
                budget.tar_header_bytes += max(0, room - stream.room - _PLAIN_MEMBER_READ)
                stream.room = None
            if member is not None:
                check_globals(self)
                own = max(0, len(member.pax_headers) - len(self.pax_headers))
                budget.tar_records += own + len(member.sparse or ())
                if budget.tar_records > max_records:
                    raise TarHeaderLimit(f"TAR-Archiv: zu viele Kopfdaten-Einträge (> {max_records})")
            return member

    return _GuardedTarFile(fileobj=_MeteredStream(data), mode="r")
