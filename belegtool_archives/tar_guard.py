# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Bounds for the extended TAR headers (PAX ``x``/``g``, GNU long name/link), applied BEFORE ``tarfile`` reads them.

``tarfile`` loads such a header whole, keeps its records on the member, and copies every GLOBAL record into every
following member (memory = records x members). The hook is the private ``TarInfo._proc_member`` (a test pins its
existence). The limits are passed in by ``archives.py``, which reads its constants at call time.
"""
import tarfile
from typing import Type

from .budget import _Budget, _fmt_size

_EXTENDED_TYPES = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                   tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)


class TarHeaderLimit(ValueError):
    """A header the stdlib must not be given. A ValueError, not a ``tarfile.HeaderError``: tarfile lets it through."""


def guarded_tarinfo(budget: _Budget, max_header: int, max_total: int, max_global_records: int) -> Type[tarfile.TarInfo]:
    """A ``TarInfo`` class for ``tarfile.open(tarinfo=...)`` that refuses a single extended header over
    ``max_header`` bytes, more than ``max_total`` bytes of them in the whole import (``budget.tar_header_bytes``,
    never refunded) and more than ``max_global_records`` global records."""

    class _GuardedTarInfo(tarfile.TarInfo):
        def _proc_member(self, tar):
            if len(tar.pax_headers) > max_global_records:     # before this member gets its copy of them
                raise TarHeaderLimit(f"TAR-Archiv: zu viele globale Kopfdaten (> {max_global_records} Einträge)")
            if self.type in _EXTENDED_TYPES:
                if not 0 <= self.size <= max_header:
                    raise TarHeaderLimit(f"TAR-Archiv: erweiterte Kopfdaten zu groß (> {_fmt_size(max_header)})")
                budget.tar_header_bytes += self.size
                if budget.tar_header_bytes > max_total:
                    raise TarHeaderLimit(
                        f"TAR-Archiv: erweiterte Kopfdaten insgesamt zu groß (> {_fmt_size(max_total)})")
            return super()._proc_member(tar)  # type: ignore[misc]

    return _GuardedTarInfo
