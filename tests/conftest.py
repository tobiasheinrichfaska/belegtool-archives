# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Test setup: the library needs a host-injected converter for non-PDF members. The legacy tests were
written against the host's real converter (images/HTML -> PDF); here a deterministic fake stands in for it
by replacing the library's fallback converter. `ORIGINAL_DEFAULT` keeps the real fallback for its own tests."""

import io
import os

import pytest

from belegtool_archives import archives
from helpers import create_valid_pdf

ORIGINAL_DEFAULT = archives._default_convert_member


def fake_host_convert(content: bytes, name: str) -> io.BytesIO:
    """Stand-in for the host converter: PDFs pass through, other known formats become a 1-page PDF,
    a disguised executable is refused (like the host's signature gate)."""
    if content[:2] == b"MZ":
        raise ValueError("Windows-Programm als Dokument getarnt")
    ext = os.path.splitext(name or "")[1].lower()
    if ext == ".pdf":
        return io.BytesIO(content)
    return io.BytesIO(create_valid_pdf(1))


def _msg_extras_available() -> bool:
    """The .msg tests build fixtures with olefile-readable data and compressed_rtf (optional extras)."""
    try:
        import compressed_rtf  # noqa: F401
        import olefile  # noqa: F401
        from belegtool_archives import msg_reader
    except Exception:
        return False
    return bool(msg_reader.AVAILABLE)


# Modules that need the extras as a whole; elsewhere the marker is applied per test.
_NEEDS_MSG_MODULES = {"test_msg_parity", "test_msg_reader", "test_msg_reader_fixes"}


def pytest_configure(config):
    config.addinivalue_line("markers", "needs_msg: needs the optional extras olefile + compressed-rtf (skipped without)")


def pytest_collection_modifyitems(config, items):
    for item in items:
        if item.module.__name__ in _NEEDS_MSG_MODULES:
            item.add_marker(pytest.mark.needs_msg)
    if _msg_extras_available():
        return
    skip = pytest.mark.skip(reason="optional extras olefile/compressed-rtf not installed")
    for item in items:
        if item.get_closest_marker("needs_msg"):
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _host_converter(monkeypatch, request):
    if request.module.__name__ == "test_convert_injection":
        return
    monkeypatch.setattr(archives, "_default_convert_member", fake_host_convert)


@pytest.fixture(autouse=True)
def _frozen_system_time(monkeypatch):
    """Mails without a usable date name nameless attachments after the system time: freeze it so the names are exact."""
    import datetime
    monkeypatch.setattr(archives, "_system_now", lambda: datetime.datetime(2026, 11, 29, 7, 15, 42))
