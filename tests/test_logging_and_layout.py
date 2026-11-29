# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
import logging

import belegtool_archives  # noqa: F401


def test_library_logger_has_a_null_handler():
    handlers = logging.getLogger("belegtool_archives").handlers
    assert any(isinstance(h, logging.NullHandler) for h in handlers)


def test_warning_without_host_logging_config_prints_nothing(capfd):
    root = logging.getLogger()
    saved, root.handlers = root.handlers, []  # a host without any logging setup
    try:
        logging.getLogger("belegtool_archives").warning("x")
    finally:
        root.handlers = saved
    assert capfd.readouterr().err == ""
