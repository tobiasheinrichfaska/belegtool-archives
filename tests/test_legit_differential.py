# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Ordinary mail collections import exactly as they did with v0.2.0 (see legit_corpus.py)."""
import json
import pathlib

import pytest

from belegtool_archives import archives
import legit_corpus

pytestmark = pytest.mark.needs_msg

GOLDEN = json.loads(pathlib.Path(__file__).with_name("legit_golden.json").read_text(encoding="ascii"))


def test_legitimate_collections_import_like_v020():
    got = legit_corpus.snapshot(archives)
    assert got.keys() == GOLDEN.keys()
    for label in GOLDEN:
        assert got[label] == GOLDEN[label], label
    assert not any("nicht importierbar" in line for lines in got.values() for line in lines)


def test_legitimate_collections_still_import_past_the_floor(monkeypatch):
    """The cost floor scaled down: what the input justifies must pay for the whole corpus."""
    monkeypatch.setattr(archives, "_MSG_COST_BUDGET", 120_000)
    assert legit_corpus.snapshot(archives) == GOLDEN
