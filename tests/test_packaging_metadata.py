# SPDX-License-Identifier: AGPL-3.0-or-later
"""Packaging guard: setuptools>=77 (PEP 639) refuses a pyproject that has BOTH a ``license``
expression and a ``License ::`` trove classifier, which makes ``pip install`` of the repo fail
for hosts and CI. This text check works on Python 3.10 (no tomllib)."""
import pathlib
import re

PYPROJECT = pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_license_expression_and_license_classifier_are_not_combined():
    if not PYPROJECT.exists():  # installed-package layout
        return
    text = PYPROJECT.read_text(encoding="utf-8")
    has_expression = re.search(r'(?m)^license\s*=\s*"', text) is not None
    has_classifier = "License ::" in text
    assert not (has_expression and has_classifier), (
        "pyproject has a PEP 639 license expression AND a 'License ::' classifier; "
        "setuptools>=77 rejects that")
