"""Honesty guardrails for docs and pricing worksheet."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_CURRENCY_RE = re.compile(r"[$€£]\s*\d")
_FORBIDDEN_CLAIMS = (
    "guarantees compliance",
    "soc 2 compliant",
    "iso 27001 certified",
)


class DocsHonestyTests(unittest.TestCase):
    def test_pricing_worksheet_has_no_currency_amounts(self) -> None:
        text = (REPO_ROOT / "docs" / "PRICING_WORKSHEET.md").read_text(encoding="utf-8")
        self.assertIsNone(_CURRENCY_RE.search(text), "PRICING_WORKSHEET.md must not contain currency amounts")

    def test_docs_contain_no_forbidden_compliance_claims(self) -> None:
        for md in (REPO_ROOT / "docs").glob("*.md"):
            lower = md.read_text(encoding="utf-8").lower()
            for phrase in _FORBIDDEN_CLAIMS:
                self.assertNotIn(phrase, lower, f"Forbidden claim {phrase!r} found in {md.name}")


if __name__ == "__main__":
    unittest.main()
