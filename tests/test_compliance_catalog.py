"""Tests for compliance framework and mapping catalog integrity."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from services.compliance_catalog import COMPLIANCE_DIR, ComplianceCatalog


class ComplianceCatalogTests(unittest.TestCase):
    def test_catalog_loads_all_frameworks_and_checksums(self) -> None:
        catalog = ComplianceCatalog()
        frameworks = catalog.list_frameworks()
        ids = {fw["id"] for fw in frameworks}
        self.assertEqual(
            ids,
            {"nist_csf_2_0", "cis_controls_v8", "soc2_tsc", "iso27001_2022_annex_a", "owasp"},
        )
        self.assertGreaterEqual(len(catalog.checksums()), 8)

    def test_all_controls_have_title_verified_flag(self) -> None:
        for path in (COMPLIANCE_DIR / "frameworks").glob("*.json"):
            doc = json.loads(path.read_text(encoding="utf-8"))
            for ctrl in doc["controls"]:
                self.assertIn("title_verified", ctrl, f"Missing title_verified in {path.name}")
                self.assertIsInstance(ctrl["title_verified"], bool)


if __name__ == "__main__":
    unittest.main()
