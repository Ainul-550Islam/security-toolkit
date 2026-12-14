"""Tests for CycloneDX SBOM generation and buyer handover package."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts.build_handover_package import build_handover
from scripts.generate_sbom import generate_sbom


class SbomAndHandoverTests(unittest.TestCase):
    def test_sbom_contains_cyclonedx_components(self) -> None:
        sbom = generate_sbom()
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertGreater(len(sbom["components"]), 0)

    def test_handover_package_and_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = build_handover(Path(tmp) / "handover")
            checksums = (out / "checksums.txt").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(checksums), 4)
            for line in checksums:
                digest, name = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
