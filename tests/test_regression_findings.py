"""Regression tests for due-diligence findings."""

from __future__ import annotations

import unittest

from services.branding_service import BrandingService, BrandingValidationError


class RegressionFindingsTests(unittest.TestCase):
    def test_DD_001_branding_rejects_svg_xss(self) -> None:
        svc = BrandingService()
        with self.assertRaises(BrandingValidationError):
            svc.set_logo("org-1", b"<svg onload=alert(1)></svg>")


if __name__ == "__main__":
    unittest.main()
