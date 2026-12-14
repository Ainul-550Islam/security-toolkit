"""Tests for tenant-scoped white-label BrandingService."""

from __future__ import annotations

import unittest

from services.branding_service import BrandingService, BrandingValidationError, default_brand


class BrandingServiceTests(unittest.TestCase):
    def test_default_brand_is_neutral(self) -> None:
        brand = default_brand()
        self.assertEqual(brand["display_name"], "Security Assessment Report")
        self.assertFalse(brand["has_logo"])
        self.assertIn("not a certification", brand["report_disclaimer"].lower())

    def test_validators_reject_html_crlf_bad_color_and_svg_logo(self) -> None:
        svc = BrandingService()
        with self.assertRaises(BrandingValidationError):
            svc.set_brand("org-1", {"display_name": "<script>alert(1)</script>"})
        with self.assertRaises(BrandingValidationError):
            svc.set_brand("org-1", {"footer_text": "line1\r\nline2"})
        with self.assertRaises(BrandingValidationError):
            svc.set_brand("org-1", {"primary_color": "red"})
        with self.assertRaises(BrandingValidationError):
            svc.set_logo("org-1", b"<svg onload=alert(1)></svg>")
        with self.assertRaises(BrandingValidationError):
            svc.set_logo("org-1", b"\x89PNG\r\n\x1a\n" + b"A" * (600 * 1024))

    def test_valid_brand_and_png_logo_are_tenant_scoped(self) -> None:
        svc = BrandingService()
        updated = svc.set_brand("org-1", {"display_name": "Acme Security", "primary_color": "#112233"})
        self.assertEqual(updated["version"], 2)
        png_updated = svc.set_logo("org-1", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        self.assertTrue(png_updated["has_logo"])
        self.assertEqual(svc.get_brand("org-2")["display_name"], "Security Assessment Report")


if __name__ == "__main__":
    unittest.main()
