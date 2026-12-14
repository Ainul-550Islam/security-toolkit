"""Tests for ComplianceMappingService."""

from __future__ import annotations

import unittest

from services.compliance_mapping_service import ComplianceMappingService


class ComplianceMappingServiceTests(unittest.TestCase):
    def test_empty_findings_yields_not_assessed_and_never_compliant(self) -> None:
        svc = ComplianceMappingService()
        cov = svc.compute_coverage("nist_csf_2_0", [])
        self.assertIn("not a certification", cov["disclaimer"].lower())
        self.assertEqual(cov["summary"]["gaps_found"], 0)
        self.assertEqual(cov["summary"]["evidence_present"], 0)
        self.assertGreater(cov["summary"]["not_assessed"], 0)
        self.assertNotIn("compliant", str(cov).lower().replace("not a certification, audit, or proof of compliance", ""))

    def test_open_and_resolved_findings_map_to_gaps_and_evidence_present(self) -> None:
        svc = ComplianceMappingService()
        findings = [
            {"id": "f1", "rule_id": "CLOUD-STORAGE-PUBLIC-001", "status": "open"},
            {"id": "f2", "rule_id": "CLOUD-ENCRYPTION-MISSING-005", "status": "resolved"},
        ]
        cov = svc.compute_coverage("soc2_tsc", findings)
        by_id = {c["id"]: c for c in cov["controls"]}
        self.assertEqual(by_id["CC6.1"]["status"], "gaps_found")
        self.assertEqual(by_id["CC6.7"]["status"], "evidence_present")
        self.assertEqual(by_id["CC7.1"]["status"], "not_assessed")


if __name__ == "__main__":
    unittest.main()
