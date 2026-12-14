"""Regression checks for documentation claim consistency and test-runner coverage.

Ensures buyer-facing documentation (`README.md`, `SECURITY.md`, `CHANGELOG.md`,
and `docs/*.md`) never regresses into stale hardcoded test counts, marketplace
marketing copy, contradicted active-vs-passive claims, unverified compliance
badges, broken `CLAIMS_AND_SCOPE.md` evidence paths, or orphaned test modules.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


STALE_COUNT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:210|282|349|535|628|694|757|955|1,?133|1,?147|1,?181|1,?279)\s+tests\b", re.IGNORECASE),
    re.compile(r"\b(?:535|628|694|757|955)\s+total\b", re.IGNORECASE),
    re.compile(r"\b955/955\b"),
)

FORBIDDEN_PHRASES: tuple[str, ...] = (
    "does not exploit, brute-force",
    "does not brute-force",
    "does not exploit",
    "fiverr",
    "upwork",
    "বিক্রির গিগ প্ল্যান",
    "soc 2 type ii certified",
    "iso 27001 certified",
    "pci dss certified",
    "hipaa compliant",
    "fedramp authorized",
    "p8test.key",
    "p8test.pub",
    "masterprompt_",
    "prompt2_full_source",
    "ing_demo.json",
)

ALLOWED_CLAIM_STATUSES: frozenset[str] = frozenset({
    "Verified",
    "Tested-with-doubles",
    "Not verified",
})


class TestDocumentationClaims(unittest.TestCase):
    def _doc_files(self) -> list[Path]:
        files = [
            ROOT / "README.md",
            ROOT / "SECURITY.md",
            ROOT / "docs" / "CLAIMS_AND_SCOPE.md",
            ROOT / "docs" / "ACTIVE_TESTING_POLICY.md",
            ROOT / "docs" / "DEPLOYMENT.md",
            ROOT / "docs" / "ARCHITECTURE.md",
            ROOT / "docs" / "TESTING.md",
            ROOT / "docs" / "SECURITY_BASELINE.md",
        ]
        return [p for p in files if p.is_file()]

    def test_required_sell_readiness_docs_exist(self) -> None:
        required = (
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "CHANGELOG.md",
            "README.md",
            "SECURITY.md",
            "docs/CLAIMS_AND_SCOPE.md",
            "docs/ACTIVE_TESTING_POLICY.md",
            "docs/DEPLOYMENT.md",
        )
        for rel in required:
            self.assertTrue((ROOT / rel).is_file(), f"Missing required doc: {rel}")

        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [0.2.0]", changelog)
        self.assertIn("## [0.1.0]", changelog)

    def test_readme_structure_and_pointers(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        first_line = readme.splitlines()[0]
        self.assertTrue(first_line.startswith("# SecuToolkit"), first_line)
        self.assertIn("## 5-Minute Quickstart (Docker Compose)", readme)
        self.assertIn("## Detailed phase docs", readme)
        self.assertIn("docs/CLAIMS_AND_SCOPE.md", readme)
        self.assertIn("docs/ACTIVE_TESTING_POLICY.md", readme)
        self.assertIn("docs/DEPLOYMENT.md", readme)
        self.assertIn(".github/workflows/ci.yml", readme)

    def test_no_stale_test_counts_or_forbidden_claims(self) -> None:
        for path in self._doc_files():
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            lowered = text.lower()
            for phrase in FORBIDDEN_PHRASES:
                self.assertNotIn(
                    phrase,
                    lowered,
                    f"Forbidden phrase {phrase!r} found in {rel}",
                )
            for pattern in STALE_COUNT_PATTERNS:
                match = pattern.search(text)
                if match is not None:
                    self.fail(
                        f"Stale hardcoded test count {match.group(0)!r} found in {rel}"
                    )

    def test_passive_vs_active_and_certification_consistency(self) -> None:
        security_md = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        active_md = (ROOT / "docs" / "ACTIVE_TESTING_POLICY.md").read_text(encoding="utf-8")
        claims_md = (ROOT / "docs" / "CLAIMS_AND_SCOPE.md").read_text(encoding="utf-8")

        for label, content in (
            ("SECURITY.md", security_md),
            ("docs/ACTIVE_TESTING_POLICY.md", active_md),
            ("docs/CLAIMS_AND_SCOPE.md", claims_md),
        ):
            self.assertIn("--authorized-by", content, f"{label} must document --authorized-by")

        for label, content in (
            ("SECURITY.md", security_md),
            ("docs/CLAIMS_AND_SCOPE.md", claims_md),
        ):
            self.assertIn("SOC 2", content, f"{label} must explicitly disclaim SOC 2")
            self.assertIn("ISO", content, f"{label} must explicitly disclaim ISO 27001")

    def test_claims_and_scope_rows_have_valid_status_and_existing_evidence_files(self) -> None:
        claims_md = (ROOT / "docs" / "CLAIMS_AND_SCOPE.md").read_text(encoding="utf-8")
        lines = [ln.strip() for ln in claims_md.splitlines() if ln.strip().startswith("|")]
        self.assertGreaterEqual(len(lines), 12, "Expected canonical Claim | Status | Evidence table")

        header_seen = False
        data_rows = 0
        for line in lines:
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) != 3:
                continue
            if cells[0] == "Claim" and cells[1] == "Status" and cells[2] == "Evidence":
                header_seen = True
                continue
            if all(set(cell) <= {"-"} for cell in cells):
                continue
            if not header_seen:
                continue

            data_rows += 1
            claim_text, status_text, evidence_text = cells
            self.assertIn(
                status_text,
                ALLOWED_CLAIM_STATUSES,
                f"Invalid status {status_text!r} on claim row: {claim_text!r}",
            )
            referenced_paths = re.findall(r"`([^`]+)`", evidence_text)
            self.assertGreaterEqual(
                len(referenced_paths),
                1,
                f"Row {claim_text!r} must reference at least one repository file in Evidence",
            )
            for rel_path in referenced_paths:
                target = ROOT / rel_path
                self.assertTrue(
                    target.exists(),
                    f"CLAIMS_AND_SCOPE.md references non-existent path {rel_path!r} in row {claim_text!r}",
                )

        self.assertTrue(header_seen, "Missing '| Claim | Status | Evidence |' table header")
        self.assertGreaterEqual(data_rows, 10)

    def test_all_test_modules_registered_in_run_tests(self) -> None:
        runner_text = (ROOT / "tests" / "run_tests.py").read_text(encoding="utf-8")
        on_disk = sorted(
            p.stem
            for p in (ROOT / "tests").glob("test_*.py")
            if p.is_file()
        )
        self.assertGreaterEqual(len(on_disk), 30)
        for mod_name in on_disk:
            self.assertIn(
                f'"{mod_name}"',
                runner_text,
                f"Test module tests/{mod_name}.py is not registered in tests/run_tests.py",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
