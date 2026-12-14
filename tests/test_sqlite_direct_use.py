"""Enforce allowlist on direct sqlite3 imports."""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
ALLOWLIST = {
    "services/db_sqlite.py",
    "services/customer_resource_service.py",
    "python/store.py",
    "python/federation.py",
    "python/integrations.py",
    "python/dashboard.py",
}


class SqliteDirectUseTests(unittest.TestCase):
    def test_no_unexpected_direct_sqlite3_imports(self) -> None:
        violations: list[str] = []
        for folder in ("services", "python", "api"):
            for path in (REPO_ROOT / folder).rglob("*.py"):
                rel = path.relative_to(REPO_ROOT).as_posix()
                if rel in ALLOWLIST:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
                if re.search(r"^\s*import\s+sqlite3\b", text, re.MULTILINE):
                    violations.append(rel)
        self.assertEqual(violations, [], f"Unexpected direct sqlite3 imports: {violations}")


if __name__ == "__main__":
    unittest.main()
