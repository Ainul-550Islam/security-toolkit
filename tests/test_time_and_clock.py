"""Guards against naive datetime.now() and time.mktime() usage in services."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class TimeAndClockTests(unittest.TestCase):
    def test_no_mktime_or_naive_utcnow_in_services(self) -> None:
        for path in (REPO_ROOT / "services").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("time.mktime", text, f"time.mktime found in {path.name}")
            self.assertIsNone(re.search(r"datetime\.now\(\s*\)", text), f"Naive datetime.now() in {path.name}")


if __name__ == "__main__":
    unittest.main()
