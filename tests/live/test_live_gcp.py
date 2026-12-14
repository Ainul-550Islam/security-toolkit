"""Opt-in live GCP read-only validation harness."""

from __future__ import annotations

import os
import unittest

from services.cloud_gcp import GcpInventoryAdapter
from tests.live.conftest_live import assert_redacted_result, require_live_provider


class LiveGcpValidationTests(unittest.TestCase):
    def test_live_gcp_validate_connection(self) -> None:
        env = require_live_provider("gcp", "GCP_PROJECT_ID")
        adapter = GcpInventoryAdapter()
        result = adapter.validate_connection(project_id=env["GCP_PROJECT_ID"])
        self.assertIn(result["state"], {"OK", "DEGRADED", "UNAVAILABLE", "ERROR"})
        assert_redacted_result(
            self,
            result,
            env["GCP_PROJECT_ID"],
            os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", ""),
        )


if __name__ == "__main__":
    unittest.main()
