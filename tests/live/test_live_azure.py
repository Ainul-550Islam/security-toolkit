"""Opt-in live Azure read-only validation harness."""

from __future__ import annotations

import unittest

from services.cloud_azure import AzureInventoryAdapter
from tests.live.conftest_live import assert_redacted_result, require_live_provider


class LiveAzureValidationTests(unittest.TestCase):
    def test_live_azure_validate_connection(self) -> None:
        env = require_live_provider(
            "azure",
            "AZURE_SUBSCRIPTION_ID",
            "AZURE_TENANT_ID",
            "AZURE_CLIENT_ID",
            "AZURE_CLIENT_SECRET",
        )
        adapter = AzureInventoryAdapter()
        result = adapter.validate_connection(subscription_id=env["AZURE_SUBSCRIPTION_ID"])
        self.assertIn(result["state"], {"OK", "DEGRADED", "UNAVAILABLE", "ERROR"})
        assert_redacted_result(
            self,
            result,
            env["AZURE_CLIENT_SECRET"],
            env["AZURE_SUBSCRIPTION_ID"],
        )


if __name__ == "__main__":
    unittest.main()
