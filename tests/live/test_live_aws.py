"""Opt-in live AWS read-only validation harness."""

from __future__ import annotations

import os
import unittest

from services.cloud_aws import AwsInventoryAdapter
from tests.live.conftest_live import assert_redacted_result, require_live_provider


class LiveAwsValidationTests(unittest.TestCase):
    def test_live_aws_validate_connection(self) -> None:
        env = require_live_provider("aws", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
        adapter = AwsInventoryAdapter()
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
        result = adapter.validate_connection(region=region)
        self.assertIn(result["state"], {"OK", "DEGRADED", "UNAVAILABLE", "ERROR"})
        assert_redacted_result(
            self,
            result,
            env["AWS_ACCESS_KEY_ID"],
            env["AWS_SECRET_ACCESS_KEY"],
            os.environ.get("AWS_SESSION_TOKEN", ""),
        )


if __name__ == "__main__":
    unittest.main()
