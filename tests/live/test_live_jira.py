"""Opt-in live Jira read-only validation harness."""

from __future__ import annotations

import os
import unittest

from services.ticketing import JiraCloudAdapter
from tests.live.conftest_live import assert_redacted_result, require_live_provider


class LiveJiraValidationTests(unittest.TestCase):
    def test_live_jira_validate_connection(self) -> None:
        env = require_live_provider("jira", "JIRA_BASE_URL", "JIRA_API_TOKEN")
        email = os.environ.get("JIRA_EMAIL", "").strip()
        project_key = os.environ.get("JIRA_PROJECT_KEY", "").strip()
        adapter = JiraCloudAdapter(
            site_url=env["JIRA_BASE_URL"],
            email=email,
            api_token=env["JIRA_API_TOKEN"],
        )
        result = adapter.validate_connection(project_key=project_key)
        self.assertIn(result["state"], {"OK", "DEGRADED", "UNAVAILABLE", "ERROR"})
        assert_redacted_result(self, result, env["JIRA_API_TOKEN"])


if __name__ == "__main__":
    unittest.main()
