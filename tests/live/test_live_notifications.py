"""Opt-in live Slack/webhook read-only validation harness."""

from __future__ import annotations

import unittest

from services.notifications import SlackAuthValidator
from tests.live.conftest_live import assert_redacted_result, require_live_provider


class LiveNotificationsValidationTests(unittest.TestCase):
    def test_live_slack_auth_test(self) -> None:
        env = require_live_provider("notifications", "SLACK_BOT_TOKEN")
        validator = SlackAuthValidator()
        result = validator.validate_bot_token(env["SLACK_BOT_TOKEN"])
        self.assertIn(result["state"], {"OK", "DEGRADED", "UNAVAILABLE", "ERROR"})
        assert_redacted_result(self, result, env["SLACK_BOT_TOKEN"])


if __name__ == "__main__":
    unittest.main()
