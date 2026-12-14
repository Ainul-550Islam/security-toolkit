"""Shared opt-in gating and redaction helpers for live provider harnesses."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
PYTHON_ROOT = REPO_ROOT / "python"
if str(PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(PYTHON_ROOT))


def enabled_live_providers() -> set[str]:
    """Return normalized provider names enabled via ``LIVE_PROVIDERS``."""
    raw = os.environ.get("LIVE_PROVIDERS", "").strip()
    if not raw:
        return set()
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def require_live_provider(provider: str, *required_env_vars: str) -> dict[str, str]:
    """Skip the current test unless ``provider`` and its env vars are enabled."""
    enabled = enabled_live_providers()
    normalized = provider.strip().lower()
    if normalized not in enabled and "all" not in enabled:
        raise unittest.SkipTest(
            f"Live provider '{normalized}' not enabled (set LIVE_PROVIDERS={normalized})"
        )
    missing = [name for name in required_env_vars if not os.environ.get(name, "").strip()]
    if missing:
        raise unittest.SkipTest(
            f"Live provider '{normalized}' missing required env vars: {', '.join(missing)}"
        )
    return {name: os.environ[name].strip() for name in required_env_vars}


def assert_redacted_result(test_case: unittest.TestCase, result: dict[str, Any], *raw_secrets: str) -> None:
    """Assert that a validation result dictionary contains no raw secrets."""
    serialized = str(result)
    for secret in raw_secrets:
        if secret:
            test_case.assertNotIn(secret, serialized)
