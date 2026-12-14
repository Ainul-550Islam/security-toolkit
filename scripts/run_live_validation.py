#!/usr/bin/env python3
"""Run opt-in live provider validation and export hash-chained evidence.

Usage:
    LIVE_PROVIDERS=aws,jira python3 scripts/run_live_validation.py
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
PYTHON_ROOT = REPO_ROOT / "python"
if str(PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(PYTHON_ROOT))

from services.cloud_aws import AwsInventoryAdapter  # noqa: E402
from services.cloud_azure import AzureInventoryAdapter  # noqa: E402
from services.cloud_gcp import GcpInventoryAdapter  # noqa: E402
from services.evidence_service import export_validation_report  # noqa: E402
from services.notifications import SlackAuthValidator  # noqa: E402
from services.ticketing import JiraCloudAdapter  # noqa: E402


def _parse_providers(raw: str) -> list[str]:
    if not raw.strip():
        return []
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    if "all" in parts:
        return ["aws", "azure", "gcp", "jira", "notifications"]
    return parts


def _run_provider(provider: str) -> dict[str, Any]:
    if provider == "aws":
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
        return AwsInventoryAdapter().validate_connection(region=region)
    if provider == "azure":
        sub = os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip()
        return AzureInventoryAdapter().validate_connection(subscription_id=sub)
    if provider == "gcp":
        proj = os.environ.get("GCP_PROJECT_ID", "").strip()
        return GcpInventoryAdapter().validate_connection(project_id=proj)
    if provider == "jira":
        return JiraCloudAdapter(
            site_url=os.environ.get("JIRA_BASE_URL", "").strip(),
            email=os.environ.get("JIRA_EMAIL", "").strip(),
            api_token=os.environ.get("JIRA_API_TOKEN", "").strip(),
        ).validate_connection(project_key=os.environ.get("JIRA_PROJECT_KEY", "").strip())
    if provider == "notifications":
        token = os.environ.get("SLACK_BOT_TOKEN", "").strip()
        return SlackAuthValidator().validate_bot_token(token)
    raise ValueError(f"Unsupported provider: {provider}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run opt-in live provider validation")
    parser.add_argument(
        "--providers",
        default=os.environ.get("LIVE_PROVIDERS", ""),
        help="Comma-separated providers (aws,azure,gcp,jira,notifications,all)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "evidence" / "live"),
        help="Directory to write redacted, hash-chained validation reports",
    )
    args = parser.parse_args(argv)

    providers = _parse_providers(args.providers)
    if not providers:
        print("No live providers enabled. Set LIVE_PROVIDERS=aws,jira,... or pass --providers.")
        return 0

    results = [_run_provider(p) for p in providers]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = export_validation_report(
        results,
        output_dir=out_dir,
        filename_prefix=f"live_validation_{stamp}",
    )
    print(f"Wrote live validation evidence: {report['json_path']}")
    print(f"Markdown summary: {report['markdown_path']}")
    print(f"Chain head: {report['chain_head']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
