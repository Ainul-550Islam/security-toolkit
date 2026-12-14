#!/usr/bin/env python3
"""Idempotent evaluation demo-data seeder for SecuToolkit.

Populates one clearly labeled demo tenant, one demo project, assets, one scan,
and normalized findings by ingesting ``scripts/demo_data/demo_scan_results.json``
through the real ``PlatformService.register_scanner_result`` pipeline.

Refuses to run when ``SECTOOLKIT_ENV=production``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
PYTHON_DIR: Final[Path] = REPO_ROOT / "python"
DEFAULT_FIXTURE: Final[Path] = REPO_ROOT / "scripts" / "demo_data" / "demo_scan_results.json"

DEMO_ORG_NAME: Final[str] = "DEMO DATA - Evaluation Organization"
DEMO_PROJECT_NAME: Final[str] = "DEMO DATA - Sample Web Portal"
DEMO_PROJECT_DESC: Final[str] = (
    "DEMO DATA: Synthetic evaluation workspace seeded from "
    "scripts/demo_data/demo_scan_results.json. Not real customer telemetry."
)


def _ensure_python_path() -> None:
    entry = str(PYTHON_DIR)
    if entry not in sys.path:
        sys.path.insert(0, entry)


def seed_demo_database(
    db_path: str | Path | None = None,
    *,
    fixture_path: Path = DEFAULT_FIXTURE,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Seed labeled evaluation data idempotently into ``db_path``.

    Raises ``RuntimeError`` if ``SECTOOLKIT_ENV`` is ``production``.
    """
    env = os.environ if environ is None else environ
    active_env = str(env.get("SECTOOLKIT_ENV", "development") or "development").strip().lower()
    if active_env == "production":
        raise RuntimeError(
            "Refusing to seed DEMO DATA when SECTOOLKIT_ENV=production. "
            "Run against a development or evaluation environment only."
        )

    if not fixture_path.is_file():
        raise FileNotFoundError(f"Demo fixture not found: {fixture_path}")

    raw_fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    if not isinstance(raw_fixture, dict) or "DEMO DATA" not in json.dumps(raw_fixture):
        raise ValueError("Demo fixture must be a JSON object explicitly labeled DEMO DATA")

    _ensure_python_path()
    import platform_service  # type: ignore[import-not-found]

    resolved_db = str(db_path) if db_path else None
    svc = platform_service.PlatformService(resolved_db)

    org = next((item for item in svc.org_list() if item.name == DEMO_ORG_NAME), None)
    if org is None:
        org = svc.org_create(DEMO_ORG_NAME)

    project = next(
        (item for item in svc.project_list(org.id) if item.name == DEMO_PROJECT_NAME),
        None,
    )
    if project is None:
        project = svc.project_create(
            org.id,
            DEMO_PROJECT_NAME,
            description=DEMO_PROJECT_DESC,
            scope_policy={"allow": ["demo-portal.example.invalid"], "deny": []},
            actor="demo-seeder",
        )

    # Ensure every finding title carries the explicit DEMO DATA prefix.
    payload = dict(raw_fixture)
    labeled_findings: list[dict[str, Any]] = []
    for item in payload.get("findings", []):
        copy_item = dict(item)
        title = str(copy_item.get("title", "")).strip()
        if "DEMO DATA" not in title:
            copy_item["title"] = f"[DEMO DATA] {title}"
        labeled_findings.append(copy_item)
    payload["findings"] = labeled_findings

    ingest_summary = svc.register_scanner_result(
        project.id,
        payload,
        profile="web_audit",
    )

    assets = svc.asset_list(project.id, limit=500)
    scans = svc.scan_list(project.id, limit=500)
    findings = svc.finding_list(project.id, limit=500)

    return {
        "label": "DEMO DATA",
        "db_path": str(svc.db_path),
        "org_id": str(org.id),
        "org_name": str(org.name),
        "project_id": str(project.id),
        "project_name": str(project.name),
        "scan_id": str(ingest_summary["scan_id"]),
        "counts": {
            "organizations": len([o for o in svc.org_list() if o.name == DEMO_ORG_NAME]),
            "projects": len(svc.project_list(org.id)),
            "assets": len(assets),
            "scans": len(scans),
            "findings": len(findings),
        },
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for seeding local evaluation DEMO DATA."""
    parser = argparse.ArgumentParser(
        description="Seed idempotent DEMO DATA into a non-production SecuToolkit SQLite database."
    )
    parser.add_argument(
        "--db",
        default="",
        help="Path to SQLite database (defaults to SECTOOLKIT_PLATFORM_DB or data/platform.db).",
    )
    parser.add_argument(
        "--fixture",
        default=str(DEFAULT_FIXTURE),
        help="Path to labeled JSON scan fixture.",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Remove existing SQLite database file before seeding.",
    )
    args = parser.parse_args(argv)

    if args.reset and args.db:
        db_file = Path(args.db)
        if db_file.is_file():
            db_file.unlink()

    try:
        summary = seed_demo_database(
            args.db or None,
            fixture_path=Path(args.fixture),
        )
    except RuntimeError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[!] Demo seed failed: {exc}", file=sys.stderr)
        return 1

    print("[OK] Seeded DEMO DATA (evaluation-only, idempotent):")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
