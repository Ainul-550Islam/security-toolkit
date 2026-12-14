#!/usr/bin/env python3
"""Introspect api/router.py and verify auth/RBAC coverage on all routes."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python"))

from api.router import build_default_services, create_router  # noqa: E402

PUBLIC_ALLOWLIST = {
    "/api/v1/livez",
    "/api/v1/readyz",
    "/api/v1/healthz",
    "/api/v1/auth/login",
}


def collect_route_matrix() -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        services = build_default_services(os.path.join(tmp, "route_matrix.db"))
        router = create_router(services)
        rows: list[dict[str, object]] = []
        for route in router.routes:
            rows.append({
                "methods": ",".join(sorted(route.methods)),
                "path": route.path,
                "auth_required": route.auth_required,
                "permission": route.permission,
                "scope_kind": route.scope_kind,
                "security_scheme": route.security_scheme,
            })
        return rows


def main() -> int:
    rows = collect_route_matrix()
    violations: list[str] = []
    for row in rows:
        path = str(row["path"])
        if path in PUBLIC_ALLOWLIST:
            continue
        if not row["auth_required"] and row["security_scheme"] != "platformAdminKey":
            violations.append(f"Unauthenticated non-public route: {row['methods']} {path}")
        if not row["permission"] and row["security_scheme"] != "platformAdminKey":
            violations.append(f"Missing RBAC permission on route: {row['methods']} {path}")
    print(f"Inspected {len(rows)} routes; violations={len(violations)}")
    for v in violations:
        print(f"[FAIL] {v}", file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
