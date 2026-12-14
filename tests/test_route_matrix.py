"""Asserts every non-public API route requires authentication and RBAC/admin key."""

from __future__ import annotations

import unittest

from scripts.route_matrix import PUBLIC_ALLOWLIST, collect_route_matrix


class RouteMatrixTests(unittest.TestCase):
    def test_all_non_public_routes_require_auth_and_permission(self) -> None:
        rows = collect_route_matrix()
        self.assertGreaterEqual(len(rows), 100)
        for row in rows:
            path = str(row["path"])
            if path in PUBLIC_ALLOWLIST:
                continue
            is_admin_key = row["security_scheme"] == "platformAdminKey"
            self.assertTrue(row["auth_required"] or is_admin_key, f"Unauthenticated route: {path}")
            self.assertTrue(bool(row["permission"]) or is_admin_key, f"Missing permission: {path}")


if __name__ == "__main__":
    unittest.main()
