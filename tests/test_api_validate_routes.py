"""API route tests for /api/v1/integrations/validate, /api/v1/healthz, audit verify, and API keys."""

from __future__ import annotations

import base64
import io
import json
import os
import sys
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "python") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "python"))

from api.http import create_app as create_wsgi_app
from api.router import build_default_services

_ENC_KEY = base64.b64encode(b"R" * 32).decode("ascii")


class ApiValidateRoutesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env = patch.dict(os.environ, {
            "SECURITY_TOOLKIT_ENCRYPTION_ACTIVE_KEY_ID": "route-test-key",
            "SECURITY_TOOLKIT_ENCRYPTION_KEY": _ENC_KEY,
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        self.temp = tempfile.TemporaryDirectory(prefix="api_validate_routes_")
        self.addCleanup(self.temp.cleanup)
        self.db_path = os.path.join(self.temp.name, "routes.db")
        self.services = build_default_services(self.db_path)
        self.services.extra["validate_single_rate_limit"] = 4
        self.services.extra["validate_all_rate_limit"] = 3
        self.app = create_wsgi_app(self.services)

        self.org = self.services.platform.org_create("Primary Org")
        self.services.identity.user_create(
            self.org.id,
            "owner1",
            "owner1@primary.test",
            "OwnerPassword!2345",
            ("owner",),
            allow_any_role=True,
        )
        self.project = self.services.platform.project_create(self.org.id, "primary-proj")

        self.services.identity.user_create(
            self.org.id,
            "secmanager1",
            "secmanager1@primary.test",
            "ManagerPassword!2345",
            ("security_manager",),
            allow_any_role=True,
        )
        self.services.identity.user_create(
            self.org.id,
            "analyst1",
            "analyst1@primary.test",
            "AnalystPassword!2345",
            ("analyst",),
            allow_any_role=True,
        )
        self.services.identity.user_create(
            self.org.id,
            "viewer1",
            "viewer1@primary.test",
            "ViewerPassword!2345",
            ("viewer",),
            allow_any_role=True,
        )

        self.other_org = self.services.platform.org_create("Other Org")
        self.other_project = self.services.platform.project_create(self.other_org.id, "other-proj")
        self.services.identity.user_create(
            self.other_org.id,
            "otheradmin",
            "otheradmin@other.test",
            "OtherAdminPass!2345",
            ("admin",),
            allow_any_role=True,
        )

        self.owner_token = self._login("owner1", "OwnerPassword!2345")
        self.manager_token = self._login("secmanager1", "ManagerPassword!2345")
        self.analyst_token = self._login("analyst1", "AnalystPassword!2345")
        self.viewer_token = self._login("viewer1", "ViewerPassword!2345")
        self.other_token = self._login("otheradmin", "OtherAdminPass!2345")

    def _call(
        self,
        method: str,
        path: str,
        *,
        token: str = "",
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        query: str = "",
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        raw = b"" if body is None else json.dumps(body).encode("utf-8")
        environ: dict[str, Any] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REMOTE_ADDR": "127.0.0.1",
            "wsgi.url_scheme": "https",
            "wsgi.input": io.BytesIO(raw),
        }
        if body is not None:
            environ["CONTENT_TYPE"] = "application/json"
            environ["CONTENT_LENGTH"] = str(len(raw))
        if token:
            environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        for k, v in (headers or {}).items():
            environ["HTTP_" + k.upper().replace("-", "_")] = v

        captured: dict[str, Any] = {}

        def start_response(status_line: str, resp_headers: list[tuple[str, str]], _exc: Any = None) -> None:
            captured["status"] = int(status_line.split(" ", 1)[0])
            captured["headers"] = {name.lower(): val for name, val in resp_headers}

        payload = b"".join(self.app(environ, start_response))
        decoded = json.loads(payload.decode("utf-8")) if payload else {}
        return captured["status"], captured["headers"], decoded

    def _login(self, identifier: str, password: str) -> str:
        status, _, body = self._call(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": identifier, "password": password},
        )
        self.assertEqual(status, 200, body)
        return str(body["access_token"])

    def test_validate_routes_rbac_tenant_isolation_idempotency_audit_and_rate_limit(self) -> None:
        status, _, created_resp = self._call(
            "POST",
            f"/api/v1/tenants/{self.org.id}/integrations",
            token=self.manager_token,
            body={
                "name": "Primary Webhook",
                "project_id": self.project.id,
                "connector_kind": "generic_webhook",
                "provider": "generic_webhook",
                "auth_mode": "hmac",
                "endpoint_url": "https://events.primary.com/hook",
                "credential_reference": "PRIMARY_HOOK_SECRET",
            },
        )
        self.assertEqual(status, 201, created_resp)
        integration_id = created_resp["data"]["id"]

        status_other, _, other_created = self._call(
            "POST",
            f"/api/v1/tenants/{self.other_org.id}/integrations",
            token=self.other_token,
            body={
                "name": "Other Tenant Secret Hook",
                "project_id": self.other_project.id,
                "connector_kind": "generic_webhook",
                "provider": "generic_webhook",
                "auth_mode": "hmac",
                "endpoint_url": "https://events.other.com/hook",
                "credential_reference": "OTHER_SECRET",
            },
        )
        self.assertEqual(status_other, 201)
        other_integration_id = other_created["data"]["id"]

        # Viewer and analyst lack integration.test -> 403
        for denied_token in (self.viewer_token, self.analyst_token):
            st_single, _, _ = self._call(
                "POST", f"/api/v1/integrations/{integration_id}/validate", token=denied_token, body={}
            )
            st_all, _, _ = self._call(
                "POST", "/api/v1/integrations/validate", token=denied_token, body={}
            )
            self.assertEqual(st_single, 403)
            self.assertEqual(st_all, 403)

        # Cross-tenant validate returns 404
        cross_status, _, _ = self._call(
            "POST",
            f"/api/v1/integrations/{other_integration_id}/validate",
            token=self.manager_token,
            body={},
        )
        self.assertEqual(cross_status, 404)

        # Security manager can validate single integration with Idempotency-Key
        st_ok, hdr_ok, val_ok = self._call(
            "POST",
            f"/api/v1/integrations/{integration_id}/validate",
            token=self.manager_token,
            headers={"Idempotency-Key": "val-single-key-0001"},
            body={},
        )
        self.assertEqual(st_ok, 200, val_ok)
        self.assertNotIn("idempotency-replayed", hdr_ok)
        self.assertEqual(val_ok["data"]["state"], "OK")
        self.assertEqual(val_ok["data"]["integration_id"], integration_id)

        # Replay returns cached result with Idempotency-Replayed: true
        st_rep, hdr_rep, val_rep = self._call(
            "POST",
            f"/api/v1/integrations/{integration_id}/validate",
            token=self.manager_token,
            headers={"Idempotency-Key": "val-single-key-0001"},
            body={},
        )
        self.assertEqual(st_rep, 200)
        self.assertEqual(hdr_rep.get("idempotency-replayed"), "true")
        self.assertEqual(val_rep["data"]["checked_at"], val_ok["data"]["checked_at"])

        # Validate all returns only Primary Org's integration, never Other Org's
        st_all_ok, _, val_all = self._call(
            "POST",
            "/api/v1/integrations/validate",
            token=self.owner_token,
            headers={"Idempotency-Key": "val-all-key-0001"},
            body={"project_id": self.project.id},
        )
        self.assertEqual(st_all_ok, 200, val_all)
        self.assertEqual(val_all["data"]["count"], 1)
        self.assertEqual(val_all["data"]["items"][0]["integration_id"], integration_id)
        self.assertNotIn("Other Tenant Secret Hook", json.dumps(val_all))

        # Conflicting body with same Idempotency-Key -> 409
        st_conflict, _, _ = self._call(
            "POST",
            "/api/v1/integrations/validate",
            token=self.owner_token,
            headers={"Idempotency-Key": "val-all-key-0001"},
            body={},
        )
        self.assertEqual(st_conflict, 409)

        # Audit event recorded and chain verifies
        st_aud, _, aud_body = self._call(
            "GET",
            f"/api/v1/tenants/{self.org.id}/audit-events",
            token=self.owner_token,
            query="action=integration.tested&limit=10",
        )
        self.assertEqual(st_aud, 200)
        self.assertGreaterEqual(aud_body["count"], 2)

        st_ver, _, ver_body = self._call(
            "POST",
            f"/api/v1/tenants/{self.org.id}/audit-events/verify",
            token=self.owner_token,
            body={},
        )
        self.assertEqual(st_ver, 200, ver_body)
        self.assertTrue(ver_body["data"]["ok"])

        # Rate limit enforcement on /api/v1/integrations/{id}/validate (limit=4)
        statuses = []
        for idx in range(5):
            st_rl, rl_hdrs, _ = self._call(
                "POST",
                f"/api/v1/integrations/{integration_id}/validate",
                token=self.owner_token,
                headers={"Idempotency-Key": f"rl-key-0000{idx}"},
                body={},
            )
            statuses.append((st_rl, rl_hdrs))
        self.assertEqual(statuses[-1][0], 429)

        # /api/v1/healthz exposes state-only counts with zero tenant IDs/names/URLs
        st_h, _, healthz_body = self._call("GET", "/api/v1/healthz")
        self.assertEqual(st_h, 200)
        self.assertIn("integrations", healthz_body)
        self.assertEqual(healthz_body["integrations"]["total"], 2)
        serialized_health = json.dumps(healthz_body)
        self.assertNotIn(self.org.id, serialized_health)
        self.assertNotIn(integration_id, serialized_health)
        self.assertNotIn("Primary Webhook", serialized_health)
        self.assertNotIn("events.primary.com", serialized_health)

        # /api/v1/livez and /api/v1/readyz remain unchanged (no integrations field)
        _, _, livez_body = self._call("GET", "/api/v1/livez")
        _, _, readyz_body = self._call("GET", "/api/v1/readyz")
        self.assertNotIn("integrations", livez_body)
        self.assertNotIn("integrations", readyz_body)

    def test_api_key_create_returns_secret_once_and_list_omits_it(self) -> None:
        st_create, hdrs, created = self._call(
            "POST",
            f"/api/v1/tenants/{self.org.id}/api-keys",
            token=self.owner_token,
            body={"name": "CI Read Key", "scopes": ["finding.read", "project.read"]},
        )
        self.assertEqual(st_create, 201, created)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        plain_key = created["data"]["plain_key"]
        self.assertTrue(len(plain_key) > 16)

        st_list, _, listed = self._call(
            "GET",
            f"/api/v1/tenants/{self.org.id}/api-keys",
            token=self.owner_token,
        )
        self.assertEqual(st_list, 200, listed)
        self.assertEqual(listed["count"], 1)
        serialized_list = json.dumps(listed)
        self.assertNotIn(plain_key, serialized_list)
        self.assertNotIn("plain_key", serialized_list)
        self.assertNotIn("verifier", serialized_list)


if __name__ == "__main__":
    unittest.main()
