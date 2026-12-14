"""End-to-end API contract test against a live loopback WSGI server and temp DB."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "python") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "python"))

import models
from api.http import create_app as create_wsgi_app
from api.router import build_default_services
from worker import WorkerRuntime

_ENC_KEY = base64.b64encode(b"E" * 32).decode("ascii")
SCHEMAS_DIR = Path(ROOT) / "schemas"


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class ApiEndToEndContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env = patch.dict(os.environ, {
            "SECURITY_TOOLKIT_ENCRYPTION_ACTIVE_KEY_ID": "e2e-contract-key",
            "SECURITY_TOOLKIT_ENCRYPTION_KEY": _ENC_KEY,
        })
        self._env.start()
        self.addCleanup(self._env.stop)

        self.temp = tempfile.TemporaryDirectory(prefix="e2e_api_contract_")
        self.addCleanup(self.temp.cleanup)
        self.db_path = os.path.join(self.temp.name, "e2e_contract.db")
        self.services = build_default_services(self.db_path)
        self.app = create_wsgi_app(self.services, trust_proxy_headers=True)

        self.httpd = make_server("127.0.0.1", 0, self.app, handler_class=_QuietHandler)
        self.port = int(self.httpd.server_port)
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.server_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.server_thread.start()
        self.addCleanup(self._shutdown_server)

    def _shutdown_server(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.server_thread.join(timeout=5.0)

    def _request(
        self,
        method: str,
        path: str,
        *,
        token: str = "",
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req_headers: dict[str, str] = {"X-Forwarded-Proto": "https"}
        if body is not None:
            req_headers["Content-Type"] = "application/json"
        if token:
            req_headers["Authorization"] = f"Bearer {token}"
        for k, v in (headers or {}).items():
            req_headers[k] = v
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:  # noqa: S310 - loopback test server
                return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}, exc.read()

    def test_full_lifecycle_matches_schemas_and_openapi_contract(self) -> None:
        # 1. Health contract against schemas/health.schema.json
        health_schema = json.loads((SCHEMAS_DIR / "health.schema.json").read_text(encoding="utf-8"))
        st_health, _, raw_health = self._request("GET", "/api/v1/healthz")
        self.assertEqual(st_health, 200)
        health_doc = json.loads(raw_health.decode("utf-8"))
        self.assertTrue(set(health_doc).issubset(set(health_schema["properties"])))
        for req_key in health_schema["required"]:
            self.assertIn(req_key, health_doc)
        self.assertIn("integrations", health_doc)

        # 2. Bootstrap owner -> login -> verify OpenAPI contract
        org = self.services.platform.org_create("Contract E2E Org")
        self.services.identity.user_create(
            org.id,
            "e2eowner",
            "e2eowner@contract.test",
            "ContractPassword!2345",
            ("owner",),
            display_name="Contract Owner",
            allow_any_role=True,
        )
        org_id = org.id

        st_login, _, raw_login = self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "e2eowner", "password": "ContractPassword!2345"},
        )
        self.assertEqual(st_login, 200, raw_login)
        token = json.loads(raw_login.decode("utf-8"))["access_token"]

        st_oa, _, raw_oa = self._request("GET", "/api/v1/openapi.json", token=token)
        self.assertEqual(st_oa, 200)
        openapi_doc = json.loads(raw_oa.decode("utf-8"))
        self.assertEqual(openapi_doc["openapi"], "3.1.0")
        for expected_path in (
            "/api/v1/auth/login",
            "/api/v1/tenants/{tenant_id}/projects",
            "/api/v1/projects/{project_id}/assets",
            "/api/v1/projects/{project_id}/findings",
            "/api/v1/findings/{finding_id}",
            "/api/v1/projects/{project_id}/reports",
            "/api/v1/reports/{report_id}/export",
            "/api/v1/integrations/validate",
            "/api/v1/integrations/{integration_id}/validate",
            "/api/v1/tenants/{tenant_id}/audit-events/verify",
            "/api/v1/tenants/{tenant_id}/api-keys",
        ):
            self.assertIn(expected_path, openapi_doc["paths"])

        # 3. Create project & asset via HTTP API
        st_proj, _, raw_proj = self._request(
            "POST",
            f"/api/v1/tenants/{org_id}/projects",
            token=token,
            body={"name": "prod-portal", "description": "Authorized portal scope"},
        )
        self.assertEqual(st_proj, 201, raw_proj)
        project_id = json.loads(raw_proj.decode("utf-8"))["data"]["id"]

        st_asset, _, raw_asset = self._request(
            "POST",
            f"/api/v1/projects/{project_id}/assets",
            token=token,
            body={"asset_type": "url", "value": "https://portal.contract.example"},
        )
        self.assertEqual(st_asset, 201, raw_asset)
        asset_id = json.loads(raw_asset.decode("utf-8"))["data"]["id"]

        # 4. Ingest findings (validating shape compatibility with schemas/finding.schema.json)
        finding_schema = json.loads((SCHEMAS_DIR / "finding.schema.json").read_text(encoding="utf-8"))
        scan = self.services.platform.scan_create(project_id, "web-audit", actor="user:e2eowner")
        raw_candidates = [
            {
                "rule_id": "WEB-CSP-001",
                "title": "Missing Content-Security-Policy header",
                "severity": "High",
                "description": "Response lacked a Content-Security-Policy header.",
                "remediation": "Configure a restrictive Content-Security-Policy.",
            },
            {
                "rule_id": "WEB-HSTS-002",
                "title": "Missing Strict-Transport-Security header",
                "severity": "Medium",
                "description": "HTTPS endpoint omitted HSTS.",
                "remediation": "Add Strict-Transport-Security with max-age>=31536000.",
            },
        ]
        for candidate in raw_candidates:
            schema_probe = {
                "rule_id": candidate["rule_id"],
                "title": candidate["title"],
                "severity": candidate["severity"].lower(),
                "description": candidate["description"],
                "remediation": candidate["remediation"],
            }
            self.assertTrue(set(schema_probe).issubset(set(finding_schema["properties"])))
            self.services.platform.finding_ingest(models.Finding(
                scan_id=scan.id,
                project_id=project_id,
                asset_id=asset_id,
                title=candidate["title"],
                description=candidate["description"],
                severity=candidate["severity"],
                category="security_headers",
                source="e2e-contract",
                rule_id=candidate["rule_id"],
                remediation=candidate["remediation"],
            ))

        # 5. List & filter findings, then transition status
        st_list, _, raw_list = self._request(
            "GET",
            f"/api/v1/projects/{project_id}/findings?limit=50",
            token=token,
        )
        self.assertEqual(st_list, 200)
        all_findings = json.loads(raw_list.decode("utf-8"))["data"]
        self.assertEqual(len(all_findings), 2)

        st_filt, _, raw_filt = self._request(
            "GET",
            f"/api/v1/projects/{project_id}/findings?severity=High",
            token=token,
        )
        self.assertEqual(st_filt, 200)
        high_only = json.loads(raw_filt.decode("utf-8"))["data"]
        self.assertEqual(len(high_only), 1)
        high_id = high_only[0]["id"]

        st_patch, _, raw_patch = self._request(
            "PATCH",
            f"/api/v1/findings/{high_id}",
            token=token,
            body={"lifecycle": "confirmed"},
        )
        self.assertEqual(st_patch, 200, raw_patch)
        self.assertEqual(json.loads(raw_patch.decode("utf-8"))["data"]["lifecycle"], "confirmed")

        # 6. Queue report, execute via WorkerRuntime, and export JSON + HTML
        st_rep_q, _, raw_rep_q = self._request(
            "POST",
            f"/api/v1/projects/{project_id}/reports",
            token=token,
            headers={"Idempotency-Key": "e2e-report-0001"},
            body={"report_type": "executive", "title": "E2E Executive Posture Report"},
        )
        self.assertEqual(st_rep_q, 202, raw_rep_q)
        queued_job_id = json.loads(raw_rep_q.decode("utf-8"))["data"]["job_id"]

        worker = WorkerRuntime(
            self.services.platform,
            self.services.identity,
            self.services.jobs,
            self.services.jobs.registry,
            worker_id="e2e-contract-worker",
        )
        claimed = self.services.jobs.claim_next("e2e-contract-worker")
        self.assertIsNotNone(claimed)
        worker._execute(claimed)
        completed_job = self.services.jobs.job_get(queued_job_id)
        self.assertEqual(completed_job.status, "completed")
        report_id = completed_job.result_reference.partition(":")[2]

        st_exp, exp_hdrs, raw_exp = self._request(
            "GET",
            f"/api/v1/reports/{report_id}/export?format=json",
            token=token,
        )
        self.assertEqual(st_exp, 200)
        self.assertIn("application/json", exp_hdrs.get("content-type", ""))
        exported_json = json.loads(raw_exp.decode("utf-8"))
        self.assertIsInstance(exported_json, dict)
        self.assertIn(project_id, raw_exp.decode("utf-8"))

        st_html, html_hdrs, raw_html = self._request(
            "GET",
            f"/api/v1/reports/{report_id}/export?format=html",
            token=token,
        )
        self.assertEqual(st_html, 200)
        self.assertIn("text/html", html_hdrs.get("content-type", ""))
        self.assertIn("E2E Executive Posture Report", raw_html.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
