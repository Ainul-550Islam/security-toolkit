"""API route tests for branding, compliance, and license endpoints."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "python") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "python"))

from api.http import create_app
from api.router import build_default_services

_ENC_KEY = base64.b64encode(b"B" * 32).decode("ascii")


class ApiBrandingComplianceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "brand_comp.db")
        self._old_key = os.environ.get("SECTOOLKIT_ENCRYPTION_KEY")
        os.environ["SECTOOLKIT_ENCRYPTION_KEY"] = _ENC_KEY
        self.services = build_default_services(self.db_path)
        self.app = create_app(self.services)
        self.org = self.services.platform.org_create("Brand Org")
        self.services.identity.user_create(
            self.org.id, "owner1", "owner1@brand.test", "OwnerPass!2345", ("owner",), allow_any_role=True
        )
        self.services.identity.user_create(
            self.org.id, "viewer1", "viewer1@brand.test", "ViewerPass!2345", ("viewer",), allow_any_role=True
        )

    def tearDown(self) -> None:
        self.app.close()
        self._tmp.cleanup()
        if self._old_key is None:
            os.environ.pop("SECTOOLKIT_ENCRYPTION_KEY", None)
        else:
            os.environ["SECTOOLKIT_ENCRYPTION_KEY"] = self._old_key

    def _call(self, method: str, path: str, *, token: str = "", body: dict | None = None) -> tuple[int, dict]:
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path.split("?")[0],
            "QUERY_STRING": path.split("?")[1] if "?" in path else "",
            "SERVER_NAME": "127.0.0.1",
            "SERVER_PORT": "8000",
            "wsgi.url_scheme": "https",
            "wsgi.input": __import__("io").BytesIO(raw),
            "CONTENT_LENGTH": str(len(raw)),
            "CONTENT_TYPE": "application/json",
            "REMOTE_ADDR": "127.0.0.1",
        }
        if token:
            environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        captured: dict = {}
        def start_response(status: str, headers: list) -> None:
            captured["status"] = int(status.split(" ", 1)[0])
        chunks = b"".join(self.app(environ, start_response))
        return captured["status"], json.loads(chunks.decode("utf-8")) if chunks else {}

    def _login(self, identifier: str, password: str) -> str:
        st, body = self._call("POST", "/api/v1/auth/login", body={"identifier": identifier, "password": password})
        self.assertEqual(st, 200, body)
        return str(body["access_token"])

    def test_branding_compliance_license_routes_and_rbac(self) -> None:
        owner_tok = self._login("owner1", "OwnerPass!2345")
        viewer_tok = self._login("viewer1", "ViewerPass!2345")

        # Viewer cannot update branding
        st_deny, _ = self._call("PUT", "/api/v1/branding", token=viewer_tok, body={"display_name": "Evil"})
        self.assertEqual(st_deny, 403)

        # Owner updates branding
        st_put, put_body = self._call(
            "PUT", "/api/v1/branding", token=owner_tok, body={"display_name": "Acme Sec", "primary_color": "#112233"}
        )
        self.assertEqual(st_put, 200, put_body)
        self.assertEqual(put_body["data"]["display_name"], "Acme Sec")

        # Compliance frameworks & coverage
        st_fw, fw_body = self._call("GET", "/api/v1/compliance/frameworks", token=viewer_tok)
        self.assertEqual(st_fw, 200)
        self.assertGreaterEqual(len(fw_body["data"]), 5)

        st_cov, cov_body = self._call("GET", "/api/v1/compliance/coverage?framework=nist_csf_2_0", token=viewer_tok)
        self.assertEqual(st_cov, 200)
        self.assertIn("not a certification", cov_body["data"]["disclaimer"].lower())

        # License status
        st_lic, lic_body = self._call("GET", "/api/v1/license", token=owner_tok)
        self.assertEqual(st_lic, 200)
        self.assertEqual(lic_body["data"]["status"], "absent")


if __name__ == "__main__":
    unittest.main()
