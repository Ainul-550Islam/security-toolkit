"""Tests for offline Ed25519 licence verification."""

from __future__ import annotations

import base64
import json
import os
import unittest
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from services.license_service import verify_license_payload


class LicenseServiceTests(unittest.TestCase):
    def test_valid_expired_tampered_and_absent_licenses(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")

        payload = {"licensee": "Acme", "edition": "enterprise", "expires_at": "2027-12-31T23:59:59Z", "max_tenants": 10}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
        doc = {"payload": payload, "signature": sig_b64}

        res = verify_license_payload(doc, pub_b64, now=datetime(2026, 11, 26, tzinfo=timezone.utc))
        self.assertEqual(res["status"], "valid")
        self.assertTrue(res["allowed"])

        # Expired
        res_exp = verify_license_payload(doc, pub_b64, now=datetime(2028, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(res_exp["status"], "expired")

        # Tampered
        tampered = {"payload": {**payload, "max_tenants": 999}, "signature": sig_b64}
        res_bad = verify_license_payload(tampered, pub_b64)
        self.assertEqual(res_bad["status"], "invalid")

        # Absent in production with SECTOOLKIT_LICENSE_REQUIRED=true -> fail closed
        old_env = os.environ.get("SECTOOLKIT_ENV")
        old_req = os.environ.get("SECTOOLKIT_LICENSE_REQUIRED")
        try:
            os.environ["SECTOOLKIT_ENV"] = "production"
            os.environ["SECTOOLKIT_LICENSE_REQUIRED"] = "true"
            res_abs = verify_license_payload({}, pub_b64)
            self.assertEqual(res_abs["status"], "absent")
            self.assertFalse(res_abs["allowed"])
        finally:
            if old_env is None:
                os.environ.pop("SECTOOLKIT_ENV", None)
            else:
                os.environ["SECTOOLKIT_ENV"] = old_env
            if old_req is None:
                os.environ.pop("SECTOOLKIT_LICENSE_REQUIRED", None)
            else:
                os.environ["SECTOOLKIT_LICENSE_REQUIRED"] = old_req


if __name__ == "__main__":
    unittest.main()
