"""Optional offline Ed25519 licence verification (no phone-home, no telemetry)."""

from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_license_payload(
    license_doc: dict[str, Any],
    public_key_b64: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify an Ed25519-signed offline licence document."""
    required_env = os.environ.get("SECTOOLKIT_LICENSE_REQUIRED", "").strip().lower() == "true"
    prod_env = os.environ.get("SECTOOLKIT_ENV", "development").strip().lower() == "production"
    enforced = prod_env and required_env

    if not license_doc:
        return {
            "status": "absent",
            "enforced": enforced,
            "allowed": not enforced,
            "edition": "community",
        }

    try:
        payload = license_doc["payload"]
        sig_b64 = str(license_doc["signature"])
        pub_bytes = base64.b64decode(public_key_b64, validate=True)
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
    except (KeyError, ValueError, InvalidSignature):
        return {
            "status": "invalid",
            "enforced": enforced,
            "allowed": not enforced,
            "edition": "unknown",
        }

    expiry_raw = str(payload.get("expires_at", ""))
    try:
        expires_at = datetime.fromisoformat(expiry_raw.replace("Z", "+00:00"))
    except ValueError:
        return {"status": "invalid", "enforced": enforced, "allowed": not enforced, "edition": "unknown"}

    current_time = now or datetime.now(timezone.utc)
    if current_time > expires_at:
        return {
            "status": "expired",
            "enforced": enforced,
            "allowed": not enforced,
            "edition": str(payload.get("edition", "standard")),
            "expires_at": expiry_raw,
        }

    return {
        "status": "valid",
        "enforced": enforced,
        "allowed": True,
        "edition": str(payload.get("edition", "standard")),
        "expires_at": expiry_raw,
        "max_tenants": int(payload.get("max_tenants", 1)),
    }
