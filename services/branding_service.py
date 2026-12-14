"""Tenant-scoped white-label branding service with strict validation."""

from __future__ import annotations

import re
from typing import Any

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_UNSAFE_HTML_RE = re.compile(r"[<>]|[\r\n]")
_MAX_LOGO_BYTES = 512 * 1024
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"


class BrandingValidationError(ValueError):
    """Raised when a branding profile or logo fails validation."""


def default_brand() -> dict[str, Any]:
    """Return a neutral, unbranded default profile."""
    return {
        "display_name": "Security Assessment Report",
        "primary_color": "#1E293B",
        "secondary_color": "#0F766E",
        "footer_text": "Confidential — Internal Security Review",
        "support_contact": "",
        "report_disclaimer": "Evidence mapping only — not a certification, audit, or proof of compliance.",
        "has_logo": False,
        "version": 1,
    }


def _validate_safe_text(value: Any, *, field: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise BrandingValidationError(f"{field} must be a string")
    cleaned = value.strip()
    if len(cleaned) > max_len:
        raise BrandingValidationError(f"{field} exceeds {max_len} characters")
    if _UNSAFE_HTML_RE.search(cleaned):
        raise BrandingValidationError(f"{field} contains disallowed characters")
    return cleaned


def validate_logo_bytes(data: bytes) -> str:
    """Validate PNG/JPEG magic bytes and size cap; reject SVG/HTML/oversize."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise BrandingValidationError("Logo payload is empty")
    if len(data) > _MAX_LOGO_BYTES:
        raise BrandingValidationError("Logo exceeds 512 KB limit")
    raw = bytes(data)
    if raw.startswith(_PNG_MAGIC):
        return "image/png"
    if raw.startswith(_JPEG_MAGIC):
        return "image/jpeg"
    raise BrandingValidationError("Logo must be a valid PNG or JPEG image")


class BrandingService:
    """In-memory / tenant-scoped branding profile store with validation."""

    def __init__(self) -> None:
        self._profiles: dict[str, dict[str, Any]] = {}
        self._logos: dict[str, tuple[str, bytes]] = {}

    def get_brand(self, org_id: str) -> dict[str, Any]:
        if not org_id:
            raise BrandingValidationError("org_id is required")
        return dict(self._profiles.get(org_id, default_brand()))

    def set_brand(self, org_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        if not org_id:
            raise BrandingValidationError("org_id is required")
        current = self.get_brand(org_id)
        if "display_name" in patch:
            current["display_name"] = _validate_safe_text(patch["display_name"], field="display_name", max_len=120)
        if "footer_text" in patch:
            current["footer_text"] = _validate_safe_text(patch["footer_text"], field="footer_text", max_len=200)
        if "support_contact" in patch:
            current["support_contact"] = _validate_safe_text(
                patch["support_contact"], field="support_contact", max_len=120
            )
        for color_field in ("primary_color", "secondary_color"):
            if color_field in patch:
                val = str(patch[color_field]).strip()
                if not _HEX_COLOR_RE.match(val):
                    raise BrandingValidationError(f"{color_field} must be a 6-digit hex color")
                current[color_field] = val
        current["version"] = int(current.get("version", 1)) + 1
        self._profiles[org_id] = current
        return dict(current)

    def set_logo(self, org_id: str, data: bytes) -> dict[str, Any]:
        if not org_id:
            raise BrandingValidationError("org_id is required")
        mime = validate_logo_bytes(data)
        self._logos[org_id] = (mime, bytes(data))
        current = self.get_brand(org_id)
        current["has_logo"] = True
        current["version"] = int(current.get("version", 1)) + 1
        self._profiles[org_id] = current
        return dict(current)
