"""Shared validation, retry, masking, and error-redaction helpers for cloud adapters.

Cloud inventory and validation code must treat provider APIs as untrusted
external inputs: callers bound page counts, resource counts, attribute sizes,
and error codes so raw SDK exceptions, account identifiers, or cloud metadata
blobs never cross into findings, evidence, logs, or API responses.
"""

from __future__ import annotations

import hashlib
import os
import random
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, TypeVar

import redact

from config.logging import redact_mapping
from core.clock import utcnow_iso

MAX_PROVIDER_RESOURCES = 500
MAX_PROVIDER_PAGES = 25
MAX_PROVIDER_TIMEOUT_SECONDS = 20.0
MAX_RETRY_ATTEMPTS = 5
DEFAULT_IDENTIFIER_SALT = "sectoolkit-provider-id-v1"
_MAX_SCALAR_LENGTH = 256
_MAX_LIST_VALUES = 32
_MAX_ATTRIBUTE_KEYS = 32
_SAFE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SAFE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_-]{0,23}$")
_SAFE_PERMISSION_RE = re.compile(r"^[A-Za-z0-9_.:/*-]{2,128}$")
_SAFE_REGION_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

VALIDATION_STATES: tuple[str, ...] = (
    "OK",
    "DEGRADED",
    "NOT_CONFIGURED",
    "UNAVAILABLE",
    "ERROR",
)

ALLOWED_ERROR_CODES = frozenset({
    "auth_failed",
    "configuration_invalid",
    "credentials_missing",
    "not_configured",
    "network_error",
    "page_limit_exceeded",
    "permission_denied",
    "provider_sdk_unavailable",
    "provider_unavailable",
    "rate_limited",
    "resource_limit_exceeded",
    "scope_mismatch",
    "throttled",
    "timeout",
})

RETRYABLE_ERROR_CODES = frozenset({
    "network_error",
    "provider_unavailable",
    "rate_limited",
    "throttled",
    "timeout",
})

_T = TypeVar("_T")


class CloudAdapterError(Exception):
    """Provider failure carrying only a closed, non-sensitive error code."""

    def __init__(self, code: str) -> None:
        safe_code = code if code in ALLOWED_ERROR_CODES else "provider_unavailable"
        super().__init__(safe_code)
        self.code = safe_code


def bounded_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(minimum, min(maximum, value))


def mask_identifier(
    value: Any,
    *,
    salt: str | None = None,
    prefix: str = "id",
) -> str:
    """Return a deterministic salted SHA-256 prefix without retaining raw IDs."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    effective_salt = (
        str(salt).strip()
        if salt is not None and str(salt).strip()
        else (os.environ.get("SECTOOLKIT_IDENTIFIER_SALT", "").strip() or DEFAULT_IDENTIFIER_SALT)
    )
    safe_prefix = prefix.strip().lower()
    if not _SAFE_PREFIX_RE.fullmatch(safe_prefix):
        safe_prefix = "id"
    material = f"{effective_salt}:{safe_prefix}:{raw}".encode("utf-8", "strict")
    digest = hashlib.sha256(material).hexdigest()[:12]
    return f"{safe_prefix}:{digest}"


def is_not_configured_error(exc: BaseException) -> bool:
    """True when an exception indicates absent SDK or unconfigured credentials."""
    if isinstance(exc, CloudAdapterError):
        return exc.code in {"credentials_missing", "not_configured", "provider_sdk_unavailable"}
    if isinstance(exc, ImportError):
        return True
    name = type(exc).__name__.lower()
    if any(token in name for token in (
        "nocredentials",
        "partialcredentials",
        "defaultcredentialserror",
        "credentialunavailable",
        "environmentcredential",
        "noprofile",
    )):
        return True
    response = getattr(exc, "response", None)
    if isinstance(response, Mapping):
        error = response.get("Error")
        if isinstance(error, Mapping):
            err_code = str(error.get("Code", "")).lower()
            if err_code in {"nocredentialserror", "missingauthenticationtoken"}:
                return True
    return False


def provider_error_code(exc: BaseException) -> str:
    """Classify an arbitrary SDK exception without copying its message."""
    if isinstance(exc, CloudAdapterError):
        return exc.code
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ImportError):
        return "provider_sdk_unavailable"
    if is_not_configured_error(exc):
        return "credentials_missing"
    name = type(exc).__name__.lower()
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if callable(status):
        try:
            status = status()
        except Exception:
            status = None
    response = getattr(exc, "response", None)
    error_code = ""
    if isinstance(response, Mapping):
        error = response.get("Error")
        if isinstance(error, Mapping):
            error_code = str(error.get("Code", "")).lower()
        http_meta = response.get("ResponseMetadata")
        if status is None and isinstance(http_meta, Mapping):
            raw_http = http_meta.get("HTTPStatusCode")
            if isinstance(raw_http, int):
                status = raw_http
    combined = f"{name}:{error_code}:{status}"
    if any(token in combined for token in (
        "accessdenied",
        "unauthorizedoperation",
        "authorizationfailed",
        "forbidden",
        "permissiondenied",
        "403",
    )):
        return "permission_denied"
    if any(token in combined for token in (
        "unauthenticated",
        "invalidclienttokenid",
        "signaturedoesnotmatch",
        "authenticationfailed",
        "expiredtoken",
        "401",
    )):
        return "auth_failed"
    if any(token in combined for token in (
        "throttl",
        "ratelimit",
        "toomanyrequests",
        "slowdown",
        "requestlimitexceeded",
        "resourceexhausted",
        "429",
    )):
        return "throttled"
    if any(token in combined for token in ("timeout", "timedout", "deadlineexceeded")):
        return "timeout"
    if any(token in combined for token in ("endpointconnection", "connectionerror", "dns", "network")):
        return "network_error"
    return "provider_unavailable"


def classify_permission_gap(exc: BaseException, permission_name: str) -> str | None:
    """Return a sanitized permission identifier when ``exc`` is a permission error."""
    if provider_error_code(exc) != "permission_denied":
        return None
    candidate = str(permission_name or "").strip()[:128]
    return candidate if _SAFE_PERMISSION_RE.fullmatch(candidate) else "permission_denied"


def retry_with_backoff(
    operation: Callable[[], _T],
    *,
    max_attempts: int = 3,
    base_delay: float = 0.25,
    max_delay: float = 4.0,
    jitter_ratio: float = 0.2,
    sleeper: Callable[[float], None] = time.sleep,
    rand: Callable[[], float] = random.random,
    retryable_codes: frozenset[str] = RETRYABLE_ERROR_CODES,
) -> _T:
    """Execute ``operation`` with bounded exponential backoff and jitter."""
    attempts = bounded_int(max_attempts, default=3, minimum=1, maximum=MAX_RETRY_ATTEMPTS)
    safe_base = max(0.0, min(float(base_delay), 10.0))
    safe_cap = max(safe_base, min(float(max_delay), 30.0))
    safe_jitter = max(0.0, min(float(jitter_ratio), 1.0))

    last_code = "provider_unavailable"
    for attempt in range(1, attempts + 1):
        try:
            return operation()
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            last_code = provider_error_code(exc)
            if attempt >= attempts or last_code not in retryable_codes:
                raise CloudAdapterError(last_code) from None
            raw_delay = min(safe_cap, safe_base * (2 ** (attempt - 1)))
            jitter_factor = 1.0 + (safe_jitter * max(0.0, min(1.0, float(rand()))))
            sleeper(round(min(safe_cap, raw_delay * jitter_factor), 4))
    raise CloudAdapterError(last_code)


@dataclass(frozen=True, slots=True)
class ProviderValidationResult:
    """Redacted, read-only connectivity and permission-probe result."""

    provider: str
    state: str
    account_hash: str = ""
    regions_checked: tuple[str, ...] = ()
    permissions_missing: tuple[str, ...] = ()
    error_code: str = ""
    checked_at: str = ""
    latency_ms: int = 0
    details: Mapping[str, Any] = field(default_factory=dict)

    def normalized_state(self) -> str:
        candidate = str(self.state or "").strip().upper()
        return candidate if candidate in VALIDATION_STATES else "UNAVAILABLE"

    def to_dict(self) -> dict[str, Any]:
        safe_provider = _safe_scalar(self.provider)
        provider_str = safe_provider if isinstance(safe_provider, str) and safe_provider else "unknown"
        safe_hash = str(self.account_hash or "").strip()[:64]
        if safe_hash and ":" in safe_hash:
            prefix, _, suffix = safe_hash.partition(":")
            if not (_SAFE_PREFIX_RE.fullmatch(prefix) and re.fullmatch(r"[0-9a-f]{8,64}", suffix)):
                safe_hash = mask_identifier(safe_hash, prefix=prefix or "id")
        elif safe_hash:
            safe_hash = mask_identifier(safe_hash, prefix="id")

        regions = [
            str(region).strip()[:64]
            for region in list(self.regions_checked)[:_MAX_LIST_VALUES]
            if str(region).strip() and _SAFE_REGION_RE.fullmatch(str(region).strip()[:64])
        ]
        missing = [
            str(perm).strip()[:128]
            for perm in list(self.permissions_missing)[:_MAX_LIST_VALUES]
            if str(perm).strip() and _SAFE_PERMISSION_RE.fullmatch(str(perm).strip()[:128])
        ]
        safe_code = str(self.error_code or "").strip().lower()
        if safe_code and not _SAFE_CODE_RE.fullmatch(safe_code):
            safe_code = "provider_unavailable"
        timestamp = str(self.checked_at or "").strip()[:40] or utcnow_iso()
        latency = max(0, int(self.latency_ms)) if isinstance(self.latency_ms, int) and not isinstance(self.latency_ms, bool) else 0

        payload: dict[str, Any] = {
            "provider": provider_str,
            "state": self.normalized_state(),
            "account_hash": safe_hash,
            "regions_checked": regions,
            "permissions_missing": sorted(set(missing)),
            "error_code": safe_code,
            "checked_at": timestamp,
            "latency_ms": latency,
        }
        if self.details:
            redacted_details = redact_mapping(redact.redact(dict(self.details)))
            payload["details"] = safe_attribute_map(redacted_details)
        return payload


def _safe_scalar(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    text = redact.redact_text(str(value)).strip()
    return text[:_MAX_SCALAR_LENGTH]


def safe_attribute_map(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Return a bounded, redacted attribute dictionary suitable for CloudService."""
    result: dict[str, Any] = {}
    for index, (key, value) in enumerate(raw.items()):
        if index >= _MAX_ATTRIBUTE_KEYS:
            break
        safe_key = re.sub(r"[^a-zA-Z0-9_.-]", "_", str(key))[:64]
        if not safe_key:
            continue
        if isinstance(value, Mapping):
            nested: dict[str, Any] = {}
            for nested_index, (nested_key, nested_value) in enumerate(value.items()):
                if nested_index >= _MAX_ATTRIBUTE_KEYS:
                    break
                clean_nested_key = re.sub(r"[^a-zA-Z0-9_.-]", "_", str(nested_key))[:64]
                if clean_nested_key:
                    nested[clean_nested_key] = _safe_scalar(nested_value)
            result[safe_key] = nested
        elif isinstance(value, (list, tuple, set)):
            items: list[Any] = []
            for item in list(value)[:_MAX_LIST_VALUES]:
                if isinstance(item, Mapping):
                    items.append({
                        re.sub(r"[^a-zA-Z0-9_.-]", "_", str(k))[:64]: _safe_scalar(v)
                        for k, v in list(item.items())[:8]
                    })
                else:
                    items.append(_safe_scalar(item))
            result[safe_key] = items
        else:
            result[safe_key] = _safe_scalar(value)
    return dict(redact.redact(result))


def resource_entry(
    *,
    resource_type: str,
    resource_id: str,
    name: str,
    region: str = "",
    attributes: Mapping[str, Any] | None = None,
    tags: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    clean_id = _safe_scalar(resource_id)
    if not isinstance(clean_id, str) or not clean_id:
        raise CloudAdapterError("configuration_invalid")
    clean_name = _safe_scalar(name or clean_id)
    clean_region = _safe_scalar(region)
    return {
        "resource_type": str(_safe_scalar(resource_type) or "unknown"),
        "resource_id": clean_id,
        "name": str(clean_name or clean_id),
        "region": str(clean_region or ""),
        "attributes": safe_attribute_map(attributes or {}),
        "tags": safe_attribute_map(tags or {}),
    }


__all__ = [
    "ALLOWED_ERROR_CODES",
    "DEFAULT_IDENTIFIER_SALT",
    "MAX_PROVIDER_PAGES",
    "MAX_PROVIDER_RESOURCES",
    "MAX_PROVIDER_TIMEOUT_SECONDS",
    "MAX_RETRY_ATTEMPTS",
    "RETRYABLE_ERROR_CODES",
    "VALIDATION_STATES",
    "CloudAdapterError",
    "ProviderValidationResult",
    "bounded_int",
    "classify_permission_gap",
    "is_not_configured_error",
    "mask_identifier",
    "provider_error_code",
    "resource_entry",
    "retry_with_backoff",
    "safe_attribute_map",
]
