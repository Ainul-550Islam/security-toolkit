"""Health endpoint handlers for ``/api/v1``.

Transport-neutral: each handler returns ``(http_status_code, body_dict)`` so
the same logic serves WSGI, ASGI or an embedded CLI check without duplicating
readiness semantics.

HTTP status mapping
-------------------
* ``livez``  -> ``200`` while the process can execute Python code.
* ``readyz`` -> ``200`` when ready (``healthy`` or ``degraded``), ``503``
  when any required dependency is not healthy. Load balancers act on the
  status code, not the JSON body.
* ``healthz`` -> same status code as ``readyz``, with the non-sensitive
  operator report body plus state-only integration summary counts.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from services.health_service import HealthService

HTTP_OK = 200
HTTP_SERVICE_UNAVAILABLE = 503


def livez(service: HealthService) -> tuple[int, dict[str, Any]]:
    """Liveness probe handler."""
    return HTTP_OK, service.liveness()


def readyz(service: HealthService) -> tuple[int, dict[str, Any]]:
    """Readiness probe handler."""
    body = service.readiness()
    code = HTTP_OK if body["ready"] else HTTP_SERVICE_UNAVAILABLE
    return code, body


def _sanitize_integration_summary(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {"total": 0, "by_state": {}, "by_status": {}}
    raw_by_state = raw.get("by_state")
    raw_by_status = raw.get("by_status")
    by_state = {
        str(k)[:32]: max(0, int(v))
        for k, v in (raw_by_state.items() if isinstance(raw_by_state, Mapping) else ())
        if isinstance(v, int) and not isinstance(v, bool)
    }
    by_status = {
        str(k)[:32]: max(0, int(v))
        for k, v in (raw_by_status.items() if isinstance(raw_by_status, Mapping) else ())
        if isinstance(v, int) and not isinstance(v, bool)
    }
    raw_total = raw.get("total", 0)
    total = max(0, int(raw_total)) if isinstance(raw_total, int) and not isinstance(raw_total, bool) else 0
    return {
        "total": total,
        "by_state": dict(sorted(by_state.items())),
        "by_status": dict(sorted(by_status.items())),
    }


def healthz(
    service: HealthService,
    *,
    integration_summary: Callable[[], Mapping[str, Any]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Operator health report handler with state-only integration summary."""
    body = service.full_report()
    summary_raw: Mapping[str, Any] | None = None
    if integration_summary is not None:
        try:
            summary_raw = integration_summary()
        except Exception:
            summary_raw = None
    body["integrations"] = _sanitize_integration_summary(summary_raw)
    code = HTTP_OK if body["ready"] else HTTP_SERVICE_UNAVAILABLE
    return code, body


ROUTES: dict[str, str] = {
    "/api/v1/livez": "livez",
    "/api/v1/readyz": "readyz",
    "/api/v1/healthz": "healthz",
}

__all__ = ["livez", "readyz", "healthz", "ROUTES", "HTTP_OK", "HTTP_SERVICE_UNAVAILABLE"]
