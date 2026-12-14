"""Customer-safe facade for external integration configuration, health, and validation."""

from __future__ import annotations

import time
from collections.abc import Mapping
from types import SimpleNamespace
from typing import Any

from core.clock import utcnow_iso
from interfaces.secrets import EnvironmentSecretProvider, SecretProvider, SecretRef
from services.cloud_aws import AwsInventoryAdapter
from services.cloud_azure import AzureInventoryAdapter
from services.cloud_common import ProviderValidationResult, mask_identifier
from services.cloud_gcp import GcpInventoryAdapter
from services.customer_resource_service import _domain_module
from services.notifications import NotificationService
from services.ticketing import JiraCloudAdapter, TicketingService

domain_errors = _domain_module("errors")
integrations = _domain_module("integrations")
models = _domain_module("models")
legacy_notify = _domain_module("notify")
redact = _domain_module("redact")

_VALIDATION_TO_HEALTH_STATE: dict[str, str] = {
    "OK": "healthy",
    "DEGRADED": "degraded",
    "NOT_CONFIGURED": "misconfigured",
    "UNAVAILABLE": "unreachable",
    "ERROR": "misconfigured",
}


class IntegrationService:
    """Expose tenant-scoped integration operations without secret material."""

    def __init__(
        self,
        platform: Any,
        engine: Any = None,
        *,
        cloud_adapters: Mapping[str, Any] | None = None,
        ticketing_service: TicketingService | None = None,
        notification_service: NotificationService | None = None,
        secret_provider: SecretProvider | None = None,
    ) -> None:
        self.platform = platform
        self.db = platform.db
        self.engine = engine
        self.connections = integrations.ConnectionService(platform)
        self._secret_provider = secret_provider or EnvironmentSecretProvider()
        self._cloud_adapters: dict[str, Any] = (
            dict(cloud_adapters)
            if cloud_adapters is not None
            else {
                "aws": AwsInventoryAdapter(secret_provider=self._secret_provider),
                "azure": AzureInventoryAdapter(secret_provider=self._secret_provider),
                "gcp": GcpInventoryAdapter(secret_provider=self._secret_provider),
            }
        )
        self._ticketing = ticketing_service or TicketingService(
            platform,
            credential_resolver=self._resolve_credential_map,
            adapters={"jira_cloud": JiraCloudAdapter(secret_provider=self._secret_provider)},
        )
        self._notifications = notification_service or NotificationService(platform)

    def _resolve_credential_map(self, _org_id: str, reference: str) -> Mapping[str, Any]:
        clean = str(reference or "").strip()
        if not clean:
            return {}
        for candidate in (clean, clean.rsplit("/", 1)[-1].replace("-", "_").upper()):
            try:
                ref = SecretRef(name=candidate).validate()
            except Exception:
                continue
            if self._secret_provider.has(ref):
                raw = self._secret_provider.get(ref).reveal()
                return {"token": raw, "api_token": raw}
        return {}

    def catalog(self) -> dict[str, Any]:
        return {
            "connector_kinds": list(models.INTEGRATION_CONNECTOR_KINDS),
            "auth_modes": list(models.INTEGRATION_AUTH_MODES),
            "adapter_kinds": list(integrations.ADAPTER_KINDS),
            "capabilities": {
                kind: list(values)
                for kind, values in integrations.CONNECTOR_CAPABILITIES.items()
            },
            "health_states": list(models.INTEGRATION_HEALTH_STATES),
            "validation_states": ["OK", "DEGRADED", "NOT_CONFIGURED", "UNAVAILABLE", "ERROR"],
        }

    def list_integrations(
        self,
        org_id: str,
        *,
        project_id: str = "",
        connector_kind: str = "",
        status: str = "",
        health_state: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        if not 1 <= limit <= integrations.MAX_LIST_LIMIT or not 0 <= offset <= 10_000:
            raise domain_errors.ValidationError("pagination is out of range")
        rows = self.connections.list(
            tenant,
            project_id=project_id,
            connector_kind=connector_kind,
            status=status,
            health_state=health_state,
            limit=integrations.MAX_LIST_LIMIT,
        )
        items = [_integration_view(row) for row in rows[offset:offset + limit]]
        return {
            "items": items,
            "count": len(items),
            "total": len(rows),
            "limit": limit,
            "offset": offset,
        }

    def get_integration(self, org_id: str, integration_id: str) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        return _integration_view(self.connections.get(tenant, integration_id))

    def create_integration(
        self,
        org_id: str,
        *,
        name: str,
        connector_kind: str,
        auth_mode: str,
        project_id: str = "",
        description: str = "",
        provider: str = "",
        endpoint_url: str = "",
        credential_ref: str = "",
        adapter_kind: str = "",
        config: Mapping[str, Any] | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        row = self.connections.create(
            tenant,
            project_id=project_id,
            name=name,
            connector_kind=connector_kind,
            provider=provider,
            auth_mode=auth_mode,
            endpoint_url=endpoint_url,
            credential_ref=credential_ref,
            config=_safe_config(config),
            actor=actor,
        )
        return _integration_view(row)

    def update_integration(
        self,
        org_id: str,
        integration_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        endpoint_url: str | None = None,
        credential_ref: str | None = None,
        adapter_kind: str | None = None,
        config: Mapping[str, Any] | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        row = self.connections.update(
            tenant,
            integration_id,
            name=name,
            description=description,
            endpoint_url=endpoint_url,
            credential_ref=credential_ref,
            adapter_kind=adapter_kind,
            config=None if config is None else _safe_config(config),
            actor=actor,
        )
        return _integration_view(row)

    def enable_integration(
        self,
        org_id: str,
        integration_id: str,
        *,
        approved_by: str,
        actor: str = "api",
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        return _integration_view(
            self.connections.enable(
                tenant,
                integration_id,
                approved_by=approved_by,
                actor=actor,
            )
        )

    def disable_integration(
        self,
        org_id: str,
        integration_id: str,
        *,
        reason: str = "",
        actor: str = "api",
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        return _integration_view(
            self.connections.disable(
                tenant,
                integration_id,
                reason=reason,
                actor=actor,
            )
        )

    def _validate_row(self, tenant: str, row: Mapping[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        checked_at = utcnow_iso()
        integration_id = str(row.get("id", ""))
        connector_kind = str(row.get("connector_kind", "")).strip().lower()
        provider = str(row.get("provider") or connector_kind).strip().lower()
        adapter_kind = str(row.get("adapter_kind", "")).strip().lower()
        endpoint_url = str(row.get("endpoint_url", "") or "").strip()
        credential_ref = str(row.get("credential_ref", "") or "").strip()
        config = row.get("config") if isinstance(row.get("config"), Mapping) else {}

        if adapter_kind == "test_stub":
            result = ProviderValidationResult(
                provider=provider or connector_kind or "test_stub",
                state="NOT_CONFIGURED",
                error_code="not_configured",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
                details={"adapter": "test_stub"},
            ).to_dict()
        elif provider in {"aws", "azure", "gcp"} and provider in self._cloud_adapters:
            cloud_adapter = self._cloud_adapters[provider]
            account_ns = SimpleNamespace(
                account_identifier=str(
                    config.get("account_id")
                    or config.get("subscription_id")
                    or config.get("project_id")
                    or ""
                ),
                region_scope=list(config.get("regions", [])) if isinstance(config.get("regions"), list) else [],
            )
            creds: dict[str, Any] = {}
            if credential_ref:
                creds["secret_ref"] = credential_ref
            result = dict(cloud_adapter.validate_connection(account=account_ns, credentials=creds))
        elif connector_kind == "ticketing" or provider == "jira_cloud":
            result = dict(self._ticketing.validate_connection(tenant, integration_id))
        elif provider in {"slack", "slack_bot", "slack_webhook"}:
            result = dict(
                self._notifications.validate_connection(
                    channel="slack",
                    config={
                        "webhook_url": endpoint_url,
                        "secret_ref": credential_ref,
                    },
                )
            )
        else:
            outbound = any(
                cap.startswith("outbound_")
                for cap in integrations.CONNECTOR_CAPABILITIES.get(connector_kind, ())
            )
            if outbound and not endpoint_url:
                result = ProviderValidationResult(
                    provider=provider or connector_kind,
                    state="NOT_CONFIGURED",
                    error_code="not_configured",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                ).to_dict()
            elif outbound:
                try:
                    legacy_notify.validate_webhook_url(endpoint_url, resolve=False)
                except Exception:
                    result = ProviderValidationResult(
                        provider=provider or connector_kind,
                        state="ERROR",
                        error_code="configuration_invalid",
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    ).to_dict()
                else:
                    has_cred = bool(credential_ref)
                    result = ProviderValidationResult(
                        provider=provider or connector_kind,
                        state="OK" if has_cred else "DEGRADED",
                        account_hash=mask_identifier(endpoint_url, prefix="hook"),
                        permissions_missing=() if has_cred else ("integration:credential_ref",),
                        error_code="" if has_cred else "credentials_missing",
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                        details={"mode": "dry_run_ssrf_verified"},
                    ).to_dict()
            else:
                has_cred = bool(credential_ref)
                result = ProviderValidationResult(
                    provider=provider or connector_kind,
                    state="OK" if has_cred else "NOT_CONFIGURED",
                    account_hash=mask_identifier(integration_id, prefix="ing"),
                    error_code="" if has_cred else "credentials_missing",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                ).to_dict()

        state = str(result.get("state", "UNAVAILABLE")).upper()
        if str(row.get("status", "")) == "enabled" and adapter_kind != "test_stub":
            mapped_health = (
                "rate_limited"
                if result.get("error_code") == "rate_limited"
                else _VALIDATION_TO_HEALTH_STATE.get(state, "unreachable")
            )
            if mapped_health in models.INTEGRATION_HEALTH_STATES:
                try:
                    self.db.execute(
                        "UPDATE external_integrations SET health_state=?, updated_at=? "
                        "WHERE org_id=? AND id=?",
                        (mapped_health, checked_at, tenant, integration_id),
                    )
                except Exception:
                    pass

        return {
            "integration_id": integration_id,
            "name": str(redact.redact_text(row.get("name", "")))[:120],
            "project_id": str(row.get("project_id", "")),
            "connector_kind": connector_kind,
            "provider": str(result.get("provider") or provider),
            "status": str(row.get("status", "")),
            "state": state,
            "account_hash": str(result.get("account_hash", "")),
            "regions_checked": list(result.get("regions_checked", [])),
            "permissions_missing": list(result.get("permissions_missing", [])),
            "error_code": str(result.get("error_code", "")),
            "checked_at": str(result.get("checked_at") or checked_at),
            "latency_ms": int(result.get("latency_ms", 0) or 0),
        }

    def validate_integration(
        self,
        org_id: str,
        integration_id: str,
        *,
        actor: str = "api",
    ) -> dict[str, Any]:
        """Run a read-only validation for one tenant integration and audit it."""
        tenant = _require_org_id(org_id)
        row = self.connections.get(tenant, integration_id)
        validation = self._validate_row(tenant, row)
        self.platform.audit(
            "integration.tested",
            actor=str(actor or "api")[:128],
            org_id=tenant,
            project_id=str(row.get("project_id", "") or ""),
            object_type="integration",
            object_id=str(row.get("id", "")),
            metadata={
                "connector_kind": validation["connector_kind"],
                "provider": validation["provider"],
                "state": validation["state"],
                "error_code": validation["error_code"],
            },
        )
        return validation

    def validate_all(
        self,
        org_id: str,
        *,
        project_id: str = "",
        actor: str = "api",
    ) -> dict[str, Any]:
        """Validate every integration in a tenant (or project) and aggregate states."""
        tenant = _require_org_id(org_id)
        listed = self.connections.list(
            tenant,
            project_id=project_id,
            limit=integrations.MAX_LIST_LIMIT,
        )
        rows = list(listed.get("items", [])) if isinstance(listed, Mapping) else list(listed)
        items: list[dict[str, Any]] = []
        state_counts: dict[str, int] = {
            "OK": 0,
            "DEGRADED": 0,
            "NOT_CONFIGURED": 0,
            "UNAVAILABLE": 0,
            "ERROR": 0,
        }
        for row in rows:
            entry = self._validate_row(tenant, row)
            items.append(entry)
            st = entry["state"]
            state_counts[st] = state_counts.get(st, 0) + 1

        checked_at = utcnow_iso()
        self.platform.audit(
            "integration.tested",
            actor=str(actor or "api")[:128],
            org_id=tenant,
            project_id=str(project_id or ""),
            object_type="organization",
            object_id=tenant,
            metadata={
                "scope": "validate_all",
                "count": len(items),
                "states": dict(state_counts),
            },
        )
        return {
            "items": items,
            "count": len(items),
            "states": state_counts,
            "checked_at": checked_at,
        }

    def state_summary_all(self) -> dict[str, Any]:
        """Return state-only counts across registered integrations with zero IDs."""
        by_state: dict[str, int] = {}
        by_status: dict[str, int] = {}
        total = 0
        try:
            rows = self.db.query(
                "SELECT health_state, status, COUNT(*) AS cnt "
                "FROM external_integrations GROUP BY health_state, status",
                (),
            )
            for row in rows:
                cnt = max(0, int(row.get("cnt", 0) or 0))
                h_state = str(row.get("health_state", "") or "unknown")[:32]
                st = str(row.get("status", "") or "unknown")[:32]
                by_state[h_state] = by_state.get(h_state, 0) + cnt
                by_status[st] = by_status.get(st, 0) + cnt
                total += cnt
        except Exception:
            return {"total": 0, "by_state": {}, "by_status": {}}
        return {
            "total": total,
            "by_state": dict(sorted(by_state.items())),
            "by_status": dict(sorted(by_status.items())),
        }

    def health_summary(
        self,
        org_id: str,
        *,
        project_id: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        if not 1 <= limit <= integrations.MAX_LIST_LIMIT:
            raise domain_errors.ValidationError("limit is out of range")
        listed = self.connections.list(
            tenant,
            project_id=project_id,
            limit=limit,
        )
        rows = list(listed.get("items", [])) if isinstance(listed, Mapping) else list(listed)
        by_state: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        items = []
        for row in rows:
            view = _integration_view(row)
            state = str(view["health_state"])
            kind = str(view["connector_kind"])
            by_state[state] = by_state.get(state, 0) + 1
            by_kind[kind] = by_kind.get(kind, 0) + 1
            items.append({
                "id": view["id"],
                "name": view["name"],
                "project_id": view["project_id"],
                "connector_kind": kind,
                "provider": view["provider"],
                "status": view["status"],
                "health_state": state,
                "circuit_state": view["circuit_state"],
                "consecutive_failures": view["consecutive_failures"],
                "last_success_at": view["last_success_at"],
                "last_failure_at": view["last_failure_at"],
                "last_error": view["last_error"],
            })
        return {
            "total": len(items),
            "by_health_state": dict(sorted(by_state.items())),
            "by_connector_kind": dict(sorted(by_kind.items())),
            "items": items,
        }


def _require_org_id(org_id: str) -> str:
    tenant = str(org_id or "").strip()
    if not tenant:
        raise domain_errors.ValidationError("org_id is required")
    return tenant


def _safe_config(config: Mapping[str, Any] | None) -> dict[str, Any]:
    if config is None:
        return {}
    if not isinstance(config, Mapping):
        raise domain_errors.ValidationError("config must be an object")
    if redact.contains_secret(dict(config)):
        raise domain_errors.ValidationError(
            "config must not include inline secret material; supply credential_ref"
        )
    return dict(redact.redact(dict(config)))


def _integration_view(row: Mapping[str, Any]) -> dict[str, Any]:
    config = row.get("config")
    safe_config = redact.redact(dict(config)) if isinstance(config, Mapping) else {}
    return {
        "id": str(row.get("id", "")),
        "org_id": str(row.get("org_id", "")),
        "project_id": str(row.get("project_id", "")),
        "name": str(redact.redact_text(row.get("name", "")))[:120],
        "description": str(redact.redact_text(row.get("description", "")))[:2000],
        "connector_kind": str(row.get("connector_kind", "")),
        "provider": str(redact.redact_text(row.get("provider", "")))[:80],
        "auth_mode": str(row.get("auth_mode", "")),
        "endpoint_url": str(redact.redact_text(row.get("endpoint_url", "")))[:512],
        "has_credential_reference": bool(row.get("credential_ref")),
        "adapter_kind": str(row.get("adapter_kind", "")),
        "capabilities": list(row.get("capabilities", ())),
        "config": safe_config,
        "status": str(row.get("status", "")),
        "health_state": str(row.get("health_state", "")),
        "circuit_state": str(row.get("circuit_state", "")),
        "consecutive_failures": int(row.get("consecutive_failures", 0) or 0),
        "last_success_at": str(row.get("last_success_at", "")),
        "last_failure_at": str(row.get("last_failure_at", "")),
        "last_error": str(redact.redact_text(row.get("last_error", "")))[:200],
        "created_by": str(redact.redact_text(row.get("created_by", "")))[:128],
        "approved_by": str(redact.redact_text(row.get("approved_by", "")))[:128],
        "created_at": str(row.get("created_at", "")),
        "updated_at": str(row.get("updated_at", "")),
    }


__all__ = ["IntegrationService"]
