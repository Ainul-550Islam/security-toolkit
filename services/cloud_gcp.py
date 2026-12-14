"""Read-only GCP Cloud Asset Inventory and connection validation adapter."""

from __future__ import annotations

import itertools
import os
import re
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from core.clock import utcnow_iso
from interfaces.secrets import EnvironmentSecretProvider, SecretProvider, SecretRef
from services.cloud_common import (
    MAX_PROVIDER_PAGES,
    MAX_PROVIDER_RESOURCES,
    MAX_PROVIDER_TIMEOUT_SECONDS,
    CloudAdapterError,
    ProviderValidationResult,
    bounded_int,
    classify_permission_gap,
    is_not_configured_error,
    mask_identifier,
    provider_error_code,
    resource_entry,
    retry_with_backoff,
)

_GCP_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")

_GCP_ASSET_TYPES = {
    "compute.googleapis.com/instance": "compute_instance",
    "compute.googleapis.com/firewall": "security_group",
    "storage.googleapis.com/bucket": "storage_bucket",
    "sqladmin.googleapis.com/instance": "database",
    "container.googleapis.com/cluster": "kubernetes_cluster",
}


class GcpInventoryAdapter:
    """Bounded read-only GCP asset and IAM policy adapter."""

    def __init__(
        self,
        *,
        asset_client_factory: Callable[[Mapping[str, Any]], Any] | None = None,
        secret_provider: SecretProvider | None = None,
        max_resources: int = MAX_PROVIDER_RESOURCES,
        max_pages: int = MAX_PROVIDER_PAGES,
        timeout_seconds: float = MAX_PROVIDER_TIMEOUT_SECONDS,
        max_attempts: int = 3,
        jitter_ratio: float = 0.15,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client_factory = asset_client_factory
        self._secret_provider = secret_provider or EnvironmentSecretProvider()
        self.max_resources = bounded_int(max_resources, default=MAX_PROVIDER_RESOURCES, minimum=1, maximum=2000)
        self.max_pages = bounded_int(max_pages, default=MAX_PROVIDER_PAGES, minimum=1, maximum=100)
        self.timeout_seconds = max(1.0, min(float(timeout_seconds), 60.0))
        self.max_attempts = bounded_int(max_attempts, default=3, minimum=1, maximum=5)
        self.jitter_ratio = max(0.0, min(float(jitter_ratio), 1.0))
        self._sleeper = sleeper

    def _call(self, operation: Callable[[], Any]) -> Any:
        return retry_with_backoff(
            operation,
            max_attempts=self.max_attempts,
            jitter_ratio=self.jitter_ratio,
            sleeper=self._sleeper,
        )

    def _resolve_secret_material(self, credentials: Mapping[str, Any]) -> dict[str, Any]:
        resolved = dict(credentials)
        secret_ref = str(resolved.get("secret_ref", "") or "").strip()
        if secret_ref and "service_account_json" not in resolved:
            ref = SecretRef(name=secret_ref).validate()
            if self._secret_provider.has(ref):
                resolved["service_account_json"] = self._secret_provider.get(ref).reveal()
        return resolved

    @staticmethod
    def _has_ambient_gcp_credentials() -> bool:
        return any(
            bool(os.environ.get(var, "").strip())
            for var in (
                "GOOGLE_APPLICATION_CREDENTIALS",
                "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
                "GOOGLE_CLOUD_PROJECT",
                "GCP_PROJECT_ID",
            )
        )

    def _client(self, credentials: Mapping[str, Any], *, allow_ambient: bool = False) -> Any:
        resolved = self._resolve_secret_material(credentials)
        if self._client_factory is not None:
            return self._client_factory(resolved)
        try:
            from google.cloud import asset_v1  # type: ignore[import-not-found]
            from google.oauth2 import service_account  # type: ignore[import-not-found]
        except ImportError as exc:
            raise CloudAdapterError("provider_sdk_unavailable") from exc
        info = resolved.get("service_account_info")
        raw_json = str(resolved.get("service_account_json", "") or "").strip()
        if raw_json and not isinstance(info, Mapping):
            import json

            try:
                parsed = json.loads(raw_json)
            except ValueError as exc:
                raise CloudAdapterError("configuration_invalid") from exc
            if not isinstance(parsed, Mapping):
                raise CloudAdapterError("configuration_invalid")
            info = parsed
        ref = str(resolved.get("ref", "")).strip()
        if isinstance(info, Mapping):
            creds = service_account.Credentials.from_service_account_info(
                dict(info),
                scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"],
            )
            return asset_v1.AssetServiceClient(credentials=creds)
        if ref == "workload_identity" or allow_ambient:
            try:
                import google.auth  # type: ignore[import-not-found]

                adc_creds, _ = google.auth.default(
                    scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"]
                )
            except Exception as exc:
                if is_not_configured_error(exc):
                    raise CloudAdapterError("credentials_missing") from None
                raise
            return asset_v1.AssetServiceClient(credentials=adc_creds)
        raise CloudAdapterError("credentials_missing")

    def inventory(self, account: Any, credentials: Mapping[str, Any]) -> list[dict[str, Any]]:
        project_id = str(getattr(account, "account_identifier", "")).strip()
        if not _GCP_PROJECT_RE.fullmatch(project_id):
            raise CloudAdapterError("configuration_invalid")
        scope = f"projects/{project_id}"
        allowed_locations = {
            str(region).strip().lower()
            for region in (getattr(account, "region_scope", []) or [])
            if str(region).strip()
        }
        resources: list[dict[str, Any]] = []
        client: Any = None
        try:
            client = self._client(credentials)
            asset_results: Iterable[Any] = self._call(
                lambda: client.search_all_resources(
                    request={"scope": scope, "page_size": min(100, self.max_resources)},
                    timeout=self.timeout_seconds,
                )
            )
            for item in asset_results:
                entry = _normalize_gcp_asset(item, project_id, allowed_locations)
                if entry is not None:
                    if len(resources) >= self.max_resources:
                        raise CloudAdapterError("resource_limit_exceeded")
                    resources.append(entry)
            iam_results: Iterable[Any] = self._call(
                lambda: client.search_all_iam_policies(
                    request={"scope": scope, "page_size": min(100, self.max_resources)},
                    timeout=self.timeout_seconds,
                )
            )
            for policy in iam_results:
                iam_entry = _normalize_gcp_iam_policy(policy, project_id)
                if iam_entry is not None:
                    if len(resources) >= self.max_resources:
                        raise CloudAdapterError("resource_limit_exceeded")
                    resources.append(iam_entry)
        except CloudAdapterError:
            raise
        except Exception as exc:
            raise CloudAdapterError(provider_error_code(exc)) from None
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                close()
        return resources

    def validate(
        self,
        account: Any = None,
        credentials: Mapping[str, Any] | None = None,
    ) -> ProviderValidationResult:
        """Perform a strictly read-only Cloud Asset Inventory connectivity check."""
        started = time.monotonic()
        checked_at = utcnow_iso()
        cred_map: Mapping[str, Any] = credentials or {}
        project_id = str(
            getattr(account, "account_identifier", "")
            or cred_map.get("project_id", "")
            or os.environ.get("GCP_PROJECT_ID", "")
            or os.environ.get("GOOGLE_CLOUD_PROJECT", "")
        ).strip()
        if not project_id:
            return ProviderValidationResult(
                provider="gcp",
                state="NOT_CONFIGURED",
                error_code="credentials_missing",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        if not _GCP_PROJECT_RE.fullmatch(project_id):
            return ProviderValidationResult(
                provider="gcp",
                state="ERROR",
                error_code="configuration_invalid",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        if (
            self._client_factory is None
            and not cred_map
            and not self._has_ambient_gcp_credentials()
        ):
            return ProviderValidationResult(
                provider="gcp",
                state="NOT_CONFIGURED",
                account_hash=mask_identifier(project_id, prefix="gcp"),
                error_code="credentials_missing",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        account_hash = mask_identifier(project_id, prefix="gcp")
        configured_regions = [
            str(region).strip().lower()
            for region in (getattr(account, "region_scope", []) or cred_map.get("regions", []) or [])
            if str(region).strip()
        ]
        scope = f"projects/{project_id}"
        permissions_missing: list[str] = []
        observed_regions = list(configured_regions)
        client: Any = None
        try:
            client = self._client(cred_map, allow_ambient=True)
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            if is_not_configured_error(exc):
                return ProviderValidationResult(
                    provider="gcp",
                    state="NOT_CONFIGURED",
                    account_hash=account_hash,
                    error_code=provider_error_code(exc),
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            code = provider_error_code(exc)
            state = "UNAVAILABLE" if code in {"network_error", "timeout", "provider_unavailable"} else "ERROR"
            return ProviderValidationResult(
                provider="gcp",
                state=state,
                account_hash=account_hash,
                error_code=code,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        try:
            try:
                sample_assets = list(
                    itertools.islice(
                        self._call(
                            lambda: client.search_all_resources(
                                request={"scope": scope, "page_size": 1},
                                timeout=self.timeout_seconds,
                            )
                        ),
                        1,
                    )
                )
                for item in sample_assets:
                    if not _belongs_to_project(item, project_id):
                        return ProviderValidationResult(
                            provider="gcp",
                            state="ERROR",
                            account_hash=account_hash,
                            error_code="scope_mismatch",
                            checked_at=checked_at,
                            latency_ms=int((time.monotonic() - started) * 1000),
                        )
                    loc = str(_field(item, "location") or "").strip().lower()
                    if loc and loc not in observed_regions:
                        observed_regions.append(loc)
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                gap = classify_permission_gap(exc, "cloudasset.assets.searchAllResources")
                if gap:
                    permissions_missing.append(gap)
                else:
                    code = provider_error_code(exc)
                    state = "UNAVAILABLE" if code in {"network_error", "timeout", "provider_unavailable", "throttled"} else "ERROR"
                    return ProviderValidationResult(
                        provider="gcp",
                        state=state,
                        account_hash=account_hash,
                        regions_checked=tuple(observed_regions),
                        error_code=code,
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )

            try:
                sample_iam = list(
                    itertools.islice(
                        self._call(
                            lambda: client.search_all_iam_policies(
                                request={"scope": scope, "page_size": 1},
                                timeout=self.timeout_seconds,
                            )
                        ),
                        1,
                    )
                )
                for policy in sample_iam:
                    if not _belongs_to_project(policy, project_id):
                        return ProviderValidationResult(
                            provider="gcp",
                            state="ERROR",
                            account_hash=account_hash,
                            error_code="scope_mismatch",
                            checked_at=checked_at,
                            latency_ms=int((time.monotonic() - started) * 1000),
                        )
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                gap = classify_permission_gap(exc, "cloudasset.assets.searchAllIamPolicies")
                if gap:
                    permissions_missing.append(gap)
                else:
                    code = provider_error_code(exc)
                    return ProviderValidationResult(
                        provider="gcp",
                        state="DEGRADED",
                        account_hash=account_hash,
                        regions_checked=tuple(observed_regions or ["global"]),
                        permissions_missing=tuple(permissions_missing),
                        error_code=code,
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )

            return ProviderValidationResult(
                provider="gcp",
                state="DEGRADED" if permissions_missing else "OK",
                account_hash=account_hash,
                regions_checked=tuple(observed_regions or ["global"]),
                permissions_missing=tuple(permissions_missing),
                error_code="permission_denied" if permissions_missing else "",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                close()

    def validate_connection(
        self,
        account: Any = None,
        credentials: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return serialized read-only validation payload."""
        return self.validate(account=account, credentials=credentials).to_dict()


def _field(obj: Any, name: str) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


def _belongs_to_project(item: Any, project_id: str) -> bool:
    project_field = str(_field(item, "project") or "").strip()
    name_field = str(_field(item, "name") or _field(item, "resource") or "").strip()
    if project_field == f"projects/{project_id}":
        return True
    return f"/projects/{project_id}/" in name_field or name_field.endswith(f"/projects/{project_id}")


def _normalize_gcp_asset(raw: Any, project_id: str, allowed_locations: set[str]) -> dict[str, Any] | None:
    name = str(_field(raw, "name") or "").strip()
    if not name:
        return None
    if not _belongs_to_project(raw, project_id):
        raise CloudAdapterError("scope_mismatch")
    location = str(_field(raw, "location") or "").strip().lower()
    if allowed_locations and location and location not in {"global", *allowed_locations}:
        return None
    asset_type = str(_field(raw, "asset_type") or "").strip()
    normalized_type = _GCP_ASSET_TYPES.get(asset_type.lower(), "cloud_resource")
    display_name = str(_field(raw, "display_name") or name.rsplit("/", 1)[-1]).strip()
    labels = _field(raw, "labels")
    additional = _field(raw, "additional_attributes")
    attrs = dict(additional) if isinstance(additional, Mapping) else {}
    attrs["gcp_asset_type"] = asset_type
    return resource_entry(
        resource_type=normalized_type,
        resource_id=name,
        name=display_name,
        region=location,
        attributes=attrs,
        tags=labels if isinstance(labels, Mapping) else {},
    )


def _normalize_gcp_iam_policy(raw: Any, project_id: str) -> dict[str, Any] | None:
    if not _belongs_to_project(raw, project_id):
        raise CloudAdapterError("scope_mismatch")
    resource = str(_field(raw, "resource") or "").strip()
    policy = _field(raw, "policy")
    bindings = _field(policy, "bindings") if policy is not None else []
    public_members: list[str] = []
    wildcard_roles: list[str] = []
    if isinstance(bindings, Iterable):
        for binding in bindings:
            role = str(_field(binding, "role") or "").strip()
            members = _field(binding, "members") or []
            member_list = [str(m) for m in members] if isinstance(members, Iterable) else []
            for member in member_list:
                if member in {"allUsers", "allAuthenticatedUsers"}:
                    public_members.append(f"{role}:{member}"[:128])
            if role in {"roles/owner", "roles/editor"} or role.endswith("Admin"):
                wildcard_roles.append(role[:128])
    if not public_members and not wildcard_roles:
        return None
    return resource_entry(
        resource_type="iam_policy",
        resource_id=f"{resource}#iam",
        name=resource.rsplit("/", 1)[-1] or "iam-policy",
        attributes={
            "public": bool(public_members),
            "public_read": bool(public_members),
            "public_members": public_members[:16],
            "privileged_roles": wildcard_roles[:16],
        },
    )


__all__ = ["GcpInventoryAdapter"]
