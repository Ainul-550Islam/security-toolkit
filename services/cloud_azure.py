"""Read-only Azure Resource Manager inventory and connection validation adapter."""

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

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

_AZURE_RESOURCE_TYPES = {
    "microsoft.compute/virtualmachines": "compute_instance",
    "microsoft.network/networksecuritygroups": "security_group",
    "microsoft.storage/storageaccounts": "storage_bucket",
    "microsoft.sql/servers": "database",
    "microsoft.dbforpostgresql/flexibleservers": "database",
    "microsoft.containerservice/managedclusters": "kubernetes_cluster",
}


class AzureInventoryAdapter:
    """Bounded read-only Azure Resource Manager adapter."""

    def __init__(
        self,
        *,
        resource_client_factory: Callable[[str, Mapping[str, Any]], Any] | None = None,
        secret_provider: SecretProvider | None = None,
        max_resources: int = MAX_PROVIDER_RESOURCES,
        max_pages: int = MAX_PROVIDER_PAGES,
        timeout_seconds: float = MAX_PROVIDER_TIMEOUT_SECONDS,
        max_attempts: int = 3,
        jitter_ratio: float = 0.15,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client_factory = resource_client_factory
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
        if secret_ref and "client_secret" not in resolved:
            ref = SecretRef(name=secret_ref).validate()
            if self._secret_provider.has(ref):
                resolved["client_secret"] = self._secret_provider.get(ref).reveal()
        return resolved

    @staticmethod
    def _has_ambient_azure_credentials() -> bool:
        return any(
            bool(os.environ.get(var, "").strip())
            for var in (
                "AZURE_CLIENT_ID",
                "AZURE_TENANT_ID",
                "AZURE_CLIENT_SECRET",
                "AZURE_FEDERATED_TOKEN_FILE",
                "MSI_ENDPOINT",
                "IDENTITY_ENDPOINT",
            )
        )

    def _client(
        self,
        subscription_id: str,
        credentials: Mapping[str, Any],
        *,
        allow_ambient: bool = False,
    ) -> Any:
        resolved = self._resolve_secret_material(credentials)
        if self._client_factory is not None:
            return self._client_factory(subscription_id, resolved)
        try:
            from azure.identity import (  # type: ignore[import-not-found]
                ClientSecretCredential,
                DefaultAzureCredential,
            )
            from azure.mgmt.resource import ResourceManagementClient  # type: ignore[import-not-found]
        except ImportError as exc:
            raise CloudAdapterError("provider_sdk_unavailable") from exc
        tenant_id = str(resolved.get("tenant_id") or os.environ.get("AZURE_TENANT_ID", "")).strip()
        client_id = str(resolved.get("client_id") or os.environ.get("AZURE_CLIENT_ID", "")).strip()
        client_secret = str(resolved.get("client_secret") or os.environ.get("AZURE_CLIENT_SECRET", "")).strip()
        ref = str(resolved.get("ref", "")).strip()
        if tenant_id and client_id and client_secret:
            if not _UUID_RE.fullmatch(tenant_id) or not _UUID_RE.fullmatch(client_id):
                raise CloudAdapterError("configuration_invalid")
            credential: Any = ClientSecretCredential(
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
            )
        elif ref == "workload_identity" or allow_ambient:
            credential = DefaultAzureCredential(exclude_interactive_browser_credential=True)
        else:
            raise CloudAdapterError("credentials_missing")
        return ResourceManagementClient(credential, subscription_id)

    def _list_resources(self, client: Any) -> Iterable[Any]:
        def _invoke() -> Iterable[Any]:
            try:
                return client.resources.list(timeout=self.timeout_seconds)  # type: ignore[no-any-return]
            except TypeError:
                return client.resources.list()  # type: ignore[no-any-return]

        return self._call(_invoke)

    def inventory(self, account: Any, credentials: Mapping[str, Any]) -> list[dict[str, Any]]:
        subscription_id = str(getattr(account, "account_identifier", "")).strip()
        if not _UUID_RE.fullmatch(subscription_id):
            raise CloudAdapterError("configuration_invalid")
        allowed_locations = {
            str(region).strip().lower()
            for region in (getattr(account, "region_scope", []) or [])
            if str(region).strip()
        }
        items: list[dict[str, Any]] = []
        expected_prefix = f"/subscriptions/{subscription_id.lower()}/"
        client: Any = None
        try:
            client = self._client(subscription_id, credentials)
            raw_resources: Iterable[Any] = self._list_resources(client)
            for index, raw in enumerate(raw_resources):
                if index >= self.max_resources:
                    raise CloudAdapterError("resource_limit_exceeded")
                entry = _normalize_azure_resource(raw, expected_prefix, allowed_locations)
                if entry is not None:
                    items.append(entry)
        except CloudAdapterError:
            raise
        except Exception as exc:
            raise CloudAdapterError(provider_error_code(exc)) from None
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                close()
        return items

    def validate(
        self,
        account: Any = None,
        credentials: Mapping[str, Any] | None = None,
    ) -> ProviderValidationResult:
        """Perform a strictly read-only ARM subscription + permission check."""
        started = time.monotonic()
        checked_at = utcnow_iso()
        cred_map: Mapping[str, Any] = credentials or {}
        subscription_id = str(
            getattr(account, "account_identifier", "")
            or cred_map.get("subscription_id", "")
            or os.environ.get("AZURE_SUBSCRIPTION_ID", "")
        ).strip()
        if not subscription_id:
            return ProviderValidationResult(
                provider="azure",
                state="NOT_CONFIGURED",
                error_code="credentials_missing",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        if not _UUID_RE.fullmatch(subscription_id):
            return ProviderValidationResult(
                provider="azure",
                state="ERROR",
                error_code="configuration_invalid",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        if (
            self._client_factory is None
            and not cred_map
            and not self._has_ambient_azure_credentials()
        ):
            return ProviderValidationResult(
                provider="azure",
                state="NOT_CONFIGURED",
                account_hash=mask_identifier(subscription_id, prefix="azure"),
                error_code="credentials_missing",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        account_hash = mask_identifier(subscription_id, prefix="azure")
        configured_regions = [
            str(region).strip().lower()
            for region in (getattr(account, "region_scope", []) or cred_map.get("regions", []) or [])
            if str(region).strip()
        ]
        expected_prefix = f"/subscriptions/{subscription_id.lower()}/"
        client: Any = None
        try:
            client = self._client(subscription_id, cred_map, allow_ambient=True)
            sample = list(itertools.islice(self._list_resources(client), 1))
            observed_regions = list(configured_regions)
            for item in sample:
                resource_id = str(_field(item, "id") or "").strip()
                if resource_id and not resource_id.lower().startswith(expected_prefix):
                    return ProviderValidationResult(
                        provider="azure",
                        state="ERROR",
                        account_hash=account_hash,
                        error_code="scope_mismatch",
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
                loc = str(_field(item, "location") or "").strip().lower()
                if loc and loc not in observed_regions:
                    observed_regions.append(loc)
            return ProviderValidationResult(
                provider="azure",
                state="OK",
                account_hash=account_hash,
                regions_checked=tuple(observed_regions or ["global"]),
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            if is_not_configured_error(exc):
                return ProviderValidationResult(
                    provider="azure",
                    state="NOT_CONFIGURED",
                    account_hash=account_hash,
                    error_code=provider_error_code(exc),
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            gap = classify_permission_gap(exc, "Microsoft.Resources/subscriptions/resources/read")
            if gap:
                return ProviderValidationResult(
                    provider="azure",
                    state="DEGRADED",
                    account_hash=account_hash,
                    regions_checked=tuple(configured_regions),
                    permissions_missing=(gap,),
                    error_code="permission_denied",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            code = provider_error_code(exc)
            state = "UNAVAILABLE" if code in {"network_error", "timeout", "provider_unavailable", "throttled"} else "ERROR"
            return ProviderValidationResult(
                provider="azure",
                state=state,
                account_hash=account_hash,
                regions_checked=tuple(configured_regions),
                error_code=code,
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


def _normalize_azure_resource(
    raw: Any,
    expected_prefix: str,
    allowed_locations: set[str],
) -> dict[str, Any] | None:
    resource_id = str(_field(raw, "id") or "").strip()
    if not resource_id:
        return None
    if not resource_id.lower().startswith(expected_prefix):
        raise CloudAdapterError("scope_mismatch")
    location = str(_field(raw, "location") or "").strip().lower()
    if allowed_locations and location and location not in allowed_locations:
        return None
    azure_type = str(_field(raw, "type") or "").strip()
    normalized_type = _AZURE_RESOURCE_TYPES.get(azure_type.lower(), "cloud_resource")
    name = str(_field(raw, "name") or resource_id.rsplit("/", 1)[-1]).strip()
    props = _field(raw, "properties")
    properties = props if isinstance(props, Mapping) else {}
    tags_raw = _field(raw, "tags")
    tags = tags_raw if isinstance(tags_raw, Mapping) else {}
    public_network = str(properties.get("publicNetworkAccess", "")).lower()
    allow_blob_public = bool(properties.get("allowBlobPublicAccess"))
    network_acls = properties.get("networkAcls")
    default_action = (
        str(network_acls.get("defaultAction", "")).lower()
        if isinstance(network_acls, Mapping)
        else ""
    )
    return resource_entry(
        resource_type=normalized_type,
        resource_id=resource_id,
        name=name,
        region=location,
        attributes={
            "azure_type": azure_type,
            "public_access_allowed": allow_blob_public,
            "public_endpoint": public_network == "enabled" or default_action == "allow",
            "encryption_enabled": _azure_encrypted(properties),
        },
        tags=tags,
    )


def _azure_encrypted(properties: Mapping[str, Any]) -> bool:
    encryption = properties.get("encryption")
    if isinstance(encryption, Mapping):
        status = str(encryption.get("status", "")).lower()
        if status == "enabled":
            return True
        services = encryption.get("services")
        if isinstance(services, Mapping):
            return any(
                isinstance(val, Mapping) and bool(val.get("enabled"))
                for val in services.values()
            )
    return True


__all__ = ["AzureInventoryAdapter"]
