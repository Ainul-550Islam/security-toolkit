"""Explicit external ticketing boundary with hardened Jira adapter."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import errors as domain_errors
import integrations as legacy_integrations
import models
import notify as legacy_notify
import redact

from core.clock import utcnow_iso
from interfaces.secrets import EnvironmentSecretProvider, SecretProvider, SecretRef
from services.cloud_common import ProviderValidationResult, mask_identifier

_PROJECT_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,19}$")
_ISSUE_TYPE_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,64}$")
_ISSUE_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,19}-[0-9]{1,9}$")
_ATLASSIAN_TENANT_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CUSTOM_FIELD_RE = re.compile(r"^customfield_[0-9]{1,12}$")
_CLOSED_CATEGORY = "done"
_MAX_RESPONSE_BYTES = 131_072
_DEFAULT_TIMEOUT_SECONDS = 8.0
_MAX_RETRY_AFTER_SECONDS = 10.0
_MAX_FIELD_MAPPINGS = 16


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


class TicketingError(Exception):
    """Closed ticketing failure carrying only a safe code."""

    ALLOWED_CODES = frozenset({
        "not_configured",
        "configuration_invalid",
        "credentials_missing",
        "auth_failed",
        "permission_denied",
        "not_found",
        "rate_limited",
        "reference_conflict",
        "transition_unavailable",
        "provider_error",
        "provider_unavailable",
    })

    def __init__(self, code: str) -> None:
        safe_code = code if code in self.ALLOWED_CODES else "provider_error"
        super().__init__(safe_code)
        self.code = safe_code


@dataclass(frozen=True, slots=True)
class TicketingResult:
    provider: str
    key: str
    url: str
    operation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "provider": self.provider,
            "key": self.key,
            "url": self.url,
            "operation": self.operation,
        }


def _default_urlopen(request: urllib.request.Request, *, timeout: float) -> Any:
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    return opener.open(request, timeout=timeout)


def _parse_retry_after(headers: Any) -> float | None:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if not callable(getter):
        return None
    raw = getter("Retry-After") or getter("retry-after")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        parsed = float(text)
    except ValueError:
        return None
    if parsed < 0.0:
        return 0.0
    return min(_MAX_RETRY_AFTER_SECONDS, parsed)


class JiraCloudAdapter:
    """Bounded Jira REST API v3 client supporting Cloud API tokens and PATs."""

    provider_name = "jira_cloud"

    def __init__(
        self,
        *,
        transport: Callable[..., Any] | None = None,
        url_validator: Callable[[str], Any] | None = None,
        secret_provider: SecretProvider | None = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_attempts: int = 2,
        allow_custom_site: bool = False,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport or _default_urlopen
        self._validate_url = url_validator or (lambda url: legacy_notify.validate_webhook_url(url, resolve=True))
        self._secret_provider = secret_provider or EnvironmentSecretProvider()
        self.timeout_seconds = max(1.0, min(float(timeout_seconds), 20.0))
        self.max_attempts = max(1, min(int(max_attempts), 4))
        self.allow_custom_site = bool(allow_custom_site)
        self._sleep = sleeper

    @staticmethod
    def _site(site_url: str, *, allow_custom_site: bool = False) -> str:
        raw = str(site_url or "").strip().rstrip("/")
        parts = urllib.parse.urlsplit(raw)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
            or parts.path not in {"", "/"}
            or parts.port not in {None, 443}
        ):
            raise TicketingError("configuration_invalid")
        host = parts.hostname.strip().rstrip(".").lower()
        if allow_custom_site:
            if "." not in host or ".." in host:
                raise TicketingError("configuration_invalid")
            return f"https://{host}"
        labels = host.split(".")
        if len(labels) != 3 or labels[1:] != ["atlassian", "net"]:
            raise TicketingError("configuration_invalid")
        if not _ATLASSIAN_TENANT_RE.fullmatch(labels[0]):
            raise TicketingError("configuration_invalid")
        return f"https://{host}"

    def _validated_site(self, site_url: str) -> str:
        return self._site(site_url, allow_custom_site=self.allow_custom_site)

    def _resolve_credentials(self, credentials: Mapping[str, Any]) -> dict[str, Any]:
        resolved = dict(credentials)
        secret_ref = str(resolved.get("secret_ref", "") or "").strip()
        if secret_ref and not resolved.get("api_token") and not resolved.get("pat"):
            ref = SecretRef(name=secret_ref).validate()
            if self._secret_provider.has(ref):
                secret_val = self._secret_provider.get(ref).reveal()
                if str(resolved.get("auth_mode", "")).strip().lower() == "pat":
                    resolved["pat"] = secret_val
                else:
                    resolved["api_token"] = secret_val
        return resolved

    def _auth_header(self, credentials: Mapping[str, Any]) -> str:
        resolved = self._resolve_credentials(credentials)
        mode = str(resolved.get("auth_mode", "") or "").strip().lower()
        pat = str(
            resolved.get("pat")
            or resolved.get("bearer_token")
            or (resolved.get("token") if mode in {"pat", "bearer"} else "")
            or ""
        ).strip()
        if pat and (mode in {"", "pat", "bearer"} and not resolved.get("email")):
            if "\r" in pat or "\n" in pat:
                raise TicketingError("configuration_invalid")
            return f"Bearer {pat}"
        if mode in {"pat", "bearer"}:
            if not pat:
                raise TicketingError("credentials_missing")
            if "\r" in pat or "\n" in pat:
                raise TicketingError("configuration_invalid")
            return f"Bearer {pat}"
        email = str(resolved.get("email") or "").strip()
        token = str(resolved.get("api_token") or resolved.get("token") or "").strip()
        if not email or not token:
            raise TicketingError("credentials_missing")
        if ":" in email or "\r" in email or "\n" in email or "\r" in token or "\n" in token:
            raise TicketingError("configuration_invalid")
        encoded = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
        return f"Basic {encoded}"

    @staticmethod
    def _reference_label(org_id: str, project_id: str, finding_id: str) -> str:
        digest = hashlib.sha256(f"{org_id}:{project_id}:{finding_id}".encode("utf-8")).hexdigest()[:24]
        return f"sectoolkit-{digest}"

    @staticmethod
    def _idempotency_label(org_id: str, project_id: str, idempotency_key: str) -> str:
        digest = hashlib.sha256(
            f"idem:{org_id}:{project_id}:{idempotency_key}".encode("utf-8")
        ).hexdigest()[:20]
        return f"sectoolkit-idem-{digest}"

    @staticmethod
    def validate_field_mapping(
        field_mapping: Mapping[str, Any] | None,
        *,
        allowed_issue_types: tuple[str, ...] | list[str] = (),
        issue_type: str = "",
    ) -> dict[str, Any]:
        """Validate custom Jira field mapping and optional discovered issue_type."""
        if issue_type:
            if not _ISSUE_TYPE_RE.fullmatch(issue_type.strip()):
                raise TicketingError("configuration_invalid")
            if allowed_issue_types:
                allowed_lower = {item.strip().lower() for item in allowed_issue_types if item.strip()}
                if allowed_lower and issue_type.strip().lower() not in allowed_lower:
                    raise TicketingError("configuration_invalid")
        if not field_mapping:
            return {}
        if not isinstance(field_mapping, Mapping) or len(field_mapping) > _MAX_FIELD_MAPPINGS:
            raise TicketingError("configuration_invalid")
        sanitized: dict[str, Any] = {}
        for raw_key, raw_val in field_mapping.items():
            key = str(raw_key or "").strip()
            if not _CUSTOM_FIELD_RE.fullmatch(key):
                raise TicketingError("configuration_invalid")
            if isinstance(raw_val, (bool, int, float)) or raw_val is None:
                sanitized[key] = raw_val
            elif isinstance(raw_val, str):
                sanitized[key] = redact.redact_text(raw_val)[:512]
            elif isinstance(raw_val, list):
                if len(raw_val) > 16:
                    raise TicketingError("configuration_invalid")
                sanitized[key] = [redact.redact_text(str(v))[:128] for v in raw_val]
            elif isinstance(raw_val, Mapping):
                if len(raw_val) > 8:
                    raise TicketingError("configuration_invalid")
                sanitized[key] = redact.redact(dict(raw_val))
            else:
                raise TicketingError("configuration_invalid")
        return sanitized

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        auth_header: str,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            self._validate_url(url)
        except Exception as exc:
            raise TicketingError("configuration_invalid") from exc
        body = None
        headers = {
            "Accept": "application/json",
            "Authorization": auth_header,
            "User-Agent": "security-toolkit-ticketing/1",
        }
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        for attempt in range(1, self.max_attempts + 1):
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with self._transport(request, timeout=self.timeout_seconds) as response:
                    status = int(getattr(response, "status", response.getcode()))
                    raw = response.read(_MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    if attempt < self.max_attempts:
                        retry_after = _parse_retry_after(getattr(exc, "headers", None))
                        delay = retry_after if retry_after is not None else (0.25 * attempt)
                        self._sleep(delay)
                        continue
                    raise TicketingError("rate_limited") from None
                if exc.code in {500, 502, 503, 504} and attempt < self.max_attempts:
                    self._sleep(0.25 * attempt)
                    continue
                raise TicketingError(_http_error_code(exc.code)) from None
            except urllib.error.URLError:
                if attempt < self.max_attempts:
                    self._sleep(0.25 * attempt)
                    continue
                raise TicketingError("provider_unavailable") from None
            except TimeoutError:
                if attempt < self.max_attempts:
                    self._sleep(0.25 * attempt)
                    continue
                raise TicketingError("provider_unavailable") from None
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise TicketingError("provider_error")
            if status in {200, 201}:
                if not raw:
                    return {}
                try:
                    decoded = json.loads(raw.decode("utf-8", errors="strict"))
                except ValueError as exc:
                    raise TicketingError("provider_error") from exc
                return decoded if isinstance(decoded, dict) else {}
            if status == 204:
                return {}
            raise TicketingError(_http_error_code(status))
        raise TicketingError("provider_unavailable")

    def _find_by_label(
        self,
        site: str,
        auth: str,
        project_key: str,
        label: str,
    ) -> str | None:
        jql = f'project = "{project_key}" AND labels = "{label}"'
        query = urllib.parse.urlencode({"jql": jql, "maxResults": "2", "fields": "key"})
        data = self._request_json(
            "GET",
            f"{site}/rest/api/3/search/jql?{query}",
            auth_header=auth,
        )
        issues = data.get("issues")
        if not isinstance(issues, list) or not issues:
            return None
        if len(issues) > 1:
            raise TicketingError("reference_conflict")
        key = str((issues[0] or {}).get("key", "")).strip()
        if not _ISSUE_KEY_RE.fullmatch(key):
            raise TicketingError("provider_error")
        return key

    def discover_project_metadata(
        self,
        *,
        site_url: str,
        credentials: Mapping[str, Any],
        project_key: str,
    ) -> dict[str, Any]:
        """Read-only Jira project and issue-type metadata discovery."""
        site = self._validated_site(site_url)
        clean_project = str(project_key or "").strip().upper()
        if not _PROJECT_KEY_RE.fullmatch(clean_project):
            raise TicketingError("configuration_invalid")
        auth = self._auth_header(credentials)
        project_data = self._request_json(
            "GET",
            f"{site}/rest/api/3/project/{urllib.parse.quote(clean_project, safe='')}",
            auth_header=auth,
        )
        raw_types = project_data.get("issueTypes")
        issue_types: list[str] = []
        if isinstance(raw_types, list):
            for entry in raw_types[:64]:
                if isinstance(entry, Mapping):
                    name = str(entry.get("name", "")).strip()
                    if name and _ISSUE_TYPE_RE.fullmatch(name):
                        issue_types.append(name)
        return {
            "project_key": clean_project,
            "project_id_hash": mask_identifier(project_data.get("id", clean_project), prefix="jira"),
            "issue_types": sorted(set(issue_types)),
        }

    def validate(
        self,
        *,
        site_url: str = "",
        credentials: Mapping[str, Any] | None = None,
        project_key: str = "",
        issue_type: str = "",
        field_mapping: Mapping[str, Any] | None = None,
    ) -> ProviderValidationResult:
        """Perform a strictly read-only Jira `myself` + `project` validation."""
        started = time.monotonic()
        checked_at = utcnow_iso()
        cred_map: Mapping[str, Any] = credentials or {}
        effective_site = str(site_url or os.environ.get("JIRA_BASE_URL", "")).strip()
        effective_project = str(project_key or os.environ.get("JIRA_PROJECT_KEY", "")).strip().upper()
        effective_creds = dict(cred_map)
        if not effective_creds:
            env_pat = os.environ.get("JIRA_PAT", "").strip()
            env_email = os.environ.get("JIRA_EMAIL", "").strip()
            env_token = os.environ.get("JIRA_API_TOKEN", "").strip()
            if env_pat:
                effective_creds = {"auth_mode": "pat", "pat": env_pat}
            elif env_email and env_token:
                effective_creds = {"email": env_email, "api_token": env_token}

        if not effective_site or not effective_creds:
            return ProviderValidationResult(
                provider=self.provider_name,
                state="NOT_CONFIGURED",
                error_code="credentials_missing",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        try:
            site = self._validated_site(effective_site)
            auth = self._auth_header(effective_creds)
            if field_mapping:
                self.validate_field_mapping(field_mapping, issue_type=issue_type)
        except TicketingError as exc:
            state = "NOT_CONFIGURED" if exc.code in {"credentials_missing", "not_configured"} else "ERROR"
            return ProviderValidationResult(
                provider=self.provider_name,
                state=state,
                error_code=exc.code,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        try:
            myself = self._request_json("GET", f"{site}/rest/api/3/myself", auth_header=auth)
        except TicketingError as exc:
            state = (
                "UNAVAILABLE"
                if exc.code in {"provider_unavailable", "rate_limited"}
                else "ERROR"
            )
            return ProviderValidationResult(
                provider=self.provider_name,
                state=state,
                error_code=exc.code,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        principal_raw = str(myself.get("accountId") or myself.get("name") or myself.get("key") or "principal")
        account_hash = mask_identifier(principal_raw, prefix="jira")
        if not effective_project:
            return ProviderValidationResult(
                provider=self.provider_name,
                state="OK",
                account_hash=account_hash,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        permissions_missing: list[str] = []
        try:
            metadata = self.discover_project_metadata(
                site_url=effective_site,
                credentials=effective_creds,
                project_key=effective_project,
            )
            discovered_types = metadata.get("issue_types", [])
            if issue_type and discovered_types:
                allowed_lower = {str(item).lower() for item in discovered_types}
                if issue_type.strip().lower() not in allowed_lower:
                    permissions_missing.append(f"jira:IssueType:{issue_type.strip()[:32]}")
        except TicketingError as exc:
            if exc.code in {"permission_denied", "not_found"}:
                permissions_missing.append("jira:BrowseProjects")
                return ProviderValidationResult(
                    provider=self.provider_name,
                    state="DEGRADED",
                    account_hash=account_hash,
                    permissions_missing=tuple(permissions_missing),
                    error_code=exc.code,
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            state = "UNAVAILABLE" if exc.code in {"provider_unavailable", "rate_limited"} else "ERROR"
            return ProviderValidationResult(
                provider=self.provider_name,
                state=state,
                account_hash=account_hash,
                error_code=exc.code,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        return ProviderValidationResult(
            provider=self.provider_name,
            state="DEGRADED" if permissions_missing else "OK",
            account_hash=account_hash,
            permissions_missing=tuple(permissions_missing),
            checked_at=checked_at,
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    def validate_connection(
        self,
        *,
        site_url: str = "",
        credentials: Mapping[str, Any] | None = None,
        project_key: str = "",
        issue_type: str = "",
        field_mapping: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return serialized read-only Jira connectivity & metadata result."""
        return self.validate(
            site_url=site_url,
            credentials=credentials,
            project_key=project_key,
            issue_type=issue_type,
            field_mapping=field_mapping,
        ).to_dict()

    def upsert_finding(
        self,
        *,
        site_url: str,
        credentials: Mapping[str, Any],
        project_key: str,
        issue_type: str,
        org_id: str,
        project_id: str,
        finding: Mapping[str, Any],
        idempotency_key: str = "",
        field_mapping: Mapping[str, Any] | None = None,
    ) -> TicketingResult:
        site = self._validated_site(site_url)
        clean_project = str(project_key or "").strip().upper()
        clean_issue_type = str(issue_type or "Task").strip()
        if not _PROJECT_KEY_RE.fullmatch(clean_project) or not _ISSUE_TYPE_RE.fullmatch(clean_issue_type):
            raise TicketingError("configuration_invalid")
        mapped_fields = self.validate_field_mapping(field_mapping, issue_type=clean_issue_type)
        auth = self._auth_header(credentials)
        finding_id = str(finding.get("id", "")).strip()
        if not finding_id:
            raise TicketingError("configuration_invalid")
        label = self._reference_label(org_id, project_id, finding_id)
        idem_clean = str(idempotency_key or "").strip()
        idem_label = self._idempotency_label(org_id, project_id, idem_clean) if idem_clean else ""

        existing_key = self._find_by_label(site, auth, clean_project, label)
        if existing_key is None and idem_label:
            existing_key = self._find_by_label(site, auth, clean_project, idem_label)
            if existing_key is not None:
                return TicketingResult(self.provider_name, existing_key, f"{site}/browse/{existing_key}", "created")

        labels = [label, idem_label] if idem_label else [label]
        fields = _jira_fields(clean_project, clean_issue_type, finding, labels)
        if mapped_fields:
            fields.update(mapped_fields)
        if existing_key:
            update_fields = {k: v for k, v in fields.items() if k not in {"project", "issuetype"}}
            self._request_json(
                "PUT",
                f"{site}/rest/api/3/issue/{existing_key}",
                auth_header=auth,
                payload={"fields": update_fields},
            )
            return TicketingResult(self.provider_name, existing_key, f"{site}/browse/{existing_key}", "updated")

        create_body: dict[str, Any] = {"fields": fields}
        if idem_label:
            create_body["properties"] = [
                {"key": "sectoolkit.idempotency", "value": {"label": idem_label}},
            ]
        created = self._request_json(
            "POST",
            f"{site}/rest/api/3/issue",
            auth_header=auth,
            payload=create_body,
        )
        key = str(created.get("key", "")).strip()
        if not _ISSUE_KEY_RE.fullmatch(key):
            raise TicketingError("provider_error")
        return TicketingResult(self.provider_name, key, f"{site}/browse/{key}", "created")

    def close_finding(
        self,
        *,
        site_url: str,
        credentials: Mapping[str, Any],
        project_key: str,
        org_id: str,
        project_id: str,
        finding_id: str,
    ) -> TicketingResult:
        site = self._validated_site(site_url)
        clean_project = str(project_key or "").strip().upper()
        if not _PROJECT_KEY_RE.fullmatch(clean_project) or not finding_id:
            raise TicketingError("configuration_invalid")
        auth = self._auth_header(credentials)
        label = self._reference_label(org_id, project_id, finding_id)
        existing_key = self._find_by_label(site, auth, clean_project, label)
        if not existing_key:
            raise TicketingError("not_found")
        transitions = self._request_json(
            "GET",
            f"{site}/rest/api/3/issue/{existing_key}/transitions",
            auth_header=auth,
        ).get("transitions", [])
        transition_id = _done_transition_id(transitions)
        if not transition_id:
            raise TicketingError("transition_unavailable")
        self._request_json(
            "POST",
            f"{site}/rest/api/3/issue/{existing_key}/transitions",
            auth_header=auth,
            payload={"transition": {"id": transition_id}},
        )
        return TicketingResult(self.provider_name, existing_key, f"{site}/browse/{existing_key}", "closed")


class TicketingService:
    """Tenant-scoped ticketing workflow using registered integration metadata."""

    def __init__(
        self,
        platform: Any,
        *,
        credential_resolver: Callable[[str, str], Mapping[str, Any]] | None = None,
        adapters: Mapping[str, Any] | None = None,
    ) -> None:
        self.platform = platform
        self.db = platform.db
        self._connections = legacy_integrations.ConnectionService(platform)
        self._resolve_credentials = credential_resolver
        self._adapters: dict[str, Any] = (
            dict(adapters)
            if adapters is not None
            else {"jira_cloud": JiraCloudAdapter()}
        )

    def _finding(self, org_id: str, project_id: str, finding_id: str) -> Any:
        project = self.platform.project_require(project_id)
        if project.org_id != org_id:
            raise domain_errors.NotFoundError("Project not found")
        finding = self.platform.finding_get(finding_id)
        if finding.project_id != project_id:
            raise domain_errors.NotFoundError("Finding not found")
        return finding

    def _connection(self, org_id: str, project_id: str, integration_id: str) -> dict[str, Any]:
        connection = self._connections.get(org_id, integration_id)
        if connection.get("connector_kind") != "ticketing":
            raise TicketingError("configuration_invalid")
        if connection.get("status") != "enabled":
            raise TicketingError("not_configured")
        bound_project = str(connection.get("project_id") or "")
        if bound_project and bound_project != project_id:
            raise domain_errors.NotFoundError("Integration not found")
        return dict(connection)

    def _credentials(self, org_id: str, connection: Mapping[str, Any]) -> Mapping[str, Any]:
        reference = str(connection.get("credential_ref") or "").strip()
        if not reference or self._resolve_credentials is None:
            raise TicketingError("credentials_missing")
        try:
            credentials = self._resolve_credentials(org_id, reference)
        except TicketingError:
            raise
        except Exception as exc:
            raise TicketingError("credentials_missing") from exc
        if not isinstance(credentials, Mapping):
            raise TicketingError("credentials_missing")
        return credentials

    def validate_connection(self, org_id: str, integration_id: str) -> dict[str, Any]:
        """Validate a tenant ticketing integration without creating issues."""
        connection = self._connections.get(org_id, integration_id)
        if connection.get("connector_kind") != "ticketing":
            return ProviderValidationResult(
                provider="ticketing",
                state="ERROR",
                error_code="configuration_invalid",
                checked_at=utcnow_iso(),
            ).to_dict()
        provider = str(connection.get("provider") or "").strip().lower()
        adapter = self._adapters.get(provider)
        if adapter is None or not hasattr(adapter, "validate_connection"):
            return ProviderValidationResult(
                provider=provider or "ticketing",
                state="NOT_CONFIGURED",
                error_code="not_configured",
                checked_at=utcnow_iso(),
            ).to_dict()
        config = connection.get("config") if isinstance(connection.get("config"), Mapping) else {}
        project_key = str(config.get("project_key") or "")
        issue_type = str(config.get("issue_type") or "Task")
        field_mapping = config.get("field_mapping") if isinstance(config.get("field_mapping"), Mapping) else None
        creds: Mapping[str, Any] = {}
        reference = str(connection.get("credential_ref") or "").strip()
        if reference and self._resolve_credentials is not None:
            try:
                resolved = self._resolve_credentials(org_id, reference)
                if isinstance(resolved, Mapping):
                    creds = resolved
            except Exception:
                creds = {}
        result: dict[str, Any] = adapter.validate_connection(
            site_url=str(connection.get("endpoint_url") or ""),
            credentials=creds,
            project_key=project_key,
            issue_type=issue_type,
            field_mapping=field_mapping,
        )
        return result

    def upsert_finding(
        self,
        org_id: str,
        project_id: str,
        integration_id: str,
        finding_id: str,
        *,
        actor: str = "ticketing",
        idempotency_key: str = "",
    ) -> dict[str, str]:
        finding = self._finding(org_id, project_id, finding_id)
        connection = self._connection(org_id, project_id, integration_id)
        provider = str(connection.get("provider") or "").strip().lower()
        adapter = self._adapters.get(provider)
        if adapter is None:
            raise TicketingError("configuration_invalid")
        config = connection.get("config") if isinstance(connection.get("config"), Mapping) else {}
        credentials = self._credentials(org_id, connection)
        call_kwargs: dict[str, Any] = {
            "site_url": str(connection.get("endpoint_url") or ""),
            "credentials": credentials,
            "project_key": str(config.get("project_key") or ""),
            "issue_type": str(config.get("issue_type") or "Task"),
            "org_id": org_id,
            "project_id": project_id,
            "finding": finding.to_dict() if hasattr(finding, "to_dict") else dict(finding),
        }
        if idempotency_key:
            call_kwargs["idempotency_key"] = idempotency_key
        if isinstance(config.get("field_mapping"), Mapping):
            call_kwargs["field_mapping"] = config["field_mapping"]
        try:
            result: TicketingResult = adapter.upsert_finding(**call_kwargs)
        except TicketingError:
            raise
        except Exception:
            raise TicketingError("provider_unavailable") from None
        action = (
            "ticketing.issue.created"
            if result.operation == "created"
            else "ticketing.issue.updated"
        )
        self.platform.audit(
            action,
            actor=actor,
            org_id=org_id,
            project_id=project_id,
            object_type="finding",
            object_id=finding.id,
            metadata={"provider": result.provider, "issue_key": result.key},
        )
        return result.to_dict()

    def close_finding(
        self,
        org_id: str,
        project_id: str,
        integration_id: str,
        finding_id: str,
        *,
        actor: str = "ticketing",
    ) -> dict[str, str]:
        finding = self._finding(org_id, project_id, finding_id)
        connection = self._connection(org_id, project_id, integration_id)
        provider = str(connection.get("provider") or "").strip().lower()
        adapter = self._adapters.get(provider)
        if adapter is None:
            raise TicketingError("configuration_invalid")
        config = connection.get("config") if isinstance(connection.get("config"), Mapping) else {}
        credentials = self._credentials(org_id, connection)
        try:
            result: TicketingResult = adapter.close_finding(
                site_url=str(connection.get("endpoint_url") or ""),
                credentials=credentials,
                project_key=str(config.get("project_key") or ""),
                org_id=org_id,
                project_id=project_id,
                finding_id=finding.id,
            )
        except TicketingError:
            raise
        except Exception:
            raise TicketingError("provider_unavailable") from None
        self.platform.audit(
            "ticketing.issue.closed",
            actor=actor,
            org_id=org_id,
            project_id=project_id,
            object_type="finding",
            object_id=finding.id,
            metadata={"provider": result.provider, "issue_key": result.key},
        )
        return result.to_dict()


def _jira_fields(
    project_key: str,
    issue_type: str,
    finding: Mapping[str, Any],
    labels: list[str],
) -> dict[str, Any]:
    title = redact.redact_text(str(finding.get("title") or "Security finding")).strip()[:200]
    severity = str(finding.get("severity") or "Medium").strip()[:32]
    lifecycle = str(finding.get("lifecycle") or "open").strip()[:32]
    description = redact.redact_text(str(finding.get("description") or "")).strip()[:2000]
    remediation = redact.redact_text(str(finding.get("remediation") or "")).strip()[:1000]
    summary = f"[{severity.upper()}] {title}"[:250]
    body_text = "\n\n".join(part for part in (
        f"Severity: {severity}",
        f"Lifecycle: {lifecycle}",
        description,
        f"Remediation: {remediation}" if remediation else "",
    ) if part)[:3500]
    return {
        "project": {"key": project_key},
        "issuetype": {"name": issue_type},
        "summary": summary,
        "labels": labels,
        "description": {
            "type": "doc",
            "version": 1,
            "content": [{
                "type": "paragraph",
                "content": [{"type": "text", "text": body_text}],
            }],
        },
    }


def _done_transition_id(transitions: Any) -> str:
    if not isinstance(transitions, list):
        return ""
    for item in transitions:
        if not isinstance(item, Mapping):
            continue
        tid = str(item.get("id", "")).strip()
        name = str(item.get("name", "")).strip().lower()
        category = str(((item.get("to") or {}).get("statusCategory") or {}).get("key", "")).lower()
        if tid and (category == _CLOSED_CATEGORY or name in {"done", "close", "closed", "resolve", "resolved"}):
            return tid
    return ""


def _http_error_code(status: int) -> str:
    if status == 401:
        return "auth_failed"
    if status == 403:
        return "permission_denied"
    if status == 404:
        return "not_found"
    if status == 429:
        return "rate_limited"
    if 400 <= status < 500:
        return "configuration_invalid"
    return "provider_unavailable"


__all__ = [
    "JiraCloudAdapter",
    "TicketingError",
    "TicketingResult",
    "TicketingService",
]
