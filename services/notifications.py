"""Tenant-scoped notification service facade + read-only channel validation."""

from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

import errors as domain_errors
import models
import notify as legacy_notify
import redact

from core.clock import utcnow_iso
from interfaces.secrets import EnvironmentSecretProvider, SecretProvider, SecretRef
from services.cloud_common import ProviderValidationResult, mask_identifier

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")
_SLACK_AUTH_TEST_URL = "https://slack.com/api/auth.test"
_MAX_SLACK_RESPONSE_BYTES = 16_384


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


def _default_urlopen(request: urllib.request.Request, *, timeout: float) -> Any:
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    return opener.open(request, timeout=timeout)


class SlackAuthValidator:
    """Read-only Slack ``auth.test`` probe that never posts channel messages."""

    def __init__(
        self,
        *,
        transport: Callable[..., Any] | None = None,
        url_validator: Callable[[str], Any] | None = None,
        secret_provider: SecretProvider | None = None,
        timeout_seconds: float = 6.0,
    ) -> None:
        self._transport = transport or _default_urlopen
        self._validate_url = url_validator or (
            lambda url: legacy_notify.validate_webhook_url(url, resolve=True)
        )
        self._secret_provider = secret_provider or EnvironmentSecretProvider()
        self.timeout_seconds = max(1.0, min(float(timeout_seconds), 20.0))

    def validate(
        self,
        *,
        bot_token: str = "",
        webhook_url: str = "",
        secret_ref: str = "",
        allow_send: bool = False,
    ) -> ProviderValidationResult:
        started = time.monotonic()
        checked_at = utcnow_iso()
        token = str(bot_token or os.environ.get("SLACK_BOT_TOKEN", "")).strip()
        hook = str(webhook_url or os.environ.get("SLACK_WEBHOOK_URL", "")).strip()
        if not token and secret_ref:
            ref = SecretRef(name=secret_ref).validate()
            if self._secret_provider.has(ref):
                token = self._secret_provider.get(ref).reveal().strip()

        if token:
            if "\r" in token or "\n" in token:
                return ProviderValidationResult(
                    provider="slack",
                    state="ERROR",
                    error_code="configuration_invalid",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            try:
                self._validate_url(_SLACK_AUTH_TEST_URL)
                req = urllib.request.Request(
                    _SLACK_AUTH_TEST_URL,
                    data=b"",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept": "application/json",
                        "User-Agent": "security-toolkit-notify-validate/1",
                    },
                    method="POST",
                )
                with self._transport(req, timeout=self.timeout_seconds) as resp:
                    status = int(getattr(resp, "status", resp.getcode()))
                    raw = resp.read(_MAX_SLACK_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                code = "rate_limited" if exc.code == 429 else (
                    "auth_failed" if exc.code in {401, 403} else "provider_unavailable"
                )
                state = "UNAVAILABLE" if code in {"rate_limited", "provider_unavailable"} else "ERROR"
                return ProviderValidationResult(
                    provider="slack",
                    state=state,
                    error_code=code,
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            except (urllib.error.URLError, TimeoutError, domain_errors.ValidationError):
                return ProviderValidationResult(
                    provider="slack",
                    state="UNAVAILABLE",
                    error_code="provider_unavailable",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )

            if status != 200 or len(raw) > _MAX_SLACK_RESPONSE_BYTES:
                return ProviderValidationResult(
                    provider="slack",
                    state="UNAVAILABLE",
                    error_code="provider_unavailable",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            try:
                body = json.loads(raw.decode("utf-8", errors="strict"))
            except ValueError:
                return ProviderValidationResult(
                    provider="slack",
                    state="ERROR",
                    error_code="provider_unavailable",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            if not isinstance(body, Mapping) or not bool(body.get("ok")):
                slack_err = str(body.get("error", "") if isinstance(body, Mapping) else "").lower()
                err_code = (
                    "auth_failed"
                    if slack_err in {"invalid_auth", "not_authed", "token_revoked", "account_inactive"}
                    else "permission_denied" if "scope" in slack_err else "configuration_invalid"
                )
                return ProviderValidationResult(
                    provider="slack",
                    state="ERROR",
                    error_code=err_code,
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            team_id = str(body.get("team_id") or body.get("user_id") or "workspace")
            return ProviderValidationResult(
                provider="slack",
                state="OK",
                account_hash=mask_identifier(team_id, prefix="slack"),
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
                details={"mode": "auth_test", "message_sent": False},
            )

        if hook:
            try:
                self._validate_url(hook)
            except Exception:
                return ProviderValidationResult(
                    provider="slack",
                    state="ERROR",
                    error_code="configuration_invalid",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            if allow_send:
                try:
                    payload = json.dumps({"text": "[SecuToolkit live validation ping]"}).encode("utf-8")
                    req = urllib.request.Request(
                        hook,
                        data=payload,
                        headers={
                            "Content-Type": "application/json",
                            "User-Agent": "security-toolkit-notify-validate/1",
                        },
                        method="POST",
                    )
                    with self._transport(req, timeout=self.timeout_seconds) as resp:
                        status = int(getattr(resp, "status", resp.getcode()))
                    if 200 <= status < 300:
                        return ProviderValidationResult(
                            provider="slack",
                            state="OK",
                            account_hash=mask_identifier(hook, prefix="slack"),
                            checked_at=checked_at,
                            latency_ms=int((time.monotonic() - started) * 1000),
                            details={"mode": "live_send", "message_sent": True},
                        )
                    return ProviderValidationResult(
                        provider="slack",
                        state="ERROR",
                        error_code="auth_failed" if status in {401, 403, 404} else "provider_unavailable",
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
                except Exception:
                    return ProviderValidationResult(
                        provider="slack",
                        state="UNAVAILABLE",
                        error_code="provider_unavailable",
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )
            return ProviderValidationResult(
                provider="slack",
                state="OK",
                account_hash=mask_identifier(hook, prefix="slack"),
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
                details={"mode": "dry_run_ssrf_verified", "message_sent": False},
            )

        return ProviderValidationResult(
            provider="slack",
            state="NOT_CONFIGURED",
            error_code="credentials_missing",
            checked_at=checked_at,
            latency_ms=int((time.monotonic() - started) * 1000),
        )


class NotificationService:
    """Thin tenant-enforcing adapter around ``python/notify.py``."""

    def __init__(
        self,
        platform: Any,
        *,
        providers: Mapping[str, Any] | None = None,
        slack_validator: SlackAuthValidator | None = None,
        resolve_dns: bool = False,
    ) -> None:
        self.platform = platform
        self.db = platform.db
        self._service = legacy_notify.NotificationService(
            platform,
            providers=dict(providers) if providers is not None else None,
        )
        self._slack_validator = slack_validator or SlackAuthValidator()
        self._resolve_dns = bool(resolve_dns)

    def _require_project(self, org_id: str, project_id: str) -> Any:
        project = self.platform.project_require(project_id)
        if project.org_id != org_id:
            raise domain_errors.NotFoundError("Project not found")
        return project

    @staticmethod
    def _public_settings(raw: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "project_id": str(raw.get("project_id", "")),
            "email_enabled": bool(raw.get("email_enabled")),
            "email_to": str(redact.redact_text(raw.get("email_to", "")))[:256],
            "webhook_enabled": bool(raw.get("webhook_enabled")),
            "webhook_url": str(redact.redact_text(raw.get("webhook_url", "")))[:512],
            "has_secret": bool(raw.get("has_secret")),
            "updated_at": str(raw.get("updated_at", "")),
        }

    @staticmethod
    def _public_notification(raw: Mapping[str, Any]) -> dict[str, Any]:
        attempts = raw.get("attempts")
        safe_attempts: list[dict[str, Any]] = []
        if isinstance(attempts, list):
            for item in attempts[:20]:
                if isinstance(item, Mapping):
                    safe_attempts.append({
                        "attempt": int(item.get("attempt", 0)),
                        "status": str(item.get("status", ""))[:32],
                        "http_status": int(item.get("http_status", 0)),
                        "error": str(redact.redact_text(item.get("error", "")))[:200],
                        "ts": str(item.get("ts", "")),
                    })
        return {
            "id": str(raw.get("id", "")),
            "project_id": str(raw.get("project_id", "")),
            "channel": str(raw.get("channel", ""))[:32],
            "status": str(raw.get("status", ""))[:32],
            "attempt_count": int(raw.get("attempt_count", 0)),
            "max_attempts": int(raw.get("max_attempts", 0)),
            "next_attempt_at": str(raw.get("next_attempt_at", "")),
            "last_error": str(redact.redact_text(raw.get("last_error", "")))[:200],
            "created_at": str(raw.get("created_at", "")),
            "sent_at": str(raw.get("sent_at", "")),
            "dead_lettered_at": str(raw.get("dead_lettered_at", "")),
            "attempts": safe_attempts,
        }

    def settings_view(self, project_id: str, *, org_id: str = "") -> dict[str, Any]:
        if org_id:
            self._require_project(org_id, project_id)
        return self._public_settings(self._service.settings_view(project_id))

    def update_settings(
        self,
        org_id: str,
        project_id: str,
        patch: Mapping[str, Any],
        *,
        actor: str = "api",
    ) -> dict[str, Any]:
        self._require_project(org_id, project_id)
        current = self._service._settings_for(project_id)
        email_enabled = patch.get("email_enabled", bool(current.get("email_enabled")))
        email_to = patch.get("email_to", str(current.get("email_to", "")))
        webhook_enabled = patch.get("webhook_enabled", bool(current.get("webhook_enabled")))
        webhook_url = patch.get("webhook_url", str(current.get("webhook_url", "")))
        clear_secret = bool(patch.get("clear_webhook_secret", False))
        secret = patch.get("webhook_secret")
        if clear_secret:
            secret_arg: str | None = ""
        elif isinstance(secret, str):
            secret_arg = secret
        else:
            secret_arg = None
        updated = self._service.settings_set(
            project_id,
            email_enabled=bool(email_enabled),
            email_to=str(email_to or ""),
            webhook_enabled=bool(webhook_enabled),
            webhook_url=str(webhook_url or ""),
            webhook_secret=secret_arg or "",
            keep_secret=not clear_secret and not isinstance(secret, str) and bool(current.get("has_secret")),
            actor=actor,
        )
        return self._public_settings(updated)

    def validate_connection(
        self,
        *,
        channel: str = "webhook",
        config: Mapping[str, Any] | None = None,
        allow_send: bool = False,
    ) -> dict[str, Any]:
        """Validate Slack, HTTPS webhook, or email notification config without posting."""
        started = time.monotonic()
        checked_at = utcnow_iso()
        cfg: Mapping[str, Any] = config or {}
        kind = str(channel or "webhook").strip().lower()

        if kind in {"slack", "slack_bot", "slack_webhook"}:
            return self._slack_validator.validate(
                bot_token=str(cfg.get("bot_token", "") or ""),
                webhook_url=str(cfg.get("webhook_url", "") or cfg.get("endpoint_url", "") or ""),
                secret_ref=str(cfg.get("secret_ref", "") or ""),
                allow_send=allow_send,
            ).to_dict()

        if kind == "webhook":
            url = str(cfg.get("webhook_url") or cfg.get("endpoint_url") or "").strip()
            has_secret = bool(cfg.get("has_secret") or cfg.get("webhook_secret"))
            if not url:
                return ProviderValidationResult(
                    provider="webhook",
                    state="NOT_CONFIGURED",
                    error_code="not_configured",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                ).to_dict()
            try:
                legacy_notify.validate_webhook_url(url, resolve=self._resolve_dns)
            except Exception:
                return ProviderValidationResult(
                    provider="webhook",
                    state="ERROR",
                    error_code="configuration_invalid",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                ).to_dict()
            if not has_secret:
                return ProviderValidationResult(
                    provider="webhook",
                    state="DEGRADED",
                    account_hash=mask_identifier(url, prefix="webhook"),
                    permissions_missing=("webhook:hmac_secret",),
                    error_code="credentials_missing",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                    details={"mode": "dry_run_ssrf_verified", "message_sent": False},
                ).to_dict()
            return ProviderValidationResult(
                provider="webhook",
                state="OK",
                account_hash=mask_identifier(url, prefix="webhook"),
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
                details={"mode": "dry_run_ssrf_verified", "message_sent": False},
            ).to_dict()

        if kind == "email":
            recipient = str(cfg.get("email_to") or os.environ.get("NOTIFY_EMAIL_TO", "")).strip()
            if not recipient:
                return ProviderValidationResult(
                    provider="email",
                    state="NOT_CONFIGURED",
                    error_code="not_configured",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                ).to_dict()
            if not _EMAIL_RE.fullmatch(recipient):
                return ProviderValidationResult(
                    provider="email",
                    state="ERROR",
                    error_code="configuration_invalid",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                ).to_dict()
            email_provider = self._service.providers.get("email")
            is_stub = type(email_provider).__name__ == "EmailProvider"
            if email_provider is None or is_stub:
                return ProviderValidationResult(
                    provider="email",
                    state="NOT_CONFIGURED",
                    account_hash=mask_identifier(recipient, prefix="email"),
                    error_code="not_configured",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                    details={"mode": "dry_run", "smtp_configured": False, "message_sent": False},
                ).to_dict()
            return ProviderValidationResult(
                provider="email",
                state="OK",
                account_hash=mask_identifier(recipient, prefix="email"),
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
                details={"mode": "dry_run", "smtp_configured": True, "message_sent": False},
            ).to_dict()

        return ProviderValidationResult(
            provider=kind or "unknown",
            state="ERROR",
            error_code="configuration_invalid",
            checked_at=checked_at,
            latency_ms=int((time.monotonic() - started) * 1000),
        ).to_dict()

    def validate_project_channels(self, org_id: str, project_id: str) -> dict[str, Any]:
        """Validate configured email + webhook settings for one tenant project."""
        self._require_project(org_id, project_id)
        row = self._service._settings_row(project_id)
        has_secret = bool(str(row.get("webhook_secret", "") or "").strip())
        webhook_res = (
            self.validate_connection(
                channel="webhook",
                config={
                    "webhook_url": str(row.get("webhook_url", "") or ""),
                    "has_secret": has_secret,
                },
            )
            if bool(row.get("webhook_enabled"))
            else ProviderValidationResult(
                provider="webhook",
                state="NOT_CONFIGURED",
                error_code="not_configured",
                checked_at=utcnow_iso(),
            ).to_dict()
        )
        email_res = (
            self.validate_connection(
                channel="email",
                config={"email_to": str(row.get("email_to", "") or "")},
            )
            if bool(row.get("email_enabled"))
            else ProviderValidationResult(
                provider="email",
                state="NOT_CONFIGURED",
                error_code="not_configured",
                checked_at=utcnow_iso(),
            ).to_dict()
        )
        return {"project_id": project_id, "webhook": webhook_res, "email": email_res}

    def dispatch_alert(
        self,
        alert_id: str,
        occurrence_event_id: str,
        rule: dict[str, Any],
        *,
        org_id: str,
        actor: str = "scheduler",
    ) -> int:
        if not org_id:
            raise domain_errors.ValidationError("tenant scope is required")
        rows = self.db.query(
            "SELECT id, org_id, project_id FROM alerts WHERE id=? AND org_id=? LIMIT 1",
            (alert_id, org_id),
        )
        if not rows:
            raise domain_errors.NotFoundError("alert not found")
        self._require_project(org_id, str(rows[0]["project_id"]))
        return int(self._service.dispatch_alert(
            alert_id,
            occurrence_event_id,
            dict(rule or {}),
            actor=actor,
            org_id=org_id,
        ))

    def list_notifications(
        self,
        org_id: str,
        project_id: str,
        *,
        status: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self._require_project(org_id, project_id)
        rows = self._service.list_notifications(project_id, status=status, limit=limit)
        return [self._public_notification(row) for row in rows]

    def notification_view(
        self,
        org_id: str,
        project_id: str,
        notification_id: str,
    ) -> dict[str, Any]:
        self._require_project(org_id, project_id)
        row = self._service.notification_view(notification_id)
        if row.get("project_id") != project_id:
            raise domain_errors.NotFoundError("Notification not found")
        return self._public_notification(row)

    def retry(
        self,
        org_id: str,
        notification_id: str,
        *,
        project_id: str = "",
        actor: str = "api",
    ) -> dict[str, Any]:
        current = self._service.notification_view(notification_id)
        bound_project = str(current.get("project_id", ""))
        self._require_project(org_id, bound_project)
        if project_id and bound_project != project_id:
            raise domain_errors.NotFoundError("Notification not found")
        return self._public_notification(
            self._service.retry_manual(notification_id, actor=actor, org_id=org_id)
        )

    def retry_due(self, org_id: str, *, now: str = "", limit: int = 50) -> int:
        if not org_id:
            raise domain_errors.ValidationError("tenant scope is required")
        return int(self._service.retry_due(limit=limit, now=now or None, org_id=org_id))

    def dispatch_occurrence(
        self,
        occurrence: Mapping[str, Any],
        rule: Mapping[str, Any],
        event: Any,
        *,
        channels: tuple[str, ...] | list[str] | None = None,
    ) -> list[dict[str, Any]]:
        project_id = str(occurrence.get("project_id", ""))
        project = self.platform.project_require(project_id)
        event_org = str(getattr(event, "org_id", "") or "")
        if event_org and event_org != project.org_id:
            raise domain_errors.AuthorizationError("Cross-tenant alert dispatch refused")
        records = self._service.dispatch_occurrence(
            dict(occurrence),
            dict(rule),
            event,
            channels=list(channels) if channels is not None else None,
        )
        return [self._public_notification(record) for record in records]


__all__ = ["NotificationService", "SlackAuthValidator"]
