"""Tenant-scoped integration catalog, configuration, health, and validation APIs."""

from __future__ import annotations

import logging
from typing import Any

import errors as domain_errors
import integrations as domain_integrations
import models

from api.errors import ApiException, ApiProblem, validation_problem
from api.idempotency import IdempotencyClaim, IdempotencyStore
from api.middleware import HttpRequest, HttpResponse, SafeSlidingWindowLimiter
from api.router import ApiRouter, RouteSpec
from services.integration_service import IntegrationService

_VALIDATE_SINGLE_LIMIT_DEFAULT = 20
_VALIDATE_ALL_LIMIT_DEFAULT = 10


def _context(request: HttpRequest) -> Any:
    if request.context is None:
        raise ApiException(ApiProblem(401, "authentication_failed", "Authentication required or invalid"))
    return request.context.authorization_context


def _actor_identifier(context: Any) -> str:
    """Return a distinct principal label for separation-of-duties enforcement."""
    user_id = str(getattr(context, "user_id", "") or "")
    if user_id:
        return "user:" + user_id[:128]
    credential_id = str(getattr(context, "credential_id", "") or "")
    if credential_id:
        return "credential:" + credential_id[:128]
    raise ApiException(ApiProblem(401, "authentication_failed", "Authenticated principal is incomplete"))


def _body(request: HttpRequest, allowed: frozenset[str], *, allow_empty: bool = False) -> dict[str, Any]:
    if request.body is None and allow_empty:
        return {}
    if not isinstance(request.body, dict):
        raise ApiException(validation_problem(
            field="request", code="invalid_type", message="A JSON object is required"
        ))
    if set(request.body) - allowed:
        raise ApiException(validation_problem(
            field="request", code="unknown_field", message="Unexpected field"
        ))
    return request.body


def _query(request: HttpRequest, allowed: frozenset[str]) -> None:
    if set(request.query) - allowed:
        raise ApiException(validation_problem(
            field="query", code="unknown_parameter", message="Unexpected query parameter"
        ))
    if any(len(values) > 1 for values in request.query.values()):
        raise ApiException(validation_problem(
            field="query", code="duplicate_parameter", message="Specify each parameter at most once"
        ))


def _integer(request: HttpRequest, name: str, default: int, minimum: int, maximum: int) -> int:
    values = request.query.get(name, [])
    if not values:
        return default
    if len(values) != 1 or not values[0].isdigit():
        raise ApiException(validation_problem(
            field=name, code="invalid", message=f"{name} must be an integer"
        ))
    value = int(values[0])
    if not minimum <= value <= maximum:
        raise ApiException(validation_problem(
            field=name, code="out_of_range", message=f"{name} is outside the allowed range"
        ))
    return value


def _string(body: dict[str, Any], name: str, maximum: int, *, required: bool = False) -> str:
    value = body.get(name, "")
    if not isinstance(value, str):
        raise ApiException(validation_problem(
            field=name, code="invalid_type", message=f"{name} must be a string"
        ))
    cleaned = value.strip() if required else value
    if required and not cleaned:
        raise ApiException(validation_problem(
            field=name, code="required", message=f"{name} is required"
        ))
    if len(value) > maximum:
        raise ApiException(validation_problem(
            field=name, code="invalid", message=f"{name} exceeds the allowed length"
        ))
    return value


def _service(services: Any) -> IntegrationService:
    extra = services.extra if isinstance(services.extra, dict) else {}
    service = extra.get("integration_service")
    if isinstance(service, IntegrationService):
        return service
    created = IntegrationService(services.platform)
    if isinstance(services.extra, dict):
        services.extra["integration_service"] = created
    return created


def _idempotency_store(services: Any) -> IdempotencyStore:
    extra = services.extra if isinstance(services.extra, dict) else {}
    store = extra.get("idempotency_store")
    if isinstance(store, IdempotencyStore):
        return store
    created = IdempotencyStore(services.platform.db)
    if isinstance(services.extra, dict):
        services.extra["idempotency_store"] = created
    return created


def _enforce_rate_limit(limiter: SafeSlidingWindowLimiter, key: str) -> None:
    allowed, retry_after = limiter.allow(key)
    if not allowed:
        raise ApiException(
            ApiProblem(429, "rate_limited", "Too many integration validation requests")
        )


def _translate_domain(fn: Any, *args: Any, **kwargs: Any) -> Any:
    try:
        return fn(*args, **kwargs)
    except domain_errors.ValidationError as exc:
        code = str(exc)
        if "disabled" in code:
            raise ApiException(ApiProblem(
                409, "integration_disabled", "The integration is disabled"
            )) from None
        if "misconfigured" in code:
            raise ApiException(ApiProblem(
                409, "integration_misconfigured", "The integration configuration must be corrected before activation"
            )) from None
        raise ApiException(validation_problem(
            field="integration", code="invalid", message="The integration configuration was rejected"
        )) from None


def register(router: ApiRouter) -> None:
    services = router.services
    extra = services.extra if isinstance(services.extra, dict) else {}
    single_limit = int(extra.get("validate_single_rate_limit", _VALIDATE_SINGLE_LIMIT_DEFAULT))
    all_limit = int(extra.get("validate_all_rate_limit", _VALIDATE_ALL_LIMIT_DEFAULT))
    validate_single_limiter = SafeSlidingWindowLimiter(limit=max(1, single_limit), window_seconds=60.0)
    validate_all_limiter = SafeSlidingWindowLimiter(limit=max(1, all_limit), window_seconds=60.0)

    def catalog(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        _query(request, frozenset())
        services.authorization.require_org(_context(request), params["tenant_id"])
        return HttpResponse(200, {"data": _service(services).catalog()})

    def list_integrations(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        _query(request, frozenset({
            "project_id", "connector_kind", "status", "health_state", "limit", "offset"
        }))
        context = _context(request)
        tenant_id = params["tenant_id"]
        services.authorization.require_org(context, tenant_id)
        project_id = request.query.get("project_id", [""])[0]
        if project_id:
            services.authorization.require_project(context, project_id)
        connector_kind = request.query.get("connector_kind", [""])[0]
        if connector_kind and connector_kind not in models.INTEGRATION_CONNECTOR_KINDS:
            raise ApiException(validation_problem(
                field="connector_kind", code="invalid", message="Connector kind is not supported"
            ))
        status = request.query.get("status", [""])[0]
        if status and status not in models.INTEGRATION_STATUSES:
            raise ApiException(validation_problem(
                field="status", code="invalid", message="Integration status is not supported"
            ))
        health_state = request.query.get("health_state", [""])[0]
        if health_state and health_state not in models.INTEGRATION_HEALTH_STATES:
            raise ApiException(validation_problem(
                field="health_state", code="invalid", message="Health state is not supported"
            ))
        limit = _integer(request, "limit", 100, 1, domain_integrations.MAX_LIST_LIMIT)
        offset = _integer(request, "offset", 0, 0, 10_000)
        result = _translate_domain(
            _service(services).list_integrations,
            tenant_id,
            project_id=project_id,
            connector_kind=connector_kind,
            status=status,
            health_state=health_state,
            limit=limit,
            offset=offset,
        )
        return HttpResponse(200, {
            "data": result["items"],
            "count": result["count"],
            "total": result["total"],
            "limit": result["limit"],
            "offset": result["offset"],
        })

    def create_integration(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        body = _body(request, frozenset({
            "name", "description", "project_id", "connector_kind", "provider",
            "auth_mode", "endpoint_url", "credential_reference", "adapter_kind",
            "config",
        }))
        context = _context(request)
        tenant_id = params["tenant_id"]
        services.authorization.require_org(context, tenant_id)
        name = _string(body, "name", domain_integrations.MAX_NAME_LEN, required=True)
        description = _string(body, "description", domain_integrations.MAX_DESC_LEN)
        project_id = _string(body, "project_id", 128)
        if project_id:
            services.authorization.require_project(context, project_id)
        connector_kind = _string(body, "connector_kind", 64, required=True)
        if connector_kind not in models.INTEGRATION_CONNECTOR_KINDS:
            raise ApiException(validation_problem(
                field="connector_kind", code="invalid", message="Connector kind is not supported"
            ))
        auth_mode = _string(body, "auth_mode", 64, required=True)
        if auth_mode not in models.INTEGRATION_AUTH_MODES:
            raise ApiException(validation_problem(
                field="auth_mode", code="invalid", message="Authentication mode is not supported"
            ))
        provider = _string(body, "provider", domain_integrations.MAX_PROVIDER_LEN)
        endpoint_url = _string(body, "endpoint_url", 512)
        credential_reference = _string(body, "credential_reference", 200)
        adapter_kind = _string(body, "adapter_kind", 64)
        if adapter_kind and adapter_kind not in domain_integrations.ADAPTER_KINDS:
            raise ApiException(validation_problem(
                field="adapter_kind", code="invalid", message="Adapter kind is not supported"
            ))
        config = body.get("config", {})
        if not isinstance(config, dict):
            raise ApiException(validation_problem(
                field="config", code="invalid_type", message="config must be an object"
            ))
        actor = _actor_identifier(context)
        created = _translate_domain(
            _service(services).create_integration,
            tenant_id,
            name=name,
            description=description,
            project_id=project_id,
            connector_kind=connector_kind,
            provider=provider,
            auth_mode=auth_mode,
            endpoint_url=endpoint_url,
            credential_ref=credential_reference,
            adapter_kind=adapter_kind,
            config=config,
            actor=actor,
        )
        return HttpResponse(201, {"data": created})

    def get_integration(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        context = _context(request)
        item = _translate_domain(
            _service(services).get_integration,
            context.org_id,
            params["integration_id"],
        )
        return HttpResponse(200, {"data": item})

    def update_integration(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        body = _body(request, frozenset({
            "name", "description", "endpoint_url", "credential_reference",
            "adapter_kind", "config",
        }))
        if not body:
            raise ApiException(validation_problem(
                field="request", code="empty", message="Provide at least one field to update"
            ))
        context = _context(request)
        kwargs: dict[str, Any] = {"actor": _actor_identifier(context)}
        if "name" in body:
            kwargs["name"] = _string(body, "name", domain_integrations.MAX_NAME_LEN, required=True)
        if "description" in body:
            kwargs["description"] = _string(body, "description", domain_integrations.MAX_DESC_LEN)
        if "endpoint_url" in body:
            kwargs["endpoint_url"] = _string(body, "endpoint_url", 512)
        if "credential_reference" in body:
            kwargs["credential_ref"] = _string(body, "credential_reference", 200)
        if "adapter_kind" in body:
            adapter_kind = _string(body, "adapter_kind", 64, required=True)
            if adapter_kind not in domain_integrations.ADAPTER_KINDS:
                raise ApiException(validation_problem(
                    field="adapter_kind", code="invalid", message="Adapter kind is not supported"
                ))
            kwargs["adapter_kind"] = adapter_kind
        if "config" in body:
            if not isinstance(body["config"], dict):
                raise ApiException(validation_problem(
                    field="config", code="invalid_type", message="config must be an object"
                ))
            kwargs["config"] = body["config"]
        updated = _translate_domain(
            _service(services).update_integration,
            context.org_id,
            params["integration_id"],
            **kwargs,
        )
        return HttpResponse(200, {"data": updated})

    def enable_integration(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        _body(request, frozenset(), allow_empty=True)
        context = _context(request)
        actor = _actor_identifier(context)
        enabled = _translate_domain(
            _service(services).enable_integration,
            context.org_id,
            params["integration_id"],
            approved_by=actor,
            actor=actor,
        )
        return HttpResponse(200, {"data": enabled})

    def disable_integration(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        body = _body(request, frozenset({"reason"}), allow_empty=True)
        reason = _string(body, "reason", 200) if "reason" in body else ""
        context = _context(request)
        disabled = _translate_domain(
            _service(services).disable_integration,
            context.org_id,
            params["integration_id"],
            reason=reason,
            actor=_actor_identifier(context),
        )
        return HttpResponse(200, {"data": disabled})

    def validate_single_integration(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        body = _body(request, frozenset(), allow_empty=True)
        context = _context(request)
        actor = _actor_identifier(context)
        integration_id = params["integration_id"]
        _enforce_rate_limit(validate_single_limiter, f"{context.org_id}:{actor}")

        idem_header = request.header("idempotency-key")
        claim: IdempotencyClaim | None = None
        store: IdempotencyStore | None = None
        if idem_header:
            store = _idempotency_store(services)
            claim = store.claim(
                context.org_id,
                f"integration.validate:{integration_id[:64]}",
                idem_header,
                {"integration_id": integration_id, "body": body},
            )
            if claim.is_replay:
                return HttpResponse(
                    claim.status_code,
                    claim.response,
                    headers=[("Idempotency-Replayed", "true")],
                )

        try:
            validated = _translate_domain(
                _service(services).validate_integration,
                context.org_id,
                integration_id,
                actor=actor,
            )
            response_body = {"data": validated}
            if store is not None and claim is not None:
                store.complete(claim, status_code=200, response=response_body)
        except Exception:
            if store is not None and claim is not None:
                try:
                    store.fail(claim)
                except Exception:
                    logging.getLogger("security_toolkit.api").debug(
                        "Failed to release integration.validate idempotency claim"
                    )
            raise
        return HttpResponse(200, response_body)

    def validate_all_integrations(request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        body = _body(request, frozenset({"project_id"}), allow_empty=True)
        context = _context(request)
        actor = _actor_identifier(context)
        project_id = _string(body, "project_id", 128) if "project_id" in body else ""
        if project_id:
            services.authorization.require_project(context, project_id)
        _enforce_rate_limit(validate_all_limiter, f"{context.org_id}:{actor}")

        idem_header = request.header("idempotency-key")
        claim: IdempotencyClaim | None = None
        store: IdempotencyStore | None = None
        if idem_header:
            store = _idempotency_store(services)
            claim = store.claim(
                context.org_id,
                "integration.validate_all",
                idem_header,
                {"org_id": context.org_id, "project_id": project_id},
            )
            if claim.is_replay:
                return HttpResponse(
                    claim.status_code,
                    claim.response,
                    headers=[("Idempotency-Replayed", "true")],
                )

        try:
            summary = _translate_domain(
                _service(services).validate_all,
                context.org_id,
                project_id=project_id,
                actor=actor,
            )
            response_body = {"data": summary}
            if store is not None and claim is not None:
                store.complete(claim, status_code=200, response=response_body)
        except Exception:
            if store is not None and claim is not None:
                try:
                    store.fail(claim)
                except Exception:
                    logging.getLogger("security_toolkit.api").debug(
                        "Failed to release integration.validate_all idempotency claim"
                    )
            raise
        return HttpResponse(200, response_body)

    def health(request: HttpRequest, params: dict[str, str]) -> HttpResponse:
        _query(request, frozenset({"project_id", "limit"}))
        context = _context(request)
        tenant_id = params["tenant_id"]
        services.authorization.require_org(context, tenant_id)
        project_id = request.query.get("project_id", [""])[0]
        if project_id:
            services.authorization.require_project(context, project_id)
        limit = _integer(request, "limit", 100, 1, domain_integrations.MAX_LIST_LIMIT)
        summary = _translate_domain(
            _service(services).health_summary,
            tenant_id,
            project_id=project_id,
            limit=limit,
        )
        return HttpResponse(200, {"data": summary})

    router.register(RouteSpec(
        path="/api/v1/tenants/{tenant_id}/integration-catalog",
        methods=frozenset({"GET"}),
        handler=catalog,
        operation_id="getTenantIntegrationCatalog",
        summary="Read closed integration connector, authentication, and capability allowlists",
        tags=("integrations",),
        permission="integration.read",
        scope_kind="organization",
        scope_parameter="tenant_id",
        response_schema={"type": "object"},
        responses={"200": "Integration catalog"},
    ))
    router.register(RouteSpec(
        path="/api/v1/tenants/{tenant_id}/integration-health",
        methods=frozenset({"GET"}),
        handler=health,
        operation_id="getTenantIntegrationHealth",
        summary="Read tenant integration health and delivery failure counters without secrets",
        tags=("integrations",),
        permission="integration.health",
        scope_kind="organization",
        scope_parameter="tenant_id",
        response_schema={"type": "object"},
        responses={"200": "Integration health summary"},
    ))
    router.register(RouteSpec(
        path="/api/v1/tenants/{tenant_id}/integrations",
        methods=frozenset({"GET"}),
        handler=list_integrations,
        operation_id="listTenantIntegrations",
        summary="List tenant-scoped external integrations with secret references redacted",
        tags=("integrations",),
        permission="integration.read",
        scope_kind="organization",
        scope_parameter="tenant_id",
        response_schema={"type": "object"},
        responses={"200": "Integration list"},
    ))
    router.register(RouteSpec(
        path="/api/v1/tenants/{tenant_id}/integrations",
        methods=frozenset({"POST"}),
        handler=create_integration,
        operation_id="createTenantIntegration",
        summary="Create a disabled integration configuration without storing plaintext secrets",
        tags=("integrations",),
        permission="integration.configure",
        scope_kind="organization",
        scope_parameter="tenant_id",
        request_schema={"type": "object"},
        response_schema={"type": "object"},
        responses={"201": "Integration created"},
    ))
    router.register(RouteSpec(
        path="/api/v1/integrations/validate",
        methods=frozenset({"POST"}),
        handler=validate_all_integrations,
        operation_id="validateAllTenantIntegrations",
        summary="Run read-only connectivity validation across tenant integrations",
        tags=("integrations",),
        permission="integration.test",
        request_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "project_id": {"type": "string", "maxLength": 128},
            },
        },
        response_schema={"type": "object"},
        responses={"200": "Aggregated validation report", "429": "Validation rate limit exceeded"},
    ))
    router.register(RouteSpec(
        path="/api/v1/integrations/{integration_id}",
        methods=frozenset({"GET"}),
        handler=get_integration,
        operation_id="getIntegration",
        summary="Read one tenant integration without returning secret material",
        tags=("integrations",),
        permission="integration.read",
        response_schema={"type": "object"},
        responses={"200": "Integration metadata"},
    ))
    router.register(RouteSpec(
        path="/api/v1/integrations/{integration_id}",
        methods=frozenset({"PATCH"}),
        handler=update_integration,
        operation_id="updateIntegration",
        summary="Update one tenant integration configuration",
        tags=("integrations",),
        permission="integration.configure",
        request_schema={"type": "object"},
        response_schema={"type": "object"},
        responses={"200": "Integration updated"},
    ))
    router.register(RouteSpec(
        path="/api/v1/integrations/{integration_id}/enable",
        methods=frozenset({"POST"}),
        handler=enable_integration,
        operation_id="enableIntegration",
        summary="Enable an integration when approved by a principal different from its creator",
        tags=("integrations",),
        permission="integration.enable",
        request_schema={"type": "object", "additionalProperties": False},
        response_schema={"type": "object"},
        responses={"200": "Integration enabled", "403": "Separation-of-duties or RBAC denied"},
    ))
    router.register(RouteSpec(
        path="/api/v1/integrations/{integration_id}/disable",
        methods=frozenset({"POST"}),
        handler=disable_integration,
        operation_id="disableIntegration",
        summary="Disable one tenant integration",
        tags=("integrations",),
        permission="integration.disable",
        request_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": {"reason": {"type": "string", "maxLength": 200}},
        },
        response_schema={"type": "object"},
        responses={"200": "Integration disabled"},
    ))
    router.register(RouteSpec(
        path="/api/v1/integrations/{integration_id}/validate",
        methods=frozenset({"POST"}),
        handler=validate_single_integration,
        operation_id="validateIntegration",
        summary="Run read-only connectivity and permission validation for one tenant integration",
        tags=("integrations",),
        permission="integration.test",
        request_schema={"type": "object", "additionalProperties": False},
        response_schema={"type": "object"},
        responses={
            "200": "Integration validation result",
            "404": "Integration not found in caller tenant",
            "429": "Validation rate limit exceeded",
        },
    ))


__all__ = ["register"]
