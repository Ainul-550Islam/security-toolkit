"""Tenant-scoped white-label branding routes."""

from __future__ import annotations

import base64
from typing import Any

from api.errors import ApiException, validation_problem
from api.http import HttpRequest, HttpResponse
from api.router import ApiRouter, RouteSpec
from services.branding_service import BrandingService, BrandingValidationError


def _branding_service(router: ApiRouter) -> BrandingService:
    extra = router.services.extra
    svc = extra.get("branding_service")
    if svc is None:
        svc = BrandingService()
        extra["branding_service"] = svc
    return svc  # type: ignore[no-any-return]


def register(router: ApiRouter) -> None:
    def get_brand(request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        context = request.context
        assert context is not None
        return HttpResponse(200, {"data": _branding_service(router).get_brand(context.org_id)})

    def put_brand(request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        context = request.context
        assert context is not None
        if not isinstance(request.body, dict):
            raise ApiException(validation_problem(field="request", code="invalid_type", message="JSON object required"))
        try:
            updated = _branding_service(router).set_brand(context.org_id, request.body)
        except BrandingValidationError as exc:
            raise ApiException(validation_problem(field="branding", code="invalid", message=str(exc))) from None
        return HttpResponse(200, {"data": updated})

    def post_logo(request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        context = request.context
        assert context is not None
        if not isinstance(request.body, dict) or not isinstance(request.body.get("logo_base64"), str):
            raise ApiException(validation_problem(field="logo_base64", code="invalid", message="logo_base64 is required"))
        try:
            raw = base64.b64decode(request.body["logo_base64"], validate=True)
            updated = _branding_service(router).set_logo(context.org_id, raw)
        except (ValueError, BrandingValidationError) as exc:
            raise ApiException(validation_problem(field="logo_base64", code="invalid", message=str(exc))) from None
        return HttpResponse(200, {"data": updated})

    router.register(RouteSpec(
        path="/api/v1/branding",
        methods=frozenset({"GET"}),
        handler=get_brand,
        operation_id="getBranding",
        summary="Get tenant white-label branding profile",
        tags=("branding",),
        permission="configuration.read",
        response_schema={"type": "object"},
        responses={"200": "Branding profile"},
    ))
    router.register(RouteSpec(
        path="/api/v1/branding",
        methods=frozenset({"PUT"}),
        handler=put_brand,
        operation_id="updateBranding",
        summary="Update tenant white-label branding profile",
        tags=("branding",),
        permission="user.create",
        response_schema={"type": "object"},
        responses={"200": "Updated branding profile"},
    ))
    router.register(RouteSpec(
        path="/api/v1/branding/logo",
        methods=frozenset({"POST"}),
        handler=post_logo,
        operation_id="uploadBrandingLogo",
        summary="Upload validated PNG/JPEG tenant logo",
        tags=("branding",),
        permission="user.create",
        response_schema={"type": "object"},
        responses={"200": "Updated branding profile"},
    ))
