"""Tenant-scoped compliance evidence mapping routes."""

from __future__ import annotations

from api.errors import ApiException, validation_problem
from api.http import HttpRequest, HttpResponse
from api.router import ApiRouter, RouteSpec
from services.compliance_catalog import ComplianceCatalog, ComplianceCatalogError
from services.compliance_mapping_service import ComplianceMappingService


def _mapping_service(router: ApiRouter) -> ComplianceMappingService:
    extra = router.services.extra
    svc = extra.get("compliance_mapping_service")
    if svc is None:
        svc = ComplianceMappingService(ComplianceCatalog())
        extra["compliance_mapping_service"] = svc
    return svc  # type: ignore[no-any-return]


def register(router: ApiRouter) -> None:
    def list_frameworks(_request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        return HttpResponse(200, {"data": _mapping_service(router).catalog.list_frameworks()})

    def get_coverage(request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        context = request.context
        assert context is not None
        fw_id = request.query.get("framework", [""])[0].strip()
        if not fw_id:
            raise ApiException(validation_problem(field="framework", code="required", message="framework query param is required"))
        finding_svc = router.services.extra.get("finding_service")
        findings = finding_svc.list_findings(context.org_id, limit=500).get("items", []) if finding_svc else []
        try:
            coverage = _mapping_service(router).compute_coverage(fw_id, findings)
        except ComplianceCatalogError as exc:
            raise ApiException(validation_problem(field="framework", code="invalid", message=str(exc))) from None
        return HttpResponse(200, {"data": coverage})

    router.register(RouteSpec(
        path="/api/v1/compliance/frameworks",
        methods=frozenset({"GET"}),
        handler=list_frameworks,
        operation_id="listComplianceFrameworks",
        summary="List supported compliance evidence frameworks",
        tags=("compliance",),
        permission="findings.read",
        response_schema={"type": "object"},
        responses={"200": "Framework list"},
    ))
    router.register(RouteSpec(
        path="/api/v1/compliance/coverage",
        methods=frozenset({"GET"}),
        handler=get_coverage,
        operation_id="getComplianceCoverage",
        summary="Compute tenant compliance evidence coverage",
        tags=("compliance",),
        permission="findings.read",
        response_schema={"type": "object"},
        responses={"200": "Compliance coverage"},
    ))
