"""Offline licence status route (admin only, no key material)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from api.http import HttpRequest, HttpResponse
from api.router import ApiRouter, RouteSpec
from services.license_service import verify_license_payload


def register(router: ApiRouter) -> None:
    def get_license(_request: HttpRequest, _params: dict[str, str]) -> HttpResponse:
        lic_path = os.environ.get("SECTOOLKIT_LICENSE_PATH", "").strip()
        pub_key = os.environ.get("SECTOOLKIT_LICENSE_PUBLIC_KEY", "").strip()
        doc = {}
        if lic_path and Path(lic_path).is_file():
            doc = json.loads(Path(lic_path).read_text(encoding="utf-8"))
        status = verify_license_payload(doc, pub_key)
        return HttpResponse(200, {"data": status})

    router.register(RouteSpec(
        path="/api/v1/license",
        methods=frozenset({"GET"}),
        handler=get_license,
        operation_id="getLicenseStatus",
        summary="Read offline licence verification status",
        tags=("license",),
        permission="configuration.read",
        response_schema={"type": "object"},
        responses={"200": "Licence status"},
    ))
