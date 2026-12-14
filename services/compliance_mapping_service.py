"""Tenant-scoped compliance evidence mapping service.

Maps findings to control IDs and computes per-control coverage:
``evidence_present`` | ``gaps_found`` | ``not_assessed`` — never ``compliant``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from services.compliance_catalog import DISCLAIMER, ComplianceCatalog


class ComplianceMappingService:
    """Deterministic, tenant-scoped evidence mapping over findings."""

    def __init__(self, catalog: ComplianceCatalog | None = None) -> None:
        self.catalog = catalog or ComplianceCatalog()

    def compute_coverage(
        self,
        framework_id: str,
        findings: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        fw = self.catalog.get_framework(framework_id)
        control_findings: dict[str, list[dict[str, Any]]] = {c["id"]: [] for c in fw["controls"]}

        for finding in findings:
            rule_id = str(finding.get("rule_id", "")).strip()
            for ctrl_id in self.catalog.controls_for_rule(rule_id, framework_id):
                if ctrl_id in control_findings:
                    control_findings[ctrl_id].append(finding)

        controls_out: list[dict[str, Any]] = []
        summary = {"evidence_present": 0, "gaps_found": 0, "not_assessed": 0}
        for ctrl in fw["controls"]:
            cid = ctrl["id"]
            linked = control_findings[cid]
            if not linked:
                status = "not_assessed"
            elif any(str(f.get("status", "open")).lower() in {"open", "in_progress"} for f in linked):
                status = "gaps_found"
            else:
                status = "evidence_present"
            summary[status] += 1
            controls_out.append({
                "id": cid,
                "family": ctrl["family"],
                "title": ctrl["title"],
                "title_verified": bool(ctrl.get("title_verified")),
                "status": status,
                "relationship": "supports_evidence_for",
                "finding_ids": [str(f.get("id", "")) for f in linked[:50]],
            })

        return {
            "framework_id": fw["id"],
            "framework_name": fw["name"],
            "version": fw["version"],
            "disclaimer": DISCLAIMER,
            "summary": summary,
            "controls": controls_out,
        }
