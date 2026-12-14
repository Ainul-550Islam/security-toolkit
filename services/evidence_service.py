"""Safe customer evidence metadata, export, and hash-chained validation reports.

Customer responses expose redacted metadata, integrity hashes, and governed API
download references. Storage locations, raw blob coordinates, filesystem paths,
account identifiers, and unredacted request/response material stay inside the
service boundary.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from config.logging import redact_mapping, redact_text as log_redact_text
from core.clock import utcnow_iso
from core.version import VERSION
from services.cloud_common import ProviderValidationResult
from services.customer_resource_service import _domain_module

domain_errors = _domain_module("errors")
redact = _domain_module("redact")

_EXPORTABLE_COLUMNS = (
    "id",
    "finding_id",
    "evidence_type",
    "url",
    "method",
    "status_code",
    "request_excerpt",
    "response_excerpt",
    "detection_reason",
    "scanner",
    "rule_id",
    "captured_at",
)
_METADATA_MAX_EXCERPT = 500
_EXPORT_MAX_EXCERPT = 4096
_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9_.~-]{1,128}$")
_AWS_ARN_RE = re.compile(r"\barn:aws[a-zA-Z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s\"']+")
_AWS_ACCOUNT_RE = re.compile(r"\b\d{12}\b")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")


def _scrub_identifiers(text: str) -> str:
    """Scrub secrets plus cloud account IDs, ARNs, UUIDs, and emails from text."""
    step = log_redact_text(redact.redact_text(str(text or "")))
    step = _AWS_ARN_RE.sub("[REDACTED_ARN]", step)
    step = _AWS_ACCOUNT_RE.sub("[REDACTED_ACCOUNT]", step)
    step = _UUID_RE.sub("[REDACTED_UUID]", step)
    step = _EMAIL_RE.sub("[REDACTED_EMAIL]", step)
    return step


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8", "strict")


def verify_validation_chain(entries: Sequence[Mapping[str, Any]]) -> bool:
    """Verify hash-chain links produced by :func:`export_validation_report`."""
    prev_hash = "GENESIS"
    for expected_index, item in enumerate(entries):
        if int(item.get("index", -1)) != expected_index:
            return False
        if str(item.get("prev_hash", "")) != prev_hash:
            return False
        entry_body = item.get("entry")
        if not isinstance(entry_body, Mapping):
            return False
        computed = hashlib.sha256(
            _canonical_json_bytes({
                "index": expected_index,
                "prev_hash": prev_hash,
                "entry": dict(entry_body),
            })
        ).hexdigest()
        if str(item.get("entry_hash", "")) != computed:
            return False
        prev_hash = computed
    return True


def export_validation_report(
    results: Sequence[ProviderValidationResult | Mapping[str, Any]],
    *,
    generated_at: str = "",
    environment: str = "validation",
) -> dict[str, Any]:
    """Bundle ``ProviderValidationResult`` items into a redacted, hash-chained report."""
    timestamp = str(generated_at or "").strip()[:40] or utcnow_iso()
    safe_env = _scrub_identifiers(str(environment or "validation"))[:32] or "validation"

    chained_entries: list[dict[str, Any]] = []
    state_counts: dict[str, int] = {}
    prev_hash = "GENESIS"

    for index, raw_item in enumerate(list(results)[:100]):
        normalized = (
            raw_item.to_dict()
            if isinstance(raw_item, ProviderValidationResult)
            else dict(raw_item)
        )
        scrubbed_map = redact_mapping(redact.redact(normalized))
        clean_entry: dict[str, Any] = {
            "provider": _scrub_identifiers(str(scrubbed_map.get("provider", "unknown")))[:64],
            "state": str(scrubbed_map.get("state", "UNAVAILABLE")).upper()[:32],
            "account_hash": _scrub_identifiers(str(scrubbed_map.get("account_hash", "")))[:64],
            "regions_checked": [
                _scrub_identifiers(str(r))[:64]
                for r in list(scrubbed_map.get("regions_checked", []) or [])[:32]
            ],
            "permissions_missing": [
                _scrub_identifiers(str(p))[:128]
                for p in list(scrubbed_map.get("permissions_missing", []) or [])[:32]
            ],
            "error_code": _scrub_identifiers(str(scrubbed_map.get("error_code", "")))[:64],
            "checked_at": str(scrubbed_map.get("checked_at") or timestamp)[:40],
            "latency_ms": max(0, int(scrubbed_map.get("latency_ms", 0) or 0)),
        }
        state = clean_entry["state"]
        state_counts[state] = state_counts.get(state, 0) + 1
        entry_hash = hashlib.sha256(
            _canonical_json_bytes({
                "index": index,
                "prev_hash": prev_hash,
                "entry": clean_entry,
            })
        ).hexdigest()
        chained_entries.append({
            "index": index,
            "prev_hash": prev_hash,
            "entry": clean_entry,
            "entry_hash": entry_hash,
        })
        prev_hash = entry_hash

    report_body: dict[str, Any] = {
        "schema_version": "1.0",
        "kind": "provider_validation_report",
        "version": VERSION,
        "environment": safe_env,
        "generated_at": timestamp,
        "count": len(chained_entries),
        "states": dict(sorted(state_counts.items())),
        "chain_genesis": "GENESIS",
        "chain_head": prev_hash,
        "entries": chained_entries,
    }
    bundle_sha256 = hashlib.sha256(_canonical_json_bytes(report_body)).hexdigest()
    report_body["bundle_sha256"] = bundle_sha256

    lines: list[str] = [
        "# Provider Validation Evidence Report",
        "",
        f"- **Generated (UTC):** `{timestamp}`",
        f"- **Toolkit Version:** `{VERSION}`",
        f"- **Environment:** `{safe_env}`",
        f"- **Entries:** `{len(chained_entries)}`",
        f"- **Chain Head (SHA-256):** `{prev_hash}`",
        f"- **Bundle Digest (SHA-256):** `{bundle_sha256}`",
        "",
        "| # | Provider | State | Account Hash | Regions Checked | Permissions Missing | Error Code | Latency (ms) | Entry Hash |",
        "|---|---|---|---|---|---|---|---:|---|",
    ]
    for item in chained_entries:
        entry = item["entry"]
        regions_str = ", ".join(entry["regions_checked"]) or "—"
        missing_str = ", ".join(entry["permissions_missing"]) or "—"
        err_str = entry["error_code"] or "—"
        acct_str = entry["account_hash"] or "—"
        short_hash = str(item["entry_hash"])[:16]
        lines.append(
            f"| {item['index']} | `{entry['provider']}` | **{entry['state']}** | "
            f"`{acct_str}` | `{regions_str}` | `{missing_str}` | `{err_str}` | "
            f"{entry['latency_ms']} | `{short_hash}…` |"
        )
    lines.append("")
    markdown = "\n".join(lines)

    return {
        "report": report_body,
        "markdown": markdown,
        "chain_head": prev_hash,
        "bundle_sha256": bundle_sha256,
    }


class EvidenceService:
    """Tenant-enforced read/export service over canonical ``evidence`` rows."""

    def __init__(
        self,
        platform: Any,
        *,
        reports: Any = None,
        compliance_engine: Any = None,
        retention: Any = None,
    ) -> None:
        self.platform = platform
        self.db = platform.db
        self.reports = reports
        self.compliance_engine = compliance_engine
        self.retention = retention

    def list_finding_evidence(
        self,
        org_id: str,
        finding_id: str,
        *,
        limit: int = 50,
    ) -> dict[str, Any]:
        tenant = _require_org_id(org_id)
        if not 1 <= limit <= 100:
            raise domain_errors.ValidationError("limit must be between 1 and 100")
        finding = self._require_tenant_finding(tenant, finding_id)
        rows = self.db.query(
            "SELECT e.* FROM evidence e "
            "JOIN findings f ON f.id=e.finding_id "
            "JOIN projects p ON p.id=f.project_id "
            "WHERE p.org_id=? AND e.finding_id=? "
            "ORDER BY e.captured_at DESC, e.id LIMIT ?",
            (tenant, finding.id, limit),
            limit=limit,
        )
        items = [_metadata_view(row) for row in rows]
        return {"data": items, "count": len(items), "limit": limit}

    def get_evidence(self, org_id: str, evidence_id: str) -> dict[str, Any]:
        row = self._require_tenant_evidence(_require_org_id(org_id), evidence_id)
        return _metadata_view(row)

    def export_evidence(
        self,
        org_id: str,
        evidence_id: str,
        *,
        actor: str = "api",
    ) -> tuple[bytes, dict[str, str]]:
        tenant = _require_org_id(org_id)
        row = self._require_tenant_evidence(tenant, evidence_id)
        payload = _export_payload(row)
        encoded = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8", "strict")
        digest = hashlib.sha256(encoded).hexdigest()
        safe_id = str(payload["id"]) if _EVIDENCE_ID_RE.fullmatch(str(payload["id"])) else "evidence"
        self.platform.audit(
            "data.exported",
            actor=actor,
            org_id=tenant,
            project_id=str(row.get("project_id", "")),
            object_type="evidence",
            object_id=str(payload["id"]),
            metadata={
                "format": "json",
                "byte_size": len(encoded),
                "sha256": digest,
            },
        )
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Disposition": f'attachment; filename="evidence-{safe_id[:64]}.json"',
            "Cache-Control": "no-store",
            "X-Content-SHA256": digest,
        }
        return encoded, headers

    def export_validation_report(
        self,
        results: Sequence[ProviderValidationResult | Mapping[str, Any]],
        *,
        generated_at: str = "",
        environment: str = "validation",
    ) -> dict[str, Any]:
        """Instance convenience wrapper around :func:`export_validation_report`."""
        return export_validation_report(
            results,
            generated_at=generated_at,
            environment=environment,
        )

    def _require_tenant_finding(self, org_id: str, finding_id: str) -> Any:
        rows = self.db.query(
            "SELECT f.id FROM findings f "
            "JOIN projects p ON p.id=f.project_id "
            "WHERE p.org_id=? AND f.id=? LIMIT 1",
            (org_id, str(finding_id or "")),
            limit=1,
        )
        if not rows:
            raise domain_errors.NotFoundError("Resource not found")
        return self.platform.finding_get(str(rows[0]["id"]))

    def _require_tenant_evidence(self, org_id: str, evidence_id: str) -> dict[str, Any]:
        rows = self.db.query(
            "SELECT e.*, f.project_id FROM evidence e "
            "JOIN findings f ON f.id=e.finding_id "
            "JOIN projects p ON p.id=f.project_id "
            "WHERE p.org_id=? AND e.id=? LIMIT 1",
            (org_id, str(evidence_id or "")),
            limit=1,
        )
        if not rows:
            raise domain_errors.NotFoundError("Resource not found")
        return dict(rows[0])


def _require_org_id(org_id: str) -> str:
    tenant = str(org_id or "").strip()
    if not tenant:
        raise domain_errors.ValidationError("org_id is required")
    return tenant


def _export_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    raw_payload: dict[str, Any] = {}
    for column in _EXPORTABLE_COLUMNS:
        value = row.get(column, "")
        limit = _EXPORT_MAX_EXCERPT if column.endswith("_excerpt") else 2048
        raw_payload[column] = str(redact.redact_text(value))[:limit]
    canonical_source = json.dumps(
        raw_payload,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8", "strict")
    digest = hashlib.sha256(canonical_source).hexdigest()
    return {
        **raw_payload,
        "integrity_reference": {
            "algorithm": "sha256",
            "digest": digest,
        },
    }


def _metadata_view(row: Mapping[str, Any]) -> dict[str, Any]:
    exported = _export_payload(row)
    evidence_id = str(exported["id"])
    return {
        "id": evidence_id,
        "finding_id": str(exported["finding_id"]),
        "evidence_type": str(exported["evidence_type"])[:64],
        "url": str(exported["url"])[:2048],
        "method": str(exported["method"])[:16],
        "status_code": str(exported["status_code"])[:16],
        "detection_reason": str(exported["detection_reason"])[:_METADATA_MAX_EXCERPT],
        "scanner": str(exported["scanner"])[:128],
        "rule_id": str(exported["rule_id"])[:128],
        "captured_at": str(exported["captured_at"]),
        "integrity_reference": dict(exported["integrity_reference"]),
        "download": {
            "method": "GET",
            "href": f"/api/v1/evidence/{quote(evidence_id, safe='')}/download",
            "media_type": "application/json",
        },
    }


__all__ = [
    "EvidenceService",
    "export_validation_report",
    "verify_validation_chain",
]
