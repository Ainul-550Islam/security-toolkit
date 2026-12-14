"""Immutable compliance framework & mapping catalogue loader."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

COMPLIANCE_DIR = Path(__file__).resolve().parents[1] / "compliance"
DISCLAIMER = "Evidence mapping only — not a certification, audit, or proof of compliance."


class ComplianceCatalogError(ValueError):
    """Raised when a compliance framework or mapping file is invalid."""


class ComplianceCatalog:
    """Loads and validates compliance frameworks and rule mappings."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = (base_dir or COMPLIANCE_DIR).resolve()
        self._frameworks: dict[str, dict[str, Any]] = {}
        self._mappings: dict[str, dict[str, dict[str, list[str]]]] = {}
        self._checksums: dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        fw_dir = self.base_dir / "frameworks"
        map_dir = self.base_dir / "mappings"
        if not fw_dir.is_dir():
            raise ComplianceCatalogError("Frameworks directory not found")
        for path in sorted(fw_dir.glob("*.json")):
            raw = path.read_bytes()
            self._checksums[f"frameworks/{path.name}"] = hashlib.sha256(raw).hexdigest()
            doc = json.loads(raw.decode("utf-8"))
            fw_id = str(doc.get("id", "")).strip()
            if not fw_id or not isinstance(doc.get("controls"), list):
                raise ComplianceCatalogError(f"Invalid framework file: {path.name}")
            self._frameworks[fw_id] = doc

        if map_dir.is_dir():
            for path in sorted(map_dir.glob("*.json")):
                raw = path.read_bytes()
                self._checksums[f"mappings/{path.name}"] = hashlib.sha256(raw).hexdigest()
                doc = json.loads(raw.decode("utf-8"))
                for item in doc.get("mappings", []):
                    rule_id = str(item.get("rule_id", "")).strip()
                    controls = item.get("controls", {})
                    if not rule_id or not isinstance(controls, dict):
                        continue
                    for fw_id, ctrl_ids in controls.items():
                        if fw_id not in self._frameworks:
                            raise ComplianceCatalogError(f"Unknown framework {fw_id!r} in {path.name}")
                        valid_ids = {c["id"] for c in self._frameworks[fw_id]["controls"]}
                        for cid in ctrl_ids:
                            if cid not in valid_ids:
                                raise ComplianceCatalogError(
                                    f"Unknown control {cid!r} for framework {fw_id!r} in {path.name}"
                                )
                        self._mappings.setdefault(rule_id, {}).setdefault(fw_id, []).extend(ctrl_ids)

    def list_frameworks(self) -> list[dict[str, Any]]:
        return [
            {
                "id": fw["id"],
                "name": fw["name"],
                "version": fw["version"],
                "control_count": len(fw["controls"]),
                "unverified_titles": sum(1 for c in fw["controls"] if not c.get("title_verified")),
                "disclaimer": DISCLAIMER,
            }
            for fw in self._frameworks.values()
        ]

    def get_framework(self, framework_id: str) -> dict[str, Any]:
        if framework_id not in self._frameworks:
            raise ComplianceCatalogError(f"Unknown framework: {framework_id}")
        return self._frameworks[framework_id]

    def controls_for_rule(self, rule_id: str, framework_id: str) -> list[str]:
        return list(self._mappings.get(rule_id, {}).get(framework_id, []))

    def checksums(self) -> dict[str, str]:
        return dict(self._checksums)
