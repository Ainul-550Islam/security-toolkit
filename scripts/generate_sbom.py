#!/usr/bin/env python3
"""Stdlib CycloneDX 1.5 JSON SBOM generator for Python and npm dependencies."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
_REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*==\s*([^\s;#]+)")


def _parse_requirements(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    components: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-r "):
            continue
        m = _REQ_RE.match(line)
        if m:
            components.append({"type": "library", "name": m.group(1), "version": m.group(2), "purl": f"pkg:pypi/{m.group(1).split('[')[0]}@{m.group(2)}"})
    return components


def _parse_npm_lock(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    doc = json.loads(path.read_text(encoding="utf-8"))
    packages = doc.get("packages", {})
    components: list[dict[str, str]] = []
    for pkg_path, meta in packages.items():
        if not pkg_path or not isinstance(meta, dict):
            continue
        name = pkg_path.split("node_modules/")[-1]
        version = str(meta.get("version", ""))
        if name and version:
            components.append({"type": "library", "name": name, "version": version, "purl": f"pkg:npm/{name}@{version}"})
    return components


def generate_sbom(root: Path = REPO_ROOT) -> dict[str, Any]:
    components: list[dict[str, str]] = []
    for req_file in sorted(root.glob("requirements*.txt")):
        components.extend(_parse_requirements(req_file))
    components.extend(_parse_npm_lock(root / "web" / "package-lock.json"))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "application", "name": "security-toolkit"},
        },
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 JSON SBOM")
    parser.add_argument("--output", default=str(REPO_ROOT / "dist" / "sbom.cdx.json"))
    args = parser.parse_args(argv)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    sbom = generate_sbom()
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote SBOM ({len(sbom['components'])} components): {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
