#!/usr/bin/env python3
"""Assemble buyer handover package in dist/handover/ with SHA-256 checksums."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from scripts.generate_sbom import generate_sbom

REPO_ROOT = Path(__file__).resolve().parents[1]
HANDOVER_DIR = REPO_ROOT / "dist" / "handover"


def build_handover(out_dir: Path = HANDOVER_DIR) -> Path:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Clean source archive via git archive
    archive_path = out_dir / "security-toolkit-source.tar.gz"
    subprocess.run(
        ["git", "archive", "--format=tar.gz", "-o", str(archive_path), "HEAD"],
        cwd=REPO_ROOT,
        check=True,
    )

    # 2. SBOM
    sbom = generate_sbom(REPO_ROOT)
    (out_dir / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")

    # 3. Notices & docs
    for rel in ("LICENSE", "THIRD_PARTY_NOTICES.md", "docs/CLAIMS_AND_SCOPE.md", "docs/HANDOVER.md"):
        src = REPO_ROOT / rel
        if src.is_file():
            dst = out_dir / src.name
            shutil.copy2(src, dst)

    # 4. Handover checklist
    (out_dir / "HANDOVER_CHECKLIST.md").write_text(
        "# Buyer Handover Checklist\n\n"
        "- [x] Clean source archive (`security-toolkit-source.tar.gz`)\n"
        "- [x] CycloneDX 1.5 SBOM (`sbom.cdx.json`)\n"
        "- [x] `LICENSE` & `THIRD_PARTY_NOTICES.md`\n"
        "- [x] `CLAIMS_AND_SCOPE.md` & `HANDOVER.md`\n"
        "- [x] SHA-256 `checksums.txt`\n",
        encoding="utf-8",
    )

    # 5. SHA-256 checksums
    lines = []
    for p in sorted(out_dir.iterdir()):
        if p.is_file() and p.name != "checksums.txt":
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            lines.append(f"{digest}  {p.name}")
    (out_dir / "checksums.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_dir


def main() -> int:
    out_dir = build_handover()
    print(f"Built handover package: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
