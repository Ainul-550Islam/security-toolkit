#!/usr/bin/env python3
"""Stdlib repository secret scanner."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[bp]-[A-Za-z0-9-]{10,}\b")),
)
_SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "__pycache__"}


def scan_repo(root: Path = REPO_ROOT) -> list[str]:
    hits: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        rel = path.relative_to(root).as_posix()
        if rel.startswith("tests/") or rel == "scripts/scan_secrets.py":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for name, pat in _PATTERNS:
            if pat.search(text):
                hits.append(f"{rel}: matched {name}")
    return hits


def main() -> int:
    hits = scan_repo()
    print(f"Secret scan complete: {len(hits)} hits")
    for h in hits:
        print(f"[HIT] {h}", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
