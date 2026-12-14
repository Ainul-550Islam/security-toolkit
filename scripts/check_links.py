#!/usr/bin/env python3
"""Verify relative markdown links in README.md and docs/*.md."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def check_markdown_links(root: Path = REPO_ROOT) -> list[str]:
    broken: list[str] = []
    files = [root / "README.md", *sorted((root / "docs").glob("*.md"))]
    for md in files:
        if not md.is_file():
            continue
        text = md.read_text(encoding="utf-8")
        for match in _LINK_RE.finditer(text):
            target = match.group(1).split("#", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                broken.append(f"{md.relative_to(root)}: broken link -> {target}")
    return broken


def main() -> int:
    broken = check_markdown_links()
    print(f"Link check complete: {len(broken)} broken links")
    for b in broken:
        print(f"[BROKEN] {b}", file=sys.stderr)
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main())
