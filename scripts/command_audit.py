#!/usr/bin/env python3
"""Audit fenced shell commands in README.md and docs/*.md."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_FENCE_RE = re.compile(r"```(?:bash|sh)\n(.*?)```", re.DOTALL)


def extract_commands(root: Path = REPO_ROOT) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for md in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        if not md.is_file():
            continue
        for match in _FENCE_RE.finditer(md.read_text(encoding="utf-8")):
            for line in match.group(1).splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    found.append((md.relative_to(root).as_posix(), line))
    return found


def main() -> int:
    cmds = extract_commands()
    print(f"Extracted {len(cmds)} documented shell commands")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
