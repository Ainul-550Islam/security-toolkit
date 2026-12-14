#!/usr/bin/env python3
"""Repository hygiene verification script for CI and packaging tests.

Exits with status 1 if the repository contains any prohibited artifact:
- Private keys or keystores (``*.key``, ``*.pem``, ``*.p12``, ``*.pfx``,
  ``*.jks``, ``id_rsa``, ``id_ed25519``) outside ``ALLOWED_KEY_PATHS``
  (untracked local dev TLS certs in ``.dev-certs/`` are permitted only when
  gitignored and untracked)
- Prompt dump files or directories (``MasterPrompt*``, ``Prompt*``, ``uploads/``)
- Compiled binaries or shared objects (``rust/port_scanner``, ``rust/dir_fuzzer``,
  ELF/Mach-O/PE executables, ``*.so``, ``*.dylib``, ``*.dll``, ``*.exe``, ``*.o``, ``*.a``)
- Committed or working-tree ``.env`` files (``.env.example`` is allowed)
- Scan output ``results/`` directory or files inside ``results/``
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Final

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent

# Explicit allowlist for committed key-shaped files (empty by policy: test keys
# must be generated at runtime into temporary directories).
ALLOWED_KEY_PATHS: Final[frozenset[str]] = frozenset()

KEY_SUFFIXES: Final[frozenset[str]] = frozenset({
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".jks",
})
KEY_FILENAMES: Final[frozenset[str]] = frozenset({
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
})
COMPILED_SUFFIXES: Final[frozenset[str]] = frozenset({
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".o",
    ".a",
})
PROHIBITED_BINARY_PATHS: Final[frozenset[str]] = frozenset({
    "rust/port_scanner",
    "rust/dir_fuzzer",
})
SKIPPED_WALK_DIRS: Final[frozenset[str]] = frozenset({
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".tox",
    "build",
    "dist",
    "target",
})


def _tracked_files(root: Path) -> set[str]:
    """Return git-tracked POSIX paths under ``root`` when ``.git`` is available."""
    if not (root / ".git").exists():
        return set()
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(root),
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0:
        return set()
    entries = proc.stdout.decode("utf-8", errors="replace").split("\x00")
    return {entry for entry in entries if entry}


def _has_executable_magic(path: Path) -> bool:
    """Return True if ``path`` begins with an ELF, Mach-O, or PE binary header."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError:
        return False
    if magic.startswith(b"\x7fELF"):
        return True
    if magic[:2] == b"MZ":
        return True
    return magic in {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }


def _is_prompt_artifact(rel_posix: str, name: str) -> bool:
    parts = rel_posix.split("/")
    if "uploads" in parts:
        return True
    lowered = name.lower()
    if lowered.startswith("masterprompt"):
        return True
    if lowered.startswith("prompt") and lowered.endswith((".md", ".txt")):
        return True
    return False


def _is_forbidden_env_file(name: str) -> bool:
    if name == ".env":
        return True
    if name.startswith(".env.") and name != ".env.example":
        return True
    return False


def check_repository(root: Path = REPO_ROOT) -> list[str]:
    """Inspect ``root`` and return a sorted list of hygiene violation descriptions."""
    target = root.resolve()
    violations: set[str] = set()
    tracked = _tracked_files(target)

    # 1. Inspect top-level forbidden directories even if empty.
    if (target / "uploads").exists():
        violations.add("uploads/: prohibited prompt directory present")
    if (target / "results").exists():
        violations.add("results/: runtime scan output directory present in repository")

    # 2. Inspect git-tracked paths first (catches anything committed in index).
    for rel in sorted(tracked):
        file_path = target / rel
        if not file_path.exists():
            # Staged/working-tree deletion not yet committed is acceptable.
            continue
        name = Path(rel).name
        if rel.startswith("results/") or rel == "results":
            violations.add(f"{rel}: tracked file inside results/")
        if rel.startswith(".dev-certs/"):
            violations.add(f"{rel}: local dev certificate must never be tracked in git")
        if _is_prompt_artifact(rel, name):
            violations.add(f"{rel}: prohibited prompt artifact")
        if _is_forbidden_env_file(name):
            violations.add(f"{rel}: prohibited environment file")
        if rel in PROHIBITED_BINARY_PATHS:
            violations.add(f"{rel}: prohibited compiled binary")
        suffix = Path(name.lower()).suffix
        if (suffix in KEY_SUFFIXES or name.lower() in KEY_FILENAMES) and rel not in ALLOWED_KEY_PATHS:
            violations.add(f"{rel}: prohibited private key or keystore file")

    # 3. Walk working tree to catch untracked violations as well.
    for current, dirs, files in os.walk(target, followlinks=False):
        base = Path(current)
        rel_dir = base.relative_to(target).as_posix() if base != target else ""

        filtered_dirs: list[str] = []
        for dirname in dirs:
            child_rel = f"{rel_dir}/{dirname}" if rel_dir else dirname
            if dirname == "uploads":
                violations.add(f"{child_rel}/: prohibited prompt directory present")
                continue
            if child_rel == "results" or child_rel.startswith("results/"):
                violations.add(f"{child_rel}/: runtime scan output directory present")
                continue
            if dirname in SKIPPED_WALK_DIRS:
                continue
            filtered_dirs.append(dirname)
        dirs[:] = filtered_dirs

        for filename in files:
            path = base / filename
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(target).as_posix()
            lower_name = filename.lower()
            suffix = Path(lower_name).suffix

            if _is_prompt_artifact(rel, filename):
                violations.add(f"{rel}: prohibited prompt artifact")
            if _is_forbidden_env_file(filename):
                violations.add(f"{rel}: prohibited environment file")
            if rel in PROHIBITED_BINARY_PATHS:
                violations.add(f"{rel}: prohibited compiled binary")

            # Untracked local dev TLS material generated by scripts/gen_dev_tls.sh
            # into .dev-certs/ is allowed only when untracked by git.
            if rel.startswith(".dev-certs/") and rel not in tracked:
                continue

            if (suffix in KEY_SUFFIXES or lower_name in KEY_FILENAMES) and rel not in ALLOWED_KEY_PATHS:
                violations.add(f"{rel}: prohibited private key or keystore file")
            if suffix in COMPILED_SUFFIXES or _has_executable_magic(path):
                violations.add(f"{rel}: prohibited compiled binary artifact")

    return sorted(violations)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 when clean and 1 when violations are found."""
    parser = argparse.ArgumentParser(
        description="Verify repository hygiene (no keys, prompt dumps, binaries, .env, or results/)."
    )
    parser.add_argument(
        "--root",
        default=str(REPO_ROOT),
        help="Repository root directory to inspect (defaults to project root).",
    )
    args = parser.parse_args(argv)
    violations = check_repository(Path(args.root))
    if violations:
        print(f"Repository hygiene check FAILED ({len(violations)} violation(s)):", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("Repository hygiene check passed: 0 violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
