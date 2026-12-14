"""Safe subprocess bridge for native Rust/C++ security engines.

Enforces a fixed executable allow-list, no shell execution, strict timeouts,
bounded stdout, and schema-version handshake verification.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

ALLOWED_ENGINE_BINARIES = frozenset({"engine_cli", "security_engine_cli"})
EXPECTED_SCHEMA_VERSION = 1
MAX_STDOUT_BYTES = 1_048_576


class NativeBridgeError(RuntimeError):
    """Sanitized native engine bridge error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def resolve_native_binary(name: str, native_dir: str | Path | None = None) -> Path:
    """Resolve an allow-listed native binary inside ``SECTOOLKIT_NATIVE_DIR``."""
    if name not in ALLOWED_ENGINE_BINARIES:
        raise NativeBridgeError("disallowed_binary", f"Binary {name!r} is not in allow-list")
    base = Path(native_dir or os.environ.get("SECTOOLKIT_NATIVE_DIR", "build/native")).resolve()
    candidate = (base / name).resolve()
    if candidate.parent != base:
        raise NativeBridgeError("path_traversal", "Invalid native binary path")
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise NativeBridgeError("unavailable", f"Native binary {name} is not built or executable")
    return candidate


def run_native_handshake(
    binary_path: Path,
    *,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Execute ``--handshake`` on a native binary and verify schema_version."""
    if binary_path.name not in ALLOWED_ENGINE_BINARIES:
        raise NativeBridgeError("disallowed_binary", "Binary is not in allow-list")
    try:
        proc = subprocess.run(
            [str(binary_path), "--handshake"],
            capture_output=True,
            timeout=timeout_seconds,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise NativeBridgeError("timeout", "Native engine handshake timed out") from exc
    except OSError as exc:
        raise NativeBridgeError("unavailable", "Native engine failed to start") from exc

    if len(proc.stdout) > MAX_STDOUT_BYTES:
        raise NativeBridgeError("oversize_output", "Native engine stdout exceeded limit")
    if proc.returncode != 0:
        raise NativeBridgeError("error", f"Native engine exited with code {proc.returncode}")
    try:
        payload = json.loads(proc.stdout.decode("utf-8", "strict"))
    except Exception as exc:
        raise NativeBridgeError("invalid_json", "Native engine returned invalid JSON") from exc

    if not isinstance(payload, dict):
        raise NativeBridgeError("invalid_schema", "Handshake payload must be a JSON object")
    if payload.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        raise NativeBridgeError("schema_mismatch", "Native engine schema_version mismatch")
    return payload
