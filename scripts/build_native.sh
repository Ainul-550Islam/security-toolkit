#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/build/native"
mkdir -p "${OUT_DIR}"

if command -v cargo >/dev/null 2>&1; then
  echo "[native] Building Rust engine..."
  (cd "${ROOT_DIR}/native/rust" && cargo test --offline || cargo test)
else
  echo "[native] SKIP: cargo not installed"
fi

if command -v cmake >/dev/null 2>&1 && command -v ctest >/dev/null 2>&1; then
  echo "[native] Building C++ engine..."
  cmake -S "${ROOT_DIR}/native/cpp" -B "${ROOT_DIR}/build/cpp"
  cmake --build "${ROOT_DIR}/build/cpp"
  ctest --test-dir "${ROOT_DIR}/build/cpp" --output-on-failure
else
  echo "[native] SKIP: cmake/ctest not installed"
fi

python3 - <<'PY' "${OUT_DIR}"
import hashlib, json, sys
from pathlib import Path

out_dir = Path(sys.argv[1])
artifacts = {}
for p in sorted(out_dir.iterdir()):
    if p.is_file() and p.name != "manifest.json":
        artifacts[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
(out_dir / "manifest.json").write_text(json.dumps({"artifacts": artifacts}, indent=2) + "\n")
print(f"[native] Wrote {out_dir / 'manifest.json'} ({len(artifacts)} artifacts)")
PY
