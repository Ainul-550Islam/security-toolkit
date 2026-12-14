#!/usr/bin/env python3
"""Owner-side offline Ed25519 licence signing tool.

Refuses private keys located inside the repository.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _assert_outside_repo(path: Path) -> None:
    resolved = path.resolve()
    if REPO_ROOT in resolved.parents or resolved == REPO_ROOT:
        raise ValueError(f"Refusing to read/write private key inside repository: {resolved}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sign an offline SecuToolkit licence")
    parser.add_argument("--gen-keypair", default="", help="Write Ed25519 keypair prefix outside repo")
    parser.add_argument("--private-key", default="", help="Path to raw/base64 Ed25519 private key outside repo")
    parser.add_argument("--licensee", default="Evaluation")
    parser.add_argument("--edition", default="standard")
    parser.add_argument("--expires-at", default="2027-12-31T23:59:59Z")
    parser.add_argument("--max-tenants", type=int, default=5)
    args = parser.parse_args(argv)

    if args.gen_keypair:
        prefix = Path(args.gen_keypair)
        _assert_outside_repo(prefix)
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")
        priv_b64 = base64.b64encode(priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode("ascii")
        prefix.with_suffix(".key").write_text(priv_b64 + "\n", encoding="utf-8")
        prefix.with_suffix(".pub").write_text(pub_b64 + "\n", encoding="utf-8")
        print(f"Wrote keypair: {prefix}.key / {prefix}.pub")
        return 0

    if not args.private_key:
        parser.error("--private-key or --gen-keypair is required")
    key_path = Path(args.private_key)
    _assert_outside_repo(key_path)
    priv_bytes = base64.b64decode(key_path.read_text(encoding="utf-8").strip(), validate=True)
    priv = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    payload = {
        "licensee": args.licensee,
        "edition": args.edition,
        "expires_at": args.expires_at,
        "max_tenants": args.max_tenants,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    print(json.dumps({"payload": payload, "signature": sig_b64}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
