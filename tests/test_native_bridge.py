"""Tests for safe native engine bridge."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from services.native_bridge import (
    NativeBridgeError,
    resolve_native_binary,
    run_native_handshake,
)


class NativeBridgeTests(unittest.TestCase):
    def test_disallowed_binary_rejected(self) -> None:
        with self.assertRaises(NativeBridgeError) as ctx:
            resolve_native_binary("sh")
        self.assertEqual(ctx.exception.code, "disallowed_binary")

    def test_handshake_success_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "engine_cli"
            bin_path.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                "print(json.dumps({'schema_version': 1, 'engine': 'rust', 'version': '0.2.0'}))\n",
                encoding="utf-8",
            )
            os.chmod(bin_path, stat.S_IRWXU)
            resolved = resolve_native_binary("engine_cli", native_dir=tmp)
            payload = run_native_handshake(resolved)
            self.assertEqual(payload["schema_version"], 1)

            # Mismatched schema_version -> schema_mismatch
            bin_path.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                "print(json.dumps({'schema_version': 999}))\n",
                encoding="utf-8",
            )
            with self.assertRaises(NativeBridgeError) as ctx:
                run_native_handshake(resolved)
            self.assertEqual(ctx.exception.code, "schema_mismatch")


if __name__ == "__main__":
    unittest.main()
