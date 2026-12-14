"""Tests for CLI active-testing authorization, mandatory scope gating, and audit logs."""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MAIN_PY = REPO_ROOT / "main.py"
if str(REPO_ROOT / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python"))

import platform_service  # noqa: E402


class _QuietOkHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        body = b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()


class ActiveGatingTests(unittest.TestCase):
    """Verify active CLI subcommands fail closed and passive commands stay friction-free."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="sectk_active_gate_")
        self.tmp_path = Path(self._tmp.name)
        self.audit_db = self.tmp_path / "audit.db"
        self.data_dir = self.tmp_path / "data"
        self.results_dir = self.tmp_path / "results"
        self.scope_file = self.tmp_path / "scope.json"
        self.scope_file.write_text(
            json.dumps(
                {
                    "allow": [
                        "127.0.0.1",
                        "allowed.example.test",
                        "*.allowed.example.test",
                    ],
                    "deny": [
                        "denied.allowed.example.test",
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("SECTOOLKIT_SCOPE_POLICY", None)
        env.pop("SECTOOLKIT_SCOPE_ENABLED", None)
        env["SECTOOLKIT_DATA_DIR"] = str(self.data_dir)
        env["SECTOOLKIT_RESULTS_DIR"] = str(self.results_dir)
        env["SECTOOLKIT_CONFIG_DIR"] = str(self.tmp_path / "cfg")
        env["SECTOOLKIT_PLATFORM_DB"] = str(self.audit_db)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(MAIN_PY), *args],
            cwd=str(self.tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def _assert_clean_refusal(self, proc: subprocess.CompletedProcess[str]) -> str:
        self.assertNotEqual(proc.returncode, 0, f"Expected non-zero exit, got stdout={proc.stdout!r}")
        combined = f"{proc.stdout}\n{proc.stderr}"
        self.assertNotIn("Traceback (most recent call last)", combined)
        self.assertIn("Active testing refused", combined)
        return combined

    def test_active_subcommands_refuse_without_authorized_by(self) -> None:
        cases: tuple[tuple[str, ...], ...] = (
            ("active", "http://127.0.0.1:8080/item?id=1"),
            ("hunt", "allowed.example.test", "--active"),
            ("fuzz", "http://127.0.0.1:8080"),
            ("ports", "127.0.0.1"),
            ("subdomain", "allowed.example.test", "--resolve"),
            ("audit", "http://127.0.0.1:8080"),
        )
        for argv in cases:
            with self.subTest(argv=argv):
                proc = self._run_cli(*argv, "--scope-file", str(self.scope_file))
                msg = self._assert_clean_refusal(proc)
                self.assertEqual(proc.returncode, 11)
                self.assertIn("--authorized-by", msg)

    def test_active_subcommands_refuse_when_scope_missing(self) -> None:
        for argv in (
            ("active", "http://127.0.0.1:8080/item?id=1"),
            ("hunt", "allowed.example.test", "--active"),
            ("fuzz", "http://127.0.0.1:8080"),
            ("ports", "127.0.0.1"),
            ("subdomain", "allowed.example.test", "--resolve"),
        ):
            with self.subTest(argv=argv):
                proc = self._run_cli(*argv, "--authorized-by", "Alice Operator / SEC-100")
                msg = self._assert_clean_refusal(proc)
                self.assertEqual(proc.returncode, 5)
                self.assertIn("scope", msg.lower())

    def test_active_subcommand_refuses_out_of_scope_target_and_audits_denial(self) -> None:
        proc = self._run_cli(
            "active",
            "http://198.51.100.25/search?q=test",
            "--authorized-by",
            "Alice Operator / SEC-101",
            "--scope-file",
            str(self.scope_file),
        )
        msg = self._assert_clean_refusal(proc)
        self.assertEqual(proc.returncode, 3)
        self.assertIn("scope", msg.lower())

        svc = platform_service.PlatformService(str(self.audit_db))
        events = svc.audit_list(limit=20)
        actions = [event.action for event in events]
        self.assertIn("scope.denied", actions)
        self.assertTrue(svc.audit_verify()["ok"])

    def test_passive_commands_continue_without_authorized_by(self) -> None:
        proc_pw = self._run_cli("passwd", "--password", "Correct-Horse-Battery-Staple-99!")
        self.assertEqual(proc_pw.returncode, 0, proc_pw.stderr)

        with socketserver.TCPServer(("127.0.0.1", 0), _QuietOkHandler) as httpd:
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                out_json = self.tmp_path / "waf.json"
                proc_waf = self._run_cli(
                    "waf",
                    f"http://127.0.0.1:{port}",
                    "--out",
                    str(out_json),
                )
                self.assertEqual(proc_waf.returncode, 0, proc_waf.stderr)
                self.assertTrue(out_json.exists())

                sub_out = self.tmp_path / "subs.json"
                proc_sub = self._run_cli(
                    "subdomain",
                    "example.invalid",
                    "--no-crt",
                    "--out",
                    str(sub_out),
                )
                self.assertEqual(proc_sub.returncode, 0, proc_sub.stderr)
                self.assertTrue(sub_out.exists())
            finally:
                httpd.shutdown()

    def test_authorized_in_scope_active_command_writes_verified_audit_trail(self) -> None:
        with socketserver.TCPServer(("127.0.0.1", 0), _QuietOkHandler) as httpd:
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                out_json = self.tmp_path / "active_out.json"
                proc = self._run_cli(
                    "active",
                    f"http://127.0.0.1:{port}/item?id=1",
                    "--type",
                    "xss",
                    "--max",
                    "1",
                    "--delay",
                    "0.01",
                    "--skip-timebased",
                    "--out",
                    str(out_json),
                    "--authorized-by",
                    "Jane Doe / ENG-2026-77",
                    "--scope-file",
                    str(self.scope_file),
                )
                self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
                self.assertTrue(out_json.exists())
            finally:
                httpd.shutdown()

        svc = platform_service.PlatformService(str(self.audit_db))
        events = svc.audit_list(limit=20)
        started = [e for e in events if e.action == "scan.started"]
        checked = [e for e in events if e.action == "scope.checked"]
        self.assertGreaterEqual(len(started), 1)
        self.assertGreaterEqual(len(checked), 1)
        self.assertEqual(started[0].actor, "Jane Doe / ENG-2026-77")
        self.assertEqual(started[0].metadata.get("subcommand"), "active")
        self.assertEqual(started[0].metadata.get("operator_ref"), "Jane Doe / ENG-2026-77")
        chain = svc.audit_verify()
        self.assertTrue(chain["ok"], chain)


if __name__ == "__main__":
    unittest.main()
