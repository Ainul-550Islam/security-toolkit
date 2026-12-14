"""Packaging, repository hygiene, config parity, and demo-seeder tests."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_repo_hygiene  # noqa: E402
import seed_demo  # noqa: E402

from api.http import WSGIApplication  # noqa: E402
from api.middleware import SafeSlidingWindowLimiter  # noqa: E402
from api.router import build_default_services  # noqa: E402
from core.version import VERSION  # noqa: E402


class PackagingAndHygieneTests(unittest.TestCase):
    """Verify sell-readiness packaging, hygiene script, metadata sync, and seeder."""

    def test_repo_hygiene_script_exits_zero_on_workspace(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "check_repo_hygiene.py")],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")

    def test_repo_hygiene_detects_prohibited_artifacts_in_synthetic_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sectk_hygiene_") as tmp:
            root = Path(tmp)
            self.assertEqual(check_repo_hygiene.check_repository(root), [])

            (root / "leaked.key").write_text("secret", encoding="utf-8")
            (root / ".env").write_text("SECTOOLKIT_ENV=development\n", encoding="utf-8")
            (root / "MasterPrompt_dump.md").write_text("dump", encoding="utf-8")
            (root / "uploads").mkdir()
            (root / "results").mkdir()
            (root / "compiled.bin").write_bytes(b"\x7fELF\x02\x01\x01\x00")

            violations = check_repo_hygiene.check_repository(root)
            joined = "\n".join(violations)
            self.assertIn("leaked.key", joined)
            self.assertIn(".env", joined)
            self.assertIn("MasterPrompt_dump.md", joined)
            self.assertIn("uploads/", joined)
            self.assertIn("results/", joined)
            self.assertIn("compiled.bin", joined)

    def test_license_and_third_party_notices_present_and_substantive(self) -> None:
        license_file = REPO_ROOT / "LICENSE"
        notices_file = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
        self.assertTrue(license_file.is_file(), "LICENSE must exist at repo root")
        self.assertTrue(notices_file.is_file(), "THIRD_PARTY_NOTICES.md must exist at repo root")

        license_text = license_file.read_text(encoding="utf-8")
        self.assertGreater(len(license_text.strip()), 200)
        self.assertTrue(license_text.splitlines()[0].startswith("OWNER:"))

        notices_text = notices_file.read_text(encoding="utf-8")
        # Every pin in requirements.txt (package + version) must appear in THIRD_PARTY_NOTICES.md.
        req_lines = [
            ln.strip()
            for ln in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(req_lines), 3)
        for pin in req_lines:
            pkg, ver = pin.split("==", 1)
            self.assertIn(pkg.strip(), notices_text, f"Missing Python dep {pkg!r} in THIRD_PARTY_NOTICES.md")
            self.assertIn(ver.strip(), notices_text, f"Missing version {ver!r} for {pkg!r} in THIRD_PARTY_NOTICES.md")

        # Every production package in web/package-lock.json must appear in THIRD_PARTY_NOTICES.md.
        lock_data = json.loads((REPO_ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
        for key, meta in lock_data.get("packages", {}).items():
            if not key or meta.get("dev", False):
                continue
            npm_pkg = key.removeprefix("node_modules/")
            npm_ver = str(meta.get("version", ""))
            self.assertIn(npm_pkg, notices_text, f"Missing npm prod dep {npm_pkg!r} in THIRD_PARTY_NOTICES.md")
            self.assertIn(npm_ver, notices_text, f"Missing version {npm_ver!r} for {npm_pkg!r} in THIRD_PARTY_NOTICES.md")

        self.assertIn("cve_mini_db.json", notices_text)
        self.assertIn("templates/", notices_text)
        self.assertIn("NEEDS OWNER REVIEW", notices_text)

    def test_pyproject_version_and_python_requirement_match_canonical_sources(self) -> None:
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        dynamic_fields = project.get("dynamic", [])
        if "version" in dynamic_fields:
            attr = pyproject["tool"]["setuptools"]["dynamic"]["version"]["attr"]
            self.assertEqual(attr, "core.version.VERSION")
        else:
            self.assertEqual(project["version"], VERSION)

        py_version_file = (REPO_ROOT / ".python-version").read_text(encoding="utf-8").strip()
        self.assertIn(py_version_file, project["requires-python"])
        self.assertEqual(project["license"], {"file": "LICENSE"})

    def test_env_example_covers_all_settings_env_reads(self) -> None:
        settings_src = (REPO_ROOT / "config" / "settings.py").read_text(encoding="utf-8")
        # Extract f"{p}NAME" reads in load_settings().
        suffixes = set(re.findall(r'f"\{p\}([A-Z0-9_]+)"', settings_src))
        self.assertGreaterEqual(len(suffixes), 10)
        expected_vars = {f"SECTOOLKIT_{suffix}" for suffix in suffixes}

        env_example_text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        documented_vars = set(
            re.findall(r"^\s*#?\s*([A-Z][A-Z0-9_]+)=", env_example_text, flags=re.MULTILINE)
        )
        missing = expected_vars - documented_vars
        self.assertEqual(
            missing,
            set(),
            f".env.example is missing config/settings.py variable(s): {sorted(missing)}",
        )

    def test_container_and_build_manifests_have_secure_defaults(self) -> None:
        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("npm ci", dockerfile)
        self.assertIn("npm run build", dockerfile)
        self.assertIn("SECTOOLKIT_ENV=production", dockerfile)
        self.assertIn("/api/v1/livez", dockerfile)
        self.assertRegex(dockerfile, r"(?m)^USER\s+10001:10001\s*$")
        self.assertNotIn("0.0.0.0", dockerfile)  # noqa: S104 - asserting absence of all-interface bind

        compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("/api/v1/readyz", compose)
        self.assertIn("proxy:", compose)
        self.assertIn("api:", compose)
        self.assertIn("env_file:", compose)
        self.assertIn("read_only: true", compose)
        # Ensure compose has no inline secret/token/password/key values.
        for env_key, env_val in re.findall(r"^\s+([A-Z0-9_]+):\s*(.+?)\s*$", compose, flags=re.MULTILINE):
            if any(word in env_key for word in ("SECRET", "TOKEN", "PASSWORD", "KEY")):
                self.assertTrue(
                    env_val.startswith("${") and env_val.endswith(":-}"),
                    f"Inline secret/key value prohibited in docker-compose.yml: {env_key}={env_val}",
                )

        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        for target in (
            "install:",
            "lint:",
            "typecheck:",
            "test:",
            "test-fast:",
            "web-build:",
            "docker-build:",
            "compose-up:",
            "compose-down:",
            "demo-seed:",
            "clean:",
        ):
            self.assertIn(target, makefile)

    def test_seed_demo_is_idempotent_and_refuses_production(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sectk_seed_") as tmp:
            tmp_path = Path(tmp)
            db_file = tmp_path / "demo.db"

            # 1. Must refuse SECTOOLKIT_ENV=production before creating records.
            prod_env = os.environ.copy()
            prod_env["SECTOOLKIT_ENV"] = "production"
            prod_env["SECTOOLKIT_DATA_DIR"] = str(tmp_path / "data")
            prod_env["SECTOOLKIT_RESULTS_DIR"] = str(tmp_path / "results")
            proc_prod = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "seed_demo.py"), "--db", str(db_file)],
                cwd=str(tmp_path),
                env=prod_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertNotEqual(proc_prod.returncode, 0)
            self.assertIn("production", proc_prod.stderr.lower())
            self.assertFalse(db_file.exists())

            # 2. Running twice in development must succeed and produce identical counts.
            dev_env = os.environ.copy()
            dev_env["SECTOOLKIT_ENV"] = "development"
            first = seed_demo.seed_demo_database(db_file, environ=dev_env)
            second = seed_demo.seed_demo_database(db_file, environ=dev_env)
            self.assertEqual(first["counts"], second["counts"])
            self.assertEqual(first["counts"]["organizations"], 1)
            self.assertEqual(first["counts"]["projects"], 1)
            self.assertEqual(first["counts"]["scans"], 1)
            self.assertEqual(first["counts"]["findings"], 10)
            self.assertGreaterEqual(first["counts"]["assets"], 1)
            self.assertIn("DEMO DATA", first["org_name"])
            self.assertIn("DEMO DATA", first["project_name"])

    def test_wsgi_proxy_header_trust_loopback_only_and_static_spa_serving(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sectk_wsgi_") as tmp:
            tmp_path = Path(tmp)
            static_dir = tmp_path / "dist"
            static_dir.mkdir()
            (static_dir / "index.html").write_text("<!doctype html><title>SecuToolkit</title>", encoding="utf-8")

            services = build_default_services(db_path=tmp_path / "app.db")
            app = WSGIApplication(
                services,
                require_tls=True,
                rate_limiter=SafeSlidingWindowLimiter(limit=100),
                trust_proxy_headers=True,
                static_dir=static_dir,
            )
            try:
                def call(path: str, *, remote_addr: str, proto_header: str = "") -> tuple[int, dict[str, str], bytes]:
                    env: dict[str, Any] = {
                        "REQUEST_METHOD": "GET",
                        "PATH_INFO": path,
                        "QUERY_STRING": "",
                        "CONTENT_LENGTH": "0",
                        "REMOTE_ADDR": remote_addr,
                        "wsgi.url_scheme": "http",
                        "wsgi.input": io.BytesIO(b""),
                    }
                    if proto_header:
                        env["HTTP_X_FORWARDED_PROTO"] = proto_header
                    captured: dict[str, Any] = {}

                    def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
                        captured["status"] = int(status.split(" ", 1)[0])
                        captured["headers"] = {k.lower(): v for k, v in headers}

                    raw = b"".join(app(env, start_response))
                    return captured["status"], captured["headers"], raw

                # Non-loopback peer cannot spoof X-Forwarded-Proto.
                st_spoof, _, _ = call("/api/v1/livez", remote_addr="198.51.100.9", proto_header="https")
                self.assertEqual(st_spoof, 426)

                # Loopback reverse proxy with X-Forwarded-Proto: https succeeds.
                st_ok, _, _ = call("/api/v1/livez", remote_addr="127.0.0.1", proto_header="https")
                self.assertEqual(st_ok, 200)

                # Built SPA index.html is served on "/" and extensionless routes, while traversal 404s.
                st_spa, hdr_spa, body_spa = call("/dashboard", remote_addr="127.0.0.1", proto_header="https")
                self.assertEqual(st_spa, 200)
                self.assertIn("text/html", hdr_spa.get("content-type", ""))
                self.assertIn(b"SecuToolkit", body_spa)

                st_trav, _, _ = call("/../demo.db", remote_addr="127.0.0.1", proto_header="https")
                self.assertEqual(st_trav, 404)
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
