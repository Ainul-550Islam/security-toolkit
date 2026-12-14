# Changelog

Notable changes to the repository are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) while `0.x` marks
pre-1.0 development.

## [0.2.0] - 2026-11-26

### Added

* **Licensing & provenance:** Root `LICENSE` (evaluation-only proprietary
  template with owner header) and `THIRD_PARTY_NOTICES.md` documenting pinned
  Python/frontend runtime dependencies plus data/template/API provenance.
* **Repository hygiene gate:** `scripts/check_repo_hygiene.py` and
  `tests/test_packaging.py` rejecting committed private keys, `.env` files,
  prompt dumps, `uploads/`, `results/`, and compiled binaries.
* **Active-testing CLI gating:** `main.py` now gates `active`, `hunt --active`,
  `fuzz`, `ports`, `subdomain --resolve`/`--brute`/`--wordlist`, and `audit`
  behind `--authorized-by`, mandatory `python/scope.py` allow/deny policy
  checks, and hash-chained SQLite `AuditEvent` logging; documented in
  `docs/ACTIVE_TESTING_POLICY.md` and verified by `tests/test_active_gating.py`.
* **Containerized deployment & demo seeder:** Multi-stage non-root read-only
  `Dockerfile` (Node 20 Vite build + Python 3.11 slim runtime), `.dockerignore`,
  `docker-compose.yml` with Caddy TLS termination (`infra/docker/Caddyfile`),
  `scripts/gen_dev_tls.sh` (`.dev-certs/`, gitignored), idempotent
  `scripts/seed_demo.py` + `scripts/demo_data/demo_scan_results.json` (refuses
  `SECTOOLKIT_ENV=production`), `Makefile`, `.github/workflows/ci.yml`, and
  `docs/DEPLOYMENT.md`.
* **WSGI reverse-proxy & SPA support:** Opt-in loopback-only
  `SECTOOLKIT_TRUST_PROXY_HEADERS` and `SECTOOLKIT_STATIC_DIR` SPA asset
  serving via `core.paths.safe_join` in `config/settings.py` and `api/http.py`.
* **Claim consistency & docs tests:** `docs/CLAIMS_AND_SCOPE.md` and
  `tests/test_docs_claims.py` ensuring `README.md`, `SECURITY.md`, and policy
  documents remain aligned without stale test counts or contradictory claims.

### Changed

* **Runtime-generated test keys:** `tests/test_identity.py` now generates its
  2048-bit RSA keypair and self-signed X.509 certificate in a temporary
  directory at runtime via `pyca/cryptography` instead of reading committed key
  fixtures under `tests/fixtures/`.
* **Strict static checks & metadata sync:** Synced `pyproject.toml` dynamic
  version (`core.version.VERSION` = `0.2.0`), `requires-python = ">=3.11"` with
  `.python-version`, strict `mypy` across `core config interfaces services api`
  (fixing a `max()` single-arg bug in `services/rate_limit_service.py`), strict
  `ruff` across `core config interfaces services api schemas native scripts`,
  and wired all 31 test modules into `tests/run_tests.py`.
* **Documentation reconciliation:** Rewrote top of `README.md` in English first
  with Docker Compose quickstart and honest limits while preserving Bengali
  phase documentation under *Detailed phase docs*, and reconciled `SECURITY.md`
  with active-testing gating.

### Removed

* Deleted committed RSA test keys (`tests/fixtures/p8test.key`,
  `tests/fixtures/p8test.pub`), prompt source dumps (`MasterPrompt*`,
  `Prompt2*`, `uploads/`), root scratch scan artifact (`ing_demo.json`), and
  pre-compiled Rust binaries (`rust/port_scanner`, `rust/dir_fuzzer`).

## [0.1.0] - 2026-09-29

### Added — PART 01: Enterprise Foundation & Clean Architecture Base

* `core/` package: domain constants and enums, typed error hierarchy with safe
  public serialization, injectable UTC clock, trace/correlation identifiers,
  explicit `Result` type, traversal-safe path handling, structured JSON logging
  with field-name and value-pattern redaction, version metadata.
* `config/` package: typed environment-driven `Settings` with fail-closed
  parsing and production safety invariants (refuses `0.0.0.0` bind without opt
  in, refuses debug/disabled-auth/disabled-TLS in production), deterministic
  feature flags (all off by default).
* `interfaces/` package: `Engine` / `ScanTarget` / `ScanExecution` contracts for
  Python and native engines; `StorageBackend` / `KeyValueStore`; `SecretProvider`
  with an environment-backed implementation and explicit non-claims for
  Vault/KMS.
* `services/` package: `EngineRegistry` modelling unavailable/degraded engines
  explicitly; `HealthService` separating liveness from readiness;
  `CapabilityService` reporting only registered capabilities.
* `api/v1/` package: transport-agnostic handlers for `/livez`, `/readyz`,
  `/health`, `/metadata`, `/version`, `/capabilities`, `/features`.
* `schemas/`: versioned JSON Schemas (`v1`) for events, findings and health
  reports.
* `native/rust` and `native/cpp`: Cargo workspace (`engine_core`) and CMake
  library (`sectoolkit_core`) scaffolds with smoke tests.
* Governance and operational baseline: `.editorconfig`, `.python-version`,
  `.env.example`, `pyproject.toml`, `requirements-dev.txt`, `SECURITY.md`,
  architecture and security documentation under `docs/`, `infra/` placeholders.
* Foundation test suites: `test_foundation_runtime`, `test_configuration`,
  `test_engine_registry`, `test_schemas`, `test_security_baseline`.

### Changed

* Renamed `python/platform.py` to `python/platform_service.py` so adding
  `python/` to `sys.path` no longer shadows Python's standard-library
  `platform` module. All internal imports updated.
* Fixed duplicate `def cmd_report` definition in `main.py` where the Phase-6
  snapshot-report handler silently shadowed the PDF-report handler, breaking
  the documented `main.py report --json ...` command.
* Hardened `.gitignore` against committing keys, `.env` files, SQLite databases
  and build artefacts.
