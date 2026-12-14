# Sell-Readiness Status (Prompts 1–4)

| Prompt | Scope | Status | Evidence / Notes |
| --- | --- | --- | --- |
| PROMPT 1 | Repo hygiene, schemas, strict `mypy`/`ruff`, `Dockerfile`, `docker-compose.yml`, CI | **Done** | `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `scripts/check_repo_hygiene.py` |
| PROMPT 2 | Live provider validation harnesses, API↔Web E2E, curated demo data | **Done** (Playwright E2E blocked by OS libs) | `services/cloud_*.py`, `tests/live/`, `tests/test_e2e_api_contract.py`, `scripts/seed_demo.py` |
| PROMPT 3 | Postgres backend, shared Redis rate limiter, native bridge, lint/ResourceWarning | **Partial** (offline/contract tests pass; live Postgres/Redis/Rust/C++ not run) | `services/db_dialect.py`, `services/db_sqlite.py`, `services/db_postgres.py`, `services/rate_limit_redis.py`, `services/native_bridge.py` |
| PROMPT 4 | Compliance catalog & mapping, white-label branding, offline licence, SBOM & handover | **Partial** (core services, schemas, routes, docs, SBOM/handover done; branded PDF wiring deferred) | `compliance/`, `services/{branding,compliance_catalog,compliance_mapping,license}_service.py`, `scripts/{generate_sbom,build_handover_package,make_license}.py` |
