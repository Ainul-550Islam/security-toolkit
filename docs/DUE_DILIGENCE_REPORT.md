# Independent Technical Due-Diligence Report

## Environment
- OS: Linux (sandboxed container)
- Python: 3.13.18
- Node: v20.20.2 / npm 10.8.2
- Docker / Postgres / Redis / Rust / C++: Not installed in sandbox

## Automated Due-Diligence Checks
- `scripts/route_matrix.py`: Inspected **115 routes**; **0 violations** (all non-public routes require bearer auth + RBAC permission or `platformAdminKey`).
- `scripts/scan_secrets.py`: **0 secret hits** in repository.
- `scripts/check_links.py`: **0 broken markdown links**.
- `scripts/command_audit.py`: **99 documented shell commands** extracted.
- `scripts/stress_api.py`: **100 requests**, **0 errors**, **p95 = 36.45 ms** against `/api/v1/healthz`.

## Flakiness & Reliability (3 Consecutive Runs)
- Due-diligence suite (`test_route_matrix`, `test_no_secrets_in_tree`, `test_docs_links_and_commands`, `test_time_and_clock`, `test_regression_findings`):
  - Run 1: 6/6 passed (`0.511s`)
  - Run 2: 6/6 passed (`0.521s`)
  - Run 3: 6/6 passed (`0.524s`)

## Not Run in Sandbox
- `docker compose up` (Docker not installed)
- Live PostgreSQL & Redis integration tests (`psql`/`redis-server` not installed)
- Native Rust/C++ builds (`cargo`/`cmake`/`ctest` not installed)
- Playwright Chromium E2E (`libnspr4.so` missing in container)
