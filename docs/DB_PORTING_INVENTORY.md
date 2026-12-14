# Database Porting Inventory (SQLite → Postgres)

Generated from repository inspection of `services/`, `python/`, `api/`, `scripts/`, and `tests/`.

## 1. Direct `sqlite3` Imports

| File | Line | Usage | Status / Target |
| --- | --- | --- | --- |
| `services/customer_resource_service.py` | 13 | Exception/connection typing | Route through `services/database.py` backend |
| `python/store.py` | 20 | Canonical `Database` SQLite connection | Route through `services/db_sqlite.py` / `open_backend()` |
| `python/federation.py` | 50 | `sqlite3.IntegrityError` / direct queries | Route through backend abstraction |
| `python/integrations.py` | 73 | `sqlite3.IntegrityError` / direct queries | Route through backend abstraction |
| `python/dashboard.py` | 579, 639, 776, 842, 899, 987, 1237, 1320 | Read-only panel queries | Route through backend abstraction |
| `tests/test_security.py` | 18 | Test fixture setup | Allowlisted test module |
| `tests/test_foundation.py` | 14 | Test fixture setup | Allowlisted test module |
| `tests/test_cloud_security.py` | 19 | Test fixture setup | Allowlisted test module |
| `tests/test_orchestration.py` | 24 | Test fixture setup | Allowlisted test module |

## 2. SQLite-Specific SQL Constructs

| Construct | Locations | Postgres Equivalent | Risk |
| --- | --- | --- | --- |
| `?` parameter placeholders | All `services/` and `python/` SQL | `%s` (translated by `PostgresDialect`) | High (syntax error on Postgres) |
| `INSERT OR IGNORE INTO ...` | `services/asset_service.py:162`, `python/risk.py:288`, `python/platform_service.py:187,400,481`, `python/identity.py:319,367`, `python/events.py:75`, `python/alerts.py`, `python/correlate.py`, `python/monitor.py`, `python/reporting.py`, `python/remedy.py`, `python/devsecops.py` | `INSERT INTO ... ON CONFLICT DO NOTHING` | High |
| `INSERT OR REPLACE INTO ...` | `python/reporting.py:1239`, `python/identity.py:440` | `INSERT INTO ... ON CONFLICT (...) DO UPDATE SET ...` | High |
| `ORDER BY rowid DESC` / `ORDER BY rowid` | `services/audit_service.py:193`, `python/platform_service.py:514,564,591`, `python/remedy.py:345`, `python/diffs.py:123,313`, `python/federation.py:935,1659,1665`, `python/devsecops.py:1551` | Explicit `created_at` / `seq` / `id` ordering (or `ctid` / `BIGSERIAL` seq) | Medium |
| `PRAGMA foreign_keys / journal_mode / busy_timeout` | `python/store.py:1848-1850` | Connection-level defaults (`SET statement_timeout`, native FK enforcement) | Low |
| `PRAGMA table_info(<table>)` | `python/data_governance.py:1991` | `information_schema.columns` via dialect | Medium |
| `cur.lastrowid` | `python/store.py:1885` | `RETURNING id` on Postgres | Medium |
| `AUTOINCREMENT` | `python/store.py` DDL | `GENERATED ALWAYS AS IDENTITY` / `BIGSERIAL` | High |
