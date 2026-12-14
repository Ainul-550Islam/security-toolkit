# Production Architecture

## Topology

- **Single-Node Default**: API WSGI server (`api.http`) + SQLite (`services/db_sqlite.py` via `python/store.py`) + in-process rate limiter (`LOCAL_PROCESS`).
- **Multi-Worker / Production Target**: Stateless API workers behind a reverse proxy + PostgreSQL (`services/db_postgres.py`, selected via `SECTOOLKIT_DB_URL`) + Redis shared rate limiter (`services/rate_limit_redis.py`, `SHARED`).
- **Native Engines**: Optional Rust/C++ CLI binaries discovered via `SECTOOLKIT_NATIVE_DIR` and invoked through `services/native_bridge.py` with schema-version handshake verification.

## Capacity Limits

- **Not measured** in this environment (see `docs/BENCHMARKS.md`).
