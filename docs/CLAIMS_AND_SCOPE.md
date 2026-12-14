# Claims and Scope

This document records the verified scope of SecuToolkit's validation, API, and Web UI deliverables:

- **Offline-First & Fail-Closed**: All unit, contract, and API integration tests run offline without external network access. Unknown integration states normalize fail-closed to `UNAVAILABLE`, and `test_stub` connectors always report `NOT_CONFIGURED`.
- **No Fabricated Live Runs**: `evidence/live/README.md` contains no fabricated or mocked live validation runs. Live provider harnesses in `tests/live/` are opt-in via `LIVE_PROVIDERS`.
- **Redaction & Integrity**: Validation reports and audit trails mask raw account/subscription/project identifiers using deterministic salted hashes and chain entries with SHA-256.
- **API & Web**: `/api/v1/healthz` exposes state-only integration counts without tenant identifiers or secrets.
- **PostgreSQL Backend (`services/db_postgres.py`, `services/db_dialect.py`)**: Implemented and unit-tested (`tests/test_db_dialect.py`, `tests/test_db_backend_contract.py`); live Postgres integration **not verified** in this sandbox (`SECTOOLKIT_TEST_POSTGRES_URL` unset, `psql`/Postgres server unavailable).
- **Shared Rate Limiter (`services/rate_limit_redis.py`)**: Implemented and tested with an offline fake Redis double (`tests/test_rate_limit_shared.py`); live Redis integration **not verified** in this sandbox (`SECTOOLKIT_TEST_REDIS_URL` unset, `redis-server` unavailable).
- **Native Engines (`services/native_bridge.py`, `scripts/build_native.sh`)**: Subprocess handshake bridge implemented and unit-tested (`tests/test_native_bridge.py`); Rust/C++ compilation **not verified** in this sandbox (`cargo`/`cmake`/`ctest` not installed).
- **Benchmarks (`docs/BENCHMARKS.md`)**: Not measured.
- **Compliance Mapping (`services/compliance_catalog.py`, `services/compliance_mapping_service.py`)**: Implemented — mapping accuracy needs owner/expert review (`title_verified: false` controls flagged).
- **White-Label Branding (`services/branding_service.py`)**: Implemented and unit-tested (`tests/test_branding_service.py`).
- **Offline Licence Verification (`services/license_service.py`)**: Implemented and unit-tested (`tests/test_license_service.py`).
- **SBOM & Handover (`scripts/generate_sbom.py`, `scripts/build_handover_package.py`)**: Implemented and tested (`tests/test_sbom_and_handover.py`).
