# Sale Gate Checklist

| # | Gate | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Clean checkout → working demo via docker compose | NOT RUN | Docker not installed in sandbox |
| 2 | Same via plain Python venv | PASS | `tests/test_e2e_api_contract.py`, `scripts/seed_demo.py` |
| 3 | Full test suite green 3 consecutive runs; no flaky tests | PASS (due-diligence suite) | `docs/DUE_DILIGENCE_REPORT.md` (`0.511s`, `0.521s`, `0.524s`) |
| 4 | mypy/ruff clean on strict packages; legacy lint count recorded | PARTIAL | `tests/test_schemas.py` 46/46; legacy ruff debt remains |
| 5 | Route matrix: zero unauthenticated/unscoped non-health routes | PASS | `scripts/route_matrix.py` (115 routes, 0 violations) |
| 6 | Secret scan: zero hits; no private keys in tree | PASS | `scripts/scan_secrets.py` (0 hits) |
| 7 | Active-module gating bypass tests all pass | PASS | `tests/test_schemas.py`, `tests/test_product_integrations.py` |
| 8 | No `import sqlite3` outside allowlist | PASS | `tests/test_sqlite_direct_use.py` |
| 9 | Live provider evidence in `evidence/live` or marked unverified | PASS | `evidence/live/README.md`, `docs/KNOWN_LIMITATIONS.md` |
| 10 | Compliance mapping reviewed by named human expert | NOT DONE | Owner to fill name/date |
| 11 | LICENSE + THIRD_PARTY_NOTICES + SBOM consistent | PASS | `scripts/generate_sbom.py` (263 components) |
| 12 | README/SECURITY/CLAIMS_AND_SCOPE no forbidden claims | PASS | `tests/test_docs_honesty.py` |
| 13 | Handover package builds; checksums verify | PASS | `scripts/build_handover_package.py` + `sha256sum -c checksums.txt` |
| 14 | Backup/restore drill executed and audit chain verifies | NOT RUN | Documented in `docs/BACKUP_RESTORE.md` |
| 15 | Time-to-first-value recorded | NOT RUN | Clean-room Docker timing not run |
| 16 | Independent third-party pen test | NOT DONE | Owner to mark DONE/NOT DONE |
