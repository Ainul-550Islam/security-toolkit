# Buyer FAQ

- **Telemetry / Phone-Home**: None. All operations and optional offline Ed25519 licence checks run locally.
- **Compliance**: SecuToolkit maps technical findings to control IDs (`evidence_present`, `gaps_found`, `not_assessed`). It does not certify compliance.
- **Database**: SQLite is the zero-dependency default; PostgreSQL + Redis are supported via optional extras (`requirements-postgres.txt`).
- **Security Reporting**: See `SECURITY.md`.
