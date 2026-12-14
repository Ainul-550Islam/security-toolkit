# Known Limitations

1. **Single-Node Default**: SQLite + in-process rate limiter (`LOCAL_PROCESS`) is the default; multi-worker deployments require PostgreSQL + Redis.
2. **Live Providers Unverified**: AWS, Azure, GCP, Jira, and Slack live validation harnesses exist (`tests/live/`) but have not been executed against live provider accounts in this environment.
3. **Postgres, Redis, Native Engines Unverified Live**: Implemented and unit-tested offline; live server/compiler execution was not run in this sandbox.
4. **Compliance Mapping**: Maps findings to control IDs (`evidence_present`, `gaps_found`, `not_assessed`) and does **not** certify compliance. ISO 27001:2022 Annex A titles carry `title_verified: false` pending owner review.
5. **Playwright E2E**: Blocked in this container due to missing `libnspr4.so` OS shared library.
