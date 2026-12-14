# Evaluation Demo Script

## 1. Seed Synthetic Demo Data

```bash
python3 scripts/seed_demo.py --db data/demo.db --reset
```

`scripts/seed_demo.py` is idempotent and refuses to run when `SECTOOLKIT_ENV=production`.

## 2. Start the API & Web UI

```bash
SECTOOLKIT_PLATFORM_DB=data/demo.db python3 -m api.http
```

In a separate terminal:

```bash
cd web && npm run dev
```

## 3. Walkthrough

1. Sign in with the seeded evaluation user.
2. Inspect Overview posture, Findings (`scripts/demo_data/findings_demo.json`), and Integrations health states (`OK`, `DEGRADED`, `NOT_CONFIGURED`).
3. Trigger `POST /api/v1/integrations/validate` and inspect the redacted, hash-chained audit trail via `POST /api/v1/tenants/{tenant_id}/audit-events/verify`.
