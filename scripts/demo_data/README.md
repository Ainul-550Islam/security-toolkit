# Curated Demo Data

This directory contains synthetic, clearly labeled evaluation fixtures for `scripts/seed_demo.py`:

- `demo_scan_results.json`: Base scanner result fixture used by `seed_demo_database()`.
- `findings_demo.json`: Curated multi-severity, multi-status findings validated against `schemas/finding.schema.json`.

All data is synthetic (`DEMO DATA`) and `scripts/seed_demo.py` refuses to run when `SECTOOLKIT_ENV=production`.
