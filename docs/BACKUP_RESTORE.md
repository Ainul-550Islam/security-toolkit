# Backup and Restore Procedures

## SQLite (Single-Node)

Use SQLite's online backup API (`sqlite3.Connection.backup`) rather than raw file copy while writers are active:

```bash
python3 -c "import sqlite3; src=sqlite3.connect('data/platform.db'); dst=sqlite3.connect('data/backup.db'); src.backup(dst); dst.close(); src.close()"
```

## PostgreSQL

```bash
pg_dump --format=custom --no-owner --no-privileges "$SECTOOLKIT_DB_URL" -f backup.dump
pg_restore --clean --if-exists --dbname="$SECTOOLKIT_DB_URL" backup.dump
```

## Post-Restore Verification

Verify the tamper-evident audit hash chain after restore:

```bash
POST /api/v1/tenants/{tenant_id}/audit-events/verify
```
