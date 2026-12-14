# Deployment & Evaluation Operations Guide

This guide walks through deploying a single-node evaluation or internal
instance of **SecuToolkit** using Docker Compose, managing TLS termination,
seeding labeled evaluation data, backing up SQLite state, and rotating
encryption keys.

---

## 1. Prerequisites

* Linux or macOS host with:
  * Docker Engine 24+ and Docker Compose v2 (`docker compose version`)
  * `openssl` (for local self-signed evaluation certificates)
  * Python 3.11+ (optional on the host if running `scripts/seed_demo.py` or CLI tools outside Docker)
* Review [`LICENSE`](../LICENSE), [`SECURITY.md`](../SECURITY.md), and
  [`docs/CLAIMS_AND_SCOPE.md`](CLAIMS_AND_SCOPE.md) before deployment.

---

## 2. Five-Minute Docker Compose Setup

### Step 1 — Create `.env` (optional overrides, never committed)

```bash
cp .env.example .env
```

Generate a 32-byte AES-256 envelope key and an optional operator diagnostics
token if you plan to store encrypted integration secrets or query
`/api/v1/admin/*`:

```bash
python3 -c "import base64, os; print('SECURITY_TOOLKIT_ENCRYPTION_ACTIVE_KEY_ID=k1'); print('SECURITY_TOOLKIT_ENCRYPTION_KEY_k1=' + base64.b64encode(os.urandom(32)).decode())"
```

Add those variables to `.env` (keep `chmod 600 .env`). No secrets are hardcoded
in `Dockerfile` or `docker-compose.yml`.

### Step 2 — Generate Local Evaluation TLS Certificates

`SECTOOLKIT_ENV=production` requires HTTPS (`SECTOOLKIT_TLS_REQUIRED=true`) and
forbids binding the Python process to `0.0.0.0`. For local evaluation, generate
a self-signed certificate into `./.dev-certs/` (gitignored):

```bash
sh scripts/gen_dev_tls.sh
```

### Step 3 — Build and Start the Stack

```bash
docker compose up --build -d
```

Architecture started by `docker-compose.yml`:
* **`proxy` (`caddy:2.8-alpine`)**: Publishes `127.0.0.1:8443`, terminates TLS
  using `./.dev-certs/tls.{crt,key}`, sets `X-Forwarded-Proto: https`, and
  forwards to `127.0.0.1:8000`.
* **`api` (`Dockerfile`)**: Multi-stage image serving both the `/api/v1/*` WSGI
  application and the compiled React SPA (`web/dist`). Runs as non-root UID/GID
  `10001:10001` with `read_only: true` root filesystem, all Linux capabilities
  dropped, and persistent state mounted at `/var/lib/security-toolkit`.

### Step 4 — Verify Liveness, Readiness, and Web UI

```bash
curl -k https://127.0.0.1:8443/api/v1/livez
curl -k https://127.0.0.1:8443/api/v1/readyz
```

Open `https://127.0.0.1:8443/` in a browser (accepting the local dev
certificate warning during local evaluation) to load the web UI.

### Step 5 — Seed Optional Demo Evaluation Data

To populate one tenant, one project, assets, one scan, and ten findings clearly
labeled **`DEMO DATA`** (refused automatically if `SECTOOLKIT_ENV=production`):

```bash
docker compose exec -e SECTOOLKIT_ENV=development api python scripts/seed_demo.py
```

Or on a local Python host:

```bash
make demo-seed
```

---

## 3. Replacing `.dev-certs` with Real TLS Certificates

Never use `scripts/gen_dev_tls.sh` certificates for shared or internet-facing
deployments. Choose one of two patterns:

1. **Managed certificates mounted into Caddy:** Place your CA-issued fullchain
   PEM at `.dev-certs/tls.crt` and private key (`0600`) at `.dev-certs/tls.key`,
   or replace `infra/docker/Caddyfile` with a domain block using ACME / internal
   PKI.
2. **External enterprise ingress / ALB / Nginx:** Terminate TLS upstream and
   forward to a local sidecar/reverse proxy on loopback (`127.0.0.1:8000`). Note
   that `SECTOOLKIT_TRUST_PROXY_HEADERS=true` deliberately honors
   `X-Forwarded-Proto` **only** when `REMOTE_ADDR` is `127.0.0.1` or `::1`; an
   external load balancer on another host cannot spoof `X-Forwarded-Proto`
   directly to the Python container.

---

## 4. SQLite Persistence, Single-Writer Constraint & Backups

* **Storage engine:** All platform state (organizations, projects, users, RBAC,
  sessions, scans, findings, remediation tickets, idempotency keys, and the
  hash-chained `audit_events` ledger) is stored in a single SQLite database in
  WAL mode (`/var/lib/security-toolkit/data/platform.db` inside the `api`
  volume).
* **Single-writer constraint:** SQLite allows concurrent readers alongside **one
  writer at a time** on local POSIX storage. Do **not** mount the SQLite volume
  over NFS/SMB/EFS and do **not** run multiple writer replicas against the same
  file.
* **Online consistent backup:** Use SQLite's native `.backup` API rather than
  `cp` while the service is running:

  ```bash
  docker compose exec api python -c "
  import sqlite3
  src = sqlite3.connect('/var/lib/security-toolkit/data/platform.db')
  dst = sqlite3.connect('/tmp/platform-backup.db')
  with dst:
      src.backup(dst)
  dst.close()
  src.close()
  "
  docker compose cp api:/tmp/platform-backup.db ./platform-backup-$(date -u +%Y%m%dT%H%M%SZ).db
  ```

* **Audit chain verification after restore:**

  ```bash
  python3 main.py platform audit-verify --db ./platform-backup-<timestamp>.db
  ```

---

## 5. Encryption Key Rotation

`services/key_management.py` supports multi-key decryption rings via
environment variables:

1. Generate a new 32-byte base64 key, e.g. `SECURITY_TOOLKIT_ENCRYPTION_KEY_k2`.
2. Keep the previous key (`SECURITY_TOOLKIT_ENCRYPTION_KEY_k1`) in the
   environment so existing ciphertext envelopes (`key_id="k1"`) remain
   decryptable.
3. Update `SECURITY_TOOLKIT_ENCRYPTION_ACTIVE_KEY_ID=k2` and restart the `api`
   service so all newly encrypted records use `k2`.
4. Re-encrypt stored records before retiring `k1`.

---

## 6. Explicit Deployment Limits (What Is NOT Supported)

* **No horizontal multi-replica / HA clustering:** PostgreSQL, Redis, and
  distributed job queues are **not implemented** in `0.2.0`.
* **Stdlib WSGI transport:** `python -m api.http` runs Python's standard-library
  `wsgiref` server behind Caddy. For higher concurrency on a single node, mount
  `api.http:application` under a single-node WSGI server (`gunicorn` / `uwsgi`)
  behind the same loopback TLS proxy while respecting SQLite's single-writer
  semantics.
* **Kubernetes manifests (`infra/kubernetes/`):** Documented architecture only;
  production Helm/Kustomize manifests are not shipped in `0.2.0`.
