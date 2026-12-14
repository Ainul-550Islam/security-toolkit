# Container & Reverse-Proxy Packaging (`infra/docker/`)

Container packaging lives at the repository root (`Dockerfile`, `.dockerignore`,
and `docker-compose.yml`) with TLS reverse-proxy configuration in
`infra/docker/Caddyfile`.

## Security Properties

* **Multi-stage build:** Stage 1 (`node:20-bookworm-slim`) runs `npm ci` and
  `npm run build` to produce static assets (`web/dist`). Stage 2
  (`python:3.11-slim-bookworm`) installs only pinned `requirements.txt`
  packages — Node.js, npm, compilers, `.git`, `tests/`, and `.env` files are
  excluded from the runtime image.
* **Non-root & read-only rootfs:** The `api` container runs as UID/GID
  `10001:10001` (`sectoolkit`) with `read_only: true`, `cap_drop: ["ALL"]`,
  `no-new-privileges:true`, and a single named volume mounted at
  `/var/lib/security-toolkit`.
* **TLS termination & loopback binding:** `config/settings.py` forbids binding
  `0.0.0.0` in `production` and enforces `SECTOOLKIT_TLS_REQUIRED=true`. In
  `docker-compose.yml`, the `proxy` service (`caddy:2.8-alpine`) terminates TLS
  on port `8443` using certificates from `./.dev-certs` (generated locally by
  `scripts/gen_dev_tls.sh`) and shares its network namespace with `api` so
  `api` binds strictly to `127.0.0.1:8000`.

See [`docs/DEPLOYMENT.md`](../../docs/DEPLOYMENT.md) for step-by-step setup,
certificate replacement, backup, and operational limits.
