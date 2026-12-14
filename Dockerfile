# syntax=docker/dockerfile:1

# ===========================================================================
# Stage 1: Build static React + TypeScript web UI (`web/dist`)
# ===========================================================================
FROM node:20-bookworm-slim AS web-builder

WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
RUN npm run build

# ===========================================================================
# Stage 2: Minimal non-root Python 3.11 runtime serving API + built web UI
# ===========================================================================
FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Create dedicated unprivileged runtime user and writable state directory.
RUN groupadd --gid 10001 sectoolkit \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/security-toolkit --create-home --shell /usr/sbin/nologin sectoolkit \
    && mkdir -p /app /var/lib/security-toolkit/data /var/lib/security-toolkit/results /var/lib/security-toolkit/config \
    && chown -R 10001:10001 /var/lib/security-toolkit

WORKDIR /app

# Install pinned Python runtime dependencies only (no dev tools, no secrets).
COPY requirements.txt ./
RUN pip install --no-deps -r requirements.txt

# Copy application packages, declarative scan templates, and built web bundle.
COPY core ./core
COPY config ./config
COPY interfaces ./interfaces
COPY services ./services
COPY api ./api
COPY python ./python
COPY schemas ./schemas
COPY templates ./templates
COPY scripts/seed_demo.py ./scripts/seed_demo.py
COPY scripts/demo_data ./scripts/demo_data
COPY main.py cloudsec_cmd.py LICENSE THIRD_PARTY_NOTICES.md ./
COPY --from=web-builder /build/web/dist ./web/dist

RUN chown -R root:root /app && chmod -R a+rX /app

# Production defaults: loopback-only bind behind a co-located TLS proxy,
# read-only rootfs friendly with all mutable state under /var/lib/security-toolkit.
ENV SECTOOLKIT_ENV=production \
    SECTOOLKIT_BIND_HOST=127.0.0.1 \
    SECTOOLKIT_BIND_PORT=8000 \
    SECTOOLKIT_AUTH_REQUIRED=true \
    SECTOOLKIT_TLS_REQUIRED=true \
    SECTOOLKIT_DEBUG=false \
    SECTOOLKIT_TRUST_PROXY_HEADERS=true \
    SECTOOLKIT_WORKSPACE=/app \
    SECTOOLKIT_DATA_DIR=/var/lib/security-toolkit/data \
    SECTOOLKIT_RESULTS_DIR=/var/lib/security-toolkit/results \
    SECTOOLKIT_CONFIG_DIR=/var/lib/security-toolkit/config \
    SECTOOLKIT_PLATFORM_DB=/var/lib/security-toolkit/data/platform.db \
    SECTOOLKIT_STATIC_DIR=/app/web/dist

VOLUME ["/var/lib/security-toolkit"]
EXPOSE 8000

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; req = urllib.request.Request('http://127.0.0.1:8000/api/v1/livez', headers={'X-Forwarded-Proto': 'https'}); resp = urllib.request.urlopen(req, timeout=4); sys.exit(0 if resp.status == 200 else 1)"]

CMD ["python", "-m", "api.http"]
