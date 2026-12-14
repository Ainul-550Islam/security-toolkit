#!/bin/sh
# ===========================================================================
# Generate a local self-signed TLS keypair for Docker Compose evaluation ONLY.
# Output directory: ./.dev-certs (gitignored; never commit generated keys).
# Do NOT use self-signed development certificates for internet-facing traffic.
# ===========================================================================
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
CERT_DIR="${1:-${REPO_ROOT}/.dev-certs}"
KEY_FILE="${CERT_DIR}/tls.key"
CRT_FILE="${CERT_DIR}/tls.crt"

if ! command -v openssl >/dev/null 2>&1; then
    echo "[!] openssl is required to generate local dev TLS certificates." >&2
    exit 1
fi

umask 077
mkdir -p "${CERT_DIR}"

if [ -s "${KEY_FILE}" ] && [ -s "${CRT_FILE}" ]; then
    echo "[*] Existing dev TLS certificate found in ${CERT_DIR}; keeping existing files."
    exit 0
fi

openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 30 \
    -keyout "${KEY_FILE}" \
    -out "${CRT_FILE}" \
    -subj "/CN=localhost/O=SecuToolkit Local Dev Only" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1

chmod 600 "${KEY_FILE}"
chmod 644 "${CRT_FILE}"

echo "[OK] Generated dev-only self-signed TLS certificate in ${CERT_DIR}"
echo "     Certificate : ${CRT_FILE}"
echo "     Private key : ${KEY_FILE} (gitignored; dev-only)"
