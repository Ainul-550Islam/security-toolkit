# Security Policy

## Scope of This Repository

SecuToolkit is an authorization-governed security assessment, posture
management, and governance platform. Its codebase contains **two distinct
operational categories** with different safety controls:

1. **Passive, offline, and read-only posture modules** (`web`, `api`, `scan`,
   `waf`, `spider`, default `subdomain` CT lookup, `phishing`, `logs`,
   `passwd`, `cve`, `report`, `sarif`, and the multi-tenant governance/reporting
   platform): inspect local files, public vulnerability/CT indices, or bounded
   HTTP/TLS response metadata without sending exploit or brute-force payloads.
2. **Active network testing modules** (`active` parameter fuzzer for
   SQLi/XSS/CMDi/path-traversal indicators, `hunt --active`, `fuzz` directory
   enumeration, `ports` TCP port scanner, `subdomain --resolve`/`--brute` DNS
   enumeration, `audit` full pipeline, and the `active_scan` worker profile):
   transmit active probes or fuzzing payloads and are **refused by default**
   unless explicitly authorized.

### Mandatory Gating on Active Testing

* **CLI (`main.py`):** Every active subcommand requires (a) `--authorized-by
  "<operator / ticket>"`, (b) an explicit target allow/deny scope policy
  evaluated fail-closed by `python/scope.py` (`--scope-file` or
  `SECTOOLKIT_SCOPE_POLICY`), and (c) a tamper-evident hash-chained SQLite
  audit record (`PlatformService.audit`). Invoking an active command without
  authorization or outside scope exits non-zero with a clean refusal message.
* **HTTP API & Worker (`services/scan_service.py`, `python/jobs.py`):** Active
  scan profiles (`active=True`) require `active_enabled=True`, RBAC permission
  `scan.create`, and execution-time target scope revalidation.
* Full policy, command classification, and legal notice:
  [`docs/ACTIVE_TESTING_POLICY.md`](docs/ACTIVE_TESTING_POLICY.md).
* Authoritative capability & limitation matrix:
  [`docs/CLAIMS_AND_SCOPE.md`](docs/CLAIMS_AND_SCOPE.md).

**Never run active modules against any target without prior written
authorization from the system's lawful owner.**

---

## Reporting a Vulnerability

Do **not** open a public GitHub issue for suspected security vulnerabilities.

Report privately to the repository owner via GitHub Security Advisories
(`Security -> Report a vulnerability` on the repository) or the private contact
listed in the owner's distribution agreement, including:

* the affected module, file path, and version (`core/version.py`);
* minimal steps or configuration required to reproduce;
* the security impact and trust boundary crossed.

Please do not include real customer data, live credentials, or third-party
target telemetry in a report.

---

## Security Baseline Enforced in Code

* **No secrets in source control:** `.env` files, private keys (`*.key`,
  `*.pem`), keystores, local dev certificates (`.dev-certs/`), and runtime
  databases are gitignored and checked in CI by
  `scripts/check_repo_hygiene.py` and `tests/test_security_baseline.py`. Test
  keypairs are generated ephemerally in temporary directories at test runtime.
* **Fail-closed production defaults:** `config/settings.py` defaults to
  loopback binding (`127.0.0.1`), `auth_required=True`, `tls_required=True`,
  and `debug=False`. Binding to `0.0.0.0` or disabling TLS/authentication is
  rejected when `SECTOOLKIT_ENV=production`.
* **Loopback-only proxy trust:** `SECTOOLKIT_TRUST_PROXY_HEADERS=true` honors
  `X-Forwarded-Proto` exclusively from loopback peers (`127.0.0.1` / `::1`)
  for co-located TLS reverse proxies (`docker-compose.yml`).
* **Input & path bounds:** Filesystem paths crossing trust boundaries are
  resolved through `core.paths.safe_join` after symlink resolution. SQLite
  queries use `?` parameter binding, subprocesses run with `shell=False`, and
  structured logs pass through field-name and token-pattern redaction.
* **Vetted cryptography:** Symmetric envelope encryption (`services/crypto.py`)
  uses `pyca/cryptography` `AESGCM` rather than custom cipher implementations.

---

## No Compliance Certifications Claimed

This software has **not** undergone third-party audit or certification under
SOC 2, ISO/IEC 27001, PCI DSS, HIPAA, GDPR, FedRAMP, or any other regulatory or
industry framework. Built-in governance and compliance-evidence modules help
operators organize internal technical records; they do **not** constitute
certification or legal compliance.
