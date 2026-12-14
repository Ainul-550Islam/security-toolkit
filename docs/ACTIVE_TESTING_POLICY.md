# Active Testing Policy & Gating Architecture

## Legal Warning

Active security testing transmits crafted network probes, directory enumeration
requests, DNS brute-force queries, TCP port probes, or input-validation
payloads (`SQLi`, `XSS`, command-injection, and path-traversal checks) to a
target system. **Running active tests against any host, domain, IP range, or
service without prior written authorization from its lawful owner is strictly
prohibited and may violate applicable computer misuse and unauthorized-access
laws.**

Operators are solely responsible for obtaining written permission, defining an
accurate scope policy, and verifying emergency stop procedures before invoking
any active subcommand or enabling an active scan profile.

---

## 1. Classification of CLI Subcommands (`main.py`)

### Passive / Local / Read-Only Assessment Subcommands

These subcommands inspect local artifacts, query public vulnerability/CT
indices, or perform bounded HTTP header/TLS/metadata inspection without
injection payloads or brute-force wordlists. When `SECTOOLKIT_SCOPE_ENABLED=true`
is set, network-facing passive commands still honour `python/scope.py`:

| Subcommand | Network Behaviour | Active Gate Required? |
|---|---|---|
| `passwd` | Offline local password entropy/hibp-format audit | No |
| `logs` | Offline local access-log analysis | No |
| `phishing` | Local URL/file heuristic inspection | No |
| `report`, `sarif` | Offline PDF / SARIF 2.1.0 report generation from JSON | No |
| `cve` | Read-only CVE lookup (`cve.circl.lu` or local `python/cve_mini_db.json`) | No |
| `web` | Bounded HTTP GET/HEAD header, TLS, CORS, and cookie posture checks | No (honours optional `scope.py`) |
| `api` | Bounded OpenAPI/HTTP posture checks (read-only) | No (honours optional `scope.py`) |
| `waf` | Bounded HTTP response/header WAF fingerprinting | No (honours optional `scope.py`) |
| `spider` | Bounded link discovery (`--depth`, `--limit`) | No (honours optional `scope.py`) |
| `scan` | Declarative YAML template checks (`templates/`) | No (honours optional `scope.py`) |
| `subdomain` *(default)* | Queries public Certificate Transparency (`crt.sh`) with `--no-brute` | No (honours optional `scope.py`) |
| `hunt` *(without `--active`)* | Reconnaissance & template chain without payload fuzzing | No (honours optional `scope.py`) |
| `cloud`, `cloudsec` | Read-only exposure / cloud-inventory posture evaluation | No (honours optional `scope.py`) |
| `platform`, `auth`, `scan-job`, `scan-worker`, `devsecops`, `governance`, `ops`, `security`, `federation` | Local/tenant platform governance & administration | No (RBAC-gated when `--as` is used) |

### Active / Intrusive Subcommands (Hard-Gated)

Every active subcommand below is **refused by default** unless all three active
gating controls succeed before execution:

| Subcommand | Intrusive Capability | Required Flags & Configuration |
|---|---|---|
| `active <url>` | Parameter fuzzing (`SQLi`, `XSS`, `CMDi`, path traversal) via `python/active_fuzzer.py` | `--authorized-by` + in-scope policy |
| `hunt <domain> --active` | Enables active fuzzing stage inside `python/workflow.py` | `--authorized-by` + in-scope policy |
| `fuzz <url>` | Concurrent HTTP directory/file wordlist enumeration (`rust/dir_fuzzer.rs`) | `--authorized-by` + in-scope policy |
| `ports <host> [ports]` | Concurrent TCP port probing (`rust/port_scanner.rs`) | `--authorized-by` + in-scope policy |
| `subdomain <domain> --resolve` *(or `--brute` / `--wordlist`)* | Active DNS brute-force / bulk A-record resolution (`python/subdomain_enum.py`) | `--authorized-by` + in-scope policy |
| `audit <url>` | Full pipeline starting with Rust TCP port scan + web/API audits | `--authorized-by` + in-scope policy |

---

## 2. Classification of API & Worker Scan Profiles (`python/scanners.py`)

In the multi-tenant HTTP API (`POST /api/v1/projects/{project_id}/scans`) and
persistent worker (`python/jobs.py` / `services/scan_service.py`):

| Profile Name | `active` Flag | Description | Gate Enforcement |
|---|---|---|---|
| `passive_recon` | `False` | Subdomain CT + WAF passive checks | RBAC `scan.create` + project scope check |
| `web_audit` | `False` | Bounded HTTP/TLS/header posture check | RBAC `scan.create` + project scope check |
| `api_audit` | `False` | Bounded API security posture check | RBAC `scan.create` + project scope check |
| `template_scan` | `False` | Declarative YAML template checks | RBAC `scan.create` + project scope check |
| `cloud_posture` / `cloud-scan` | `False` | Read-only cloud configuration posture | RBAC `scan.create` + project scope check |
| `container-scan`, `kubernetes-scan`, `iac-scan` | `False` | Offline manifest/config analysis | RBAC `scan.create` |
| `active_scan` | **`True`** | Intrusive parameter fuzzing (`InjectorAdapter`) | Requires `active_enabled=True`, explicit project `scope_policy`, RBAC `scan.create`, and tenant audit event |

---

## 3. How CLI Active Gating Works

Before spawning any subprocess or opening any network socket,
`require_active_authorization()` in `main.py` enforces three sequential gates:

### Gate A — Explicit Operator / Ticket Attribution (`--authorized-by`)
* Must be a non-empty printable string of 3–256 characters naming the operator
  and/or change/engagement ticket (for example,
  `--authorized-by "Jane Doe / ENG-2026-041"`).
* Missing, blank, or control-character values immediately abort with exit code
  `11` (`AuthorizationError`), emit a clean human-readable message on `stderr`
  (no stack trace), and append an `authorization.denied` audit record.

### Gate B — Mandatory Fail-Closed Scope Policy (`python/scope.py`)
* Unlike passive commands (where scope checking is opt-in), active commands
  force `SECTOOLKIT_SCOPE_ENABLED=true` and load a JSON scope policy from
  `--scope-file <path>`, `SECTOOLKIT_SCOPE_POLICY`, or `scope.policy_file` in
  platform configuration.
* **Deny rules always override allow rules**, and an empty `allow` list allows
  nothing (default-deny).
* Missing or invalid policy files abort with exit code `5`
  (`ConfigurationError`); out-of-scope targets abort with exit code `3`
  (`ScopeViolationError`) and append a `scope.denied` audit record.

Example `scope.json`:

```json
{
  "allow": [
    "staging.example.com",
    "*.staging.example.com",
    "127.0.0.1/32"
  ],
  "deny": [
    "prod.example.com"
  ]
}
```

Example authorized invocation:

```bash
python3 main.py active "http://127.0.0.1:8080/item?id=1" \
  --authorized-by "Jane Doe / SEC-1042" \
  --scope-file ./scope.json
```

### Gate C — Hash-Chained Audit Trail (`python/platform_service.py`)
* Every active gate decision writes a tamper-evident `AuditEvent` row to the
  SQLite `audit_events` table (`--audit-db`, `SECTOOLKIT_PLATFORM_DB`, or
  `<SECTOOLKIT_DATA_DIR>/platform.db`).
* Recorded actions:
  * `authorization.denied` — `--authorized-by` missing or invalid
  * `scope.denied` — scope policy missing or target outside allowed scope
  * `scope.checked` — target matched an explicit allow rule
  * `scan.started` — active subcommand approved and launched
* Each row stores `id`, `ts` (UTC ISO-8601), `action`, `actor` (`--authorized-by`),
  `object_type` (`"cli_active_scan"`), `object_id` (target), sanitized JSON
  `metadata` (`subcommand`, `mode`, `target`, `operator_ref`, `scope_policy`),
  `prev_hash`, and SHA-256 `event_hash` over the canonical payload chained to
  `prev_hash`.
* Chain integrity can be verified at any time via
  `python3 main.py platform audit-verify` or `PlatformService.audit_verify()`.
