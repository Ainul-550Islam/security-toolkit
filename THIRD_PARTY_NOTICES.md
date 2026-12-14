# Third-Party Notices & Provenance

This document inventories runtime third-party software dependencies declared in
`requirements.txt`, `pyproject.toml`, and `web/package-lock.json`, together with
provenance notes for data files, scan templates, and external public APIs used
by the repository.

Items marked **`NEEDS OWNER REVIEW`** require legal or commercial review by the
repository owner prior to commercial distribution or managed-service operation.

---

## 1. Python Runtime Dependencies (`requirements.txt`)

Installed in the base runtime and container image:

| Package | Pinned Version | Licence | Upstream | Purpose |
|---|---|---|---|---|
| `cryptography` | `50.0.2` | `Apache-2.0 OR BSD-3-Clause` | https://github.com/pyca/cryptography | AES-256-GCM authenticated encryption (`services/crypto.py`) |
| `cffi` | `2.1.0` | `MIT` | https://github.com/python-cffi/cffi | C Foreign Function Interface required by `cryptography` |
| `pycparser` | `3.0` | `BSD-3-Clause` | https://github.com/eliben/pycparser | C header parser required by `cffi` |

### Optional Python Cloud Adapter Dependencies (`pyproject.toml` extras)

Not installed in the base image; installed only when opting into `[cloud-aws]`,
`[cloud-azure]`, or `[cloud-gcp]` extras:

| Extra | Package | Pinned Version | Licence | Purpose |
|---|---|---|---|---|
| `cloud-aws` | `boto3` | `1.43.108` | `Apache-2.0` | Optional read-only AWS inventory adapter (`services/cloud_aws.py`) |
| `cloud-azure` | `azure-identity` | `1.26.0` | `MIT` | Optional Azure token credential adapter (`services/cloud_azure.py`) |
| `cloud-azure` | `azure-mgmt-resource` | `26.0.0` | `MIT` | Optional read-only Azure resource listing (`services/cloud_azure.py`) |
| `cloud-gcp` | `google-auth` | `2.59.1` | `Apache-2.0` | Optional GCP authentication (`services/cloud_gcp.py`) |
| `cloud-gcp` | `google-cloud-asset` | `4.5.0` | `Apache-2.0` | Optional read-only GCP Cloud Asset listing (`services/cloud_gcp.py`) |

*(Transitive dependencies of optional cloud SDKs are not bundled in this
repository; audit their lock tree if building a cloud-enabled image — `NEEDS OWNER REVIEW`.)*

---

## 2. Web Frontend Production Dependencies (`web/package-lock.json`)

Bundled into static browser assets during `npm run build` (`devDependencies`
such as TypeScript, Vite, Vitest, ESLint, and jsdom are build/test-only and not
shipped in runtime bundles):

| Package | Locked Version | Licence | Role |
|---|---|---|---|
| `react` | `19.3.0` | `MIT` | Direct dependency (`web/package.json`) |
| `react-dom` | `19.3.0` | `MIT` | Direct dependency (`web/package.json`) |
| `react-router-dom` | `7.18.4` | `MIT` | Direct dependency (`web/package.json`) |
| `react-router` | `7.18.4` | `MIT` | Transitive production dependency of `react-router-dom` |
| `cookie` | `1.1.1` | `MIT` | Transitive production dependency of `react-router` |
| `scheduler` | `0.28.0` | `MIT` | Transitive production dependency of `react-dom` |
| `set-cookie-parser` | `2.7.2` | `MIT` | Transitive production dependency of `react-router` |

---

## 3. Native Crates & Libraries (`native/` and `rust/`)

* `native/rust/crates/engine_core`: Zero third-party Cargo dependencies
  (`Cargo.toml` `[dependencies]` is empty; uses Rust standard library only).
* `native/cpp`: Zero third-party C++ dependencies (uses C++17 standard library
  only).
* `rust/port_scanner.rs` & `rust/dir_fuzzer.rs`: Single-file Rust CLI sources
  compiled with `rustc` against the Rust standard library only; no Cargo crates.

---

## 4. Data & Template Provenance

### 4.1 `python/cve_mini_db.json`
* **Contents:** 20 curated CVE summary entries (`CVE-2014-0160` through
  `CVE-2024-3094`) used as an offline fallback by `python/cve_lookup.py` when
  network access is disabled or rate-limited.
* **Origin & Licence:** CVE identifiers, publication dates, CVSS scores, and
  reference URLs derive from public U.S. National Vulnerability Database (NVD,
  `https://nvd.nist.gov/`) and MITRE CVE records. Short human-written summaries
  were authored for this repository. Commercial redistribution review of CVE
  program attribution terms: **`NEEDS OWNER REVIEW`**.

### 4.2 `templates/*.yaml` and `python/template_engine.py`
* **Engine verification:** Verified directly in source (`python/template_engine.py`,
  474 lines of Python standard library code). The YAML subset parser and HTTP
  request/extractor/matcher runner ("Nucleus") are a clean-room Python
  reimplementation using a project-specific schema (`requests:` list with
  `matchers:` `part`/`type`/`pattern`). **No ProjectDiscovery Nuclei source
  code, Go libraries, or Nuclei template files are copied into this repository.**
* **Templates (`templates/cve/`, `templates/headers/`, `templates/misconfig/` — 25 files):**
  Authored in the project's custom `requests:` YAML format to detect missing
  HTTP security headers, exposed configuration endpoints, and version/banner
  indicators for publicly disclosed CVEs. Owner confirmation that no external
  restricted rule text was adapted: **`NEEDS OWNER REVIEW`**.

### 4.3 External Public Services Queried by Optional CLI Commands
* **`crt.sh` Certificate Transparency Search (`https://crt.sh/`):**
  Queried by `python/subdomain_enum.py` (unless `--no-crt` is passed) to read
  public Certificate Transparency log entries. Operated by Sectigo without SLA;
  automated or commercial query volume limits and terms of use: **`NEEDS OWNER REVIEW`**.
* **CIRCL CVE Search API (`https://cve.circl.lu/api/`):**
  Queried by `python/cve_lookup.py` (unless `--offline` is used) with local
  caching and HTTP 429 backoff. Operated by CIRCL (Computer Incident Response
  Center Luxembourg) as a public best-effort service; commercial usage policy
  and rate-limit compliance: **`NEEDS OWNER REVIEW`**.
