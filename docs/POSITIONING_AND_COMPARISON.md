# Positioning and Comparison

> Note: Owner must verify external tool capabilities and fill in `Retrieved on` before customer distribution.

| Capability | SecuToolkit | Nuclei | Prowler | Trivy | DefectDojo | Source URL | Retrieved on |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Multi-tenant API + RBAC | Yes | No | No | No | Yes | https://github.com/DefectDojo/django-DefectDojo | _[fill]_ |
| Cloud posture checks | Read-only adapter | Templates | Yes | Yes | Ingests | https://github.com/prowler-cloud/prowler | _[fill]_ |
| Container / IaC scanning | Basic rules | No | No | Yes | Ingests | https://github.com/aquasecurity/trivy | _[fill]_ |
| Hash-chained audit log | Yes | No | No | No | No | — | — |

## Where This Toolkit Differs
- Integrated multi-tenant API, RBAC, hash-chained audit trail, and white-label reporting in one codebase.

## Where Free Tools Are Better
- Deep signature/CVE databases (Nuclei, Trivy) and broad cloud-provider rule coverage (Prowler).
