# Compliance Frameworks & Control Mappings

## Honesty & Scope Rules

1. **Evidence Mapping Only**: SecuToolkit collects technical evidence and maps findings to control identifiers. It does **not** certify, attest, or declare compliance with any standard.
2. **Terminology**: Mapping states are `evidence_present`, `gaps_found`, or `not_assessed` — never `compliant` or `satisfies`.
3. **Title Verification**: Each control carries `title_verified: true | false`. Controls marked `title_verified: false` require owner/expert review before customer distribution.
4. **No Copyrighted Standard Text**: Descriptions are short original paraphrases.

## Format

- `frameworks/*.json`: Control framework definitions validated against `schema/framework.schema.json`.
- `mappings/*.json`: Rule-to-control mappings validated against `schema/mapping.schema.json`.
