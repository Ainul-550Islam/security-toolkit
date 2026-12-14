# Live Provider Validation

SecuToolkit includes opt-in live provider validation harnesses under `tests/live/` and a CLI runner `scripts/run_live_validation.py`.

## Default Offline Behavior

By default (`LIVE_PROVIDERS` unset), `tests/live/` tests are cleanly **SKIP**ped and `scripts/run_live_validation.py` exits `0` without making any network calls.

## Enabling Live Validation

Set `LIVE_PROVIDERS` to a comma-separated list of providers (`aws`, `azure`, `gcp`, `jira`, `notifications`, or `all`) along with the required environment variables:

- `aws`: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (optional `AWS_REGION`, `AWS_SESSION_TOKEN`)
- `azure`: `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`
- `gcp`: `GCP_PROJECT_ID` (and ADC / `GOOGLE_APPLICATION_CREDENTIALS`)
- `jira`: `JIRA_BASE_URL`, `JIRA_API_TOKEN` (optional `JIRA_EMAIL`, `JIRA_PROJECT_KEY`)
- `notifications`: `SLACK_BOT_TOKEN`

All validation calls are read-only and emit redacted, SHA-256 hash-chained reports to `evidence/live/`.
