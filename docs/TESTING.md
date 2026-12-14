# Testing

## Running the suite

```sh
# 1. Everything compiles
python3 -m compileall .

# 2. Foundation + legacy tests via unittest discovery
python3 -m unittest discover -s tests -p 'test_*.py'

# 3. The project's own runner
python3 tests/run_tests.py

# 4. Rust
cargo check --manifest-path native/rust/Cargo.toml
cargo test  --manifest-path native/rust/Cargo.toml

# 5. C++
cmake -S native/cpp -B native/cpp/build
cmake --build native/cpp/build
./native/cpp/build/security_engine_tests
```

No test requires network access, a running database, or credentials.

## Runner name-collision trap (fixed)

`tests/run_tests.py` retains star imports for legacy helper access, but its
`load_tests` hook now loads each test module separately, then adds only the
runner-local test classes. Duplicate `TestCase` names can no longer silently
shadow another module's tests. The audit found five repeated names that had
hidden 34 existing tests; all modules now run independently.

Keep new class names descriptive and preferably unique (for example,
`FoundationClockTests`, `SecurityBaselineArtifactHygieneTests`), but the custom
runner no longer relies on global uniqueness for correctness.

## Foundation test modules

| Module | Covers |
|---|---|
| `test_foundation_runtime.py` | stdlib `platform` collision regression, runtime info, clock, paths, ids, result |
| `test_configuration.py` | Settings validation, production fail-closed rules, log redaction, feature flags |
| `test_engine_registry.py` | Engine registration, honest unavailability, health service, API handlers |
| `test_schemas.py` | JSON schema documents, contract alignment, secrets/policy/storage interfaces |
| `test_security_baseline.py` | Repo-wide audit: import collisions, hard-coded secrets, dynamic execution, insecure defaults, artifact hygiene, type hints |

## What a good test asserts here

Not just the happy path. For security code the interesting assertions are:

* a secret does **not** appear in output (`assertNotIn("hunter2", ...)`);
* a traversal **raises** rather than returning a path;
* production **refuses** a weakened setting;
* a failed probe leaves the service **not ready**;
* an unavailable engine **raises** instead of returning an empty result;
* an exception message does not leak into a log or an API response.

## Regression discipline

The pre-PART-01 custom runner historically missed several module tests because duplicate
`TestCase` names were overwritten by star imports; `load_tests` in `tests/run_tests.py`
now loads every registered module independently (see `.github/workflows/ci.yml` for live counts). Never weaken assertions to make a
test pass; fix the code or report the failure.

## Continuous verification

Live counts and pass/fail status are verified on every push and pull request in
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) rather than frozen as
hardcoded numbers in Markdown:

* `python3 scripts/check_repo_hygiene.py` — repository artifact & secret hygiene.
* `python3 -m compileall -q api core config interfaces services python tests` — bytecode syntax check.
* `python3 -m mypy --config-file pyproject.toml core config interfaces services api` — strict type check.
* `python3 -m ruff check core config interfaces services api schemas native scripts` — strict lint check (`make ruff-legacy` reports tracked legacy `python/` lint debt transparently).
* `python3 tests/run_tests.py` (`make test`) — full offline Python suite (`make test-fast` runs the fast foundation/API/packaging/gating/claims smoke subset).
* `cd web && npm ci && npm run lint && npm run typecheck && npm test && npm run build` — frontend lint, strict TypeScript, Vitest, and Vite production bundle.

`tests/test_docs_claims.py` enforces that every `tests/test_*.py` module on disk
is registered in `tests/run_tests.py` so no test module can be silently skipped.
No test makes live cloud, ticketing, or external network calls.
