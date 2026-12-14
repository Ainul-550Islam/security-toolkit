# ===========================================================================
# SecuToolkit — Standard Developer & Evaluation Makefile
# ===========================================================================
PYTHON ?= python3
NPM    ?= npm
DOCKER ?= docker

STRICT_PY_DIRS := core config interfaces services api
LINT_PY_DIRS   := core config interfaces services api schemas native scripts

.PHONY: install lint ruff-legacy typecheck test test-fast web-build \
        docker-build compose-up compose-down demo-seed clean

install:
	$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt
	@if command -v $(NPM) >/dev/null 2>&1 && [ -f web/package-lock.json ]; then \
		cd web && $(NPM) ci; \
	fi

lint:
	$(PYTHON) scripts/check_repo_hygiene.py
	$(PYTHON) -m compileall -q api core config interfaces services python tests scripts
	$(PYTHON) -m ruff check $(LINT_PY_DIRS) tests/test_packaging.py tests/test_active_gating.py tests/test_docs_claims.py
	@if command -v $(NPM) >/dev/null 2>&1 && [ -d web/node_modules ]; then \
		cd web && $(NPM) run lint; \
	fi

# Explicit visibility into the Phase 1-13 legacy python/ lint backlog (not hidden).
ruff-legacy:
	$(PYTHON) -m ruff check --config "extend-exclude=[]" python main.py cloudsec_cmd.py --statistics

typecheck:
	$(PYTHON) -m mypy --config-file pyproject.toml $(STRICT_PY_DIRS)
	@if command -v $(NPM) >/dev/null 2>&1 && [ -d web/node_modules ]; then \
		cd web && $(NPM) run typecheck; \
	fi

test:
	$(PYTHON) scripts/check_repo_hygiene.py
	$(PYTHON) tests/run_tests.py

test-fast:
	$(PYTHON) scripts/check_repo_hygiene.py
	SECTOOLKIT_RESULTS_DIR=/tmp/sectk-results SECTOOLKIT_DATA_DIR=/tmp/sectk-data \
		$(PYTHON) -m unittest \
		tests.test_foundation \
		tests.test_configuration \
		tests.test_api_http \
		tests.test_packaging \
		tests.test_active_gating \
		tests.test_docs_claims \
		tests.test_security_baseline

web-build:
	cd web && $(NPM) ci && $(NPM) run build

docker-build:
	$(DOCKER) build -t security-toolkit:local .

compose-up:
	sh scripts/gen_dev_tls.sh
	$(DOCKER) compose up --build -d

compose-down:
	$(DOCKER) compose down

demo-seed:
	SECTOOLKIT_ENV=development $(PYTHON) scripts/seed_demo.py

clean:
	rm -rf build dist .mypy_cache .ruff_cache .pytest_cache web/dist results
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
