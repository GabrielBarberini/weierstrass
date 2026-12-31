.PHONY: test test-local test-unit test-component test-system test-acceptance test-audit test-fast test-hermetic verify topos mint format lint

PYTEST ?= python3 -m pytest

test:
	mkdir -p .coverage-out
	docker build -f Dockerfile.test -t weierstrass-test:local .
	docker run --rm --user "$$(id -u):$$(id -g)" -v "$(PWD)/.coverage-out:/coverage-out" weierstrass-test:local
	python3 .github/workflows/scripts/compare_branch_coverage.py --repo-root . --export .coverage-out/coverage.json

test-local: test-hermetic

test-hermetic:
	$(PYTEST) -m "not live and not deployed and not quarantine"

test-fast:
	$(PYTEST) -m "(unit or component) and not live and not deployed and not quarantine"

test-unit:
	$(PYTEST) -m "unit and not live and not deployed and not quarantine"

test-component:
	$(PYTEST) -m "component and not live and not deployed and not quarantine"

test-system:
	$(PYTEST) -m "system and not live and not deployed and not quarantine"

test-acceptance:
	$(PYTEST) -m "acceptance and not live and not deployed and not quarantine"

test-audit:
	$(PYTEST) tests/integration/component/test_taxonomy_audit.py tests/integration/component/test_taxonomy_checker.py tests/integration/component/test_collection_network_guard.py

verify:
	python3 .github/workflows/scripts/verify_agent.py \
		--repo-root . \
		--base-rev HEAD \
		--head-rev HEAD \
		--enforce-dependency-admission \
		--enforce-complexity \
		--enforce-topos \
		--enforce-invariants \
		--enforce-functional \
		--enforce-interfaces \
		--enforce-asymptotic \
		--enforce-crosshair \
		--output agent-verification.json

topos:
	PYTHONPATH=src python3 -m weierstrass topos .

mint:
	PYTHONPATH=src python3 -m weierstrass mint --repo-root .

format:
	black src tests .github/workflows/scripts
	ruff check --fix src tests .github/workflows/scripts

lint:
	black --check src tests .github/workflows/scripts
	ruff check src tests .github/workflows/scripts
	flake8 --ignore E203,E741,E501,E402,F401,W503,C0414 src .github/workflows/scripts
	flake8 --ignore E203,E501,E402,F401,W503,C0414 tests
	PYTHONPATH=src:.github/workflows/scripts pylint src/weierstrass .github/workflows/scripts tests
	mypy --strict src/weierstrass
	mypy --strict .github/workflows/scripts/agent_verification
	vulture src tests .github/workflows/scripts --min-confidence 80
