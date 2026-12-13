# SPDX-License-Identifier: MIT
# Makefile de referencia 11X para el proyecto semilla Full-Stack (FastAPI + Vue 3)

.PHONY: init-uv-cache init-pnpm-store qa-lint qa-lint-frontend qa-unit qa-ci qa-integration qa-bdd qa-bdd-ui qa-e2e qa-all

export QA_UID := $(shell id -u)
export QA_GID := $(shell id -g)
QA_OFFLINE ?= 0
PNPM_INSTALL_CMD := pnpm install --frozen-lockfile $(if $(filter 1 true,$(QA_OFFLINE)),--offline,--prefer-offline) --trust-lockfile --silent

init-uv-cache:
	@docker compose -f docker-compose.qa.yml up --no-deps --exit-code-from uv-cache-init uv-cache-init >/dev/null

init-pnpm-store:
	@docker compose -f docker-compose.qa.yml up --no-deps --exit-code-from pnpm-store-init pnpm-store-init >/dev/null

qa-lint: init-uv-cache
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-backend bash -c \
		"ruff check --select E,F,W,I,UP,B,C901,PLR0913 src/ tests/ && ruff format --check src/ tests/ && mypy --strict --cache-dir=/tmp/mypy src/"
	@$(MAKE) qa-lint-frontend

qa-lint-frontend: init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"$(PNPM_INSTALL_CMD) && pnpm --silent run lint && pnpm --silent run typecheck"

qa-unit: init-uv-cache init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" \
		-e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/backend/src \
		-e QA_UV_OFFLINE="$(if $(filter 1 true,$(QA_OFFLINE)),--offline,)" qa-backend bash -c \
		'if ! mkdir -p "$${UV_CACHE_DIR:-/tmp/uv-cache}" 2>/dev/null || [ ! -w "$${UV_CACHE_DIR:-/tmp/uv-cache}" ]; then export UV_CACHE_DIR=/tmp/qa-uv-cache; fi; if python3 -c "import fastapi, httpx" >/dev/null 2>&1; then PY_BIN=python3; else OTEL_PIN="$$(python3 -c "import importlib.metadata as m; print(\"opentelemetry-api==\" + m.version(\"opentelemetry-api\"))" 2>/dev/null || true)" && uv venv -q --system-site-packages /tmp/qa-venv && if [ "$${QA_UV_OFFLINE:-}" = "--offline" ]; then uv pip install -q --offline --python /tmp/qa-venv/bin/python fastapi httpx $${OTEL_PIN:+"$$OTEL_PIN"} || { echo "❌ Modo --offline sin fastapi/httpx preinstalados ni cache UV (UV_CACHE_DIR)." >&2; exit 1; }; else uv pip install -q --python /tmp/qa-venv/bin/python fastapi httpx $${OTEL_PIN:+"$$OTEL_PIN"}; fi && PY_BIN=/tmp/qa-venv/bin/python; fi && "$$PY_BIN" -m pytest --import-mode=importlib --cov=src --cov-fail-under=95 tests/*.unit.py'
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"$(PNPM_INSTALL_CMD) && pnpm --silent run test:unit"

qa-ci: qa-lint qa-unit

qa-integration: init-uv-cache
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" \
		-e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/backend/src \
		-e REQUIRE_POSTGRES="$(REQUIRE_POSTGRES)" \
		-e QA_UV_OFFLINE="$(if $(filter 1 true,$(QA_OFFLINE)),--offline,)" qa-backend bash -c \
		'if [ -f alembic.ini ]; then alembic -c alembic.ini upgrade head; elif [ "$${REQUIRE_POSTGRES:-0}" = "1" ]; then echo "❌ REQUIRE_POSTGRES=1 pero falta alembic.ini" >&2; exit 1; else python3 -c "import ast, pathlib; src = pathlib.Path(\"migrations/versions/0001_create_telemetry_devices.py\").read_text(encoding=\"utf-8\"); tree = ast.parse(src); fns = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}; assert {\"upgrade\", \"downgrade\"} <= fns and \"FORCE ROW LEVEL SECURITY\" in src, \"Migración RLS incompleta\"" && if python3 -c "import fastapi, httpx" >/dev/null 2>&1; then PY_BIN=python3; else OTEL_PIN="$$(python3 -c "import importlib.metadata as m; print(\"opentelemetry-api==\" + m.version(\"opentelemetry-api\"))" 2>/dev/null || true)" && uv venv -q --system-site-packages /tmp/qa-venv && uv pip install -q $${QA_UV_OFFLINE:-} --python /tmp/qa-venv/bin/python fastapi httpx $${OTEL_PIN:+"$$OTEL_PIN"} && PY_BIN=/tmp/qa-venv/bin/python; fi && "$$PY_BIN" -m pytest --import-mode=importlib -q tests/test_devices_api.unit.py; fi'

qa-bdd: init-uv-cache
	@docker compose -f docker-compose.qa.yml up -d --wait --wait-timeout 60 qa-backend && \
		rc=0; \
		docker compose -f docker-compose.qa.yml --profile e2e run --rm --no-deps -T karate-api \
			mvn -B -o clean test -Dkarate.options="classpath:examples/test/api_test.feature" || rc=$$?; \
		docker compose -f docker-compose.qa.yml --profile e2e down --remove-orphans >/dev/null 2>&1 || true; \
		exit $$rc

qa-bdd-ui: init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"$(PNPM_INSTALL_CMD) && pnpm --silent run build"
	@docker compose -f docker-compose.qa.yml up -d --wait --wait-timeout 60 qa-backend qa-frontend && \
		rc=0; \
		docker compose -f docker-compose.qa.yml --profile e2e run --rm --no-deps -T karate-ui \
			mvn -B -o clean test -Dkarate.options="classpath:examples/test/ui_business_flow.feature" || rc=$$?; \
		docker compose -f docker-compose.qa.yml --profile e2e down --remove-orphans >/dev/null 2>&1 || true; \
		exit $$rc

qa-e2e: init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"$(PNPM_INSTALL_CMD) && pnpm --silent run build"
	@docker compose -f docker-compose.qa.yml --profile e2e run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-e2e bash -c \
		"npx playwright test"

qa-all: qa-lint qa-unit qa-integration
