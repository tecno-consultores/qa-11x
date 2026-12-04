# SPDX-License-Identifier: MIT
# Makefile de referencia 11X para el proyecto semilla Full-Stack (FastAPI + Vue 3)

.PHONY: init-uv-cache init-pnpm-store qa-lint qa-lint-frontend qa-unit qa-integration qa-e2e qa-bdd-ui qa-all

export QA_UID := $(shell id -u)
export QA_GID := $(shell id -g)
QA_OFFLINE ?= 0
PNPM_INSTALL_CMD := pnpm install --frozen-lockfile --prefer-offline $(if $(filter 1 true,$(QA_OFFLINE)),--offline,) --silent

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
		"if [ ! -d node_modules ]; then $(PNPM_INSTALL_CMD); fi && pnpm --silent run lint && pnpm --silent run typecheck"

qa-unit: init-uv-cache init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" \
		-e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/backend/src \
		-e QA_UV_OFFLINE="$(if $(filter 1 true,$(QA_OFFLINE)),--offline,)" qa-backend bash -c \
		'if ! mkdir -p "$${UV_CACHE_DIR:-/tmp/uv-cache}" 2>/dev/null || [ ! -w "$${UV_CACHE_DIR:-/tmp/uv-cache}" ]; then export UV_CACHE_DIR=/tmp/qa-uv-cache; fi; if python3 -c "import fastapi, httpx" >/dev/null 2>&1; then PY_BIN=python3; else uv venv -q --system-site-packages /tmp/qa-venv && if [ "$${QA_UV_OFFLINE:-}" = "--offline" ]; then uv pip install -q --offline --python /tmp/qa-venv/bin/python fastapi httpx "opentelemetry-api<1.46" || { echo "❌ Modo --offline sin fastapi/httpx preinstalados ni cache UV (UV_CACHE_DIR)." >&2; exit 1; }; else uv pip install -q --python /tmp/qa-venv/bin/python fastapi httpx "opentelemetry-api<1.46"; fi && PY_BIN=/tmp/qa-venv/bin/python; fi && "$$PY_BIN" -m pytest --import-mode=importlib --cov=src --cov-fail-under=95 tests/*.unit.py'
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"if [ ! -d node_modules ]; then $(PNPM_INSTALL_CMD); fi && pnpm --silent run test:unit"

qa-integration:
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-backend bash -c \
		"if [ -f alembic.ini ]; then alembic -c alembic.ini upgrade head; else python3 -c \"import ast, pathlib; ast.parse(pathlib.Path('migrations/versions/0001_create_telemetry_devices.py').read_text())\"; echo '⚠️ [SKIPPED/NO_ALEMBIC_INI] Migración validada sintácticamente sin motor PostgreSQL'; fi"

qa-bdd-ui: init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"if [ ! -d node_modules ]; then $(PNPM_INSTALL_CMD); fi && pnpm --silent run build"
	@docker compose -f docker-compose.qa.yml up -d --wait --wait-timeout 60 qa-backend qa-frontend && \
		rc=0; \
		docker compose -f docker-compose.qa.yml --profile e2e run --rm --no-deps -T karate-ui \
			mvn -B clean test -Dkarate.options="classpath:examples/test/ui_business_flow.feature" || rc=$$?; \
		docker compose -f docker-compose.qa.yml --profile e2e down --remove-orphans >/dev/null 2>&1 || true; \
		exit $$rc

qa-e2e: init-pnpm-store
	@docker compose -f docker-compose.qa.yml run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c \
		"if [ ! -d node_modules ]; then $(PNPM_INSTALL_CMD); fi && pnpm --silent run build"
	@docker compose -f docker-compose.qa.yml --profile e2e run --rm --no-deps -T -u "$(QA_UID):$(QA_GID)" qa-e2e bash -c \
		"npx playwright test"

qa-all: qa-lint qa-unit qa-integration
