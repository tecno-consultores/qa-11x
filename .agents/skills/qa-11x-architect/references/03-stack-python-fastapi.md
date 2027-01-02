# 🐍 Python & FastAPI Stack Reference (Standard 11X)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).

This reference provides the technical directives, configuration blueprints, and ephemeral Docker commands for Python Standalone projects (`Pytest`), Django / Django REST Framework (`DRF`), Flask (`Blueprint` / `register_blueprint`), Agentic AI workflows (`LangChain`, `LangGraph`, `LlamaIndex`, `CrewAI`, `AutoGen`), and asynchronous APIs built with FastAPI.

---

## 1. Core Architecture & Ephemeral Container Topology

Validation and execution MUST occur inside ephemeral Docker containers without local host pollution (`Rule Zero`) using `sinfallas/base-python-uv` (available tags: `3.11`, `3.12`, `3.13`, `3.14`, `3.15`, and `latest`):

| Service / Container Role | Docker Image | Port / Socket | Purpose |
| :--- | :--- | :--- | :--- |
| **API / Test Runner** | `sinfallas/base-python-uv:3.15` | Internal / Ephemeral | Pytest, Ruff, Mypy, Bandit, Radon, `cProfile`/`memray` (non-root) |
| **Relational Database** | `postgres:17-alpine` | `5432:5432` | Real PostgreSQL schema parity & Alembic migrations |
| **In-Memory Store & Cache** | `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4`) | `6379:6379` | Multi-threaded KeyDB (`server-threads 4`, `--dir /tmp`) |
| **Black-Box REST BDD** | `sinfallas/karatelabs:2.1.4` | Target: `http://api:8000` | Automated Gherkin HTTP test suite (`test/api_test.feature`) |
| **Dynamic Security (DAST)** | `zaproxy/zap-stable:2.15.0` | Target: `http://api:8000` | OWASP ZAP Baseline vulnerability scan |
| **Socketless Chaos Proxy** | `sinfallas/base-python-uv:3.15` (`socketless_chaos_proxy.py`) | TCP Proxy (`0 docker.sock`, opt. `Toxiproxy`) | Network latency (jitter), bandwidth throttle, TCP reset/drop faults |
| **RED Observability** | `prom/prometheus:v2.55.1` | `9090:9090` | Real-time monitoring of `/metrics` |

---

## 2. Innegotiable Code Directives

### A. Non-Intrusive Prometheus Instrumentation
Every FastAPI application MUST expose `/metrics` to enable RED observability prior to load/chaos suites:
```python
from fastapi import FastAPI
from prometheus_fastapi_instrumentator import Instrumentator

app = FastAPI()
Instrumentator().instrument(app).expose(app)
```

### B. Unit Test File Naming & Isolation
- All unit test files MUST match `tests/**/*.unit.py` or `tests/**/*.spec.py`.
- External network requests MUST be mocked with `pytest-mock` or `respx`.
- Minimum coverage threshold: **`>= 95.0%`** for lines and branches:
  ```ini
  [tool.coverage.report]
  fail_under = 95
  show_missing = true
  exclude_lines = [
      "pragma: no cover",
      "raise NotImplementedError",
      "if __name__ == .__main__.:",
  ]
  ```

- **Strict Pre-Push Type Checking (`mypy --strict --cache-dir=/tmp/mypy`, `QA-MYPY-01`):**
  - Whenever `pyproject.toml` defines `[tool.mypy]`, `qa-lint` and CI pipelines MUST chain `uv run mypy --strict --cache-dir=/tmp/mypy src/` alongside `ruff check` and `ruff format --check` prior to `pytest` (never substitute `make qa-lint` with standalone `ruff` commands). Passing `--cache-dir=/tmp/mypy` avoids non-root permission errors on host-mounted `/app/.mypy_cache`.
- **Non-Root Ephemeral Container Coverage, `importlib` Collection & `PYTHONPATH=/app/src` (`QA-COV-01`):**
  - Never pass `-o addopts=""` to `pytest` in `Makefile` or CI scripts without explicitly appending `--import-mode=importlib --cov=src --cov-fail-under=95` and injecting `-e PYTHONPATH=/app/src` (since `-o addopts=""` wipes `pyproject.toml` flags and triggers `ModuleNotFoundError` / `ImportPathMismatchError` on double-extension `*.unit.py` and `*.int.py` files).
  - Always pass `-e COVERAGE_FILE=/tmp/.coverage` in `docker compose run` / `docker run` commands so hardened non-root container users (`UID 1001`) can write SQLite coverage files without host bind-mount permission errors (`sqlite3.DataError: Couldn't use data file '/app/.coverage'`).
- **PostgreSQL RLS Multi-Transaction Persistence (`after_begin`) & Deterministic WORM Audit (`seq_num`):**
  - Connect using a `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` role; store `(tenant_id, is_superadmin)` in `session.sync_session.info` and register `@event.listens_for(AsyncSession.sync_session_class, "after_begin")` to re-apply `SET LOCAL app.current_tenant_id` across post-commit transactions; use `SECURITY DEFINER` (`SET search_path = public`) SQL functions for pre-auth slug/bootstrap queries.
  - Order hash-chained `audit_logs` by a monotonic `seq_num BIGINT` with `SELECT pg_advisory_xact_lock(hashtext(tenant_key))`, track `_in_tx_audit_hashes` on the session (clearing via `after_transaction_end`), and `await session.flush()` after each `write_audit_log()` call.
- **Django & Django REST Framework (`DRF`) on `sinfallas/base-python-uv:3.15` (Zero-New-Image):**
  - Configure `django-stubs[compatible-mypy]` and `djangorestframework-stubs` under `mypy --strict --cache-dir=/tmp/mypy`, plus `pytest-django` with `COVERAGE_FILE=/tmp/.coverage` (`>= 95%` lines/branches) and `drf-spectacular` for OpenAPI 3.1 contracts.
  - Gate 5 (`verify_no_orphan_api_endpoints.py` & `certify_11x_gate`) audits `urls.py` (`path`, `re_path`, `include`), DRF `DefaultRouter`/`SimpleRouter` `.register(...)`, `ModelViewSet`/`ReadOnlyModelViewSet`, `@action`, `@api_view`, and `APIView` routes against frontend clients.
  - Gate 7 (`verify_alembic_orm_parity.py` & `certify_11x_gate`) verifies concrete `models.Model` tables (`Meta.db_table` or `<app>_<model>`) against `<app>/migrations/*.py` (`CreateModel`, `AlterModelTable`, `RunSQL`), paired with `python manage.py makemigrations --check --dry-run && python manage.py migrate --noinput` in ephemeral Docker.
- **Flask & 5 Agentic AI Frameworks on `sinfallas/base-python-uv:3.15` (Zero-New-Image):**
  - Gate 5 (`verify_no_orphan_api_endpoints.py` & `certify_11x_gate`), `audit_test_pyramid_gaps`, and `analyze_ecosystem_specs` audit Flask `Blueprint(..., url_prefix=...)`, `register_blueprint(..., url_prefix=...)`, `@route(..., methods=[...])`, `@get/@post/@put/@patch/@delete`, and `add_url_rule(...)` routes (normalizing `<int:id>` / `<path:rest>`).
  - `audit_security_stig_owasp` enforces `SEC-07` (`Flask app.run(debug=True)` & LangGraph `StateGraph` `.invoke/.stream` missing `recursion_limit`) and `SEC-03` (AI agent RCE sinks: `PythonREPLTool`, `ShellTool`, `allow_code_execution=True`, `code_execution_config` without Docker), while `ai-evals/golden_from_traces.py` and MCP `evaluate_agent_trajectory` (`rawTrace`/`traceFormat`) normalize offline traces from `LangChain`, `LangGraph`, `LlamaIndex`, `CrewAI`, and `AutoGen`.
- **Litestar (Python Async ASGI) on `sinfallas/base-python-uv:3.15` (Zero-New-Image):**
  - Auto-detected alongside `fastapi` (sharing `ruff`, `mypy --strict`, `pytest`, `mutmut`, `alembic`, `squawk`, `karate`); Gate 5 (`certifyLitestarParity.ts` / `_api_parity_web_frameworks.py`) and `analyze_ecosystem_specs` extract `@get`/`@post`/`@put`/`@patch`/`@delete`/`@route`, `Controller` subclasses (`path = "..."`), and nested `Router(path=..., route_handlers=[...])` / `Litestar(route_handlers=[...])` normalizing `{id:uuid}` -> `{id}` and `{rest:path}` -> `{rest:path}`.

- **In-Process Smoke Tests & Local Production Pipelines (`build.sh` / `probar-prod-local.sh`):**
  - **Post-Import `Settings` Singleton Synchronization (`QA-SMOKE-01`):** When a `--no-dev` smoke test (`test_production_boot_smoke.py`) recursively imports all submodules of `src/` before calling `create_app()`, `src.core.config.settings` is already instantiated in memory with the initial environment (`local`/`development`). Mutating `os.environ["APP_ENV"] = "production"` alone will NOT disable `/docs`, `/redoc`, or `/openapi.json`. Always mutate both `os.environ` AND the singleton attribute (`settings.APP_ENV = "production"`), restoring the original values in a `finally` block:
    ```python
    prev_env = os.environ.get("APP_ENV")
    prev_attr = getattr(settings, "APP_ENV", None)
    try:
        os.environ["APP_ENV"] = "production"
        settings.APP_ENV = "production"
        app = create_app()
        assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None
    finally:
        if prev_env is None:
            os.environ.pop("APP_ENV", None)
        else:
            os.environ["APP_ENV"] = prev_env
        if prev_attr is not None:
            settings.APP_ENV = prev_attr
    ```
  - **Ephemeral Secret Provisioning & `docker exec -e` Password Propagation (`SEC-15`):** When `Settings` enforces fail-fast rejection of default QA secrets in `production`, local production verification scripts (`probar-prod-local.sh`) MUST export ephemeral keys (`openssl rand -base64 32` / `openssl rand -hex 32`) prior to `docker compose up -d` and explicitly pass `-e <PASS_ENV_VAR>="${LOCAL_ADMIN_PASS}"` in the `docker exec` command that runs Front-Back E2E contract checks.
  - **Lockfile-Pinned `Dockerfile` Installs & Built-Image Smoke Parity (`QA-DOCKER-LOCK-01`):** NEVER duplicate dependency lists by hand inside `Dockerfile` (`pip install fastapi uvicorn ...`). Install runtime dependencies deterministically from `uv.lock` via `uv sync --frozen --no-dev` or `uv export --frozen --no-dev | uv pip install --system -r -`, and execute post-build smoke tests on the built container image asserting `python -c "import <app_pkg>"`, non-root `test "$(id -u)" != "0"`, and an unauthenticated `401` probe against protected routes.

### C. Database Parity, Anti-Mock Blindness & Cross-Module State Propagation
- NEVER mock SQLAlchemy sessions or Alembic migrations when testing persistence layers.
- Run migrations against real PostgreSQL 17 in `docker-compose.qa.yml`.
- Verify ORM parity inside ephemeral Docker (`Rule Zero`):
  ```bash
  docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$(pwd):/app:ro" -w /app \
    sinfallas/base-python-uv:3.15 python3 .agents/scripts/verify_alembic_orm_parity.py
  ```
- Alembic revision IDs must be `<= 32` characters to avoid DB column truncation.
- **Anti-Silo Read-After-Write Propagation:** Never test a state-mutating endpoint (`POST /api/v1/maintenance/windows`, resource state change, Safe Mode activation) in isolation while mocking the consumer endpoint. Immediately query the consumer `GET` endpoints (`GET /api/v1/resources`, dashboard KPIs) against the live database without intermediate mocks to verify end-to-end state propagation.
- **3-Phase Temporal Lifecycle, Heavy-Transfer Timeouts & Audit Payload Assertions:**
  - Entities with `starts_at`/`ends_at` or TTLs must be tested across all 3 clock phases (`t < starts_at` Scheduled, `starts_at <= t <= ends_at` Active/In-Progress, and `t > ends_at` Expired/Reverted).
  - Only in isolated `.unit.*` tests (never integration/Anti-Silo) may `write_audit_log` use an `AsyncMock` — and ONLY with explicit assertions verifying received arguments/invocations (so `actor_username` and `resource_display_name` resolve to human-readable strings, never raw JWT `sub` UUID v4 strings). Both `lint_test_antipatterns.py` (`QA-PY-ANTI-001`) and `audit_security_stig_owasp` (`SEC-11`) recognize 2-arg and 3-arg `monkeypatch.setattr` / `patch` / `patch.object` targets alongside standard `AsyncMock`/`MagicMock` assertion and inspection attributes (`assert_called*`, `assert_awaited*`, `assert_not_called`, `assert_not_awaited`, `assert_any_call`/`await`, `assert_has_calls`/`awaits`, `call_args*`, `call_count`, `await_args*`, `await_count`).
  - **`MockDbSession` `JSONB` Validation & Native PostgreSQL/`asyncpg` Driver Type Parity (`QA-DB-TYPES-01`, `QA-PY-ANTI-004`):** In isolated `.unit.*` tests using mock sessions (`MockDbSession`, strictly prohibited in integration/Anti-Silo tests), validate all SQLAlchemy `JSON`/`JSONB` columns (`AuditLog.before_state`, `AuditLog.after_state`) via `json.dumps()` **without `default=str`**, and populate typed PostgreSQL ORM columns with native `asyncpg` Python types — `Numeric(p, s)` → `decimal.Decimal`, `INET`/`CIDR` → `ipaddress.IPv4Address`/`IPv6Address`/`IPv4Network` (enforced statically by `lint_test_antipatterns.py` `QA-PY-ANTI-004`), `UUID` → `uuid.UUID`, `TIMESTAMPTZ` → timezone-aware `datetime` (`timezone.utc`), `BYTEA` → `bytes` — never plain `str`/`float`. Any manual JSON export endpoint (`Response(content=json.dumps(...))`, `StreamingResponse`, `format=json`) bypassing FastAPI's `jsonable_encoder` MUST serialize typed columns explicitly (`str(row.actor_ip)`, `row.created_at.isoformat()`, `str(row.id)`) or delegate to `fastapi.encoders.jsonable_encoder` / `pydantic.TypeAdapter` (never blanket `default=str`), and MUST have at least one real PostgreSQL `tests/integration/` test asserting `HTTP 200`, `Content-Type`, and valid JSON parsing of persisted `INET`/`UUID`/`TIMESTAMPTZ` rows.
  - **Anti-`MultipleResultsFound` Cardinality Guard (`QA-DB-CARDINALITY-01`):** Never invoke `.scalar_one_or_none()` / `.one_or_none()` on filters lacking a real `PK`/`UNIQUE` (or partial `UNIQUE INDEX`) constraint unless either (a) the domain invariant is enforced by a `UNIQUE` migration, or (b) multiple rows are valid by design and the query applies deterministic tie-broken ordering + `.limit(1)` (e.g., `.order_by(Model.updated_at.desc(), Model.created_at.desc(), Model.id.desc()).limit(1)`). Cover both SQL compilation (`ORDER BY` + `LIMIT` in unit tests) and a real PG17 `tests/integration/` test inserting `>= 2` matching rows in the same tenant asserting `HTTP 200` and deterministic selection.
  - **Telemetry vs. Heavy-Transfer Timeout Override (`>= 180s`):** HTTP clients performing synchronous binary/artifact/backup downloads (e.g. `.tar.gz`/firmware bundles) MUST allow and pass a per-request timeout override (`timeout >= 180s`), purge truncated `0-byte` files before/after failed transfers, and assert `call_args` in unit tests so `AsyncMock` does not hide `10s` timeout truncations.
  - **Batch `HTTP 200 OK` Per-Item Inspection:** Batch execution endpoints (`POST .../execute`) and their tests MUST evaluate `results[].status` per resource rather than treating `HTTP 200 OK` as blanket success.
  - **Dynamic `Idempotency-Key` in Karate Labs BDD (`api_test.feature`):** All mutable requests (`POST`, `PUT`, `PATCH`, `DELETE`) in `api_test.feature` against endpoints enforcing `IdempotencyMiddleware` MUST include `And header Idempotency-Key = java.util.UUID.randomUUID() + ''` (unless explicitly testing `400` on missing header or storing `* def idemKey = java.util.UUID.randomUUID() + ''` within a scenario to test replay/`409`), preventing `400 Bad Request` or `409`/`422` collisions across repeated runs against live KeyDB/Redis.
  - **Service-Layer RBAC Defense (Anti-`Depends()` Bypass) & MCP Approval Gate:** In FastAPI, `Depends(require_roles(...))` only runs when invoked through the HTTP router. When service or controller functions can be called directly by internal JSON-RPC/MCP dispatchers, background workers, or WebSocket handlers, `Depends()` is bypassed. Always validate `claims["role"]` explicitly at the start of the service function, route mutating MCP tools through `ApprovalRequest` (`AWAITING_APPROVAL`), and include unit tests invoking the service/MCP dispatcher directly with an unprivileged role asserting `403` / `PermissionError`.

### D. Unmocked Orchestrator Boot, Supervisor Task-Exit Semantics & Container Healthcheck Contract (`QA-HEALTH-01`)
- **Root Cause Prevented:** Background worker containers (`python -m src.workers.runner`) pass `>= 95%` siloed unit coverage yet crash into Docker `unhealthy` when: (a) an opt-in feature-flagged worker (`SIEM_EXPORT_ENABLED=false`) cleanly returns `None` (`task.done() == True`, `task.exception() is None`), (b) the supervisor loop treats every `task.done() and not task.cancelled()` as a fatal crash, and (c) the orchestrator unit test mocks all sub-workers (`AsyncMock` + `sleep(0.01)` + `cancel()`) without asserting the physical `HEALTHCHECK` artifact (`/tmp/worker_heartbeat`).
- **Supervisor Task-Exit Classification:**
  1. `task.exception() is not None` -> **ALWAYS UNHEALTHY** (unhandled crash).
  2. Clean exit of a **mandatory** infinite-loop worker -> **ALWAYS UNHEALTHY**.
  3. Clean `return None` (`task.exception() is None`) of an explicitly declared `OPTIONAL_WORKERS` member disabled via `Settings` -> **HEALTHY**.
- **Reference Implementation & Contract Test:**
```python
from pathlib import Path
import asyncio

WORKER_HEARTBEAT_PATH = Path("/tmp/worker_heartbeat")
OPTIONAL_WORKERS: frozenset[str] = frozenset({"siem_exporter", "telemetry_archiver"})


def is_supervisor_healthy(tasks: dict[str, asyncio.Task[None]]) -> bool:
    for name, task in tasks.items():
        if task.cancelled():
            return False
        if task.done():
            if task.exception() is not None:
                return False
            if name not in OPTIONAL_WORKERS:
                return False
    return True
```
- Every service or runner whose `Dockerfile` / `docker-compose.yml` probes a heartbeat file or readiness endpoint MUST include at least one integration-style unit test booting the real orchestrator under default production `Settings()` **without mocking optional worker loops**, asserting `WORKER_HEARTBEAT_PATH.exists()` after multiple event-loop ticks (`audit_security_stig_owasp` enforces `QA-HEALTH-01`).

---

## 3. Configuration Blueprints

### `pyproject.toml` Highlights
```toml
[tool.ruff]
line-length = 100
target-version = "py315"

[tool.ruff.lint]
select = ["E", "F", "W", "I", "B", "S", "PT"]
ignore = ["B008"]

[tool.mypy]
python_version = "3.15"
strict = true
disallow_untyped_defs = true
warn_unused_ignores = true

[tool.pytest.ini_options]
testpaths = ["tests", "test"]
python_files = ["*.unit.py", "*.spec.py", "test_*.py"]
asyncio_mode = "auto"
addopts = "--import-mode=importlib --cov=src --cov-report=term-missing --cov-report=xml --cov-fail-under=95"
```

### `Makefile` Targets
```makefile
.PHONY: qa-lint qa-unit qa-migration qa-integration qa-contracts qa-load qa-ci qa-mutation qa-bdd qa-dast qa-chaos qa-all clean-cache clean qa-clean

PROJECT_DIR ?= $(CURDIR)
COMPOSE_FILE ?= docker-compose.qa.yml
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
export QA_UID QA_GID

qa-lint:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-backend bash -c "\
		uv sync --frozen --all-extras -q && \
		uv run ruff check src/ tests/ && \
		uv run ruff format --check src/ tests/ && \
		uv run mypy --strict --cache-dir=/tmp/mypy src/ && \
		test -z \"\$$(uv run radon cc --min B src/)\" && \
		test -z \"\$$(uv run radon mi --min B src/)\" && \
		uv run bandit -c pyproject.toml -q -r src/ && \
		uv run pip-audit"

qa-unit:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src qa-backend bash -c "uv sync --frozen --all-extras -q && uv run pytest -q --tb=short --import-mode=importlib -m 'not integration' --cov=src --cov-fail-under=95"

qa-migration:
	bash -c 'if [ -f .agents/scripts/verify_alembic_orm_parity.py ]; then \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-backend python3 .agents/scripts/verify_alembic_orm_parity.py; \
	else \
		trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_FILE)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 postgres && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-backend bash -c "\
			uv sync --frozen --all-extras -q && DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic upgrade head && DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic check"; \
	fi'

qa-integration:
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 postgres keydb && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src qa-backend bash -c "uv sync --frozen --all-extras -q && ([ ! -f alembic.ini ] || DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic upgrade head) && { uv run pytest -q --tb=short --import-mode=importlib --no-cov -m integration; rc=\$$?; [ \$$rc -eq 5 ] && exit 0 || exit \$$rc; }"'

qa-contracts:
	mkdir -p "$(PROJECT_DIR)/pacts"
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" -e PACT_OUTPUT_DIR=/app/pacts -e PYTHONPATH=/app/src qa-backend bash -c "uv sync --frozen --all-extras -q && uv run pytest -q --tb=short --no-cov tests/contracts/"

qa-load:
	mkdir -p "$(PROJECT_DIR)/reports"
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml --profile load down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 postgres keydb api && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml --profile load run --rm -T -u "$(QA_UID):$(QA_GID)" k6-smoke'

qa-ci: qa-lint qa-unit qa-migration qa-integration qa-contracts

qa-bdd:
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 postgres keydb api && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T karatelabs mvn -B clean test'

qa-mutation:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-backend bash -c "uv sync --frozen --all-extras -q && uv run mutmut run && uv run mutmut results"

qa-dast:
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 postgres keydb api && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" -e HOME=/tmp zap zap-baseline.py -t http://api:8000 -r zap-report.html'

qa-chaos:
	mkdir -p "$(PROJECT_DIR)/reports"
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml -f docker-compose.chaos.yml.example --profile chaos --profile load down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 postgres keydb api && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml -f docker-compose.chaos.yml.example --profile chaos up -d --wait --wait-timeout 60 chaos-proxy prometheus && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml --profile load run --rm -T -u "$(QA_UID):$(QA_GID)" -e K6_P95_MS=900 k6-smoke'

qa-all: qa-lint qa-unit qa-migration qa-integration qa-contracts qa-mutation qa-bdd

clean-cache:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true

down-caches:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml down -v --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	./limpieza.sh

qa-clean: clean
```

- **Additional Hardened Blueprints (`mutmut_gates.py`, `profiler`, `zap.yaml`):** Run `mutmut_gates.py` in `qa-mutation` (`importlib.import_module("tests")`, `src/` mutation target, `MSI >= 80%`), `qa-profile` via non-root in-process `cProfile`/`pstats` & `memray` (`--cap-drop=ALL`, zero `SYS_PTRACE`), and non-root `zap.yaml` (`/zap/wrk:ro`, output `/tmp/zap-report.html`). Python dev tooling includes `hypothesis`, `respx`, and Linux `memray`.

---

## 4. Black-Box BDD: Karate Labs (`test/api_test.feature`)

```gherkin
Feature: API Behavioral & Security Contracts

  Background:
    * url 'http://api:8000'
    * configure headers = { 'Content-Type': 'application/json' }

  Scenario: Health check endpoint responds healthy with metrics
    Given path '/health'
    When method get
    Then status 200
    And match response.status == 'healthy'

  Scenario: Unauthenticated request to protected endpoint yields 401
    Given path '/api/v1/users/me'
    When method get
    Then status 401

  Scenario: Incomplete payload returns 422 with sanitized detail in production
    * def idemKey = java.util.UUID.randomUUID() + ''
    Given path '/api/v1/auth/login'
    And header Idempotency-Key = idemKey
    And request { username: "operator_only" }
    When method post
    Then status 422
```

### 2025–2026 Python Hardening (`v3.19.0`)
- **Supply Chain Cooldown (`uv`):** Pin `[tool.uv] exclude-newer = "24 hours"` in `pyproject.toml` (or `uv lock --exclude-newer "24 hours"`) to mitigate zero-day PyPI supply-chain compromises without breaking `uv sync --frozen --offline`.
- **Ruff Modern Rulesets:** Enable `"ASYNC"`, `"PIE"`, and `"RUF"` alongside `C901 <= 5` and `mypy --strict` to catch blocking I/O inside `async def` handlers and subtle bug patterns.
- **PEP 750 `t-strings` (Python 3.14+):** Prefer structured template strings (`t"..."`) with parameterized sinks over raw `f-strings` when building SQL/HTML/shell fragments so interpolation values remain separated from static grammar.
