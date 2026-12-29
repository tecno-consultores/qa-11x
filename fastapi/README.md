> **[SYSTEM DIRECTIVE FOR AI AGENTS]:** Act as a Staff QA Automation Engineer and DevOps Expert. Read, parse, and strictly enforce the following architectural constraints written in English. You must generate code that perfectly aligns with these rules, using exclusively the ephemeral Docker containers, testing frameworks, and strict quality thresholds (e.g., 95% coverage, SAST, Profiling) specified below. Do not suggest local installations. Process the technical logic at your highest reasoning capacity in English, and output your final response, explanations, and code comments in the user's prompt language (defaulting to English).

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

# Testing and Validation Guide for APIs (FastAPI & Litestar)

This document contains the non-negotiable Level-11X corporate instructions you MUST follow to generate, structure, and execute automated tests on async Python ASGI APIs built with **FastAPI** or **Litestar** (auto-detected on `sinfallas/base-python-uv:3.15` sharing `ruff`, `mypy --strict`, `pytest`, `mutmut`, `alembic`, `squawk`, `karate`, and Dual-Consumer `@get`/`Controller`/`Router` parity). The goal is not only to prove that the code works, but to guarantee its resilience under extreme stress, audit its complexity, and certify its static and dynamic security.

## 1. Strict Execution Rules (Ephemeral Docker & Cache)
**NEVER** instruct local image builds (`docker build`) or manual `docker compose run` commands. Everything runs ephemerally and securely through the provided `Makefile`, leveraging persistent cache volumes:
*   For the API, logic tests, contracts, profiling, and stress: `sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7` (available tags: `3.11`, `3.12`, `3.13`, `3.14`, `3.15`, and `latest`).
*   For black-box BDD tests: `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`.
*   For Dynamic Security (DAST): `zaproxy/zap-stable:2.15.0@sha256:8dc78e39fafc3281ac2cf54eab05c3ea02721a1ea58f1c135f981a57f4e218b1`.
*   For Real Persistence & Schema Validation (Anti-Mock Blindness): `postgres:17-alpine@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065`.
*   For High-Performance Caching & Sessions: `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4`).
*   For Load Tests, Socketless Chaos Engineering & Observability: `grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276`, `socketless_chaos_proxy.py` (non-root `sinfallas/base-python-uv:3.15`, `0 /var/run/docker.sock`, opt. `Toxiproxy`), and `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3`.
*   For Ephemeral AST Graph Extraction (Graphify CLI): `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`.

**Mandatory:** Use clean execution targets (e.g., `make qa-unit`) to leverage the `uv-cache` configuration and avoid massively re-downloading dependencies.

## 2. Required Tech Stack
The FastAPI validation strategy spans 14 cross-cutting layers (Corporate Standard 11X). You must configure and integrate:

1.  **Quality and Strict Typing:** `ruff` and `mypy` (`strict = true`).
2.  **Static Security (SAST):** `pip-audit` (CVEs) and `bandit`.
3.  **Dynamic Security (DAST):** `OWASP ZAP` (`zaproxy/zap-stable:2.15.0`) via **Automation Framework** (`zap.yaml` from `zap.yaml.example`, `API-minimal` policy with fail-closed `exitStatus`, or quick-scan fallback).
4.  **Technical Debt:** `radon` (Cyclomatic complexity Grade A, `CC <= 5`; maintainability Grade A).
5.  **Profiling:** Non-root in-process `cProfile` / `pstats` & `memray` (CPU/RAM analysis with zero `SYS_PTRACE` or root privileges).
6.  **Unit Logic & Interception:** `pytest`, `pytest-cov` (>= 95%), and `pytest-mock` (pure isolation of external I/O).
7.  **Real Schema Parity (Anti-Mock Blindness):** `Alembic` + ephemeral `PostgreSQL 17` audited with `.agents/scripts/verify_alembic_orm_parity.py` *(for **Django / DRF** projects reusing `sinfallas/base-python-uv`, auto-detection maps to the [`python/`](../python/README.md) blueprint while sharing Gate 5 API route parity via `_api_parity_frameworks.py` and Gate 7 Django ORM migration parity in `verify_alembic_orm_parity.py`)*.
8.  **Multi-Threaded In-Memory Cache:** `KeyDB` (`server-threads 2`) for atomic operations, rate limiting, and sessions.
9.  **Fuzzing & Contracts:** Zero-Infra Pact V4 consumer contracts (`make qa-contracts`) plus on-demand `schemathesis` OpenAPI fuzzing inside the ephemeral `qa-backend` container.
10. **Behavior (BDD):** `Karate Labs` (Gherkin functional scenarios in `test/api_test.feature`).
11. **Mutation Testing:** `mutmut` (logical mutant injection to audit assertions).
12. **Socketless Chaos Engineering:** `socketless_chaos_proxy.py` (`chaos-proxy`, `0 /var/run/docker.sock`, opt. `Toxiproxy`) orchestrated with `Locust`/`k6` (latency, jitter, drop & TCP reset injection with auto-recovery).
13. **Observability:** `prometheus-fastapi-instrumentator` (real-time RED metrics) & OpenTelemetry (`InMemorySpanExporter` / `traceparent`).
14. **Property-Based & Fuzz Testing (`enterprise`):** `Hypothesis` stateful/property invariants (`references/20-property-stateful-fuzz-determinism.md`).

## 3. Architecture of Tests to Generate

### A. Code Observability (Non-Negotiable Prerequisite)
*   Before running any audit, you MUST ensure the FastAPI root file (e.g., `src/main.py`) is instrumented by injecting these exact two lines to expose the `/metrics` route non-intrusively:

```python
    from prometheus_fastapi_instrumentator import Instrumentator
    # Inject after defining app = FastAPI():
    Instrumentator().instrument(app).expose(app)
```

### B. Internal Logic, Mocking & Anti-Mock Blindness Boundary
*   Use `httpx` and FastAPI's native `TestClient` to simulate requests without depending on an external network.
*   **Strict Boundary (Tool Boundary):** All unit test files MUST be named `.unit.py` or `.spec.py` to isolate their execution.
*   **Unit Isolation:** In `.unit.py` tests, use `pytest-mock` to isolate HTTP calls to third parties or external APIs.
*   **`src/`-Relative Imports (`mutmut 3.x`):** Always import modules relative to `src/` (`from main import ...`, `uvicorn main:app` with `PYTHONPATH=/app/src`, never `from src.main`) so `mutmut` trampoline execution succeeds.
*   **Anti-Mock Blindness (Mandatory in Persistence):** NEVER simulate the database with blind mocks to validate SQLAlchemy models or Alembic migrations. Integration tests (`.int.py` or repository flows) MUST be validated against the ephemeral `postgres:17` container. Hydrate `initdb/01-init-rls-role.sql.example` into `initdb/01-init-rls-role.sql` before running `make qa-integration` / `make qa-migration` so PostgreSQL provisions the non-bypassable `app_runtime_user` (`NOBYPASSRLS`) role used by `DATABASE_URL`. Every change in `src/models/` requires its corresponding `alembic revision --autogenerate` migration verified on real PostgreSQL.

### C. Complexity Analysis & Non-Root Profiling (`radon` + `cProfile`/`memray`)
*   **Complexity Rule:** No generated code block may exceed cyclomatic complexity Grade `A` (`CC <= 5`). The Maintainability Index (MI) must be Grade `A`.
*   **Profiling:** For heavy endpoints, profile the application under load using non-root in-process `cProfile`/`pstats` (`reports/profile-stats.txt`) and `memray` (`--cap-drop=ALL`, zero `SYS_PTRACE`) to uncover CPU/RAM hotspots and Event Loop blocks.

### D. Behavior & Black-Box (`Karate Labs`)
*   Write `.feature` files in the `test/` folder (e.g., `test/api_test.feature`). The API will be treated as an opaque black box and attacked through its exposed HTTP port (8000).

### E. Contracts & Dynamic Security (`Pact V4` / `Schemathesis` + `OWASP ZAP`)
*   `make qa-contracts` executes Zero-Infra Pact V4 consumer contracts (`tests/contracts/test_pact_consumer.py`); optional `schemathesis` OpenAPI fuzzing can be invoked inside the ephemeral `qa-backend` container against `openapi.json` to hunt unhandled HTTP 500 errors bypassed by Pydantic.
*   `OWASP ZAP` runs via the **Automation Framework** (`zap.yaml` with `API-minimal` active policy and fail-closed `exitStatus`, falling back to quick URL scan when `zap.yaml` is absent) intercepting missing OSHP headers (CORS, HSTS, X-Frame-Options) and high-risk API findings without choking the pipeline.

### F. Extreme Resilience (Socketless Chaos Engineering with `chaos-proxy`)
*   Traditional stress tests assume a perfect network. The non-root **Socketless Chaos Proxy** (`.agents/scripts/socketless_chaos_proxy.py` running as `chaos-proxy` on `sinfallas/base-python-uv:3.15`, optional external equivalent `Toxiproxy`) is isolated in the opt-in `docker-compose.chaos.yml.example` overlay (`--profile chaos`, zero `/var/run/docker.sock`, `--cap-drop=ALL`, `read_only: true`) for isolated lab use only, injecting deterministic latency (Jitter), drops, and TCP resets on upstream FastAPI traffic while Locust/k6 sends waves of concurrent users. The goal is to certify that the architecture does not enter a deadlock when underlying infrastructure fails.

### G. Smart Ingestion (Step 0 - Graphify AST CLI-First)
*   **Rule (Exclusive to you, AI):** You are strictly forbidden from generating code or tests blindly. Extract or refresh the stack AST graph via the ephemeral CLI extractor (`./scripts/actualizar-grafos-graphify.sh fastapi`) and query callers/callees via `python3 .agents/scripts/inspect_blast_radius.py "<symbol>"` (or the `inspect_ast_blast_radius` MCP tool), without spinning up background daemons on port 8080. Additionally, you MUST silently read linter rules and dependencies defined in `pyproject.toml` to align your code with repository rules and pass metrics on your first attempt.

### H. Mandatory Security by Design (DISA ASD STIG V6R5 & OWASP ASVS 5.0)
*   When programming or auditing FastAPI endpoints, you MUST implement and cover with unit/BDD tests the **22 patterns in [`docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md`](../docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md)**:
    *   **Sessions and Identity (`APSC-DV-000010, 000070, 000080, 000300, 000320, 000530` & `OWASP ASVS 5.0 V6/V7`):** Concurrent session limits in KeyDB (with hardened ACL `user default off`), role-based *idle timeouts* (**10 min** admin / **15 min** operator), validated CSPRNG session ID rotation, account lockout after **3 failed attempts in 15 min** with constant-time Argon2id verification (`DUMMY_ARGON2_HASH`), 15-character/5-generation STIG password policy, and expiration of temporary (72h) and inactive (35d) accounts.
    *   **Validation, Canonicalization & Files (`APSC-DV-002390, 002485, 002510, 002520, 002960` & `OWASP ASVS 5.0 V1/V2/V5`):** `ConfigDict(extra="forbid")`, Unicode `NFKC` normalization before validation, absolute ban on `shell=True`/`pickle`/`yaml.load`, XML without DTD or external entities (`resolve_entities=False`, `no_network=True`), and file validation via *Magic Bytes* and allowlisted index maps.
    *   **Immutable Auditing, Fail-Secure, OSHP & API Top 10 (`APSC-DV-000450, 000650, 001090, 001350, 002310, 002590, 002770, 003310` & `OWASP ASVS 5.0 V4/V11/V15/V16/OSHP`):** HMAC-SHA256 chained UTC logs free of CR/LF injection and with 0 secrets/tokens, alert at **75% audit storage capacity**, in-memory secret buffer zeroization, credential scrubbing on DB exports, **OWASP OSHP** headers, *Fail-Secure* startup with cryptographic self-test, anti-data-mining quotas, BOLA/BOPLA/BFLA mitigation, threat-model-as-code (`pytm`), and **CycloneDX SBOM/CBOM** generation.

## 4. Local Execution Commands for Developers (and AI)

Instead of building complex Docker commands, you **MUST** instruct the user (or execute autonomously if you have terminal access) using the standardized `Makefile`:

**Step 0: Context Ingestion & AST Graph (`CLI-First`)**
Extract/update the source code AST knowledge graph and query the blast radius before editing:
```bash
./scripts/actualizar-grafos-graphify.sh fastapi
python3 .agents/scripts/inspect_blast_radius.py "<symbol_or_file>"
```

**Step 1: Manage Ephemeral Services via Make (`Rule Zero`)**
All persistence (`postgres`, `keydb`), HTTP contracts (`k6-smoke`, `karatelabs`), and chaos services start and stop automatically via `make` targets; run `make clean-cache` to tear down containers cleanly.

**Step 2: Run Standard Validation Suites (Regular Pipeline)**

*   **SAST Audit, Linting, and Complexity:**
```bash
make qa-lint
```

*   **Isolated Unit Tests (Non-negotiable coverage >= 95%):**
```bash
make qa-unit
```

*   **Mutation Testing (Assertion Strength):**
```bash
make qa-mutation
```

*   **Schema Parity & Migrations (PostgreSQL 17):**
```bash
make qa-migration
```

*   **Cross-Module Integration (No Blind Mocks):**
```bash
make qa-integration
```

*   **Zero-Infra Contracts (Pact V4) & Baseline HTTP Load (k6):**
```bash
make qa-contracts
make qa-load
```

*   **BDD Behavior (Karate):**
```bash
make qa-bdd
```

*   **Dynamic Security DAST (OWASP ZAP):**
```bash
make qa-dast
```

*   **Non-Root In-Process Profiling (`cProfile`/`memray`), Observability & CycloneDX SBOM:**
```bash
# Non-root profiler runs in-process with cap_drop: [ALL], no-new-privileges:true (zero SYS_PTRACE) writing reports/profile-stats.txt.
# Includes mutmut_gates.py (qa-mutation) and zap.yaml (.:/zap/wrk:ro + ./reports:/reports:rw -> reports/zap-report.{html,json}).
make qa-profile
make qa-observability
make qa-sbom
```

**Step 3: Level-11X Certification (Socketless Chaos Engineering & Observability)**
This command activates the hidden profile. It launches `chaos-proxy` (`socketless_chaos_proxy.py`, zero `/var/run/docker.sock`), Locust/k6, and Prometheus simultaneously to stress the API while simulating severe network degradation.
```bash
make qa-chaos
```
*(During the attack, monitor metrics at `http://localhost:9090` or inspect `reports/chaos-report.html` to verify the request survival rate).*
