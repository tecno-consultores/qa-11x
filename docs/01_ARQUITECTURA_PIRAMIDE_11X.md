> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](01_ARQUITECTURA_PIRAMIDE_11X.es.md)

# 🏛️ QA-11X v3.29 Quality Pyramid Architecture (14 Layers + Agentic Cross-Cutting Planes)

> **PURPOSE:** Canonical architectural specification defining the **14 quality layers** (`L01`–`L14`), the **6 transversal meta-gates** (`MG-01`–`MG-06`) of **QA-11X v3.29**, the **3 progressive adoption profiles** (`starter`, `standard`, `enterprise`), and the **3 proportional execution paths** (`DOCS_ONLY`, `MICRO_CHANGE`, `FULL_11X`).

---

## 1. Proportional Adoption Across 3 Paths and 3 Profiles

To prevent over-engineering on small tasks without relaxing controls on critical systems, QA-11X v3.29 decouples the **repository adoption profile** from the **per-change execution path**:

| Dimension | Classification | Activation Criteria | Validation Scope |
| :--- | :--- | :--- | :--- |
| **Profile** | **`starter`** | 30s quickstart (`quickstart`) | Secrets = 0, non-root containers (`Rule Zero`), `.qa-11x.json`, `AGENTS.md` connector (28 agents) |
| **Profile** | **`standard`** | Daily PRs by product teams | `starter` + coverage `>= 95%`, strict typing (`mypy --strict`, `tsc`, `PHPStan max`), AST CI sharding (`40%–60%` savings), and UI anti-pattern linter |
| **Profile** | **`enterprise`** | Regulated or multi-tenant systems | Full 14-layer pyramid (`L01`–`L14`) + `MG-05`/`MG-06`, FINOS CALM, PostgreSQL 17 RLS + WORM, DISA STIG V6R5 (`48` rules), Pact + k6, AI Evals, and Release Readiness Gate |
| **Path** | **`DOCS_ONLY`** | Changes strictly limited to human `*.md` or `docs/` (excludes `.agents/{skills,rules,schemas}/`) | `0` QA containers, `0` AST rebuilds; syncs manifest/docs and certifies `make lint-docs && make certify` |
| **Path** | **`MICRO_CHANGE`** | `<= 3` files, `0` new routes/ORM, Blast Radius `LOW` (`< 5` callers) | Focused stack unit/contract suite + `QA-TEST-SYNC-01` co-evolution + incremental AST refresh |
| **Path** | **`FULL_11X`** | `> 3` files, new APIs/Views, ORM, security, or `MEDIUM/HIGH` Blast Radius | Full 11-step, 14-layer workflow with mandatory 10/10 gate closure |

### Proportional BDD Rule: Karate Labs vs. JVM-Free Native Runners

* **Mandatory Karate Labs (`sinfallas/karatelabs`):** Required in `FULL_11X` multi-service applications with real transactional persistence, multi-role RBAC flows, or HTTP/Edge/OSHP/SSG contracts behind Nginx (`fastapi/test/`, `vue3/test/`, `mcp-server/test/`).
* **Authorized JVM-free native runners:** In lightweight microservices (`<= 3` endpoints), standalone libraries, or CLIs without complex state, **Consumer-Driven Pact** contracts (`pact-python`, `@pact-foundation/pact`), `pytest + httpx`, or `vitest` / Playwright API are authorized to avoid JVM overhead while preserving idempotency (`Idempotency-Key`) and trimodal fixtures.

---

## 2. QA-11X v3.29 Pyramid Topology (14 Layers + Cross-Cutting Planes)

```mermaid
flowchart TD
    L01["L01-L02: Static/SAST/Trivy/FinOps + Strict Types & CC <= 5"] --> L03["L03-L04: Unit >= 95%/Shuffle + Live DB/ORM/Downgrade"]
    L03 --> L05["L05-L07: Pact V4/Breaking-Diff + Karate API + Karate UI/Resilience"]
    L05 --> L08["L08-L09: Mutation MSI >= 80% + Playwright WCAG 2.2/VRT/i18n-RTL"]
    L08 --> L10["L10-L12: Load k6/Non-Root Profile + ZAP DAST + Socketless Chaos/OTel"]
    L10 --> L13["L13-L14: Trimodal/3-Phase Clock/DST + PBT/Stateful/Metamorphic/Fuzz"]
    L13 --> Transversal["Transversal Meta-Gates: AST/CALM + AI Evals + Vibe-Rescue + TMS/Release Gate + MG-05/MG-06"]
    Transversal --> Closure["10/10 Certification Gate + Local Commit QA-GIT-GATE-01"]
```

### Breakdown of the 14 Layers and Transversal Meta-Gates

| Layer / Meta-Gate | Primary Responsibility | Monorepo Artifacts & Implementation |
| :--- | :--- | :--- |
| **L01** | Static analysis, linters (`--max-warnings 0`), secrets, CycloneDX SBOM, and Trivy `HIGH/CRITICAL = 0` | [`scripts/verificar-secretos.sh`](../scripts/verificar-secretos.sh), [`scripts/auditar-infra.sh`](../scripts/auditar-infra.sh), [`scripts/generar-sbom-cyclonedx.sh`](../scripts/generar-sbom-cyclonedx.sh) |
| **L02** | Strict static typing (`mypy --strict`, `tsc`, `PHPStan max`) and Radon Grade A (`CC <= 5`) / SonarJS (`<= 15`) | [`fastapi/pyproject.toml.example`](../fastapi/pyproject.toml.example), [`mcp-server/eslint.config.mjs`](../mcp-server/eslint.config.mjs), [`php/phpstan.neon.example`](../php/phpstan.neon.example) |
| **L03** | Hermetic isolated unit tests (`>= 95%` lines/branches/statements) | `Pytest` / `pytest-cov`, `@vitest/coverage-v8`, `PCOV`, `BATS-core/kcov` |
| **L04** | Live DB schema & ORM migration parity on `postgres:17-alpine` (SQLAlchemy/Alembic, Django `models.Model`, Doctrine/Laravel), RLS + WORM `seq_num` | [`.agents/scripts/verify_alembic_orm_parity.py`](../.agents/scripts/verify_alembic_orm_parity.py), [`vibe-rescue/templates/rls_hardening.sql`](../vibe-rescue/templates/rls_hardening.sql) |
| **L05** | Consumer-Driven **Pact V4** contracts, OpenAPI fuzzing (`Schemathesis`), and bidirectional multi-framework API route parity (FastAPI, Django/DRF, Flask, Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI, Nuxt 3–4 Nitro, Laravel, Symfony, Next.js `route.ts`, SvelteKit `+server.ts`, Angular `HttpClient`) | [`fastapi/tests/contracts/test_pact_consumer.py`](../fastapi/tests/contracts/test_pact_consumer.py), [`node-backend/tests/contracts/provider.pact.test.ts`](../node-backend/tests/contracts/provider.pact.test.ts), [`.agents/scripts/verify_no_orphan_api_endpoints.py`](../.agents/scripts/verify_no_orphan_api_endpoints.py), [`.agents/scripts/_api_parity_frameworks.py`](../.agents/scripts/_api_parity_frameworks.py), [`.agents/scripts/_api_parity_web_frameworks.py`](../.agents/scripts/_api_parity_web_frameworks.py) |
| **L06** | Black-box API BDD contracts (**Karate Labs API** with dynamic `Idempotency-Key`, or authorized JVM-free runners) | [`fastapi/test/api_test.feature`](../fastapi/test/api_test.feature), [`node-backend/test/node_api.feature`](../node-backend/test/node_api.feature), [`mcp-server/test/mcp_cli_test.feature`](../mcp-server/test/mcp_cli_test.feature) |
| **L07** | Black-box UI HTTP/OSHP/SSG contracts (**Karate Labs UI** without headless browser + Dual Refresh) | [`vue3/test/ui_business_flow.feature`](../vue3/test/ui_business_flow.feature), [`react-frontend/test/ui_business_flow.feature`](../react-frontend/test/ui_business_flow.feature) |
| **L08** | Mutation testing (`MSI >= 80%`, anti-false positives) | `Mutmut`, `Stryker`, `Infection` |
| **L09** | **Playwright** multi-role Screenplay + Self-Healing DOM, WCAG 2.2 AA / Reflow 200%, offline `$0` VRT, conditional i18n/RTL (`QA-UI-I18N-01`), Lighthouse CI, zero-orphan UI, and UI linter (`QA-UI-ANTI-001..007`) | [`vue3/tests/screenplay/Actor.ts`](../vue3/tests/screenplay/Actor.ts), [`vue3/e2e/accessibility.e2e.ts`](../vue3/e2e/accessibility.e2e.ts), [`vue3/e2e/resilience.e2e.ts`](../vue3/e2e/resilience.e2e.ts), [`mobile-appium/tests/screenplay/MobileActor.ts`](../mobile-appium/tests/screenplay/MobileActor.ts), [`.agents/scripts/verify_zero_orphan_vue_components.py`](../.agents/scripts/verify_zero_orphan_vue_components.py), [`.agents/scripts/lint_test_antipatterns.py`](../.agents/scripts/lint_test_antipatterns.py) |
| **L10** | Performance, concurrency, stress testing (`grafana/k6:2.4.0` / `Locust` / `Artillery`), and non-root in-process profiling (`cProfile`, `--heap-prof`; `0` `SYS_PTRACE`) | [`fastapi/tests/load/smoke.k6.js`](../fastapi/tests/load/smoke.k6.js), [`docs/03_TIPOS_DE_PRUEBAS_Y_COMO_UTILIZARLOS.md`](03_TIPOS_DE_PRUEBAS_Y_COMO_UTILIZARLOS.md) |
| **L11** | Dynamic security DAST (`OWASP ZAP`), OSHP security headers, and Fail-Secure state testing | [`docs/03_TIPOS_DE_PRUEBAS_Y_COMO_UTILIZARLOS.md`](03_TIPOS_DE_PRUEBAS_Y_COMO_UTILIZARLOS.md), [`SECURITY.md`](../SECURITY.md) |
| **L12** | Socketless Chaos Engineering (non-root [`socketless_chaos_proxy.py`](../.agents/scripts/socketless_chaos_proxy.py) / Toxiproxy, `0` `docker.sock`), pre-chaos RED telemetry (`/metrics`), and OpenTelemetry trace assertions | [`.agents/scripts/socketless_chaos_proxy.py`](../.agents/scripts/socketless_chaos_proxy.py), [`fastapi/docker-compose.chaos.yml.example`](../fastapi/docker-compose.chaos.yml.example) |
| **L13** | Trimodal fixtures (`Virgin`/`Nominal`/`Degraded`), real OS/API telemetry & capability-matrix mock parity (`QA-MOCK-PARITY-01`), fail-closed HTTP `401`/`403` & timeout reactive fallbacks (`SEC-FAIL-CLOSED-HTTP`), 3-phase clock & DST/timezone lifecycle, 10 Non-Negotiable Laws + 11 UAT Anti-Blindness Rules | [`.agents/rules/ground_truth_fixtures_and_negative_invariants.md`](../.agents/rules/ground_truth_fixtures_and_negative_invariants.md), [`docs/02_BUENAS_PRACTICAS_PROGRAMACION_11X.md`](02_BUENAS_PRACTICAS_PROGRAMACION_11X.md) |
| **L14** | **Property-Based, Stateful Model-Based, Metamorphic & Bounded Fuzzing** (`enterprise`-only, deterministic seeds via Hypothesis/`fast-check`/`proptest`/Go `Fuzz*`/jqwik, `NOT_APPLICABLE` on pure IaC) | [`.agents/skills/qa-11x-architect/references/20-property-stateful-fuzz-determinism.md`](../.agents/skills/qa-11x-architect/references/20-property-stateful-fuzz-determinism.md), [`ai-evals/tests/test_metamorphic_rag_and_guard.unit.py`](../ai-evals/tests/test_metamorphic_rag_and_guard.unit.py) |
| **Transversal: `MG-05` & `MG-06` Meta-Gates** | **`MG-05`** Release Evolution (`N-1 -> N` compat), Alembic `downgrade()` + `lock_timeout` safety & Backup/Restore DR (`RTO`/`RPO`); **`MG-06`** Supply-Chain SLSA/OpenVEX/Reproducibility, real PII synthetic guard & MCP `tools-schemas.json` Anti-Rug-Pull | [`.agents/scripts/verify_pg_migration_safety.py`](../.agents/scripts/verify_pg_migration_safety.py), [`.agents/scripts/cosign_sidecar.py`](../.agents/scripts/cosign_sidecar.py), [`mcp-server/src/tools/standardReadiness.ts`](../mcp-server/src/tools/standardReadiness.ts) |
| **Transversal: AST, CALM & 10/10 Gate** | **Architecture-as-Code FINOS CALM**, AST topological health, Blast Radius CI sharding, and 10-stage closure gate | [`architecture/qa-11x.calm.json`](../architecture/qa-11x.calm.json), [`.agents/scripts/validate_calm_architecture.sh`](../.agents/scripts/validate_calm_architecture.sh), [`.agents/scripts/select_tests_by_blast_radius.py`](../.agents/scripts/select_tests_by_blast_radius.py), [`.github/workflows/ci-tiered-qa.yml`](../.github/workflows/ci-tiered-qa.yml) |
| **Transversal: AI Evals & Shield** | Mode 1 offline `$0` (`make test-ai-offline`, 5-framework trace adapters: LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen), Mode 2 `DeepEval` + `Promptfoo` OWASP LLM Top 10 (`make audit-llm`), WebRTC voice, PDF/OCR `Decimal`, `promptGuard`, and Ollama/vLLM profiles | [`ai-evals/README.md`](../ai-evals/README.md), [`mcp-server/src/security/promptGuard.ts`](../mcp-server/src/security/promptGuard.ts), [`specs/14_LOCAL_LLM_AND_A2A_PROFILES.md`](specs/14_LOCAL_LLM_AND_A2A_PROFILES.md) |
| **Transversal: Vibe-Rescue** | 5-stage rescue for AI-generated prototypes without breaking UX | [`vibe-rescue/README.md`](../vibe-rescue/README.md), [`vibe-rescue/audit_vibe_prototype.py`](../vibe-rescue/audit_vibe_prototype.py) |
| **Transversal: TMS, A2A & Release Gate** | Bidirectional `Jira`/`Zephyr`/`Xray`/`GitHub Issues` traceability, A2A agent card, and multi-signal gate (`GO`/`NO_GO`/`SKIPPED`) | [`specs/15_ENTERPRISE_TMS_TRACEABILITY.md`](specs/15_ENTERPRISE_TMS_TRACEABILITY.md), [`mcp-server/src/a2a/agentCard.ts`](../mcp-server/src/a2a/agentCard.ts), [`.agents/scripts/release_readiness_gate.py`](../.agents/scripts/release_readiness_gate.py) |

---

## 3. MCP Surface, Token Economy, and Human Closure Gate (`QA-GIT-GATE-01`)

* **MCP Server `@sinfallas/mcp-qa-11x` v3.29.0:** Publicly exposes **20 Tools** (12 core v1 + 6 v2.0 evaluators + **v3.1** `session_flight_recorder` + `analyze_ecosystem_specs`) and **13 Resources** (`blueprint://*`, including **v3.1** `blueprint://skills/tactical-patterns-11x`) protected over `stdio` with `promptGuard` and `TaskStateGuard`.
* **Token Economy (`<= 12 KB` / `< 20 KB` / `<= 40` lines):** The orchestrator skill [`.agents/skills/qa-11x-architect/SKILL.md`](../.agents/skills/qa-11x-architect/SKILL.md) (`<= 12 KB`) hydrates 12 modular sub-skills on demand (including JIT `tactical-patterns-11x` `<= 2.5 KB`, `qa-11x-reverse-specs`, and `qa-11x-spec-driven`), projects `.agents/ACTIVE_TASK.md` deterministically via `checkpoint_ctl.py` (with `spec_path`), and uses [`.agents/scripts/compact_context_11x.py`](../.agents/scripts/compact_context_11x.py) + `Pass-Quiet / Fail-Verbose` formatting (`.agents/.cache/qa-11x-last-failure.json`).
* **Human Closure Guard (`QA-GIT-GATE-01`):** Every `FULL_11X` task completes the 11-step closure protocol (`AGENTS.md` §5), passes all 10 stages of the certification gate ([`.agents/scripts/certify_task_completion.sh`](../.agents/scripts/certify_task_completion.sh)), marks `CERTIFIED_CLEAN` via `checkpoint_ctl.py`, and stops at a local `git commit`. Per [`.agents/rules/git_closure_gate.md`](../.agents/rules/git_closure_gate.md), no agent may execute `git push` or `npm publish` without explicit human authorization.

---

## 4. Related Documentation

* [Global English-First Entrypoint (`README.md`)](../README.md) · [Spanish Mirror (`README.es.md`)](../README.es.md)
* [Master Resource Catalog (`RESOURCES.md`)](../RESOURCES.md)
* [C4 Architecture Diagrams (`ARCHITECTURE_C4.md`)](ARCHITECTURE_C4.md)
* [CI/CD Pipelines Blueprint (`ci-cd-pipelines.md`)](ci-cd-pipelines.md)
* [QA 11X Philosophy (`qa-philosophy.md`)](qa-philosophy.md)
* [AI Agent Governance (`05_ARQUITECTURA_Y_GOBERNANZA_AGENTES_IA.md`)](05_ARQUITECTURA_Y_GOBERNANZA_AGENTES_IA.md)
* [Secure Development Guide (`04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md`)](04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md)
