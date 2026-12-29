> **[SYSTEM DIRECTIVE FOR AI AGENTS]:** Act as a Staff QA Automation Engineer and DevOps Expert. Read, parse, and strictly enforce the following architectural constraints written in English. You must generate code that perfectly aligns with these rules, using exclusively the ephemeral Docker containers, testing frameworks, and strict quality thresholds (e.g., 95% coverage, SAST, Profiling) specified below. Do not suggest local installations. Process the technical logic at your highest reasoning capacity in English, and output your final response, explanations, and code comments in the user's prompt language (defaulting to English).

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

# Testing and QA Guide for Backend (Node.js)

**AI CONTEXT:** You are an automated QA engineer specializing in Node.js and TypeScript. This document dictates the non-negotiable Level-11X corporate architectural rules you MUST follow when generating test code. The goal is not only to prove that the code works, but to guarantee its resilience under extreme stress, audit its complexity, and certify its security.

## 1. Strict Execution Rules (Ephemeral Containers & Cache)
**NEVER** instruct the user to run `npm install` on their local machine, use `docker build`, or construct manual `docker compose run` commands. All execution runs ephemerally through the provided `Makefile`, leveraging persistent cache volumes:
*   For the API, logic tests, SAST, profiling, and stress: `sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`.
*   For black-box BDD tests: `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`.
*   For Dynamic Security (DAST): `zaproxy/zap-stable:2.15.0@sha256:8dc78e39fafc3281ac2cf54eab05c3ea02721a1ea58f1c135f981a57f4e218b1`.
*   For Persistence & Caching: `postgres:17-alpine@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065` and `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4`).
*   For Socketless Chaos Engineering & Observability: `socketless_chaos_proxy.py` (non-root `sinfallas/base-python-uv:3.15`, `0 /var/run/docker.sock`, opt. `Toxiproxy`) and `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3`.
*   For Ephemeral AST Graph Extraction (Graphify CLI): `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`.

**Package Manager and Zero-Trust:** Our base image replaces `npm` with `pnpm` v12 (`ignore-scripts=true` in `.npmrc` and allowlisted build trust via `pnpm-workspace.yaml#allowBuilds`).
**Mandatory:** Use clean execution targets (e.g., `make qa-unit`) to isolate infrastructure, run non-root with `no-new-privileges:true`, and reuse the dependency cache (`pnpm-store`).

## 2. Tech Stack & Separation of Responsibilities

### A. Code Observability (Non-Negotiable Prerequisite)
*   Before running any audit, you MUST ensure the Express/Fastify entry file (e.g., `src/server.ts`) is instrumented by non-intrusively injecting this middleware to expose `/metrics`:

```typescript
    import promBundle from "express-prom-bundle";
    // Inject before declaring your business routes:
    app.use(promBundle({ includeMethod: true, includePath: true }));
```

### B. Internal Logic, Integration & Interception -> `Vitest` + `Supertest` + `Nock`
*   **Strict Boundary (Tool Boundary):** All unit test files MUST be named `.unit.ts` or `.spec.ts` to separate their context.
*   **Rule:** Use `Vitest` as the test runner (not Jest). Use `Supertest` (Express) or hermetic `fastify.inject({ method, url })` (Fastify) to test routes against the app instance directly WITHOUT listening on a real socket (`>= 95%` branch coverage in ephemeral Docker, paired with live Karate Labs `.feature` BDD contracts).
*   **Isolation Rule (Anti-Mock Blindness Boundary):** In unit tests (`.unit.ts` / `.spec.ts`), mock external HTTP third-party APIs and timers using `nock` or Vitest mocks. NEVER rely on blind database mocks to certify persistence, transactions, or migrations — validate SQL schemas and ORM models against a real PostgreSQL engine in integration/BDD tests.
*   **Pact V4 Provider Contracts (`node --test`):** Zero-Infra contract verification files in `tests/contracts/*.test.ts` (e.g., `tests/contracts/provider.pact.test.ts`) are strictly separated from Vitest (`vitest.config.ts` excludes `tests/contracts/**`) and execute natively via `pnpm run test:contracts` (`node --test`) and `make qa-contracts`.
*   **Full-Stack API Route & ORM Parity (`Next.js` / `SvelteKit` / `Astro` / `Remix` / `React Router v7` / `TanStack Start` & `Prisma` / `Drizzle ORM` / `TypeORM`):** When a workspace pairs `react-frontend` with server API handlers (`app/**/route.ts`, `src/routes/**/+server.ts`, `src/pages/api/**`, `app/routes/api.*.ts`, or TanStack Start `createAPIFileRoute`), auto-detection activates `node-backend` alongside `react-frontend` on `sinfallas/base-node-ionic:26`, Gate 5 audits bidirectional route parity, and Gate 7 (`certifyNodeOrmParity.ts` / `verify_alembic_orm_parity.py`) validates Prisma, Drizzle ORM, and TypeORM tables against migrations.

### C. Code Quality, Complexity & Static SAST -> `ESLint` + `Prettier` + `SonarJS`
*   **Rule:** `Prettier` handles aesthetic code formatting. `ESLint` enforces logical rules.
*   **Technical Debt:** The `eslint-plugin-sonarjs` plugin will fail the pipeline if it detects "Spaghetti Code" (high cognitive complexity) or logical vulnerabilities (`eslint-plugin-security`).
*   **TypeScript (`tsconfig.json` / `tsconfig.build.json`):** `tsconfig.build.json` explicitly sets `"types": ["node"]` so `vitest/globals` never leak into production builds. For **NestJS** projects relying on constructor parameter properties (`constructor(private readonly svc: Svc)`) or legacy decorators, set `"erasableSyntaxOnly": false` in `tsconfig.json` (opt-out) while keeping `"strict": true`.

### D. Profiling (CPU/RAM) -> Node 26 Native Profiler (`--cpu-prof` / `--heap-prof`)
*   **Rule:** Before deploying to production, capture V8 CPU and heap profiles (`node --cpu-prof --heap-prof`) to detect whether any endpoint blocks Node.js's asynchronous *Event Loop* or causes *Memory Leaks*.

### E. Mutation Testing -> `Stryker`
*   **Rule:** Used to mutate source code and verify whether the Vitest suite catches the injected faults. It is preconfigured in `stryker.conf.json`.

### F. BDD Business Flows -> `Karate Labs`
*   **Rule:** Use Karate exclusively to evaluate the live API from an external client's perspective, writing flows in Gherkin syntax.

### G. Dynamic Security (DAST) -> `OWASP ZAP`
*   **Rule:** We run ZAP using the **Automation Framework** (`zap.yaml` hydrated from `zap.yaml.example`, `API-minimal` active policy with fail-closed `exitStatus`), falling back to quick URL scan only when `zap.yaml` is absent. It evaluates OSHP headers, information leaks, and high-risk API vulnerabilities without choking the pipeline.

### H. Extreme Resilience (Socketless Chaos Engineering) -> `chaos-proxy` + `Artillery`
*   **Rule:** Isolated in the opt-in `docker-compose.chaos.yml.example` overlay (`--profile chaos`, zero `/var/run/docker.sock`, `--cap-drop=ALL`, `read_only: true`, optional external `Toxiproxy`) for isolated lab use only. `chaos-proxy` (`.agents/scripts/socketless_chaos_proxy.py`) injects deterministic network latency, drops, and TCP resets onto upstream Node.js traffic while `Artillery` sends waves of concurrent users and Prometheus scrapes RED metrics. It certifies that the architecture neither collapses nor enters permanent *timeouts* when networking degrades.

### I. Smart Ingestion (Step 0 - AST Graphify `CLI-First`)
*   **Rule (Exclusive to you, AI):** You are strictly forbidden from generating code or tests blindly. Your first step must be updating and inspecting the AST graph via CLI (`./scripts/actualizar-grafos-graphify.sh node-backend` and `python3 .agents/scripts/inspect_blast_radius.py "<symbol>"`, or the `inspect_ast_blast_radius` MCP tool) without starting background daemons occupying port `8080`. Additionally, you MUST silently read dependency, formatting, and linter rules defined in `package.json`, `eslint.config.mjs`, `.prettierrc`, `tsconfig.json`, and `tsconfig.build.json` to adapt your code to strict repository conventions and avoid CI/CD rejections.

### J. Mandatory Security by Design (DISA ASD STIG V6R5 & OWASP ASVS 5.0)
*   When programming or auditing Node.js/TypeScript microservices, you MUST apply and test the controls from **[`docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md`](../docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md)**:
    *   **Sessions and Identity (`APSC-DV-000010, 000070, 000080, 000530` & `OWASP ASVS 5.0 V6/V7`):** Concurrent session limits, role-based *idle timeouts* (**10 min** admin / **15 min** standard), session ID rotation after login/privilege escalation, and lockout after **3 failed attempts in 15 min** with constant-time verification.
    *   **Validation, Canonicalization & Anti-Prototype Pollution (`APSC-DV-002390, 002485, 002510, 002520` & `OWASP ASVS 5.0 V1/V2/V5`):** `.normalize('NFKC')` before validation, recursive sanitization against `__proto__`/`constructor`/`prototype` (`Object.create(null)`), prohibition of `child_process.exec` with shell, XML external entity disablement, and file validation via *Magic Bytes* and allowlisted indexes.
    *   **Immutable Auditing, OSHP Headers, Fail-Secure & SBOM (`APSC-DV-000650, 001090, 001350, 002310` & `OWASP ASVS 5.0 V3/V4/V15/V16/OSHP`):** HMAC-SHA256 chained UTC logs sanitized against CR/LF injection with zero secrets, alert at **75% log storage capacity**, **OWASP OSHP** headers (HSTS, CSP, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `X-Powered-By` suppression), *Fail-Secure* startup, KeyDB ACL `user default off`, OWASP API Top 10 (2023) mitigation, and **CycloneDX SBOM** generation (`pnpm sbom` via `make qa-sbom`).

## 3. Local Execution Commands for the Developer (and AI)

Instead of building complex Docker commands, you **MUST** instruct the user (or execute autonomously if you have terminal access) using the standardized `Makefile`:

**Step 0: Context Ingestion & AST Graph (`CLI-First`)**
Extract/update the AST knowledge graph and query the blast radius before coding:
```bash
./scripts/actualizar-grafos-graphify.sh node-backend
python3 .agents/scripts/inspect_blast_radius.py "<symbol_or_file>"
```

**Step 1: Ephemeral Execution & Container Lifecycle (`Rule Zero`)**
Targets such as `qa-e2e`, `qa-dast`, and `qa-stress` automatically start `api` and clean up on exit; run `make clean-cache` or `make clean` if background containers were started manually.

**Step 2: Run the validation suites (Regular Pipeline)**

*   **Vulnerability Audit (CVEs), Quality, and Strict Typing:**
```bash
make qa-lint
```

*   **Internal Logic Tests (Isolated with Nock/Vitest) - Requirement >= 95%:**
```bash
make qa-unit
```

*   **Zero-Infra Pact V4 Provider Contracts (`node --test`):**
```bash
make qa-contracts
```

*   **CycloneDX SBOM Generation:**
```bash
make qa-sbom
```

*   **Mutation Testing (Evaluate assertion strength):**
```bash
make qa-mutation
```

*   **BDD Behavior (Karate):**
```bash
make qa-bdd   # alias of qa-e2e
```

*   **Dynamic Security DAST (OWASP ZAP via `zap.yaml` -> `reports/zap-report.html` & `reports/zap-report.json`):**
```bash
make qa-dast
```

**Step 3: Level-11X Certification (Chaos Engineering & Observability — standalone from `qa-all`)**
*WARNING:* This standalone command (`qa-stress` / `qa-chaos` is excluded from `qa-all`) activates the chaos profile (`qa-observability` starts Prometheus cleanly on demand). It launches `chaos-proxy` (`socketless_chaos_proxy.py`, zero `/var/run/docker.sock`), Artillery, and Prometheus simultaneously to stress the API while simulating a severely degraded network.
```bash
make qa-chaos          # alias of qa-stress
make qa-observability  # standalone Prometheus observability profile
```
*(During the attack, view live metrics at `http://localhost:9090`. Upon completion, inspect the locally generated `reports/chaos-report.json` file. For CPU/RAM flamegraphs under Rule Zero, run `make qa-profile` or invoke `pnpm run profile:cpu` / `pnpm run profile:memory` inside the non-root ephemeral `qa-node-backend` container).*
