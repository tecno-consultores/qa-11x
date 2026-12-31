> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md) · 📚 **[Full Documentation (`docs-11x`)](https://docs-11x.tecnoconsultores.net/qa-11x/repos/qa-11x/)**

<p align="center">
  <img src="assets/qa-logo.jpeg" alt="qa-11x Logo" width="320" />
</p>

# qa-11x (`QA-11X v3.32`)

**Stop AI Slop, Broken Mocks & Host Pollution — Ephemeral Docker QA, AST Blast-Radius & DevSecOps Shield for 28 AI Coding Agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rule Zero: Ephemeral Docker](https://img.shields.io/badge/Rule%20Zero-Non--Root%20Ephemeral%20Docker-0db7ed)](TESTING.md)
[![Trivy Scan](https://img.shields.io/badge/Trivy-HIGH%2FCRITICAL%20%3D%200-brightgreen)](SECURITY.md)
[![Modular AI Skills](https://img.shields.io/badge/AI%20Skills-15%20Modular%20(%3C20KB)-6f42c1)](.agents/skills/qa-11x-architect/SKILL.md)
[![AI Coding Agents](https://img.shields.io/badge/AI%20Agents-28%20Supported-ff69b4)](docs/agent-setup.md)
[![FINOS CALM](https://img.shields.io/badge/Architecture-FINOS%20CALM-orange)](architecture/qa-11x.calm.json)
[![QA-11X MCP server](https://mcprush.com/badge/qa-testing-blueprints-qa-11x-mcp/compact.svg)](https://mcprush.com/to/qa-testing-blueprints-qa-11x-mcp?ref=badge)

**QA-11X v3.32** turns **28 AI Coding Agents** (Google Antigravity, Claude Code, Cursor, Windsurf, Codex, Copilot, Hermes Agent, OpenCode, and 20 more) and **human engineering teams** into deterministic Staff-level QA & DevSecOps operators — enforcing `>= 95%` coverage, real database/contract parity, dual-mode AI evals, and **DISA ASD STIG V6R5 + OWASP ASVS 5.0** controls from day one.

---

## ⚡ 30-Second Zero-Friction Quickstart

> **Zero Host Contamination (`Rule Zero`):** Linters, databases, SAST, and mutation suites run inside pre-baked non-root `sinfallas/*` containers (`--rm --restart=no --network none`) serialized under `QA_MAX_CONCURRENT_CONTAINERS=1` — nothing installs garbage on your workstation.

Try a **10-second read-only audit** first without writing a single file, then protect any repository in 30 seconds without cloning this monorepo ([on-demand reproducible 15s VHS demo script](docs/demos/hero-audit.tape) — run `vhs docs/demos/hero-audit.tape` to render `assets/hero-audit-demo.gif`):

```bash
# Phase 1 — Instant Read-Only Preview (zero files written, zero host installs):
npx -y @sinfallas/mcp-qa-11x@latest audit --mode all --fail-on none --share
npx -y @sinfallas/mcp-qa-11x@latest blast-radius --git-signals
npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run

# Phase 2 — 30-Second Full Protection
# Step A — Global machine setup (one-time in $HOME: auto-detect IDEs + install 15 global skills):
npx -y @sinfallas/mcp-qa-11x@latest mcp-config --client auto --install
npx -y @sinfallas/mcp-qa-11x@latest install-skill

# Step B — Per repository (Thin-Repo: auto-detect stacks, prompt for tier on TTY or default to `standard`, write .qa-11x.json v3, AGENTS.md & PR workflow):
npx -y @sinfallas/mcp-qa-11x@latest quickstart

# Explicit tier, contextual governance templates, output language policy, agent selection, or dry-run preview:
npx -y @sinfallas/mcp-qa-11x@latest quickstart --tier standard --governance-docs CHANGELOG.md,ROADMAP.md,TESTING.md --lang en --agents auto
npx -y @sinfallas/mcp-qa-11x@latest quickstart --tier enterprise --lang es --dry-run
```

> **Upgrading or cleaning existing repos?** Run `npx -y @sinfallas/mcp-qa-11x@latest upgrade` and see [Step 3 of `docs/agent-setup.md`](docs/agent-setup.md) for single-repo, multi-repo (`--scan-workspaces`), and workspace cleanup recipes.

### Prerequisites

* **Node.js `>= 24.0.0`** and an active **Docker Engine** (`Rule Zero` is non-negotiable: `qa-11x doctor` fails hard with `exit 1` if Docker is missing or stopped; external SAST/SCA scanners like `Semgrep`, `Trivy`, and `CodeQL` without a live Companion MCP also execute strictly inside non-root ephemeral containers `--rm --restart=no --network none`). See [`docs/docker-troubleshooting.md`](docs/docker-troubleshooting.md) and [`TESTING.md`](TESTING.md).

### Supported Environments & Frameworks (At a Glance)

Verify auto-detection on your repository in 10 seconds with `npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run`:

* **Python Backend (`sinfallas/base-python-uv`):** FastAPI (async + PostgreSQL 17 FORCE RLS + Alembic), Litestar (async ASGI `@get`/`@post`/`Controller`/`Router`), Pytest, Django / DRF (ORM & route parity), and Flask (Blueprint & route parity).
* **Node.js / TypeScript Backend (`sinfallas/base-node-ionic`):** Express.js, Fastify, NestJS, Koa, and Hono (**HTTP/OpenAPI**; excludes typed RPC `hc<AppType>()`), plus **Prisma**, **Drizzle ORM**, and **TypeORM** migration parity (Gate 7).
* **Frontend & SSR (`sinfallas/base-node-ionic`):** Vue 3, Nuxt 3–4 / Nitro (`server/api/**` + SSR hydration), React, Next.js (App Router / RSC), **Astro** (`src/pages/api/**` + `.astro`), **Remix / React Router v7**, **TanStack Start**, Angular, and SvelteKit.
* **Enterprise & Systems:** PHP 8.2–8.5 (Laravel & Symfony), C# / .NET 10–11 (ASP.NET Core + **Blazor/Razor** + EF Core), **Java 21/25 & Kotlin JVM** (Spring Boot, **Quarkus / JAX-RS**, **Micronaut**, **Ktor**, Maven & Gradle, Detekt/ktlint, JPA/Exposed), Go 1.26/1.27, and Rust Stable.
* **Mobile, DevOps & IaC:** Flutter 3.50 / Dart, Native/Hybrid Mobile (Android/iOS/Ionic/RN via Appium 3 + WDIO v9), Bash / POSIX (`BATS-core`, `ShellCheck`, `kcov`), and IaC (`OpenTofu 1.13` & `HashiCorp Terraform 1.17`, `TFLint`, `OPA Conftest` Rego v1).
* **Agentic AI & Prototype Rescue (`sinfallas/base-python-uv`):** Offline `$0` trace adapters & SAST guardrails (`SEC-03`/`SEC-07`) for LangChain, LangGraph, LlamaIndex, CrewAI, and AutoGen (plus on-demand DeepEval / Promptfoo red-teaming), and 5-stage Vibe-Rescue (Bolt.new, Lovable, v0, Replit).
* **Any Other Stack (`--tier starter`):** Even without a dedicated stack blueprint, any Git repository with Docker gets secret scanning, Trivy IaC/FS, 48 static STIG/OWASP rules, Graphify AST blast-radius, FINOS CALM validation, and `QA-GIT-GATE-01`. See the full [18-Environment Testing Tools Matrix](#-testing-tools-matrix) below.

### Add Proportional PR Protection to GitHub Actions

Use the hardened composite action [`.github/actions/qa-11x-pr-check/action.yml`](.github/actions/qa-11x-pr-check/action.yml) in your pull-request workflow (automatically posts an executive summary to `$GITHUB_STEP_SUMMARY`; optionally set `comment-on-pr: 'true'` with `pull-requests: write` for sticky PR comments):

```yaml
name: QA-11X PR Check
on: [pull_request]
permissions:
  contents: read
jobs:
  qa-11x:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: tecno-consultores/qa-11x/.github/actions/qa-11x-pr-check@v3 # sec-ci-action-ref-ok (example tag; pin a 40-char commit SHA in production)
        with:
          tier: standard
          lang: en
```

<details>
<summary>🏷️ Copy-Ready README / PR Protection Badge (or generate dynamically via <code>audit --badge</code> / <code>certify --badge</code>)</summary>

```markdown
[![QA-11X Protected](https://img.shields.io/badge/QA--11X-Standard%20Protected-0db7ed)](https://github.com/tecno-consultores/qa-11x)
```

</details>

---

## 🎯 5 Agentic Engineering Pains Solved

* **Anti-Slop & Vibe-to-Enterprise Rescue (`qa-11x-vibe-rescue` / `audit_vibe_prototype`):** Hardens AI-generated prototypes (Bolt.new, Lovable, v0, Replit) against `VIBE-SEC-001..QA-005` with PostgreSQL 17 RLS/WORM and `>= 95%` real coverage without breaking frontend UX.
* **40%–60% Less CI Compute & Token Burn (`remote-graphify` + `15` modular skills `< 20 KB`):** Differential CI selection via `inspect_ast_blast_radius` plus JIT tactical patterns (`tactical-patterns-11x <= 2.5 KB`).
* **Workstation Anti-Freeze Fuse (`v3.7`):** Serialized Docker execution (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`), passive Linux thermal/RAM guard (`exit_code=75`), and pre-flight CrashLoop protection (`QA-DOCKER-LOOP-01`).
* **Zero Context Amnesia (`session_flight_recorder` + optional `engram` Companion MCP):** Atomic `0600` JSON checkpoints and deterministic compaction (`compact_context_11x.py`) preserve live repo state in `.agents/ACTIVE_TASK.md`, emit a `SEC-06`-redacted `memory_handoff_hint` on `clear`, and detect the optional `persistent_memory` (`engram`) Companion MCP with non-blocking lean-profile tips (`engram mcp --tools=core,mem_session_summary,mem_session_start`) in `doctor`.
* **Zero-Footprint Multi-Repo Reverse Specs (`qa-11x-reverse-specs` / `analyze_ecosystem_specs`):** Maps HTTP/`.env` contracts, schemas, and E2E AST flows across sibling repositories without writing to source repos or mixing vulnerability audits.

> **Standalone Fast-Entry Points:** Not ready for the full 14-layer pyramid on day one? Start directly with either **`qa-11x-vibe-rescue`** or **`qa-11x-reverse-specs`** via `npx -y @sinfallas/mcp-qa-11x@latest install-skill`.

---

## 🧭 Differential Architecture (`QA-11X v3.32`)

```mermaid
flowchart TD
    UserReq["Developer or PR Trigger"] --> Quickstart["npx @sinfallas/mcp-qa-11x quickstart"]
    Quickstart --> Router{"3-Path Execution & Tiers"}
    Router -->|"DOCS_ONLY"| FastDocs["make sync-governance + make lint-docs"]
    Router -->|"MICRO_CHANGE / standard"| BlastAST["AST Blast Radius & Tiered CI"]
    Router -->|"FULL_11X / enterprise"| FullPyramid["14-Layer QA Pyramid + FINOS CALM"]
    BlastAST --> RuleZero["Rule Zero Non-Root Docker sinfallas/*"]
    FullPyramid --> RuleZero
    RuleZero --> Shields["AI Evals Dual-Mode + DISA/OWASP + Release Gate"]
    FastDocs --> LocalCommit["Certified Local Commit QA-GIT-GATE-01"]
    Shields --> LocalCommit
```

### Progressive Adoption Tiers (`.qa-11x.json` v3)

> **Unified Default & Single-Prompt Onboarding:** Non-interactive runs, CI, and repositories without `.qa-11x.json` default to **`standard`**. Every QA-11X agent session announces `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` and offers one consolidated non-destructive onboarding prompt for unconfirmed tiers or missing/legacy governance templates (`CHANGELOG.md`, `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, `.agents/boundaries.json`, `architecture/calm.json`, ADR-0001, `.github/CODEOWNERS`), persisting `enabled`/`declined`/`legacy_preserved` choices in `.qa-11x.json` v3 so agents never nag twice.

| Tier | Target Adoption | Included Gates & Guarantees |
| :--- | :--- | :--- |
| **`starter`** | Day-1 Adoption (30s) | Zero-plain-text secret scanning, `Rule Zero` container hygiene, `.qa-11x.json` v3, `AGENTS.md` connector across 28 AI coding agents, assisted governance templates, and `DOCS_ONLY` fast-path |
| **`standard`** *(default)* | Daily PR Workflows | Everything in `starter` + `>= 95%` unit coverage, strict types (`mypy --strict`, `tsc`, `PHPStan max`), AST Blast-Radius CI partitioning (`40%–60%` compute savings), and UI anti-pattern linting (`QA-UI-ANTI-001..007`) |
| **`enterprise`** | Regulated Production | Full 14-layer `FULL_11X` pyramid (`L01`–`L14` incl. Property/Stateful/Metamorphic/Fuzzing + `MG-05`/`MG-06` Meta-Gates), blocking FINOS CALM architecture validation, PostgreSQL 17 RLS + WORM `seq_num` audit chains, DISA STIG V6R5 / OWASP ASVS 5.0 (`48` static rules), 3-phase clock assertions (`t < starts_at`, `starts_at <= t <= ends_at`, `t > ends_at`), Pact + k6 load, and multi-signal Release Readiness Gate (`GO` / `NO_GO` / `SKIPPED`) |

### Zero-Infra Ephemeral Docker Matrix (`sinfallas/*`)

All runtime, lint, mutation, contract, and BDD suites execute inside non-root containers (`-u "$(id -u):$(id -g)" -e HOME=/tmp`) with **`Trivy HIGH/CRITICAL = 0`**:

| Ephemeral Image | Role in QA-11X v3.32 | Certified Tags & Pre-Baked Tooling |
| :--- | :--- | :--- |
| **[sinfallas/base-python-uv](https://hub.docker.com/r/sinfallas/base-python-uv)** | Python (Pytest, Django/DRF, Flask), FastAPI, Litestar, AI Evals (LangChain/LangGraph/LlamaIndex/CrewAI/AutoGen) & Vibe-Rescue | `3.11`, `3.12`, `3.13`, `3.14`, `3.15`, `latest` (`uv`, `ruff`, `mypy`, `pytest`, `bandit`, `radon`, `mutmut`, `deepeval`, `pact-python`, `tesseract-ocr`) |
| **[sinfallas/base-python-poetry](https://hub.docker.com/r/sinfallas/base-python-poetry)** | Poetry-managed Python Projects (Legacy / Enterprise) | `3.15`, `latest` (`poetry`, `ruff`, `mypy`, `pytest`, `bandit`, non-root `USER 10001:10001`) |
| **[sinfallas/base-node-ionic](https://hub.docker.com/r/sinfallas/base-node-ionic)** | MCP Server, Node (Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI; Prisma/Drizzle/TypeORM), Vue 3 / Nuxt 3–4 Nitro, React, Next.js, Astro, Remix/RRv7, TanStack Start, Angular, SvelteKit & CALM | `22`, `24`, `26`, `latest` (`pnpm`, `promptfoo`, `@finos/calm-cli`, `playwright`, `@axe-core/playwright`, `@pact-foundation/pact`) |
| **[sinfallas/base-mobile-appium](https://hub.docker.com/r/sinfallas/base-mobile-appium)** | Native & Hybrid Mobile W3C Bridge (Android/iOS) | `26`, `latest` (`Node.js 26`, `pnpm`, `OpenJDK 21`, `Android SDK/ADB`, `Appium 3`, `uiautomator2`, `xcuitest`, `WebdriverIO v9`) |
| **[sinfallas/basephpcomposer](https://hub.docker.com/r/sinfallas/basephpcomposer)** | PHP 8.2–8.5 APIs & Services (Laravel, Symfony) | `8.2`, `8.3`, `8.4`, `8.5`, `latest` (`pcov`, `phpstan`, `psalm`, `pest`, `phpunit`, `infection`) |
| **[sinfallas/karatelabs](https://hub.docker.com/r/sinfallas/karatelabs)** | API & HTTP/Edge/OSHP/XML BDD Contracts | `2.1.4` (Java + Maven + Karate JUnit5; proportional to stateful multi-service `FULL_11X` flows) |
| **[sinfallas/base-bash-qa](https://hub.docker.com/r/sinfallas/base-bash-qa)** | DevOps & POSIX Shell Scripts | `latest` (`ShellCheck`, `shfmt`, `BATS-core`, `bats-mock`, `kcov`) |
| **[sinfallas/remote-graphify](https://hub.docker.com/r/sinfallas/remote-graphify)** | AST Context Optimization & Blast Radius | `latest` (`graphify` Tree-sitter AST graph & cluster extraction) |
| **[sinfallas/base-dotnet](https://hub.docker.com/r/sinfallas/base-dotnet)** | C# / .NET 10–11 Backends & Blazor/Razor | `10`, `11`, `latest` (`Roslyn AnalysisLevel=latest-all`, `xUnit`, `bUnit`, `Coverlet`, `Stryker.NET`, `dotnet-format`) |
| **[sinfallas/base-java](https://hub.docker.com/r/sinfallas/base-java)** | Java 21/25 & Kotlin JVM (Spring Boot, Quarkus, Micronaut, Ktor — Maven & Gradle) | `21`, `25`, `latest` (`Checkstyle`, `PMD`, `Detekt/ktlint`, `SpotBugs/FindSecBugs`, `JaCoCo`, `PITest`, `CycloneDX`) |
| **[sinfallas/base-go](https://hub.docker.com/r/sinfallas/base-go)** | Go 1.26/1.27 Cloud-Native Services | `1.26`, `1.27`, `latest` (`golangci-lint`, `gosec`, `govulncheck`, `gremlins`, `go test -race`) |
| **[sinfallas/base-flutter](https://hub.docker.com/r/sinfallas/base-flutter)** | Flutter 3.50 / Dart Mobile Apps | `3.50`, `stable`, `latest` (`dart format`, `dart analyze`, `flutter test --coverage`, `lcov`, `mutation_test`) |
| **[sinfallas/base-rust](https://hub.docker.com/r/sinfallas/base-rust)** | Rust Stable Services & CLIs | `stable`, `latest` (`rustfmt`, `clippy`, `cargo-llvm-cov`, `cargo-mutants`, `cargo-deny`, `cargo-cyclonedx`, `cargo-nextest`) |
| **Infra, Security & Load Engines** | Live DB, Cache, DAST, Chaos & Load | `postgres:17-alpine`, `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4` multi-arch), `aquasec/trivy:0.76.2`, `zaproxy/zap-stable:2.15.0`, `socketless_chaos_proxy.py` (non-root `base-python-uv:3.15`, `0 docker.sock`, opt. `Toxiproxy`), `prom/prometheus:v2.55.1`, `grafana/k6:2.4.0`, `squawk`, `cosign`, `zizmor` |

---

## 🗂️ Full-Stack, Mobile, AI Evals & Vibe-Rescue Blueprints

The matrix covers **16 hydratable stacks** (`python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac`) plus **`architecture/`** (FINOS CALM topology) and **`mcp-server/`** (`@sinfallas/mcp-qa-11x`), forming the **18 matrix environments**:

| Directory | Domain | Key Capabilities (QA-11X v3.32) |
| :--- | :--- | :--- |
| **[`fastapi/`](fastapi/)** | Python Async APIs (FastAPI & Litestar) | Ruff, Mypy strict, Litestar `@get`/`Controller`/`Router` parity, PostgreSQL 17 RLS + Alembic parity, Pact V4 consumer ([`test_pact_consumer.py`](fastapi/tests/contracts/test_pact_consumer.py)), k6 smoke load ([`smoke.k6.js`](fastapi/tests/load/smoke.k6.js)), Karate BDD |
| **[`python/`](python/)** | Python Libraries, CLIs, Pytest, Django / DRF & Flask | UV, Ruff (`CC <= 5`), Mypy strict, Pytest / `pytest-django` `>= 95%`, Django ORM/DRF & Flask Blueprint parity, Hypothesis, Mutmut (`MSI >= 80%`), Bandit |
| **[`node-backend/`](node-backend/)** | Node.js / TS APIs (Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI) & Full-Stack APIs | ESLint `--max-warnings 0`, Vitest `>= 95%`, Prisma/Drizzle/TypeORM migration parity, Pact V4 provider verifier ([`provider.pact.test.ts`](node-backend/tests/contracts/provider.pact.test.ts)), NestJS/Koa/Hono/Next.js/SvelteKit/Astro/Remix/TanStack Start API parity, Stryker, ZAP |
| **[`vue3/`](vue3/)** | Vue 3 & Nuxt 3–4 / Nitro + Vite Frontends | Screenplay [`Actor.ts`](vue3/tests/screenplay/Actor.ts), Self-Healing DOM [`semanticLocator.ts`](vue3/tests/utils/semanticLocator.ts), Nuxt Nitro route/SSR/UI parity, Vitest `>= 95%`, `@axe-core`, Lighthouse CI |
| **[`react-frontend/`](react-frontend/)** | React, Next.js (App Router/RSC), Astro, Remix / RRv7, TanStack Start, Angular & SvelteKit | Screenplay [`Actor.ts`](react-frontend/tests/screenplay/Actor.ts), Self-Healing DOM [`semanticLocator.ts`](react-frontend/tests/utils/semanticLocator.ts), zero-orphan UI/API route & SSR hydration parity (incl. `.astro` & Remix/TanStack Start), RTL, Playwright, `@axe-core` |
| **[`php/`](php/)** | PHP 8.2–8.5 Services (Laravel & Symfony) | PHP-CS-Fixer, PHPStan Level Max, Psalm Taint Analysis, Laravel/Symfony orphan API route parity, Pest/PHPUnit + PCOV `>= 95%`, Infection |
| **[`bash-scripts/`](bash-scripts/)** | POSIX / Bash Automation | ShellCheck, shfmt, BATS-core, `bats-mock`, `kcov >= 95%` |
| **[`mobile-appium/`](mobile-appium/)** | Native & Hybrid Mobile | Appium 3 / W3C + WebdriverIO ([`wdio.conf.ts`](mobile-appium/wdio.conf.ts)), [`MobileActor.ts`](mobile-appium/tests/screenplay/MobileActor.ts) (Android, iOS, Ionic, RN) |
| **[`ai-evals/`](ai-evals/)** | Dual-Mode AI & Multimodal QA (LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen) | RAG faithfulness, Promptfoo OWASP LLM Top 10, WebRTC voice latency ([`test_voice_websocket_latency.py`](ai-evals/voice-realtime/test_voice_websocket_latency.py)), PDF/OCR `Decimal` ([`test_pdf_table_fidelity.py`](ai-evals/multimodal-ocr/test_pdf_table_fidelity.py)), [`golden_from_traces.py`](ai-evals/golden_from_traces.py) (5-framework trace adapters) |
| **[`vibe-rescue/`](vibe-rescue/)** | Vibe-to-Enterprise Hardening | [`audit_vibe_prototype.py`](vibe-rescue/audit_vibe_prototype.py) (`VIBE-SEC-001..QA-005`), PostgreSQL 17 RLS/WORM template ([`rls_hardening.sql`](vibe-rescue/templates/rls_hardening.sql)) |
| **[`dotnet/`](dotnet/)** | C# / .NET 10–11 & Blazor/Razor | Roslyn (`AnalysisLevel=latest-all`), xUnit + bUnit + Coverlet `>= 95%`, Blazor/Razor `@page`/HTTP parity, Stryker.NET (`MSI >= 80%`), `--locked-mode`, PostgreSQL 17 RLS + KeyDB, Karate BDD |
| **[`java/`](java/)** | Java 21/25 & Kotlin JVM (Spring Boot, Quarkus, Micronaut, Ktor) | Unified Maven & Gradle auto-detect, Checkstyle/PMD/Detekt/ktlint/SpotBugs/FindSecBugs, JUnit 5/Kotest + JaCoCo `>= 95%`, JPA/Exposed ORM parity, PITest (`MSI >= 80%`), CycloneDX SBOM, Karate BDD |
| **[`go/`](go/)** | Go 1.26/1.27 Cloud-Native | `golangci-lint` (`cyclop`/`gocognit`/`gosec`), `go test -race -mod=readonly >= 95%`, `gremlins` (`MSI >= 80%`), `govulncheck`, Karate BDD |
| **[`flutter/`](flutter/)** | Flutter 3.50 / Dart Mobile | `dart format`, `dart analyze --fatal-infos --fatal-warnings`, `flutter test --coverage >= 95%`, `mutation_test` (`MSI >= 80%`), `flutter_secure_storage`, Appium bridge |
| **[`rust/`](rust/)** | Rust Stable Backends & CLIs | `rustfmt`, `clippy -D warnings`, `cargo-llvm-cov >= 95%`, `cargo-mutants` (`MSI >= 80%`), `cargo-deny` + `cargo-cyclonedx`, `--locked`, Karate BDD |
| **[`iac/`](iac/)** | IaC OpenTofu 1.13 & Terraform 1.17 | Dual-engine (`sinfallas/base-opentofu:1.13` / `sinfallas/base-terraform:1.17`), `fmt -check`, `validate`, `tflint`, OPA Conftest (Rego v1), native `test`, Trivy IaC |
| **[`architecture/`](architecture/)** | Architecture-as-Code | Blocking FINOS CALM topology ([`qa-11x.calm.json`](architecture/qa-11x.calm.json)) & 7 mandatory 11X controls (`make validate-calm`) |
| **[`mcp-server/`](mcp-server/)** | `@sinfallas/mcp-qa-11x` | Node.js MCP server (`stdio`), 14 CLI subcommands (`quickstart`, `install-skill`, `init-agents`, `reconcile-agents`, `tms-sync`, `doctor`, `upgrade`, `certify`, `audit`, `blast-radius`, `mcp-config`, `completion`, `uninstall`, `diagnose-session`) & A2A `v1.0` agent card |

---

## 🛠 Testing Tools Matrix

Below is the corporate validation stack summarized across all **18 matrix environments** (**16 hydratable stacks** + `architecture/` + `mcp-server/`) and test type. `N/A` indicates test categories that do not apply due to the intrinsic nature of the environment (e.g. a standalone Python CLI, Bash script, or declarative architecture topology does not expose an HTTP server, so DAST and Chaos Engineering do not apply).

| Environment | Linting / Formatting | Unit Tests / Mocking | Coverage | Dependency Audit | Static Security (SAST) | Mutation | BDD / Black-Box | Concurrency / Stress | Profiling / Complexity | DAST (Dynamic) | Chaos Engineering | Observability (Metrics) | IaC / Docker Audit | Local Git Hooks |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Python / Pytest / Django & DRF / Flask** (`python/`) | `Ruff` + `Mypy (Strict)` | `Pytest` (`--randomly`) + `pytest-django` + `pytest-mock` + `Hypothesis` (`L14`) + Django ORM/DRF & Flask Blueprint parity | `Pytest-Cov (>= 95%)` | `pip-audit` + `CycloneDX SBOM` | `Bandit` + `OpenGrep` | `Mutmut (>= 80%)` | `pytest-bdd` + `pact-python` | `k6` (`make qa-load`) | `cProfile` / `memray` (non-root) + `Radon (CC <= A)` | `N/A` | `N/A` | `Pushgateway` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **FastAPI / Litestar** (`fastapi/`) | `Ruff` + `Mypy (Strict)` | `Pytest` (`--randomly`) + `pytest-asyncio` + `respx` + `Hypothesis` (`L14`) + `PostgreSQL 17` + `KeyDB` + `Alembic` (incl. downgrade) + Litestar `Controller`/`Router` parity | `Pytest-Cov (>= 95%)` | `pip-audit` + `CycloneDX SBOM` | `Bandit` + `OpenGrep` | `Mutmut (>= 80%)` | `Karate Labs` + `Schemathesis` + `Pact V4` + `oasdiff` | `Locust (Headless)` + `k6` | `cProfile` / `memray` (non-root) + `Radon (CC <= A)` | `OWASP ZAP Baseline` | `socketless_chaos_proxy.py` (`0 docker.sock`, opt. `Toxiproxy`) | `prometheus-fastapi-instrumentator` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Node Backend (Express / Fastify / NestJS / Koa / Hono)** (`node-backend/`) | `ESLint (--max-warnings 0)` + `Prettier` + `tsc` | `Vitest` (`--sequence.shuffle`) + `Supertest` + `Nock` + `fast-check` (`L14`) + Prisma/Drizzle/TypeORM parity + NestJS/Koa/Hono/Next/Svelte/Astro/Remix/TanStack routes | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `@cyclonedx/cyclonedx-npm` + `.npmrc` | `eslint-plugin-security` | `Stryker (>= 80%)` | `Karate Labs` + `Pact V4` + `oasdiff` | `Artillery` | `node --cpu-prof --heap-prof` (V8 non-root) + `SonarJS (<= 15)` | `OWASP ZAP Baseline` | `socketless_chaos_proxy.py` (`0 docker.sock`, opt. `Toxiproxy`) | `express-prom-bundle` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Vue 3 / Nuxt 3–4 / Nitro** (`vue3/`) | `ESLint (--max-warnings 0)` + `Prettier` + `vue-tsc` / `nuxi typecheck` | `Vitest` + `Vue Test Utils` + Nuxt Nitro/SSR parity + `Screenplay` + `Playwright` (`resilience.e2e.ts`, VRT, DST) + `@axe-core` (`WCAG 2.2 AA`, `qps-ploc`/RTL) | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `.npmrc (ignore-scripts=true)` | `eslint-plugin-security` + `QA-UI-I18N-01` | `Stryker (>= 80%)` | `Karate Labs (HTTP/OSHP)` + `Playwright UI` | `N/A` | `Lighthouse CI` + `SonarJS (<= 15)` | `N/A` | `N/A` | `nginx-prometheus-exporter` + `Prometheus` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **React / Next.js / Astro / Remix / RRv7 / TanStack Start / Angular / SvelteKit** (`react-frontend/`) | `ESLint (--max-warnings 0)` + `Prettier` + `tsc` / `astro check` | `Vitest` + `RTL` + Astro/Remix/RRv7/TanStack/Angular/SvelteKit/Next.js specs + `Screenplay` + `Playwright` (`resilience.e2e.ts`, VRT, DST) + `@axe-core` (`WCAG 2.2 AA`, `qps-ploc`/RTL) | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `.npmrc (ignore-scripts=true)` | `eslint-plugin-security` + `react-hooks` + `QA-UI-I18N-01` | `Stryker (>= 80%)` | `Karate Labs (HTTP/OSHP)` + `Playwright UI` | `N/A` | `Lighthouse CI` + `SonarJS (<= 15)` | `N/A` | `N/A` | `nginx-prometheus-exporter` + `Prometheus` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **PHP 8.2–8.5 (Laravel / Symfony)** (`php/`) | `PHP-CS-Fixer (@PER-CS2.0)` + `PHPStan (Level Max)` | `Pest` / `PHPUnit 11.5+` (`--order-by=random`) + `MockHandler` + `PostgreSQL 17` + `KeyDB` + Laravel/Symfony route parity | `PCOV (>= 95%)` | `composer audit` + `roave/security-advisories` + `CycloneDX SBOM` | `Psalm (--taint-analysis)` | `Infection (MSI >= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `tomasvotruba/cognitive-complexity (<= 9)` | `OWASP ZAP Baseline` | `socketless_chaos_proxy.py` (`0 docker.sock`, opt. `Toxiproxy`) | `promphp/prometheus_client_php` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Bash** (`bash-scripts/`) | `ShellCheck` + `shfmt` | `BATS-core` + `bats-support` + `bats-assert` + `bats-file` + `bats-mock` | `kcov (>= 95%)` | `N/A` | `ShellCheck` | `N/A` | `N/A` | `N/A` | `hyperfine` + `time -v` | `N/A` | `N/A` | `Pushgateway` + `Prometheus` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Mobile Appium** (`mobile-appium/`) | `tsc --strict` (offline) + `ESLint` / `Prettier` | `WebdriverIO v9` + `MobileActor` Screenplay (W3C Bridge, Android/iOS/Ionic/RN) | `node:test` (`--experimental-test-coverage` / `lcov >= 95%`) | `pnpm audit` + `.npmrc` + `CycloneDX SBOM` | `eslint-plugin-security` + Deep-Link / Biometry guards | `N/A` | `Appium 3 (uiautomator2/xcuitest)` + `Karate BFF` | `N/A` | `CC <= 5` + Fail-Verbose `/tmp` Traces | `N/A` (delegated to BFF `OWASP ZAP`) | `N/A` (Offline Sync & Biometry toggle) | `Allure JSON Fail-Verbose` (`/tmp`) | `Trivy` + `verificar-secretos.sh` (`sinfallas/base-mobile-appium:26`) | `Lefthook` |
| **AI Evals (LangChain / LangGraph / LlamaIndex / CrewAI / AutoGen)** (`ai-evals/`) | `Ruff (CC <= 5)` + `Mypy (Strict)` | `Pytest asyncio` + `DeepEval` + metamorphic RAG/guard tests (`L14`) + 5-framework trace adapters + WebRTC Voice + PDF/OCR `Decimal` | `Pytest-Cov (>= 95%)` | `pip-audit` + `CycloneDX SBOM` | `Bandit` + `Promptfoo OWASP LLM Top 10` | `N/A` | `DeepEval` + `Promptfoo` (Offline + Live) | `WebRTC TTFB <= 500ms` | `Radon (CC <= A)` + `golden_from_traces.py` | `Promptfoo LLM Red-Team` | `N/A` | `JSON Eval Trajectory Trace` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Vibe Rescue** (`vibe-rescue/`) | `Ruff (CC <= 5)` + `Mypy (Strict)` | `Pytest` + `audit_vibe_prototype.py` (`VIBE-SEC-001..QA-005`) | `Pytest-Cov (>= 95%)` | `pip-audit` + `rls_hardening.sql` | `Bandit` + `RLS / AES-256-GCM / WORM` | `N/A` | `QA-11X 10/10 Rescue Gate` | `N/A` | `Radon (CC <= 5)` | `OWASP ZAP (post-rescue)` | `N/A` | `Finding State Tracker JSON` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **C# / .NET & Blazor/Razor** (`dotnet/`) | `dotnet format` + `Roslyn (AnalysisLevel=latest-all)` | `xUnit` + `bUnit` + `FsCheck` (`L14`) + `EF Core` + Blazor `@page`/HTTP parity + `PostgreSQL 17` + `KeyDB` | `Coverlet Cobertura (>= 95%)` | `dotnet list --vulnerable` + `--locked-mode` + `CycloneDX SBOM` | `Roslyn CA2100/CA3001/SYSLIB0011` | `Stryker.NET (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `Roslyn CA1502 (CC <= 5)` | `OWASP ZAP Baseline` | `Optional sidecar (socketless_chaos_proxy.py)` | `OpenTelemetry (app-instrumented)` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secrets/commit)` |
| **Java 21/25 & Kotlin JVM (Spring Boot / Quarkus / Micronaut / Ktor)** (`java/`) | `Checkstyle` + `PMD` + `Detekt/ktlint` + `SpotBugs` | `JUnit 5` / `Kotest` + `jqwik` (`L14`, Maven & Gradle) + `JPA/Exposed` + `Flyway / Liquibase` + `PostgreSQL 17` + `KeyDB` | `JaCoCo (>= 95%)` | `CycloneDX SBOM` + `OWASP Dependency` | `SpotBugs + FindSecBugs` + Kotlin SQL template `SEC-03` | `PITest (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `PMD / Detekt (CC <= 5, Cog <= 15)` | `OWASP ZAP Baseline` | `Optional sidecar (socketless_chaos_proxy.py)` | `Micrometer` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secrets/commit)` |
| **Go 1.26/1.27** (`go/`) | `go vet` + `golangci-lint v2` + `gofmt` | `go test -race -shuffle=on -fuzz -mod=readonly` (`L14`) + `goose / migrate / sqlc` + `PostgreSQL 17` + `KeyDB` | `go tool cover` + `gocov-xml (>= 95%)` | `govulncheck` + `cyclonedx-gomod SBOM` | `gosec` (via `golangci-lint`) | `gremlins (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `cyclop (<= 5)` + `gocognit (<= 15)` | `OWASP ZAP Baseline` | `Optional sidecar (socketless_chaos_proxy.py)` | `prometheus/client_golang` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secrets/commit)` |
| **Flutter 3.50** (`flutter/`) | `dart format` + `dart analyze --fatal-infos --fatal-warnings` | `flutter test --no-pub` + widget / golden / `Semantics` a11y (`WCAG 2.2 AA`) | `lcov (>= 95%)` | `pubspec.lock` + `--enforce-lockfile` + `Trivy CycloneDX SBOM` | `flutter_secure_storage` / TLS guards | `mutation_test (>= 80%)` | `Appium 3 (Flutter Integration Driver)` | `N/A` | `Dart strict-casts/raw-types` | `N/A` (delegated to BFF) | `N/A` | `Flutter DevTools / traces` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secrets/commit)` |
| **Rust Stable** (`rust/`) | `rustfmt` + `clippy -D warnings` | `cargo test` / `cargo-nextest` + `proptest` (`L14`) + `SQLx / Diesel` + `PostgreSQL 17` + `KeyDB` | `cargo-llvm-cov (>= 95%)` | `cargo-deny` (advisories/bans/licenses/sources) + `cargo-cyclonedx SBOM` + `--locked` | `clippy` + `// SAFETY:` invariants | `cargo-mutants (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `clippy::cognitive_complexity` | `OWASP ZAP Baseline` | `Optional sidecar (socketless_chaos_proxy.py)` | `metrics-exporter-prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secrets/commit)` |
| **IaC OpenTofu / Terraform** (`iac/`) | `tofu`/`terraform fmt -check` + `tflint` | `tofu`/`terraform test` (`.tftest.hcl`) + `OPA Conftest` (`_test.rego` + `finops.rego`) | `N/A (declarative HCL)` | `.terraform.lock.hcl` + `Trivy IaC/FS` | `TFLint` + `OPA Conftest` (`Rego v1` + `finops.rego`) + `OpenGrep HCL` + `SEC-03` | `N/A` | `OPA Policy-as-Code` | `N/A` | `Graphify AST (HCL)` | `N/A` | `N/A` | `N/A` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Architecture** (`architecture/`) | `AJV CLI / CALM` (`validate_calm_architecture.sh`) | `CALM Schema & 7-Control Verification (qa-11x.calm.json)` | `N/A` | `CALM Control Integrity` | `7 Blocking Architecture Controls (RLS/WORM/mTLS)` | `N/A` | `FINOS CALM Architecture Gate` | `N/A` | `Graphify AST Coupling / Layer Check` | `N/A` | `N/A` | `CALM Validation Report` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **MCP Server** (`mcp-server/`) | `ESLint 10 (--max-warnings 0)` + `tsc` | `Vitest` + `run-example-e2e.mjs` (Clean-Room `stdio`) | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `.npmrc (ignore-scripts=true)` | `eslint-plugin-security` + `promptGuard` + `outputSanitizer` + `audit_security_stig_owasp` (`48` rules, `mcp_tools_schema_sha256`) | `Stryker (>= 80% MSI)` | `Karate Labs (mcp_cli_test.feature)` | `N/A` | `SonarJS v4 (<= 15)` | `N/A` | `N/A` | `Pass-Quiet Telemetry & PR_VERDICT SHA-256` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |

---

## 🛡️ Dual-Mode AI Evals, Local LLMs & Security Shield

1. **Mode 1 — Zero-Cost Deterministic Offline Contracts (`make test-ai-offline`):**
   - Runs hermetic RAG, agent-trajectory, WebRTC voice (`TTFB p95 <= 500ms`), and OCR `Decimal` table checks with stubbed judges (`>= 95%` coverage, `CC <= 5`, `mypy --strict`) at `$0` API cost.
   - Protects MCP tool execution fail-closed via [`promptGuard.ts`](mcp-server/src/security/promptGuard.ts) (`NFKC` canonicalization, zero-width/Trojan Source sanitization, prompt-injection & `QA-GIT-GATE-01` bypass prevention, PII/secret redaction using `<EXAMPLE_REDACTED>` placeholders).
   - Compresses long transcripts deterministically with [`.agents/scripts/compact_context_11x.py`](.agents/scripts/compact_context_11x.py) and supports air-gapped **Ollama / vLLM** profiles plus **A2A Agent Card** discovery ([`agentCard.ts`](mcp-server/src/a2a/agentCard.ts), [`docs/specs/14_LOCAL_LLM_AND_A2A_PROFILES.md`](docs/specs/14_LOCAL_LLM_AND_A2A_PROFILES.md)).
2. **Mode 2 — On-Demand Probabilistic & Red-Team Audits (`make audit-llm`):**
   - Executes **DeepEval** (`GEval`, `TaskCompletionMetric`, faithfulness) and **Promptfoo** OWASP LLM Top 10 red-teaming against configured cloud providers or local Ollama/vLLM endpoints (`SKIPPED_MISSING_CREDENTIALS` when credentials are absent in CI).

---

## 🤖 15 Modular Skills (`< 20 KB`), MCP Server & 28 AI Agents

* **Progressive Skill Routing (`< 20 KB` budget):** Led by [`.agents/skills/qa-11x-architect/SKILL.md`](.agents/skills/qa-11x-architect/SKILL.md) (`<= 12 KB`, `20` on-demand references incl. SDD/EARS, cross-harness tool map/worktrees, `.NET`/Java/Go/Flutter/Rust, IaC OpenTofu/Terraform, and Layer 14 PBT/Stateful/Fuzz), loading 14 specialized sub-skills on demand (`qa-11x-devsecops-hardener`, `qa-11x-systematic-debugging`, `qa-11x-screenplay-builder`, `qa-11x-llm-evaluator`, `qa-11x-vibe-rescue`, `qa-11x-docker-certifier`, `docker-trivy-keydb-hardening`, `graphify-ast-navigator`, `refactoring-ui`, JIT [`tactical-patterns-11x`](.agents/skills/tactical-patterns-11x/SKILL.md) `<= 2.5 KB` injected via `[DIRECTIVE-11X]`, [`qa-11x-reverse-specs`](.agents/skills/qa-11x-reverse-specs/SKILL.md) for zero-footprint multi-project reverse specifications & integration mapping without vulnerability audits, [`qa-11x-spec-driven`](.agents/skills/qa-11x-spec-driven/SKILL.md) for forward `REQ-NNN` EARS spec authoring, scoped subagent review, deterministic spec-vs-code conformance via `verify_spec_conformance.py`, and Just-In-Time `DRAFT` as-built backfills, [`qa-11x-convergence-loop`](.agents/skills/qa-11x-convergence-loop/SKILL.md) for sequential 8-axis full-repo convergence audits with real-world behavioral proof, Phase 0 `CHANGELOG`/`Specs`/`ROADMAP` triad alignment, 4-layer anti-ping-pong detection via `convergence_loop_ctl.py`, and decoupled `curia` decision ledgers, and [`qa-11x-curia`](.agents/skills/qa-11x-curia/SKILL.md) for odd-sized `3`/`5`-seat isolated read-only advisory panels with deterministic IRV tally, single anonymized `curia-arbiter` tie-breaker (`curia_tally.py`), and `DRAFT`-only spec protection), paired with the offline `diagnose-session` forensic CLI and native multi-marketplace manifests ([`.claude-plugin/`](.claude-plugin/plugin.json), [`.antigravity-plugin/`](.antigravity-plugin/plugin.json), [`.cursor-plugin/`](.cursor-plugin/plugin.json), [`.codex-plugin/`](.codex-plugin/plugin.json), [`.devin-plugin/`](.devin-plugin/plugin.json), [`.hermes-plugin/`](.hermes-plugin/plugin.yaml)) plus cross-platform `SessionStart`/`SubagentStart` Node hooks.
* **Public MCP Surface (`@sinfallas/mcp-qa-11x` v3.32.0):** Exposes **20 Tools** and **13 Resources** (`blueprint://*`, including `blueprint://{stack}/readme` across all **16 hydratable stacks**: `python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac`) over `stdio` — combining 12 core v1 tools + 6 v2.0 evaluators + **v3.1** atomic Flight Recorder `session_flight_recorder` (`session_checkpoint.json` `0600` + `spec_path` -> `.agents/ACTIVE_TASK.md`) + `analyze_ecosystem_specs` (zero-footprint multi-project reverse specs, HTTP/`.env` contract correlation & AST structural findings) and **v3.1** `blueprint://skills/tactical-patterns-11x` (`15` modular skills total), protected end-to-end by `promptGuard`, `TaskStateGuard`, and **v3.7** Docker anti-saturation guardrails (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`, passive Linux thermal/RAM guard `exit_code=75`, CrashLoop pre-flight remediation, static rule #37 `QA-DOCKER-LOOP-01`, and `qa-11x doctor` `docker_health` telemetry).
* **Human-Confirmed Git Closure (`QA-GIT-GATE-01`):** Enforced by [`.agents/rules/git_closure_gate.md`](.agents/rules/git_closure_gate.md) — agents certify locally via `make certify` and stop at a local `git commit`; automatic `git push` or `npm publish` is strictly forbidden.
* **Setup & Catalog Guides:** See [`docs/agent-setup.md`](docs/agent-setup.md) (English), [`docs/agent-setup.es.md`](docs/agent-setup.es.md) (Spanish), [`server.json`](server.json) (Official MCP Registry: `io.github.tecno-consultores/mcp-qa-11x`), [`RESOURCES.md`](RESOURCES.md), [`llms.txt`](llms.txt) (GEO index), [`catalogs/`](catalogs/agenticskills-submission.md) ([QASkills](catalogs/qaskills-pack.json), [SkillsLLM](catalogs/skillsllm-manifest.json)), [`docs/01_ARQUITECTURA_PIRAMIDE_11X.md`](docs/01_ARQUITECTURA_PIRAMIDE_11X.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and [`ROADMAP.md`](ROADMAP.md).

```bash
# Install global skills, operational scripts, and thin AGENTS.md connector across detected IDEs:
npx -y @sinfallas/mcp-qa-11x@latest install-skill --init-agents --include-scripts --reconcile
```

---

## 🌐 Official 10-Repository QA-11X Ecosystem

For unified end-user documentation, architecture guides, and adoption portals across the full suite, visit the official portal at **[`qa-11x.tecnoconsultores.net`](https://qa-11x.tecnoconsultores.net/)** ([`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)). Cross-repository wave ordering, shared JSON contracts, and suite changelogs are governed by the Global Control Plane ([`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)):

| Role | Repository | Purpose |
| :--- | :--- | :--- |
| **Control Plane** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Global wave roadmap, shared contract registry, cross-repo EARS specs, and suite changelog |
| **Core Engine** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) | Standard QA-11X engine (`16` stacks, `15` modular skills, `20` canonical tools, `14` CLI commands, `.agents/schemas/`) |
| **Official Portal** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Official unified end-user portal (`https://qa-11x.tecnoconsultores.net/`, bilingual EN/ES SSG, `llms.txt`) |
| **Ground-Truth Lab** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Multi-stack polyrepo testbed, opt-in `$0` A/B benchmark runner, and chained ecosystem E2E certification |
| **Fleet Ops** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Local OCI digest verifier, non-root runtime contract certifier, and atomic `@sha256:` rotator |
| **CI Adapters** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Verification-only CI adapters for GitLab CI Components, Azure DevOps, Bitbucket, and Forgejo/Gitea (`QA-GIT-GATE-01`) |
| **Compliance** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Deterministic zero-source NIST OSCAL 1.1.3, traceability matrix, and in-toto/SLSA Release Evidence Bundler |
| **Governance Hub** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Self-hosted multi-tenant FastAPI + PostgreSQL 17 RLS + WORM + KeyDB + Vue 3 governance hub (zero source upload) |
| **Visual Studio** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | Strictly read-only `SEP-1865` single-file MCP App (`< 2 MiB`, single model-visible entry `open_qa11x_studio`) |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | Offline `$0` statistical validator (`pass^k`, 95% bootstrap CI) and deterministic `dist/leaderboard.json` builder |

---

## 📄 Author, Copyright & License

* **Author:** Jesus Palencia (`<sinfallas@gmail.com>`)
* **Copyright:** `Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)`
* **License:** Distributed under the [MIT License](LICENSE).
