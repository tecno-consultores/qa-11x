> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/qa-11x/repos/qa-11x/)**

<p align="center">
  <img src="assets/qa-logo.jpeg" alt="Logo de qa-11x" width="320" />
</p>

# qa-11x (`QA-11X v3.30` — Estándar Corporativo Nivel 11X)

**Elimina el AI Slop, los Mocks Rotos y la Contaminación del Host — QA en Docker Efímero, AST Blast-Radius y Escudo DevSecOps para 28 Agentes de IA.**

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Regla Cero: Docker Efímero](https://img.shields.io/badge/Rule%20Zero-Non--Root%20Ephemeral%20Docker-0db7ed)](TESTING.es.md)
[![Trivy Scan](https://img.shields.io/badge/Trivy-HIGH%2FCRITICAL%20%3D%200-brightgreen)](SECURITY.es.md)
[![Skills Modulares IA](https://img.shields.io/badge/AI%20Skills-15%20Modulares%20(%3C20KB)-6f42c1)](.agents/skills/qa-11x-architect/SKILL.md)
[![Agentes IA](https://img.shields.io/badge/AI%20Agents-28%20Soportados-ff69b4)](docs/agent-setup.es.md)
[![FINOS CALM](https://img.shields.io/badge/Architecture-FINOS%20CALM-orange)](architecture/qa-11x.calm.json)
[![QA-11X MCP server](https://mcprush.com/badge/qa-testing-blueprints-qa-11x-mcp/compact.svg)](https://mcprush.com/to/qa-testing-blueprints-qa-11x-mcp?ref=badge)

**QA-11X v3.30** transforma a **28 Agentes de IA** (Google Antigravity, Claude Code, Cursor, Windsurf, Codex, Copilot, Hermes Agent, OpenCode y 20 clientes más) y a **equipos humanos de ingeniería** en operadores deterministas de QA y DevSecOps nivel Staff — imponiendo cobertura `>= 95%`, paridad real con bases de datos/contratos, evaluaciones de IA en modo dual y controles **DISA ASD STIG V6R5 + OWASP ASVS 5.0** desde el día uno.

---

## ⚡ Inicio Rápido en 30 Segundos (Fricción Cero)

> **Cero Contaminación en tu Host (`Rule Zero`):** Linters, bases de datos, SAST y mutación corren dentro de contenedores no-root `sinfallas/*` prehorneados (`--rm --restart=no --network none`) serializados bajo `QA_MAX_CONCURRENT_CONTAINERS=1` — nada ensucia tu estación de trabajo.

Prueba una **auditoría read-only en 10 segundos** sin escribir un solo archivo y luego protege cualquier repositorio en 30 segundos sin clonar este monorepo ([receta reproducible VHS bajo demanda de 15s](docs/demos/hero-audit.tape) — ejecuta `vhs docs/demos/hero-audit.tape` para generar `assets/hero-audit-demo.gif`):

```bash
# Fase 1 — Vista Previa Read-Only Instantánea (cero archivos escritos, cero instalaciones locales):
npx -y @sinfallas/mcp-qa-11x@latest audit --mode all --fail-on none --share
npx -y @sinfallas/mcp-qa-11x@latest blast-radius --git-signals
npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run

# Fase 2 — Protección Completa en 30 Segundos
# Paso A — Setup global en tu máquina (1 sola vez en $HOME: autodetecta IDEs + instala 15 skills globales):
npx -y @sinfallas/mcp-qa-11x@latest mcp-config --client auto --install
npx -y @sinfallas/mcp-qa-11x@latest install-skill

# Paso B — Por repositorio (Thin-Repo: autodetecta stacks, solicita tier en TTY o aplica `standard`, genera .qa-11x.json v3, AGENTS.md y workflow PR):
npx -y @sinfallas/mcp-qa-11x@latest quickstart

# Con perfil explícito, plantillas contextuales de gobernanza, política de idioma, selección de agentes o vista previa --dry-run:
npx -y @sinfallas/mcp-qa-11x@latest quickstart --tier standard --governance-docs CHANGELOG.md,ROADMAP.md,TESTING.md --lang es --agents auto
npx -y @sinfallas/mcp-qa-11x@latest quickstart --tier enterprise --lang en --dry-run
```

> **¿Actualizando o limpiando repos existentes?** Ejecuta `npx -y @sinfallas/mcp-qa-11x@latest upgrade` y consulta el [Paso 3 de `docs/agent-setup.es.md`](docs/agent-setup.es.md) para recetas de un repo, limpieza multi-repo (`--scan-workspaces`) y saneamiento de workspace.

### Prerrequisitos

* **Node.js `>= 24.0.0`** y un demonio **Docker Engine** activo (`Rule Zero` es innegociable: `qa-11x doctor` falla con `exit 1` si Docker falta o está detenido; los escáneres SAST/SCA externos como `Semgrep`, `Trivy` y `CodeQL` sin un MCP compañero activo también corren exclusivamente en contenedores efímeros no-root `--rm --restart=no --network none`). Consulta [`docs/docker-troubleshooting.es.md`](docs/docker-troubleshooting.es.md) y [`TESTING.es.md`](TESTING.es.md).

### Entornos y Frameworks Soportados (De un Vistazo)

Verifica la autodetección sobre tu repositorio en 10 segundos con `npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run`:

* **Backend Python (`sinfallas/base-python-uv`):** FastAPI (asíncrono + PostgreSQL 17 FORCE RLS + Alembic), Litestar (ASGI asíncrono `@get`/`@post`/`Controller`/`Router`), Pytest, Django / DRF (paridad ORM y rutas) y Flask (paridad de Blueprints y rutas).
* **Backend Node.js / TypeScript (`sinfallas/base-node-ionic`):** Express.js, Fastify, NestJS, Koa y Hono (**HTTP/OpenAPI**; excluye RPC tipado `hc<AppType>()`), más paridad ORM ↔ migraciones para **Prisma**, **Drizzle ORM** y **TypeORM** (Gate 7).
* **Frontend y SSR (`sinfallas/base-node-ionic`):** Vue 3, Nuxt 3–4 / Nitro (`server/api/**` + hidratación SSR), React, Next.js (App Router / RSC), **Astro** (`src/pages/api/**` + `.astro`), **Remix / React Router v7**, **TanStack Start**, Angular y SvelteKit.
* **Enterprise y Sistemas:** PHP 8.2–8.5 (Laravel y Symfony), C# / .NET 10–11 (ASP.NET Core + **Blazor/Razor** + EF Core), **Java 21/25 y Kotlin JVM** (Spring Boot, **Quarkus / JAX-RS**, **Micronaut**, **Ktor**, Maven y Gradle, Detekt/ktlint, JPA/Exposed), Go 1.26/1.27 y Rust Stable.
* **Móvil, DevOps e IaC:** Flutter 3.50 / Dart, Móvil Nativo/Híbrido (Android/iOS/Ionic/RN vía Appium 3 + WDIO v9), Bash / POSIX (`BATS-core`, `ShellCheck`, `kcov`) e IaC (`OpenTofu 1.13` y `HashiCorp Terraform 1.17`, `TFLint`, `OPA Conftest` Rego v1).
* **IA Agéntica y Rescate de Prototipos (`sinfallas/base-python-uv`):** Adaptadores offline de trazas a `$0` y reglas SAST (`SEC-03`/`SEC-07`) para LangChain, LangGraph, LlamaIndex, CrewAI y AutoGen (más red-teaming DeepEval / Promptfoo bajo demanda) y Vibe-Rescue en 5 etapas (Bolt.new, Lovable, v0, Replit).
* **Cualquier Otro Stack (`--tier starter`):** Incluso sin blueprint dedicado, cualquier repositorio Git con Docker obtiene escaneo de secretos, Trivy IaC/FS, 48 reglas estáticas STIG/OWASP, Graphify AST blast-radius, validación FINOS CALM y `QA-GIT-GATE-01`. Consulta la [Matriz Completa de Herramientas de Pruebas (18 Entornos)](#-matriz-de-herramientas-de-pruebas) más abajo.

### Compuerta Proporcional en Pull Requests (GitHub Actions)

Integra la Composite Action endurecida [`.github/actions/qa-11x-pr-check/action.yml`](.github/actions/qa-11x-pr-check/action.yml) en tus flujos de PR (publica automáticamente un resumen ejecutivo en `$GITHUB_STEP_SUMMARY`; opcionalmente activa `comment-on-pr: 'true'` con `pull-requests: write` para comentarios *sticky* en el PR):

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
      - uses: tecno-consultores/qa-11x/.github/actions/qa-11x-pr-check@v3 # sec-ci-action-ref-ok (tag de ejemplo; fija un SHA de 40 caracteres en producción)
        with:
          tier: standard
          lang: es
```

<details>
<summary>🏷️ Badge Copiable para README / PR (o genéralo dinámicamente vía <code>audit --badge</code> / <code>certify --badge</code>)</summary>

```markdown
[![QA-11X Protected](https://img.shields.io/badge/QA--11X-Standard%20Protected-0db7ed)](https://github.com/tecno-consultores/qa-11x)
```

</details>

---

## 🎯 5 Dolores de Ingeniería Agéntica Resueltos

* **Anti-Slop y Rescate *Vibe-to-Enterprise* (`qa-11x-vibe-rescue` / `audit_vibe_prototype`):** Endurece prototipos generados por IA (Bolt.new, Lovable, v0, Replit) contra `VIBE-SEC-001..QA-005` con PostgreSQL 17 RLS/WORM y cobertura real `>= 95%` sin romper la UX.
* **40%–60% Menos Cómputo CI y Tokens (`remote-graphify` + `15` skills modulares `< 20 KB`):** Selección diferencial de CI vía `inspect_ast_blast_radius` y carga progresiva JIT (`tactical-patterns-11x <= 2.5 KB`).
* **Fusible Anti-Congelamiento de PC (`v3.7`):** Ejecución Docker serializada (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`), guardia pasiva térmica/RAM en Linux (`exit_code=75`) y protección pre-flight contra CrashLoops (`QA-DOCKER-LOOP-01`).
* **Cero Amnesia de Contexto (`session_flight_recorder` + Companion MCP opcional `engram`):** Checkpoints atómicos JSON (`0600`) y compactación determinista (`compact_context_11x.py`) preservan el estado vivo del repo en `.agents/ACTIVE_TASK.md`, emiten `memory_handoff_hint` redactado (`SEC-06`) en `clear` y detectan el Companion MCP opcional `persistent_memory` (`engram`) con consejos no bloqueantes de perfil compacto (`engram mcp --tools=core,mem_session_summary,mem_session_start`) en `doctor`.
* **Reverse Specs Multiproyecto con Huella Cero (`qa-11x-reverse-specs` / `analyze_ecosystem_specs`):** Mapea contratos HTTP/`.env`, esquemas y flujos AST E2E entre repositorios hermanos sin escribir en los repositorios fuente ni mezclar auditorías de vulnerabilidades.

> **Puertas de Entrada Independientes:** ¿No quieres implantar toda la pirámide de 14 capas el día uno? Empieza directo con **`qa-11x-vibe-rescue`** o **`qa-11x-reverse-specs`** vía `npx -y @sinfallas/mcp-qa-11x@latest install-skill`.

---

## 🧭 Arquitectura Diferencial (`QA-11X v3.30`)

```mermaid
flowchart TD
    UserReq["Desarrollador o Pull Request"] --> Quickstart["npx @sinfallas/mcp-qa-11x quickstart"]
    Quickstart --> Router{"3 Vías y Perfiles Progresivos"}
    Router -->|"DOCS_ONLY"| FastDocs["make sync-governance + make lint-docs"]
    Router -->|"MICRO_CHANGE / standard"| BlastAST["Blast Radius AST y CI Escalonado"]
    Router -->|"FULL_11X / enterprise"| FullPyramid["Pirámide 14 Capas + FINOS CALM"]
    BlastAST --> RuleZero["Regla Cero Docker No-Root sinfallas/*"]
    FullPyramid --> RuleZero
    RuleZero --> Shields["AI Evals Modo Dual + DISA/OWASP + Release Gate"]
    FastDocs --> LocalCommit["Commit Local Certificado QA-GIT-GATE-01"]
    Shields --> LocalCommit
```

### Perfiles de Adopción Progresiva (`.qa-11x.json` v3)

> **Valor por Defecto Unificado y Onboarding en Un Solo Prompt:** Las ejecuciones no interactivas, CI y repositorios sin `.qa-11x.json` operan en **`standard`**. Toda sesión de agente anuncia `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` y realiza un único prompt consolidado no destructivo si el tier no está confirmado o faltan documentos de gobernanza (`CHANGELOG.md`, `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, `.agents/boundaries.json`, `architecture/calm.json`, ADR-0001, `.github/CODEOWNERS`), persistiendo `enabled`/`declined`/`legacy_preserved` en `.qa-11x.json` v3 para no insistir en sesiones futuras.

| Perfil | Caso de Uso | Compuertas y Garantías Incluidas |
| :--- | :--- | :--- |
| **`starter`** | Día 1 en 30 segundos | Escaneo de secretos en texto plano, higiene de contenedores `Rule Zero`, `.qa-11x.json` v3, conector `AGENTS.md` en 28 agentes IA, plantillas asistidas de gobernanza y vía rápida `DOCS_ONLY` |
| **`standard`** *(por defecto)* | Pull Requests diarios | Todo lo de `starter` + cobertura unitaria `>= 95%`, tipado estricto (`mypy --strict`, `tsc`, `PHPStan max`), partición CI por Blast Radius AST (ahorro de `40%–60%`) y linter de antipatrones UI (`QA-UI-ANTI-001..007`) |
| **`enterprise`** | Producción regulada | Pirámide completa `FULL_11X` de 14 capas (`L01`–`L14` incl. Property/Stateful/Metamorphic/Fuzzing + Meta-Compuertas `MG-05`/`MG-06`), Arquitectura como Código bloqueante FINOS CALM, PostgreSQL 17 RLS + cadenas WORM `seq_num`, DISA STIG V6R5 / OWASP ASVS 5.0 (`48` reglas estáticas), aserciones temporales de 3 fases (`t < starts_at`, `starts_at <= t <= ends_at`, `t > ends_at`), contratos Pact + carga k6 y Release Readiness Gate (`GO` / `NO_GO` / `SKIPPED`) |

### Matriz Docker Efímera Zero-Infra (`sinfallas/*`)

Todas las suites de análisis, mutación, contratos y BDD se ejecutan en contenedores no-root (`-u "$(id -u):$(id -g)" -e HOME=/tmp`) con **`Trivy HIGH/CRITICAL = 0`**:

| Imagen Efímera | Rol en QA-11X v3.30 | Tags Certificados y Herramientas Preinstaladas |
| :--- | :--- | :--- |
| **[sinfallas/base-python-uv](https://hub.docker.com/r/sinfallas/base-python-uv)** | Python (Pytest, Django/DRF, Flask), FastAPI, Litestar, AI Evals (LangChain/LangGraph/LlamaIndex/CrewAI/AutoGen) y Vibe-Rescue | `3.11`, `3.12`, `3.13`, `3.14`, `3.15` y `latest` (`uv`, `ruff`, `mypy`, `pytest`, `bandit`, `radon`, `mutmut`, `deepeval`, `pact-python`, `tesseract-ocr`) |
| **[sinfallas/base-python-poetry](https://hub.docker.com/r/sinfallas/base-python-poetry)** | Proyectos Python con Poetry (Legado / Enterprise) | `3.15` y `latest` (`poetry`, `ruff`, `mypy`, `pytest`, `bandit`, no-root `USER 10001:10001`) |
| **[sinfallas/base-node-ionic](https://hub.docker.com/r/sinfallas/base-node-ionic)** | MCP Server, Node (Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI; Prisma/Drizzle/TypeORM), Vue 3 / Nuxt 3–4 Nitro, React, Next.js, Astro, Remix/RRv7, TanStack Start, Angular, SvelteKit y CALM | `22`, `24`, `26` y `latest` (`pnpm`, `promptfoo`, `@finos/calm-cli`, `playwright`, `@axe-core/playwright`, `@pact-foundation/pact`) |
| **[sinfallas/base-mobile-appium](https://hub.docker.com/r/sinfallas/base-mobile-appium)** | Móvil Nativo e Híbrido Driver Bridge W3C (Android/iOS) | `26` y `latest` (`Node.js 26`, `pnpm`, `OpenJDK 21`, `Android SDK/ADB`, `Appium 3`, `uiautomator2`, `xcuitest`, `WebdriverIO v9`) |
| **[sinfallas/basephpcomposer](https://hub.docker.com/r/sinfallas/basephpcomposer)** | APIs y Servicios PHP 8.2–8.5 (Laravel, Symfony) | `8.2`, `8.3`, `8.4`, `8.5` y `latest` (`pcov`, `phpstan`, `psalm`, `pest`, `phpunit`, `infection`) |
| **[sinfallas/karatelabs](https://hub.docker.com/r/sinfallas/karatelabs)** | Contratos BDD API y HTTP/Edge/OSHP/XML | `2.1.4` (Java + Maven + Karate JUnit5; proporcional a flujos `FULL_11X` multi-servicio con estado) |
| **[sinfallas/base-bash-qa](https://hub.docker.com/r/sinfallas/base-bash-qa)** | DevOps y Automatización POSIX / Bash | `latest` (`ShellCheck`, `shfmt`, `BATS-core`, `bats-mock`, `kcov`) |
| **[sinfallas/remote-graphify](https://hub.docker.com/r/sinfallas/remote-graphify)** | Optimización de Contexto AST y Blast Radius | `latest` (`graphify` extracción AST Tree-sitter y clustering) |
| **[sinfallas/base-dotnet](https://hub.docker.com/r/sinfallas/base-dotnet)** | Backends C# / .NET 10–11 y Blazor/Razor | `10`, `11` y `latest` (`Roslyn AnalysisLevel=latest-all`, `xUnit`, `bUnit`, `Coverlet`, `Stryker.NET`, `dotnet-format`) |
| **[sinfallas/base-java](https://hub.docker.com/r/sinfallas/base-java)** | Java 21/25 y Kotlin JVM (Spring Boot, Quarkus, Micronaut, Ktor — Maven y Gradle) | `21`, `25` y `latest` (`Checkstyle`, `PMD`, `Detekt/ktlint`, `SpotBugs/FindSecBugs`, `JaCoCo`, `PITest`, `CycloneDX`) |
| **[sinfallas/base-go](https://hub.docker.com/r/sinfallas/base-go)** | Servicios Cloud-Native Go 1.26/1.27 | `1.26`, `1.27` y `latest` (`golangci-lint`, `gosec`, `govulncheck`, `gremlins`, `go test -race`) |
| **[sinfallas/base-flutter](https://hub.docker.com/r/sinfallas/base-flutter)** | Apps Móviles Flutter 3.50 / Dart | `3.50`, `stable` y `latest` (`dart format`, `dart analyze`, `flutter test --coverage`, `lcov`, `mutation_test`) |
| **[sinfallas/base-rust](https://hub.docker.com/r/sinfallas/base-rust)** | Servicios y CLIs Rust Estable | `stable` y `latest` (`rustfmt`, `clippy`, `cargo-llvm-cov`, `cargo-mutants`, `cargo-deny`, `cargo-cyclonedx`, `cargo-nextest`) |
| **Motores de Infra, Seguridad y Carga** | BD Real, Caché, DAST, Caos y Carga | `postgres:17-alpine`, `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4` multi-arch), `aquasec/trivy:0.76.2`, `zaproxy/zap-stable:2.15.0`, `socketless_chaos_proxy.py` (no-root `base-python-uv:3.15`, `0 docker.sock`, opt. `Toxiproxy`), `prom/prometheus:v2.55.1`, `grafana/k6:2.4.0`, `squawk`, `cosign`, `zizmor` |

---

## 🗂️ Blueprints Full-Stack, Móvil, AI Evals y Vibe-Rescue

La matriz abarca **16 stacks hidratables** (`python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac`) más **`architecture/`** (topología FINOS CALM) y **`mcp-server/`** (`@sinfallas/mcp-qa-11x`), conformando los **18 entornos de matriz**:

| Carpeta | Ecosistema | Capacidades Clave (QA-11X v3.30) |
| :--- | :--- | :--- |
| **[`fastapi/`](fastapi/README.es.md)** | APIs Asíncronas Python (FastAPI y Litestar) | Ruff, Mypy strict, paridad Litestar `@get`/`Controller`/`Router`, paridad PostgreSQL 17 RLS + Alembic, consumidor Pact V4 ([`test_pact_consumer.py`](fastapi/tests/contracts/test_pact_consumer.py)), carga k6 ([`smoke.k6.js`](fastapi/tests/load/smoke.k6.js)), Karate BDD |
| **[`python/`](python/README.es.md)** | Librerías, CLIs Python, Pytest, Django / DRF y Flask | UV, Ruff (`CC <= 5`), Mypy strict, Pytest / `pytest-django` `>= 95%`, paridad ORM Django/DRF y Blueprints Flask, Hypothesis, Mutmut (`MSI >= 80%`), Bandit |
| **[`node-backend/`](node-backend/README.es.md)** | APIs Node.js / TS (Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI) y APIs Full-Stack | ESLint `--max-warnings 0`, Vitest `>= 95%`, paridad ORM Prisma/Drizzle/TypeORM, verificador proveedor Pact V4 ([`provider.pact.test.ts`](node-backend/tests/contracts/provider.pact.test.ts)), paridad rutas NestJS/Koa/Hono/Next.js/SvelteKit/Astro/Remix/TanStack Start, Stryker, ZAP |
| **[`vue3/`](vue3/README.es.md)** | Frontends Vue 3 y Nuxt 3–4 / Nitro + Vite | Screenplay [`Actor.ts`](vue3/tests/screenplay/Actor.ts), *Self-Healing DOM* [`semanticLocator.ts`](vue3/tests/utils/semanticLocator.ts), paridad rutas/SSR/UI Nuxt Nitro, Vitest `>= 95%`, `@axe-core`, Lighthouse CI |
| **[`react-frontend/`](react-frontend/README.es.md)** | Frontends React, Next.js (App Router/RSC), Astro, Remix / RRv7, TanStack Start, Angular y SvelteKit | Screenplay [`Actor.ts`](react-frontend/tests/screenplay/Actor.ts), *Self-Healing DOM* [`semanticLocator.ts`](react-frontend/tests/utils/semanticLocator.ts), cero huérfanos UI/API y paridad SSR (incl. `.astro` y Remix/TanStack Start), RTL, Playwright, `@axe-core` |
| **[`php/`](php/README.es.md)** | Servicios PHP 8.2–8.5 (Laravel y Symfony) | PHP-CS-Fixer, PHPStan Level Max, Psalm Taint Analysis, paridad rutas API Laravel/Symfony, Pest/PHPUnit + PCOV `>= 95%`, Infection |
| **[`bash-scripts/`](bash-scripts/README.es.md)** | Automatización POSIX / Bash | ShellCheck, shfmt, BATS-core, `bats-mock`, `kcov >= 95%` |
| **[`mobile-appium/`](mobile-appium/README.es.md)** | Móvil Nativo e Híbrido | Appium 3 / W3C + WebdriverIO ([`wdio.conf.ts`](mobile-appium/wdio.conf.ts)), [`MobileActor.ts`](mobile-appium/tests/screenplay/MobileActor.ts) (Android, iOS, Ionic, RN) |
| **[`ai-evals/`](ai-evals/README.es.md)** | QA de IA y Multimodal (LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen) | Fidelidad RAG, Promptfoo OWASP LLM Top 10, latencia voz WebRTC ([`test_voice_websocket_latency.py`](ai-evals/voice-realtime/test_voice_websocket_latency.py)), fidelidad PDF/OCR `Decimal` ([`test_pdf_table_fidelity.py`](ai-evals/multimodal-ocr/test_pdf_table_fidelity.py)), [`golden_from_traces.py`](ai-evals/golden_from_traces.py) (adaptadores de trazas 5 frameworks) |
| **[`vibe-rescue/`](vibe-rescue/README.es.md)** | Rescate *Vibe-to-Enterprise* | [`audit_vibe_prototype.py`](vibe-rescue/audit_vibe_prototype.py) (`VIBE-SEC-001..QA-005`), plantilla PostgreSQL 17 RLS/WORM ([`rls_hardening.sql`](vibe-rescue/templates/rls_hardening.sql)) |
| **[`dotnet/`](dotnet/README.es.md)** | Backends C# / .NET 10–11 y Blazor/Razor | Roslyn (`AnalysisLevel=latest-all`), xUnit + bUnit + Coverlet `>= 95%`, paridad Blazor/Razor `@page`/HTTP, Stryker.NET (`MSI >= 80%`), `--locked-mode`, PostgreSQL 17 RLS + KeyDB, Karate BDD |
| **[`java/`](java/README.es.md)** | Java 21/25 y Kotlin JVM (Spring Boot, Quarkus, Micronaut, Ktor) | Autodetección unificada Maven y Gradle, Checkstyle/PMD/Detekt/ktlint/SpotBugs/FindSecBugs, JUnit 5/Kotest + JaCoCo `>= 95%`, paridad ORM JPA/Exposed, PITest (`MSI >= 80%`), SBOM CycloneDX, Karate BDD |
| **[`go/`](go/README.es.md)** | Go 1.26/1.27 Cloud-Native | `golangci-lint` (`cyclop`/`gocognit`/`gosec`), `go test -race -mod=readonly >= 95%`, `gremlins` (`MSI >= 80%`), `govulncheck`, Karate BDD |
| **[`flutter/`](flutter/README.es.md)** | Móvil Flutter 3.50 / Dart | `dart format`, `dart analyze --fatal-infos --fatal-warnings`, `flutter test --coverage >= 95%`, `mutation_test` (`MSI >= 80%`), `flutter_secure_storage`, puente Appium |
| **[`rust/`](rust/README.es.md)** | Backends y CLIs Rust Estable | `rustfmt`, `clippy -D warnings`, `cargo-llvm-cov >= 95%`, `cargo-mutants` (`MSI >= 80%`), `cargo-deny` + `cargo-cyclonedx`, `--locked`, Karate BDD |
| **[`iac/`](iac/README.es.md)** | IaC OpenTofu 1.13 y Terraform 1.17 | Dual-engine (`sinfallas/base-opentofu:1.13` / `sinfallas/base-terraform:1.17`), `fmt -check`, `validate`, `tflint`, OPA Conftest (Rego v1), `test` nativo, Trivy IaC |
| **[`architecture/`](architecture/README.es.md)** | Arquitectura como Código | Topología FINOS CALM bloqueante ([`qa-11x.calm.json`](architecture/qa-11x.calm.json)) y 7 controles obligatorios 11X (`make validate-calm`) |
| **[`mcp-server/`](mcp-server/README.es.md)** | `@sinfallas/mcp-qa-11x` | Servidor MCP Node.js (`stdio`), 14 subcomandos CLI (`quickstart`, `install-skill`, `init-agents`, `reconcile-agents`, `tms-sync`, `doctor`, `upgrade`, `certify`, `audit`, `blast-radius`, `mcp-config`, `completion`, `uninstall`, `diagnose-session`) y *Agent Card* A2A `v1.0` |

---

## 🛠 Matriz de Herramientas de Pruebas

A continuación se resume el stack de validación corporativo a lo largo de los **18 entornos de matriz** (**16 stacks hidratables** + `architecture/` + `mcp-server/`) por tipo de prueba. Se indica `N/A` en las pruebas que no aplican por la naturaleza intrínseca del entorno (ej. un script *standalone* de Python o Bash o una topología estática no levanta servidores HTTP, por ende no se le aplica DAST ni Ingeniería del Caos).

| Entorno | Linting / Formateo | Pruebas Unitarias / Mocking | Cobertura | Auditoría de Dependencias | Seguridad Estática (SAST) | Mutación | BDD / Caja Negra | Concurrencia / Estrés | Profiling / Complejidad | DAST (Dinámica) | Ingeniería del Caos | Observabilidad (Métricas) | Auditoría IaC / Docker | Git Hooks Locales |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Python / Pytest / Django & DRF / Flask** (`python/`) | `Ruff` + `Mypy (Strict)` | `Pytest` (`--randomly`) + `pytest-django` + `pytest-mock` + `Hypothesis` (`L14`) + paridad ORM Django/DRF y Blueprints Flask | `Pytest-Cov (>= 95%)` | `pip-audit` + `CycloneDX SBOM` | `Bandit` + `OpenGrep` | `Mutmut (>= 80%)` | `pytest-bdd` + `pact-python` | `k6` (`make qa-load`) | `cProfile` / `memray` (no-root) + `Radon (CC <= A)` | `N/A` | `N/A` | `Pushgateway` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **FastAPI / Litestar** (`fastapi/`) | `Ruff` + `Mypy (Strict)` | `Pytest` (`--randomly`) + `pytest-asyncio` + `respx` + `Hypothesis` (`L14`) + `PostgreSQL 17` + `KeyDB` + `Alembic` (incl. downgrade) + paridad Litestar `Controller`/`Router` | `Pytest-Cov (>= 95%)` | `pip-audit` + `CycloneDX SBOM` | `Bandit` + `OpenGrep` | `Mutmut (>= 80%)` | `Karate Labs` + `Schemathesis` + `Pact V4` + `oasdiff` | `Locust (Headless)` + `k6` | `cProfile` / `memray` (no-root) + `Radon (CC <= A)` | `OWASP ZAP Baseline` | `socketless_chaos_proxy.py` (`0 docker.sock`, opt. `Toxiproxy`) | `prometheus-fastapi-instrumentator` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Node Backend (Express / Fastify / NestJS / Koa / Hono)** (`node-backend/`) | `ESLint (--max-warnings 0)` + `Prettier` + `tsc` | `Vitest` (`--sequence.shuffle`) + `Supertest` + `Nock` + `fast-check` (`L14`) + paridad ORM Prisma/Drizzle/TypeORM + rutas API NestJS/Koa/Hono/Next/Svelte/Astro/Remix/TanStack | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `@cyclonedx/cyclonedx-npm` + `.npmrc` | `eslint-plugin-security` | `Stryker (>= 80%)` | `Karate Labs` + `Pact V4` + `oasdiff` | `Artillery` | `node --cpu-prof --heap-prof` (V8 no-root) + `SonarJS (<= 15)` | `OWASP ZAP Baseline` | `socketless_chaos_proxy.py` (`0 docker.sock`, opt. `Toxiproxy`) | `express-prom-bundle` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Vue 3 / Nuxt 3–4 / Nitro** (`vue3/`) | `ESLint (--max-warnings 0)` + `Prettier` + `vue-tsc` / `nuxi typecheck` | `Vitest` + `Vue Test Utils` + paridad Nuxt Nitro/SSR + `Screenplay` + `Playwright` (`resilience.e2e.ts`, VRT, DST) + `@axe-core` (`WCAG 2.2 AA`, `qps-ploc`/RTL) | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `.npmrc (ignore-scripts=true)` | `eslint-plugin-security` + `QA-UI-I18N-01` | `Stryker (>= 80%)` | `Karate Labs (HTTP/OSHP)` + `Playwright UI` | `N/A` | `Lighthouse CI` + `SonarJS (<= 15)` | `N/A` | `N/A` | `nginx-prometheus-exporter` + `Prometheus` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **React / Next.js / Astro / Remix / RRv7 / TanStack Start / Angular / SvelteKit** (`react-frontend/`) | `ESLint (--max-warnings 0)` + `Prettier` + `tsc` / `astro check` | `Vitest` + `RTL` + specs Astro/Remix/RRv7/TanStack/Angular/SvelteKit/Next.js + `Screenplay` + `Playwright` (`resilience.e2e.ts`, VRT, DST) + `@axe-core` (`WCAG 2.2 AA`, `qps-ploc`/RTL) | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `.npmrc (ignore-scripts=true)` | `eslint-plugin-security` + `react-hooks` + `QA-UI-I18N-01` | `Stryker (>= 80%)` | `Karate Labs (HTTP/OSHP)` + `Playwright UI` | `N/A` | `Lighthouse CI` + `SonarJS (<= 15)` | `N/A` | `N/A` | `nginx-prometheus-exporter` + `Prometheus` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **PHP 8.2–8.5 (Laravel / Symfony)** (`php/`) | `PHP-CS-Fixer (@PER-CS2.0)` + `PHPStan (Level Max)` | `Pest` / `PHPUnit 11.5+` (`--order-by=random`) + `MockHandler` + `PostgreSQL 17` + `KeyDB` + paridad rutas Laravel/Symfony | `PCOV (>= 95%)` | `composer audit` + `roave/security-advisories` + `CycloneDX SBOM` | `Psalm (--taint-analysis)` | `Infection (MSI >= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `tomasvotruba/cognitive-complexity (<= 9)` | `OWASP ZAP Baseline` | `socketless_chaos_proxy.py` (`0 docker.sock`, opt. `Toxiproxy`) | `promphp/prometheus_client_php` + `Prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Bash** (`bash-scripts/`) | `ShellCheck` + `shfmt` | `BATS-core` + `bats-support` + `bats-assert` + `bats-file` + `bats-mock` | `kcov (>= 95%)` | `N/A` | `ShellCheck` | `N/A` | `N/A` | `N/A` | `hyperfine` + `time -v` | `N/A` | `N/A` | `Pushgateway` + `Prometheus` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Mobile Appium** (`mobile-appium/`) | `tsc --strict` (offline) + `ESLint` / `Prettier` | `WebdriverIO v9` + `MobileActor` Screenplay (Bridge W3C, Android/iOS/Ionic/RN) | `node:test` (`--experimental-test-coverage` / `lcov >= 95%`) | `pnpm audit` + `.npmrc` + `CycloneDX SBOM` | `eslint-plugin-security` + guardias Deep-Link / Biometría | `N/A` | `Appium 3 (uiautomator2/xcuitest)` + `Karate BFF` | `N/A` | `CC <= 5` + Trazas Fail-Verbose `/tmp` | `N/A` (delegado al BFF `OWASP ZAP`) | `N/A` (Offline Sync & Biometría) | `Allure JSON Fail-Verbose` (`/tmp`) | `Trivy` + `verificar-secretos.sh` (`sinfallas/base-mobile-appium:26`) | `Lefthook` |
| **AI Evals (LangChain / LangGraph / LlamaIndex / CrewAI / AutoGen)** (`ai-evals/`) | `Ruff (CC <= 5)` + `Mypy (Strict)` | `Pytest asyncio` + `DeepEval` + pruebas metamórficas RAG/guardias (`L14`) + adaptadores trazas 5 frameworks + Voz WebRTC + PDF/OCR `Decimal` | `Pytest-Cov (>= 95%)` | `pip-audit` + `CycloneDX SBOM` | `Bandit` + `Promptfoo OWASP LLM Top 10` | `N/A` | `DeepEval` + `Promptfoo` (Offline + Live) | `WebRTC TTFB <= 500ms` | `Radon (CC <= A)` + `golden_from_traces.py` | `Promptfoo LLM Red-Team` | `N/A` | `Trazas JSON Trayectoria Eval` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Vibe Rescue** (`vibe-rescue/`) | `Ruff (CC <= 5)` + `Mypy (Strict)` | `Pytest` + `audit_vibe_prototype.py` (`VIBE-SEC-001..QA-005`) | `Pytest-Cov (>= 95%)` | `pip-audit` + `rls_hardening.sql` | `Bandit` + `RLS / AES-256-GCM / WORM` | `N/A` | `Compuerta Rescate QA-11X 10/10` | `N/A` | `Radon (CC <= 5)` | `OWASP ZAP (post-rescate)` | `N/A` | `Finding State Tracker JSON` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **C# / .NET y Blazor/Razor** (`dotnet/`) | `dotnet format` + `Roslyn (AnalysisLevel=latest-all)` | `xUnit` + `bUnit` + `FsCheck` (`L14`) + `EF Core` + paridad Blazor `@page`/HTTP + `PostgreSQL 17` + `KeyDB` | `Coverlet Cobertura (>= 95%)` | `dotnet list --vulnerable` + `--locked-mode` + `SBOM CycloneDX` | `Roslyn CA2100/CA3001/SYSLIB0011` | `Stryker.NET (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `Roslyn CA1502 (CC <= 5)` | `OWASP ZAP Baseline` | `Sidecar opcional (socketless_chaos_proxy.py)` | `OpenTelemetry (instrumentación app)` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secretos/commit)` |
| **Java 21/25 y Kotlin JVM (Spring Boot / Quarkus / Micronaut / Ktor)** (`java/`) | `Checkstyle` + `PMD` + `Detekt/ktlint` + `SpotBugs` | `JUnit 5` / `Kotest` + `jqwik` (`L14`, Maven y Gradle) + `JPA/Exposed` + `Flyway / Liquibase` + `PostgreSQL 17` + `KeyDB` | `JaCoCo (>= 95%)` | `SBOM CycloneDX` + `OWASP Dependency` | `SpotBugs + FindSecBugs` + SQL template Kotlin `SEC-03` | `PITest (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `PMD / Detekt (CC <= 5, Cog <= 15)` | `OWASP ZAP Baseline` | `Sidecar opcional (socketless_chaos_proxy.py)` | `Micrometer` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secretos/commit)` |
| **Go 1.26/1.27** (`go/`) | `go vet` + `golangci-lint v2` + `gofmt` | `go test -race -shuffle=on -fuzz -mod=readonly` (`L14`) + `goose / migrate / sqlc` + `PostgreSQL 17` + `KeyDB` | `go tool cover` + `gocov-xml (>= 95%)` | `govulncheck` + `cyclonedx-gomod SBOM` | `gosec` (vía `golangci-lint`) | `gremlins (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `cyclop (<= 5)` + `gocognit (<= 15)` | `OWASP ZAP Baseline` | `Sidecar opcional (socketless_chaos_proxy.py)` | `prometheus/client_golang` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secretos/commit)` |
| **Flutter 3.50** (`flutter/`) | `dart format` + `dart analyze --fatal-infos --fatal-warnings` | `flutter test --no-pub` + pruebas de widget / golden / `Semantics` a11y (`WCAG 2.2 AA`) | `lcov (>= 95%)` | `pubspec.lock` + `--enforce-lockfile` + `Trivy SBOM CycloneDX` | `flutter_secure_storage` / TLS | `mutation_test (>= 80%)` | `Appium 3 (Flutter Integration Driver)` | `N/A` | `Dart strict-casts/raw-types` | `N/A` (delegado al BFF) | `N/A` | `Flutter DevTools / trazas` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secretos/commit)` |
| **Rust Estable** (`rust/`) | `rustfmt` + `clippy -D warnings` | `cargo test` / `cargo-nextest` + `proptest` (`L14`) + `SQLx / Diesel` + `PostgreSQL 17` + `KeyDB` | `cargo-llvm-cov (>= 95%)` | `cargo-deny` (advisories/bans/licenses/sources) + `cargo-cyclonedx SBOM` + `--locked` | `clippy` + invariantes `// SAFETY:` | `cargo-mutants (>= 80%)` | `Karate Labs` + `OpenAPI` + `oasdiff` | `k6` (`make qa-load`) | `clippy::cognitive_complexity` | `OWASP ZAP Baseline` | `Sidecar opcional (socketless_chaos_proxy.py)` | `metrics-exporter-prometheus` + `OpenTelemetry` | `Trivy` + `verificar-secretos.sh` | `Lefthook (secretos/commit)` |
| **IaC OpenTofu / Terraform** (`iac/`) | `tofu`/`terraform fmt -check` + `tflint` | `tofu`/`terraform test` (`.tftest.hcl`) + `OPA Conftest` (`_test.rego` + `finops.rego`) | `N/A (HCL declarativo)` | `.terraform.lock.hcl` + `Trivy IaC/FS` | `TFLint` + `OPA Conftest` (`Rego v1` + `finops.rego`) + `OpenGrep HCL` + `SEC-03` | `N/A` | `OPA Policy-as-Code` | `N/A` | `Graphify AST (HCL)` | `N/A` | `N/A` | `N/A` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **Architecture** (`architecture/`) | `AJV CLI / CALM` (`validate_calm_architecture.sh`) | `CALM Schema & 7-Control Verification (qa-11x.calm.json)` | `N/A` | `Integridad Controles CALM` | `7 Controles Bloqueantes (RLS/WORM/mTLS)` | `N/A` | `Compuerta Arquitectónica FINOS CALM` | `N/A` | `Graphify AST Acoplamiento / Capas` | `N/A` | `N/A` | `Reporte Validación CALM` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |
| **MCP Server** (`mcp-server/`) | `ESLint 10 (--max-warnings 0)` + `tsc` | `Vitest` + `run-example-e2e.mjs` (Clean-Room `stdio`) | `@vitest/coverage-v8 (>= 95%)` | `pnpm audit` + `.npmrc (ignore-scripts=true)` | `eslint-plugin-security` + `promptGuard` + `outputSanitizer` + `audit_security_stig_owasp` (`48` reglas, `mcp_tools_schema_sha256`) | `Stryker (>= 80% MSI)` | `Karate Labs (mcp_cli_test.feature)` | `N/A` | `SonarJS v4 (<= 15)` | `N/A` | `N/A` | `Telemetría Pass-Quiet y PR_VERDICT SHA-256` | `Trivy` + `verificar-secretos.sh` | `Lefthook` |

---

## 🛡️ AI Evals en Modo Dual, LLMs Locales y Escudo de Seguridad

1. **Modo 1 — Contratos Deterministas Offline a Costo Cero (`make test-ai-offline`):**
   - Ejecuta pruebas herméticas de RAG, trayectoria de agentes, voz WebRTC (`TTFB p95 <= 500ms`) y tablas OCR en `Decimal` exacto con jueces simulados (`>= 95%` cobertura, `CC <= 5`, `mypy --strict`) a costo `$0`.
   - Blinda la ejecución de herramientas MCP en modo *Fail-Closed* mediante [`promptGuard.ts`](mcp-server/src/security/promptGuard.ts) (canonicalización `NFKC`, purga de caracteres zero-width/Trojan Source, bloqueo de inyección de prompts y evasiones de `QA-GIT-GATE-01`, y redacción PII/secretos usando marcadores `<EXAMPLE_REDACTED>`).
   - Compacta trazas largas determinísticamente con [`.agents/scripts/compact_context_11x.py`](.agents/scripts/compact_context_11x.py) e incluye perfiles aislados **Ollama / vLLM** y descubrimiento **A2A Agent Card** ([`agentCard.ts`](mcp-server/src/a2a/agentCard.ts), [`docs/specs/14_LOCAL_LLM_AND_A2A_PROFILES.md`](docs/specs/14_LOCAL_LLM_AND_A2A_PROFILES.md)).
2. **Modo 2 — Auditorías Probabilísticas y Red-Teaming Bajo Demanda (`make audit-llm`):**
   - Ejecuta **DeepEval** (`GEval`, `TaskCompletionMetric`, fidelidad) y **Promptfoo** (OWASP LLM Top 10) contra proveedores configurados o endpoints locales Ollama/vLLM (`SKIPPED_MISSING_CREDENTIALS` si no hay credenciales en CI).

---

## 🤖 15 Skills Modulares (`< 20 KB`), Servidor MCP y 28 Agentes de IA

* **Enrutamiento Progresivo de Skills (`< 20 KB`):** Liderado por [`.agents/skills/qa-11x-architect/SKILL.md`](.agents/skills/qa-11x-architect/SKILL.md) (`<= 12 KB`, `20` referencias bajo demanda incl. SDD/EARS, mapa de herramientas por harness/worktrees, `.NET`/Java/Go/Flutter/Rust, IaC OpenTofu/Terraform y Capa 14 PBT/Stateful/Fuzz), hidratando bajo demanda 14 sub-skills especializadas (`qa-11x-devsecops-hardener`, `qa-11x-systematic-debugging`, `qa-11x-screenplay-builder`, `qa-11x-llm-evaluator`, `qa-11x-vibe-rescue`, `qa-11x-docker-certifier`, `docker-trivy-keydb-hardening`, `graphify-ast-navigator`, `refactoring-ui`, [`tactical-patterns-11x`](.agents/skills/tactical-patterns-11x/SKILL.md) `<= 2.5 KB` inyectada vía `[DIRECTIVE-11X]`, [`qa-11x-reverse-specs`](.agents/skills/qa-11x-reverse-specs/SKILL.md) para especificaciones inversas multiproyecto y mapeo de integración con huella cero sin auditoría de vulnerabilidades, [`qa-11x-spec-driven`](.agents/skills/qa-11x-spec-driven/SKILL.md) para redacción *forward* de specs EARS `REQ-NNN`, revisión acotada de subagentes, conformidad determinista spec-vs-código vía `verify_spec_conformance.py` y borradores `DRAFT` *as-built* Just-In-Time, [`qa-11x-convergence-loop`](.agents/skills/qa-11x-convergence-loop/SKILL.md) para bucles secuenciales de auditoría de convergencia de 8 ejes con prueba comportamental real, alineación de tríada Fase 0 `CHANGELOG`/`Specs`/`ROADMAP`, detector anti-ping-pong en 4 capas vía `convergence_loop_ctl.py` y ledger desacoplado `curia`, y [`qa-11x-curia`](.agents/skills/qa-11x-curia/SKILL.md) para paneles asesores impares de `3`/`5` subagentes aislados de solo lectura con conteo IRV determinista, árbitro único anonimizado `curia-arbiter` (`curia_tally.py`) y resguardo `DRAFT`-only de specs), junto al CLI forense offline `diagnose-session` y manifiestos nativos multi-marketplace ([`.claude-plugin/`](.claude-plugin/plugin.json), [`.antigravity-plugin/`](.antigravity-plugin/plugin.json), [`.cursor-plugin/`](.cursor-plugin/plugin.json), [`.codex-plugin/`](.codex-plugin/plugin.json), [`.devin-plugin/`](.devin-plugin/plugin.json), [`.hermes-plugin/`](.hermes-plugin/plugin.yaml)) más hooks Node `SessionStart`/`SubagentStart`.
* **Superficie Pública MCP (`@sinfallas/mcp-qa-11x` v3.30.1):** Expone **20 herramientas** y **13 recursos `blueprint://*`** (incluyendo `blueprint://{stack}/readme` para los **16 stacks hidratables**: `python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac`) sobre `stdio` — combinando 12 núcleo v1 + 6 evaluadores v2.0 + Flight Recorder atómico **v3.1** `session_flight_recorder` (`session_checkpoint.json` `0600` + `spec_path` -> `.agents/ACTIVE_TASK.md`) + `analyze_ecosystem_specs` (especificaciones inversas multiproyecto con huella cero, cruce de contratos HTTP/`.env` y hallazgos estructurales AST) y recurso **v3.1** `blueprint://skills/tactical-patterns-11x` (`15` skills modulares en total), blindados de extremo a extremo por `promptGuard`, `TaskStateGuard` y los guardrails anti-saturación Docker **v3.7** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`, guardia pasiva Linux térmica/RAM `exit_code=75`, remediación pre-flight de CrashLoops, regla estática #37 `QA-DOCKER-LOOP-01` y telemetría `docker_health` en `qa-11x doctor`).
* **Guardia Humana de Cierre Git (`QA-GIT-GATE-01`):** Impuesta por [`.agents/rules/git_closure_gate.md`](.agents/rules/git_closure_gate.md) — los agentes certifican localmente vía `make certify` y se detienen en `git commit` local; cualquier `git push` o `npm publish` automático queda estrictamente prohibido.
* **Guías y Catálogos:** Consulta [`docs/agent-setup.es.md`](docs/agent-setup.es.md) (Español; versión en inglés en `docs/agent-setup.md`), [`server.json`](server.json) (MCP Registry oficial: `io.github.tecno-consultores/mcp-qa-11x`), [`RESOURCES.es.md`](RESOURCES.es.md), [`llms.txt`](llms.txt) (índice GEO), [`catalogs/`](catalogs/agenticskills-submission.md) ([QASkills](catalogs/qaskills-pack.json), [SkillsLLM](catalogs/skillsllm-manifest.json)), [`docs/01_ARQUITECTURA_PIRAMIDE_11X.es.md`](docs/01_ARQUITECTURA_PIRAMIDE_11X.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y [`ROADMAP.es.md`](ROADMAP.es.md).

```bash
# Instalar skills globales, scripts operativos y conector AGENTS.md en los IDEs detectados:
npx -y @sinfallas/mcp-qa-11x@latest install-skill --init-agents --include-scripts --reconcile
```

---

## 🌐 Ecosistema Oficial QA-11X (10 Repositorios)

Para documentación unificada de usuario final, guías de arquitectura y portales de adopción de toda la suite, visita el portal oficial en **[`qa-11x.tecnoconsultores.net`](https://qa-11x.tecnoconsultores.net/)** ([`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)). El orden global por olas, el registro de contratos JSON compartidos y el historial de la suite se gobiernan desde el Plano de Control Global ([`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)):

| Rol | Repositorio | Propósito |
| :--- | :--- | :--- |
| **Plano de Control** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Hoja de ruta global por olas, registro de contratos compartidos, specs EARS cross-repo y changelog de suite |
| **Motor Central** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) | Motor estándar QA-11X (`16` stacks, `15` skills modulares, `20` herramientas canónicas, `14` comandos CLI, `.agents/schemas/`) |
| **Portal Oficial** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Portal oficial unificado para usuarios finales (`https://qa-11x.tecnoconsultores.net/`, SSG bilingüe EN/ES, `llms.txt`) |
| **Laboratorio Ground-Truth** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Banco de pruebas polirrepositorio, corredor A/B opt-in `$0` y certificación E2E encadenada del ecosistema |
| **Operaciones de Flota** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Verificador local de digests OCI, certificador no-root en tiempo de ejecución y rotador atómico `@sha256:` |
| **Adaptadores CI** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Plantillas CI estrictamente de verificación para GitLab CI Components, Azure DevOps, Bitbucket y Forgejo/Gitea (`QA-GIT-GATE-01`) |
| **Cumplimiento** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Empaquetador determinista sin código fuente de NIST OSCAL 1.1.3, matriz de trazabilidad y evidencia in-toto/SLSA |
| **Hub de Gobernanza** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Hub multi-tenant autohospedado FastAPI + PostgreSQL 17 RLS + WORM + KeyDB + Vue 3 (cero subida de código fuente) |
| **Visual Studio** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | App MCP `SEP-1865` de solo lectura en archivo único (`< 2 MiB`, entrada única visible al modelo `open_qa11x_studio`) |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | Validador estadístico offline `$0` (`pass^k`, IC bootstrap 95%) y constructor determinista de `dist/leaderboard.json` |

---

## 📄 Autoría, Copyright y Licencia

* **Autor:** Jesus Palencia (`<sinfallas@gmail.com>`)
* **Copyright:** `Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)`
* **Licencia:** Distribuido bajo la licencia [MIT](LICENSE).
