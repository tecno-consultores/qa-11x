# 🛡️ Cuadro de Mando de Aseguramiento de Calidad (TESTING.es.md) — Estándar Corporativo `QA-11X v3.32` (`v3.32.0`)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](TESTING.md) · **Español (Espejo 1:1)**

Este documento constituye la bitácora viva y certificación del estándar de calidad Nivel 11X (`v3.32.0`) para los blueprints del repositorio `qa-11x` (**16 stacks hidratables** `python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac` + `architecture/` + `mcp-server/` = **18 entornos de matriz**). Todos los ecosistemas incluidos son evaluados bajo la **Regla Cero** (Rule Zero): ejecución estricta y 100% aislada en contenedores Docker efímeros con salida **Pass-Quiet / Fail-Verbose** (telemetría de 1 línea con métricas en éxito y traza completa en fallo para optimizar la ventana de contexto de los agentes IA).

---

## 1. Métricas Globales y Umbrales Innegociables

| Dimensión de Calidad | Herramienta Canónica | Umbral Mínimo Requerido | Acción ante Incumplimiento |
| :--- | :--- | :--- | :--- |
| **Cobertura Unitaria & Tipado Pre-Push** | `pytest-cov`, `vitest`, `kcov`, `mypy --strict --cache-dir=/tmp/mypy` (`COVERAGE_FILE=/tmp/.coverage` y `PYTHONPATH=/app/src` en Docker no-root vía `-u "$(id -u):$(id -g)"`: `UID 1001` en CI / `${QA_UID:-1000}` en local, sobrescribiendo el usuario por defecto `appuser UID 10001`; prohibido `-o addopts=""` sin `--import-mode=importlib --cov=src`) | **>= 95.0%** de líneas y ramas + **0 errores de tipos** | Bloqueo inmediato de Merge / Exit Code 1 (`QA-COV-01` / `QA-MYPY-01`) |
| **Complejidad Ciclomática** | `radon` (Python `--min B`), `eslint-plugin-sonarjs` | Grado **A** (`CC <= 5`, Cognitiva `<= 15`) | Rechazo por deuda técnica |
| **Mantenibilidad** | `radon mi` | Grado **A** (`> 20`) | Refactorización obligatoria |
| **Seguridad Estática (SAST)** | `bandit`, `eslint-plugin-security`, `ShellCheck` | **0 hallazgos HIGH / MEDIUM** | Bloqueo por vulnerabilidad |
| **CVEs en Dependencias & SBOM** | `pip-audit`, `pnpm audit`, `trivy`, `cyclonedx-py` | **0 vulnerabilidades CRITICAL / HIGH** + SBOM CycloneDX | Bloqueo de suministro de software |
| **Seguridad Dinámica (DAST & OSHP)** | `zaproxy/zap-stable:2.15.0` (OWASP ZAP + WSTG/ASVS 5.0/OSHP) | **0 alertas HIGH**, cabeceras OSHP y estado Fail-Secure | Bloqueo dinámico en CI/CD |
| **Pruebas de Mutación** | `mutmut`, `stryker`, `infection` | **`>= 80%` MSI** *(apunta a `>= 80%` en lugar del piso de `>= 95%` en cobertura unitaria de líneas/ramas debido a mutantes equivalentes y al costo exponencial de ejecución)* | Rechazo por asertos débiles |
| **Comportamiento BDD** | `sinfallas/karatelabs:2.1.4` (Gherkin) | **100% de escenarios PASSED** | Bloqueo de flujo funcional |
| **Paridad de Esquema DB & RLS/WORM** | `.agents/scripts/verify_alembic_orm_parity.py` (SQLAlchemy/Alembic, Django `models.Model`, Prisma, Drizzle ORM, TypeORM, EF Core, Java/Kotlin JPA y JetBrains Exposed, Diesel/SQLx) + `SEC-13` (`after_begin` RLS + `NOBYPASSRLS`) + `QA-PG17-RLS` (`pg_class.relforcerowsecurity` con `JOIN pg_namespace`, nunca `pg_tables.forcerowsecurity`) + `SEC-14` (`seq_num` + `pg_advisory_xact_lock` WORM) | **0 tablas huérfanas / revision `<= 32` chars / RLS multi-tx / catálogo PG 15–17+ / cadena WORM determinista** | Rechazo por Anti-Mock Blindness / Fuga RLS / Race WORM |
| **Propagación Anti-Silo, Pre-Auth Multi-Etapa (`SEC-16`), Salud Real de Orquestadores (`QA-HEALTH-01`), 3 Fases Temporales y Batch por Ítem** | Contratos Read-After-Write, Pytest/Vitest, Karate BDD (`api_test.feature` / `ui_business_flow.feature`) y `audit_security_stig_owasp` | **0 mocks intermedios entre módulos, continuidad atómica `GETDEL`/Lua + `PREAUTH_PUBLIC_ROUTES` en flujos Pre-Auth, contrato sin mocks sobre sondas `healthcheck` (`/tmp/worker_heartbeat`) + `task.exception()` / `OPTIONAL_WORKERS`, 3 fases del reloj, 0 UUIDs crudos en `actor_username`, Refresco Dual (`[ 🔄 Refrescar ]`), `timeout >= 180s` + purga `0 bytes` y validación `results[].status` en batch `200 OK`** | Rechazo por Silo Mock Blindness / Unhealthy Container Escape / Pre-Auth 401 Escape |
| **Componentes Huérfanos** | `.agents/scripts/verify_zero_orphan_vue_components.py` (`.vue`, `.tsx`, `.jsx`, `.svelte`, `.astro`, Angular `*.component.ts`, Next.js App Router `page.tsx`, SvelteKit `+page.svelte`, Nuxt 3–4 `pages/`/`components/`, Remix/RRv7/TanStack Start, Blazor/Razor `.razor` + `bUnit`) | **0 componentes sin test unitario** | Bloqueo en pre-commit |
| **Paridad Endpoints API** | `.agents/scripts/verify_no_orphan_api_endpoints.py` + `_api_parity_frameworks.py` + `_api_parity_web_frameworks.py` (FastAPI, Litestar, Django/DRF, Flask, Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI, Nuxt 3–4 Nitro, Astro `src/pages/api/**`, Remix/RRv7 `loader`/`action`, TanStack Start, Laravel, Symfony, Next.js `route.ts`, SvelteKit `+server.ts`, Angular `HttpClient`, ASP.NET/Blazor `HttpClient`, Spring Boot, Quarkus/JAX-RS, Micronaut, Ktor) | **0 llamadas 404/405 Front-Back** | Bloqueo por desalineación de contratos |
| **Accesibilidad Web** | `@axe-core/playwright` | **0 violaciones WCAG 2.2 AA** (Reflow 200%, VRT, `qps-ploc`/RTL) | Rechazo de interfaz táctica |
| **Rendimiento Frontend** | `Lighthouse CI` | **Puntuación `>= 90`** (Core Web Vitals) | Bloqueo de compilación estática |
| **Secret Scanning** | `./scripts/verificar-secretos.sh` | **0 secretos / API keys en código** | Rechazo en pre-commit |
| **Integridad de Manifiesto** | `scripts/generar-manifiesto.py --check` | **100% hashes SHA-256 sincronizados** | Bloqueo de deriva Zero-Clone |
| **Consistencia ROADMAP & Tarea Activa** | `.agents/scripts/verify_roadmap_consistency.py` | **100% coherencia tabla vs tareas `[x]` / cero pendientes en COMPLETED** | Rechazo de cierre por asimetría |

---

## 2. Matriz de Ecosistemas Tecnológicos y Comandos Efímeros

Alcance: **16 stacks hidratables** (`python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac`) + `architecture/` + `mcp-server/` (= **18 entornos de matriz**).

### 🧭 Orquestación Raíz del Repositorio (`Makefile`)
| Comando | Alcance Efímero (Rule Zero) |
| :--- | :--- |
| `make clean` / `make qa-clean` | Purga artefactos temporales, cachés Docker y residuos con dueño root (`./scripts/limpieza.sh`) |
| `make audit` / `make qa-sast` / `make sbom` / `make validate-calm` | Ejecuta auditoría IaC/CVE con Trivy, SAST semántico multi-lenguaje offline OpenGrep (`./scripts/auditar-sast.sh`), SBOM/CBOM CycloneDX + atestación SHA-256 y valida FINOS CALM (`architecture/qa-11x.calm.json`) |
| `make lint` / `make shellcheck` / `make shfmt` | ESLint (`--max-warnings 0`), TypeScript estricto, ShellCheck (`-x`) y formato POSIX `shfmt -d` |
| `make lint-workflows` / `make lint-docs` | Valida seguridad/claves en workflows GitHub, paridad documental/roadmap y `QA-GIT-GATE-01` |
| `make sync-governance` / `make version-check` | Verifica integridad SHA-256 en `manifest.json`, presupuestos cognitivos y paridad SemVer/edición |
| `make test` / `make certify` | Ejecuta la suite QA integral del monorepo o la compuerta de 10 etapas `.agents/scripts/certify_task_completion.sh` |
| `make test-mcp` / `make test-mcp-mutation` / `make test-karate` / `make test-example` | Corre Vitest MCP (`>= 95%`, 90 suites), mutación Stryker L08 (`>= 80%` MSI), Karate Labs BDD (`81` escenarios) y E2E Clean-Room `.tgz` sobre `stdio` |
| `make test-py` / `make test-bats` / `make test-meta-qa` | Ejecuta unitarias Python, BATS-core + cobertura XML kcov y Meta-QA trimodal sobre `.agents/scripts/` |
| `make test-ai-offline` / `make audit-llm` | Corre contratos deterministas IA sin coste (`97.62%`) o auditorías bajo demanda DeepEval + Promptfoo OWASP |
| `make test-frontend-blueprints` / `make test-backend-blueprints` / `make test-mobile-blueprints` | Certifica Screenplay+antipatrones Vue/React, Pact V4+k6 FastAPI↔Node y `base-mobile-appium:26` W3C |
| `make test-compose-real` / `make test-calm-real` / `make test-real-scanners` | Ejecuta E2E real sobre Compose efímero, validación FINOS CALM en vivo e integración real de escáneres SARIF Trivy/Semgrep |
| `make test-impact-explorer-e2e` / `make qa-k6` | Valida el Explorador de Impacto HTML offline cross-repo en Playwright y corre SLOs de carga k6 efímeros |
| `make diff-cov` / `make pr-verdict` / `make compact-context` / `make audit-psi` (`qa-psi`) | Verifica 100% cobertura delta en líneas (`>= 90%` ramas), exporta `PR_VERDICT.md`, compacta contexto Zero-LLM o corre PSI v5 |
| `make build` / `make publish-mcp-dry` / `make publish-mcp` / `make publish-mcp-registry-dry` / `make publish-mcp-registry` | Compila `mcp-server/dist` y valida npmjs / MCP Registry (`server.json`); **los `publish-*` reales exigen `QA-GIT-GATE-01` (requieren autorización humana explícita)** |

> **Nota sobre `Makefile.example` en el Monorepo:** Dentro de este repositorio de blueprints, los 16 directorios de stack hidratables proveen plantillas `Makefile.example` (copiadas/fusionadas en `Makefile` dentro de repositorios consumidores al hidratar vía `bootstrap_or_merge_11x`). Desde la raíz del monorepo, ejecuta los objetivos del `Makefile` raíz (`make test-*`) o `make -C <stack> -f Makefile.example qa-*`; dentro de proyectos consumidores hidratados (y en `mcp-server/` / `mcp-server/example/`), ejecuta `make qa-*` directamente.

### ⚡ FastAPI (Backend Python) — 14 Capas
* **Imagen Base:** `sinfallas/base-python-uv:3.15` (Tags disponibles: `3.11`, `3.12`, `3.13`, `3.14`, `3.15` y `latest`)
* **Persistencia:** `postgres:17-alpine` + `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4` multi-arch)
* **Comandos de Validación:**
  ```bash
  cd fastapi
  make qa-lint        # Ruff, Mypy strict (--cache-dir=/tmp/mypy), Bandit SAST, Radon complejidad
  make qa-unit        # Pytest aislado con --import-mode=importlib y mocks de red (Cobertura >= 95%)
  make qa-migration   # Verificación de paridad ORM vs Migraciones Alembic
  make qa-integration # Suite de integración efímera levantando y destruyendo PostgreSQL 17 + KeyDB
  make qa-ci          # Paridad pre-push 1:1 con CI (lint + unit + migration + integration)
  make qa-mutation    # Mutmut auditoría de asertos
  make qa-bdd         # Karate Labs BDD (test/api_test.feature; contratos Pact V4 vía make test-backend-blueprints en raíz)
  make qa-dast        # OWASP ZAP Baseline Scan contra http://api:8000
  make qa-chaos       # Socketless Chaos Proxy (chaos-proxy, 0 docker.sock) + Locust concurrencia + Prometheus RED
  make qa-all         # Suite completa 11X
  ```

### 🟢 Vue 3 / Nuxt (Frontend TypeScript) — Alta Densidad Táctica
* **Imagen Base:** `sinfallas/base-node-ionic:26` (Tags disponibles: `22`, `24`, `26` y `latest`)
* **Servidor Web:** `nginxinc/nginx-unprivileged:1.27-alpine` + `nginx-prometheus-exporter`
* **Comandos de Validación:**
  ```bash
  cd vue3
  make build-ui      # Compilación Vite de producción dentro de Docker efímero
  make qa-lint       # ESLint, Prettier, SonarJS, vue-tsc typecheck
  make qa-unit       # Vitest en jsdom con aislamiento total (>= 95%)
  make qa-orphans    # Auditoría de 0 componentes .vue sin test dedicado
  make qa-mutation   # Stryker mutantes en templates y lógica
  make qa-bdd        # Karate Labs HTTP/OSHP/SSG/XML en Nginx (test/ui_business_flow.feature)
  make qa-e2e        # Playwright regresión visual + resilience.e2e.ts + Axe WCAG 2.2 AA + qps-ploc/RTL
  make qa-perf       # Lighthouse CI (Core Web Vitals >= 90)
  make qa-obs        # Smoke test del exportador Prometheus de Nginx y métricas RED
  make qa-psi URL=https://tu-dominio.com  # PageSpeed Insights v5 post-deploy (Lab + CrUX)
  make qa-all        # Pipeline completo
  ```

### 🟩 Node.js (Microservicios Express.js / Fastify / NestJS / Koa / Hono HTTP-OpenAPI y Rutas API Full-Stack)
* **Imagen Base:** `sinfallas/base-node-ionic:26` (Tags disponibles: `22`, `24`, `26` y `latest`)
* **Cobertura Zero-New-Image:** Valida manejadores API de Express.js, Fastify, NestJS, Koa, Hono (HTTP/OpenAPI), Nuxt 3–4 Nitro (`server/api/**`, `server/routes/**`), Next.js App Router (`app/**/route.ts`) y SvelteKit (`src/routes/**/+server.ts`) mediante `verify_no_orphan_api_endpoints.py`.
* **Comandos de Validación:**
  ```bash
  cd node-backend
  make qa-lint       # ESLint, SonarJS, Prettier, audit dependencias
  make qa-unit       # Vitest + Nock aislamiento de red (>= 95%)
  make qa-contracts  # Pruebas de contrato Pact V4 sin infra (node --test tests/contracts/*.test.ts)
  make qa-mutation   # Stryker
  make qa-e2e        # Karate Labs BDD en http://api:3000
  make qa-dast       # Escaneo dinámico OWASP ZAP Baseline
  make qa-sbom       # Generación SBOM CycloneDX (pnpm sbom)
  make qa-stress     # Inyección de latencia Socketless Chaos Proxy (chaos-proxy, 0 docker.sock) + Artillery
  make qa-all        # Pipeline consolidado (lint + unit + contracts + mutation + e2e)
  ```

### 🐍 Python Standalone, Librerías, CLIs, Django / DRF y Flask
* **Imagen Base:** `sinfallas/base-python-uv:3.15` (o `sinfallas/base-python-poetry:3.15` para repos Poetry; tags disponibles: `3.11`, `3.12`, `3.13`, `3.14`, `3.15` y `latest`)
* **Cobertura Zero-New-Image:** Autodetectado para proyectos **Django / Django REST Framework (`DRF`)** (`manage.py` / `django` en `pyproject.toml`) y **Flask** (`flask` en `pyproject.toml`), reutilizando `sinfallas/base-python-uv:3.15` (`pytest-django`, `django-stubs`, paridad de rutas Compuerta 5 para Django `urls.py`/DRF y Flask `@app.route`/`Blueprint`, y paridad Compuerta 7 `models.Model` vs `<app>/migrations/*.py` vía `verify_alembic_orm_parity.py`).
* **Comandos de Validación:**
  ```bash
  cd python
  make qa-lint          # Ruff, Mypy, Bandit, Radon
  make qa-unit          # Pytest / pytest-django + Pytest-BDD + Pytest-Benchmark (>= 95%)
  make qa-ci            # Paridad pre-push 1:1 con CI (lint + unit)
  make qa-mutation      # Mutmut
  make qa-load          # SLOs de rendimiento k6 (con API_BASE_URL / PYTHON_HTTP_CMD)
  make qa-observability # Pila de métricas Prometheus + Pushgateway
  make qa-all           # Ejecución consolidada (lint + unit + mutation)
  ```

### ⚛️ React, Next.js (App Router/RSC), Angular y SvelteKit (Frontend TypeScript)
* **Imagen Base:** `sinfallas/base-node-ionic:26` (Tags disponibles: `22`, `24`, `26` y `latest`)
* **Servidor Web:** `nginxinc/nginx-unprivileged:1.27-alpine` + `nginx-prometheus-exporter`
* **Cobertura Zero-New-Image:** Reutiliza `sinfallas/base-node-ionic:26` para **Next.js (App Router/RSC)** (`app/**/page.tsx`, `app/**/route.ts`, `NEXT_PUBLIC_*`), **Angular** (`*.component.ts`, `HttpClient`, `@angular/ssr`, `NG_APP_*`) y **SvelteKit** (`src/routes/**/+page.svelte`, `src/routes/**/+server.ts`, `PUBLIC_*`) con cero componentes huérfanos (`verify_zero_orphan_vue_components.py`), paridad de rutas API (`verify_no_orphan_api_endpoints.py`) y `QA-SSR-HYDRATION-01`.
* **Comandos de Validación:**
  ```bash
  cd react-frontend
  make build-ui      # Compilación Vite/Next.js/Angular/SvelteKit de producción dentro de Docker efímero
  make qa-lint       # ESLint, React Hooks plugin, SonarJS, tsc
  make qa-unit       # Vitest + React Testing Library / specs Angular / SvelteKit (>= 95%)
  make qa-orphans    # Auditoría recursiva de 0 componentes/vistas .tsx/.jsx/.svelte/*.component.ts sin test dedicado
  make qa-mutation   # Stryker
  make qa-bdd        # Karate Labs HTTP/OSHP/SSG/XML en Nginx (test/ui_business_flow.feature)
  make qa-e2e        # Playwright v1.65.2-noble + resilience.e2e.ts + Axe WCAG 2.2 AA + qps-ploc/RTL
  make qa-perf       # Lighthouse CI (lighthouserc.cjs, Core Web Vitals >= 90)
  make qa-obs        # Smoke test del exportador Prometheus de Nginx y métricas RED
  make qa-psi URL=https://tu-dominio.com  # PageSpeed Insights v5 post-deploy (Lab + CrUX)
  make qa-all        # Pipeline completo
  ```

### 🐧 Bash / DevOps Scripts
* **Imagen Base:** `sinfallas/base-bash-qa` (fijada por digest `@sha256:9aa9aff3...`)
* **Comandos de Validación:**
  ```bash
  cd bash-scripts
  make qa-lint          # ShellCheck (0 errores/warnings) + shfmt POSIX
  make qa-unit          # BATS-core + bats-mock + kcov (>= 95%)
  make qa-observability # Pila Prometheus + Pushgateway
  make qa-all           # Ejecución consolidada (qa-lint + qa-unit)
  ```

### 🐘 PHP 8.2–8.5 — Laravel y Symfony (`sinfallas/basephpcomposer`) — 14 Capas
* **Imagen Base:** `sinfallas/basephpcomposer:8.5` (Tags disponibles: `8.2`, `8.3`, `8.4`, `8.5` y `latest` — Multi-Arch `amd64`/`arm64`)
* **Persistencia:** `postgres:17-alpine` + `eqalpha/keydb@sha256:6537505c42355ca1f571276bddf83f5b750f760f07b2a185a676481791e388ac` (`v6.3.4` multi-arch) (vía `ext-redis` y `ext-pdo_pgsql`)
* **Paridad de Rutas Zero-New-Image:** La Compuerta 5 (`verify_no_orphan_api_endpoints.py` + `_api_parity_frameworks.py`) audita **Laravel** (`routes/api.php`, `Route::prefix`/`group`, `Route::apiResource`/`resource`, ignorando `routes/web.php`) y **Symfony** (atributos PHP 8 `#[Route]` en clase+método, `__invoke`, `config/routes.yaml`).
* **Comandos de Validación:**
  ```bash
  cd php
  make qa-lint       # PHP-CS-Fixer (@PER-CS2.0), PHPStan (level: max + cognitive-complexity <= 9), Psalm (--taint-analysis), composer audit
  make qa-unit       # Pest / PHPUnit con driver C PCOV (-d pcov.directory=src, o app en Laravel; Cobertura >= 95.0%)
  make qa-parity     # Validación de esquema real PostgreSQL 17, migraciones y FORCE ROW LEVEL SECURITY
  make qa-contracts  # Pruebas de conformidad OpenAPI / contratos en contenedor PHP efímero
  make qa-bdd        # Karate Labs BDD (test/api_test.feature)
  make qa-mutation   # Infection PHP (-d pcov.directory=src|app, MSI >= 80%, Covered MSI >= 80%)
  make qa-dast       # OWASP ZAP Baseline Scan contra el contenedor vivo PHP-FPM / Nginx
  make qa-load       # SLOs de carga k6 (smoke/load/stress)
  make qa-chaos      # Inyección de fallos Socketless Chaos Proxy (chaos-proxy, 0 docker.sock) + observabilidad RED
  make qa-sbom       # CycloneDX SBOM v1.6 (cyclonedx/cyclonedx-php-composer)
  make qa-all        # Suite completa 11X
  ```

### 🌐 Ecosistemas Políglotas Ola 3 (`dotnet/`, `java/`, `go/`, `flutter/`, `rust/`)
* **Imágenes Base (fijadas por SHA-256 en cada `docker-compose.qa.yml`):** `sinfallas/base-dotnet:11`, `sinfallas/base-java:25`, `sinfallas/base-go:1.27`, `sinfallas/base-flutter:3.50` y `sinfallas/base-rust:stable` (junto con `postgres:17-alpine`, `eqalpha/keydb:6.3.4`, `sinfallas/karatelabs:2.1.4`, `grafana/k6` y `zaproxy/zap-stable:2.15.0` según el stack).
* **Comandos de Validación (en proyectos hidratados o vía `make -C <stack> -f Makefile.example qa-*`):**
  ```bash
  # .NET 11 / C# (`dotnet/`): dotnet format/build/test (coverlet >= 95%), Stryker.NET, Karate BDD, ZAP DAST, k6
  # Java 25 (`java/`): Checkstyle/SpotBugs/Maven-Gradle + JaCoCo (>= 95%), PITest, Karate BDD, ZAP DAST, k6
  # Go 1.27 (`go/`): golangci-lint/govulncheck/go test -race (>= 95%), mutación gremlins, Karate BDD, ZAP DAST, k6
  # Flutter / Dart 3.50 (`flutter/`): dart format/analyze, flutter test --coverage (>= 95%), mutation_test, Appium 3
  # Rust (`rust/`): rustfmt/clippy/cargo-deny/cargo-llvm-cov (>= 95%), cargo-mutants, Karate BDD, ZAP DAST, k6
  # IaC (`iac/`): OpenTofu 1.13 (`sinfallas/base-opentofu:1.13`) y Terraform 1.17 (`sinfallas/base-terraform:1.17`) — fmt/validate/tflint/conftest/trivy/test (`IAC_ENGINE=opentofu|terraform`)
  ```

### 🧠 MCP Server (`mcp-server/` — `@sinfallas/mcp-qa-11x` `v3.32.0`)
* **Imagen Base:** `sinfallas/base-node-ionic:26` (Tags disponibles: `22`, `24`, `26` y `latest`)
* **Métricas 11X Certificadas (`v3.32.0` / `QA-11X v3.32`):**
  * **Sentencias (Statements):** `99.05%` (`>= 95.0%`)
  * **Ramas (Branches):** `95.16%` global (`>= 95.0%`)
  * **Funciones (Functions):** `99.51%` (`>= 95.0%`)
  * **Líneas (Lines):** `99.77%` (`>= 95.0%`)
  * **Pruebas Unitarias y Protocolo en Vivo:** **1183 pruebas pasando al 100%** (90 suites Vitest incluyendo `tests/remote-workspace-runner.unit.ts`, `tests/changelog-detail-warning.unit.ts`, `tests/mygit-proposal-hardening.unit.ts`, `tests/v329-p0-l14-metagates.unit.ts`, `tests/stryker-calm-ci-config-hardening.unit.ts`, `tests/engram-companion-handoff.unit.ts`, `tests/fail-closed-http.unit.ts`, `tests/polyglot-frameworks-wave6.unit.ts`, `tests/ola2a-auditors-hardening.unit.ts`, `tests/ola2b-high-fanin.unit.ts`, `tests/wave55-core-hardening.unit.ts`, `tests/mutation-hardening-m05.unit.ts`, `tests/sarif-baseline.unit.ts`, `tests/fleet-lock-doctor.unit.ts`, `tests/diagnose-session.unit.ts`, `tests/ola3-core-remediations.unit.ts`, `tests/ola3-review-and-guards.unit.ts`, `tests/ola1b-active-r036.unit.ts`, `tests/ola1b-api-parity-ecosystem.unit.ts`, `tests/ola1b-cleanup-and-hardening.unit.ts`, `tests/ola1b-coverage-karate-inventory.unit.ts`, `tests/ola1b-diff-and-branch-closure.unit.ts`, `tests/ola1b-gates-cli-gov-junit.unit.ts`, `tests/ola1b-orm-and-sdd.unit.ts`, `tests/v319-unicode-and-mcp-pinning.unit.ts`, `tests/v319-ci-rls-rsc-mobile.unit.ts`, `tests/certify-spec-conformance.unit.ts`, `tests/spec-coverage.unit.ts`, `tests/fastify-parity.unit.ts`, `tests/hito39-node-nuxt.unit.ts`, `tests/hito38-flask-ai.unit.ts`, `tests/polyglot-ecosystems.unit.ts`, `tests/ola1-real-runtime.unit.ts`, `tests/ola0-remediations.unit.ts`, `tests/red-green-evidence.unit.ts`, `tests/scorecard-formatter.unit.ts`, `tests/cli-uninstall.unit.ts`, `tests/hooks-and-plugins.unit.ts`, `tests/session-update-notifier.unit.ts`, `tests/ecosystem-specs.unit.ts`, `tests/hito33-wave2.unit.ts`, `tests/hito33-wave1.unit.ts`, `tests/v3-9-compliance-opencode-edge.unit.ts`, `tests/companion-sarif-toolset.unit.ts`, `tests/docker-guardrails.unit.ts`, `tests/audit-remediation-wave-c.unit.ts`, `tests/audit-hardening.unit.ts`, `tests/live-mcp-protocol.test.ts` sobre `InMemoryTransport` y `StdioClientTransport`, `tests/mobileBlueprint.test.ts`, `tests/path-real-resolver.unit.ts`, `tests/ide-config-paths.unit.ts`, `tests/cli-certify-audit.unit.ts`, `tests/cli-doctor-upgrade.unit.ts`, `tests/cli-dx-tools.unit.ts`, `tests/diff-blast-radius.unit.ts` con `git-signals`, `src/index.ts`, `QA-CLI-TTY-01`, `QA-DOCKER-LOOP-01`, `QA-GITIGNORE-TEST-01`, `QA-GIT-MODE-01`, `SEC-09`, `SEC-17` y `QA-SSR-HYDRATION-01`)
  * **Cobertura Diferencial Multi-Stack (`verify_diff_coverage.py`):** **100.00% líneas delta** y **>= 90.00% ramas delta** sobre los archivos modificados
  * **Herramientas MCP:** **20 herramientas canónicas** (12 núcleo v1 + 6 herramientas v2.0 de CALM, Release Gate, trayectoria agéntica, OWASP LLM Red Team, Vibe-Rescue y sincronización TMS + `session_flight_recorder` en **v3.1** + `analyze_ecosystem_specs` v2.1.0 analizador profundo multiproyecto de specs inversas, `.NET/C#/EF Core/MAUI`, OpenAPI 3.1 YAML condicional, Explorador de Impacto cross-repo offline, flujos AST E2E y `.skeletons/` deterministas con huella cero, filtrables con `--toolset core|auto|full` / `QA_11X_TOOLSET`) y **13 recursos `blueprint://*`** (11 URIs estáticas incluyendo `blueprint://skills/tactical-patterns-11x` en **v3.1** con negociación bilingüe `?lang=es|en` + 2 *resource templates*) con contrato Thin-Repo, autoconstrucción/refresco de grafos AST (`auto_build_if_missing`, `refresh_graph`), señales longitudinales Git (`include_git_signals`, `--git-signals`), modo *Metadata-Only* (`include_content: false`), agrupador por regla (`groupFindingsByRule`), 48 reglas estáticas del escáner (`SEC-01`..`SEC-17`, `SEC-CI-ACTION-REF`, `SEC-CI-INJECT-01`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `SEC-RSC-01`, `SEC-MOB-01`, `SEC-WS-PUBSUB-01`, `SEC-FAIL-CLOSED-HTTP`, `QA-KARATE-IDEMP`, `QA-COV-01`, `QA-MYPY-01`, `QA-PG17-RLS`, `QA-SMOKE-01`, `QA-HEALTH-01`, `QA-CLI-TTY-01`, `QA-DOCKER-TTY-01`, `QA-DOCKER-LOOP-01`, `QA-CI-ESCAPE-01`, `QA-MAKE-CURDIR-01`, `QA-CONTRACT-SDK-01`, `QA-DOCKER-LOCK-01`, `QA-PLAYWRIGHT-PIN-01`, `QA-SSR-HYDRATION-01`, `QA-STRYKER-CFG-01`, `QA-IGNORE-EXPIRED`, `QA-IGNORE-NO-TRIGGER`, `QA-IGNORE-FORBIDDEN`, `QA-UI-I18N-01`, `UI-11X-01..03`) con `confidence`, deuda/expiración auditable `qa-11x-ignore` e ingestión SARIF `2.1.0` federada que implementan los 22 puntos de control de referencia DISA ASD STIG V6R5 + OWASP ASVS 5.0 junto con fijación Anti-Rug-Pull `mcp_tools_catalog_sha256` y `mcp_tools_schema_sha256`, la guardia humana de push `QA-GIT-GATE-01`, `TaskStateGuard` + `promptGuard` y evidencia dual `lint`+`unit` + TDD `expect_red` en `certify_11x_gate`
  * **Escenarios BDD Karate Labs:** `mcp-server/test/mcp_cli_test.feature` (**81 escenarios** en `sinfallas/karatelabs:2.1.4`, incluyendo los **Escenarios 50–81** que cubren los 13 subcomandos CLI, rutas IDE compartidas, verificación clean-room de tarball, `blast-radius --git-signals`, `.claude-plugin/`, hook `SubagentStart`, `gemini-extension.json`, ingestión SARIF v2.1.0 federada, descubrimiento de Companion MCPs, Rule Zero bloqueante en `doctor`, `expect_red`, `--toolset`, guardrails runtime/estáticos `QA-DOCKER-LOOP-01`, `server.json` del MCP Registry, cumplimiento de 28 agentes / `SEC-10` en `.env.example`, Hito 33 tiers explícitos `.qa-11x.json` v3 y gobernanza asistida, Tool #20 `analyze_ecosystem_specs` v2.1.0 + Skill #12 `qa-11x-reverse-specs`, remediaciones de auditoría del Hito 35, `uninstall` / `QA-IGNORE-EXPIRED` / reportes `Not checked:` de 4 campos, Hito 36 Scorecard `--share`/`--badge`, visibilidad PR *sticky* `comment-on-pr`, `docs/demos/hero-audit.tape` y keywords SEO, Escenario 62 compuerta criptográfica opt-in `RED -> GREEN`, Escenario 63 `analyze_ecosystem_specs` v2.1.0 OpenAPI 3.1 YAML + `.NET/C#/MAUI` + Explorador de Impacto offline, Escenario 64 ecosistemas políglotas Ola 3 `dotnet`/`java`/`go`/`flutter`/`rust`, Escenario 65 compuerta `QA-GITIGNORE-TEST-01` anti-pruebas ignoradas, Escenario 66 Hito 38 Flask + 5 frameworks IA Dual-Consumer y SAST `SEC-03`/`SEC-07`, Escenario 67 Hito 39 NestJS/Koa/Hono HTTP-OpenAPI y Nuxt 3–4 / Nitro, Escenario 68 endurecimiento post-v3.16 M1–M4, paridad Fastify Zero-New-Image, guía unificada upgrade/limpieza y Upstream Lab Gate, Escenario 69 Hito 40 `v3.18.0` Skill #13 `qa-11x-spec-driven`, conformidad determinista `REQ-NNN`, `spec_path`, `spec_coverage` y Roadmap Vivo Patrón A `--graduate`, Escenario 70 Hito 41 `v3.19.0` Endurecimiento Multientorno 2025–2026, OWASP ASVS 5.0, `mcp_tools_catalog_sha256` Anti-Rug-Pull, catálogo ampliado (48 reglas estáticas en `v3.29.0`), OpenVEX y dogfooding SDD, Escenario 71 M44 `--fleet-lock`, Escenario 72 M45 Baseline Brownfield SARIF Día-1, Escenario 73 M46 Mutación Incremental AST Graphify, Escenarios 74–76 M47–M49 Squawk/OpenGrep/Cosign, Escenario 77 frameworks políglotas Ola 6, Escenario 78 Skill #14 `qa-11x-convergence-loop` y Escenario 79 Skill #15 `qa-11x-curia` y `curia_tally.py`)
  * **Compuertas CLI Headless en CI y Diagnóstico:** `doctor`/`status`, `upgrade`/`cache-clean` quirúrgico, `certify` (`--strict` salida `20` / `--release-gate` salida `30` / `--share` / `--badge`), `audit` (`--mode security|pyramid|vibe|calm|all`, `--profile auto|generic|qa-11x-self`, `--sarif` v2.1.0, `--strict-ignore-triggers`, `--share`, `--badge`), `blast-radius` (`--changed-since` enrutando `DOCS_ONLY`/`MICRO_CHANGE`/`FULL_11X`), `mcp-config` (`--client <id> --install --pin-version` con respaldo `.11x-backup`), `completion <fish|bash|zsh>`, `uninstall` (`--scope project|global|all`, `--dry-run`, `--json`) y `--version --verbose|--json` offline.
* **Comandos de Validación (Docker efímero — nunca `pnpm`/`npx` crudo en el host):**
  ```bash
  # Dentro de mcp-server/ (targets del Makefile del paquete):
  cd mcp-server
  make qa-lint             # ESLint + eslint-plugin-security + SonarJS (--max-warnings 0)
  make qa-typecheck        # Verificación estricta TypeScript (0 errores de tipado)
  make qa-unit             # Vitest v8 con reporte de cobertura (>= 95%)
  make build               # Compila dist/ con binario ejecutable index.js
  make qa-example          # Validación en vivo Clean-Room sobre stdio + tarball .tgz
  make qa-e2e              # Karate Labs BDD (sinfallas/karatelabs:2.1.4)
  make qa-all              # Pipeline completo en Docker efímero

  # Desde la RAÍZ del monorepo (NO dentro de mcp-server/; QA-GIT-GATE-01 exige autorización humana explícita):
  make publish-mcp-dry             # Simulación de validación y empaquetado npmjs (--dry-run)
  make publish-mcp                 # Publicación en vivo a npmjs (PROHIBIDA sin aprobación humana explícita)
  make publish-mcp-registry-dry    # Simulación de validación de server.json para MCP Registry
  make publish-mcp-registry        # Publicación en vivo al MCP Registry (PROHIBIDA sin aprobación humana explícita)
  ```
* **Remote Workspace Runner sobre OpenSSH Estándar (Opt-In, Agnóstico al Proveedor):**
  * Delega etapas Docker Regla Cero desde un nodo ligero hacia cualquier host Linux con SSH y Docker (homelab/VM Proxmox, GitHub Codespace vía `gh cs ssh --config` o VPS) configurado estrictamente por variables de entorno (`QA_REMOTE_RUNNER_MODE=ssh|auto`, `QA_REMOTE_RUNNER_HOST=<alias-ssh>`, opcional `QA_REMOTE_RUNNER_SYNC_METHOD=tar|rsync`, `QA_REMOTE_RUNNER_KEEP_WORKSPACE=0|1`) o metadatos aditivos no secretos en `.qa-11x.json#remoteRunner`:
  ```bash
  # Ejemplo 1: Host Docker remoto persistente (homelab / VM Proxmox) con deltas rápidos rsync
  QA_REMOTE_RUNNER_MODE=ssh QA_REMOTE_RUNNER_HOST=qa-runner QA_REMOTE_RUNNER_SYNC_METHOD=rsync QA_REMOTE_RUNNER_KEEP_WORKSPACE=1 \
    npx -y @sinfallas/mcp-qa-11x doctor --json

  # Ejemplo 2: GitHub Codespace efímero (tras `gh cs ssh --config >> ~/.ssh/config`) con sync tar sin dependencias
  QA_REMOTE_RUNNER_MODE=ssh QA_REMOTE_RUNNER_HOST=<alias-codespace> QA_REMOTE_RUNNER_SYNC_METHOD=tar QA_REMOTE_RUNNER_STRICT_HOST_KEY_CHECKING=accept-new \
    npx -y @sinfallas/mcp-qa-11x doctor --json
  ```

### 🤖 AI / LLM Evals (`ai-evals/`), 📱 Móvil (`mobile-appium/`) y 🚑 Vibe Rescue (`vibe-rescue/`)
* **AI Offline (`make test-ai-offline` en `sinfallas/base-python-uv:3.15`):** **35 pruebas deterministas aprobadas** (4 pruebas `live` omitidas por diseño en modo offline), **97.62% cobertura**, `ruff CC <= 5` + `mypy --strict` con **0 hallazgos**.
* **Móvil Nativo/Híbrido (`mobile-appium/`):** Ejecutado sobre la imagen dedicada **`sinfallas/base-mobile-appium:26`** (`Node.js 26`, `pnpm`, `OpenJDK 21`, `Android SDK/ADB`, `Appium 3`, `uiautomator2`, `xcuitest`, `WebdriverIO v9`), validando los binarios `java`/`adb`/`appium`, la suite unitaria TypeScript estricta + `MobileActor` Screenplay (`make test-mobile-blueprints` desde la raíz del monorepo) y `lint_test_antipatterns.py`; especificación en [`docs/specs/20_SPEC_PLAN_IMAGEN_BASE_DOCKER_MOBILE_APPIUM_26.es.md`](docs/specs/20_SPEC_PLAN_IMAGEN_BASE_DOCKER_MOBILE_APPIUM_26.es.md).
* **Vibe-to-Enterprise Rescue (`vibe-rescue/`):** Auditoría AST-first (`audit_vibe_prototype.py`) con **29 pruebas unitarias (`99.03%` cobertura ramas+líneas)**, `ruff CC <= 5` y `mypy --strict` (**0 hallazgos**).
* **Comandos de Validación:**
  ```bash
  # AI / LLM Evals, Vibe-Rescue y Móvil (Rule Zero en Docker efímero):
  cd ai-evals     && make qa-lint && make qa-unit && make qa-offline && make qa-ci && make audit-llm && make qa-all
  cd vibe-rescue  && make qa-lint && make qa-audit && make qa-audit-enforce && make qa-unit && make qa-ci && make qa-all
  cd mobile-appium && make qa-lint && make qa-unit && make qa-drivers && make qa-bridge && make qa-e2e && make qa-all

  # Desde la raíz del monorepo (verificación transversal):
  make test-ai-offline && make test-mobile-blueprints && make test-mcp && make test-karate && make test-example
  ```

---

## 3. Compuerta de Certificación Pre-Commit (`certify_task_completion.sh`)

Antes de autorizar cualquier integración de código o cerrar una tarea técnica, se debe ejecutar la compuerta universal de certificación:

```bash
./.agents/scripts/certify_task_completion.sh
```

El script evalúa de forma secuencial e implacable 10 compuertas obligatorias:
1. **[1/10] Escaneo de Secretos:** Detección de claves privadas, tokens y credenciales vía `scripts/verificar-secretos.sh`.
2. **[2/10] Auditoría de Seguridad Local de Dependencias e IaC:** Escaneo estático de vulnerabilidades y manifiestos Docker Compose con Trivy (`scripts/auditar-infra.sh` + `.trivy.yaml`).
3. **[3/10] Sin Claves JSON Duplicadas:** Prevención de colisiones y sobreescrituras en diccionarios (`verify_json_no_duplicate_keys.py`).
4. **[4/10] Cero Componentes Huérfanos:** Verificación determinista de cobertura unitaria para el 100% de componentes UI en Vue 3 / Nuxt 3–4 (`.vue`, raíz `pages/`/`components/`), React/Next.js App Router (`.tsx`/`.jsx`/`page.tsx`), Angular (`*.component.ts`) y SvelteKit (`.svelte`/`+page.svelte`) (`verify_zero_orphan_vue_components.py`).
5. **[5/10] Cero Endpoints API Huérfanos:** Verificación bidireccional de paridad de rutas entre Frontend y Backend en FastAPI, Django/DRF, Flask, Express.js, Fastify, NestJS, Koa, Hono (HTTP/OpenAPI), Nuxt 3–4 Nitro, Laravel, Symfony, Next.js (`route.ts`), SvelteKit (`+server.ts`) y Angular (`HttpClient`) (`verify_no_orphan_api_endpoints.py` + `_api_parity_frameworks.py` + `_api_parity_web_frameworks.py`).
6. **[6/10] Salud Topológica, Límites de Capas AST y FINOS CALM:** Validación de acoplamiento, límites de capas arquitectónicas (`verify_topological_health.py`) y arquitectura como código FINOS CALM (`validate_calm_architecture.sh`).
7. **[7/10] Paridad de Esquema de Base de Datos y Migraciones:** Inspección de modelos SQLAlchemy frente a migraciones Alembic (`revision <= 32` chars) y modelos Django `models.Model` frente a `<app>/migrations/*.py` (`verify_alembic_orm_parity.py`).
8. **[8/10] Sincronización Criptográfica de Manifiesto y Versión:** Verificación estricta de hashes SHA-256 en `manifest.json` (`scripts/generar-manifiesto.py --check`, `.agents/scripts/sync_governance.py --check`) y paridad de versión/edición (`.agents/scripts/bump_version_11x.py --check`), asegurando integridad Zero-Clone (`DISA STIG V-222513`).
9. **[9/10] Consistencia de Roadmap, Conformidad SDD, `QA-GITIGNORE-TEST-01` y Tarea Activa:** Consistencia bidireccional estricta entre `ROADMAP.es.md` y tareas `- [x]` (`verify_roadmap_consistency.py`), verificación de requisitos activos SDD/EARS (`verify_spec_conformance.py`), cero suites de prueba ignoradas (`QA-GITIGNORE-TEST-01`) y cero casillas pendientes en `.agents/ACTIVE_TASK.md` bajo `COMPLETED` / `CERTIFIED_CLEAN`.
10. **[10/10] Sincronización Documental, Cobertura Diferencial y Pruebas Obligatorias:** Verificación incondicional de consistencia en `CHANGELOG.es.md`, `ROADMAP.es.md`, `TESTING.es.md`, `README.es.md`, cobertura diferencial (`verify_diff_coverage.py`: `100%` líneas delta, `>= 90%` ramas delta) y suites de pruebas 11X.

---

## 4. Pruebas Unitarias de Herramientas y Scripts (`tests/`)

* **Publicador Autónomo de Servidor MCP a npmjs (`scripts/publicar-mcp.sh`):**
  * **Suite:** `tests/test_publicar_mcp.unit.py` (14 pruebas unitarias).
  * **Ejecución Efímera:** `docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/tmp -v "${PWD}:/app:ro" -w /app sinfallas/base-python-uv:3.15 python3 tests/test_publicar_mcp.unit.py`
  * **Cobertura Alcanzada:** **100% de aserciones aprobadas** (14/14 pruebas pasando).
  * **Aserciones Validadas:** Menú `--help` y opciones CLI, validación de no-root en el host, detección y rechazo de ejecución sin `NPM_TOKEN` en modo real, rechazo de token con valor de plantilla de ejemplo, manejo de `.env` ausente o configurado, detección de archivos `package.json` ausentes y bucle de reintento con tolerancia a consistencia eventual de CDN de npmjs (Hito 8).

* **Validador de Consistencia ROADMAP y Tarea Activa (`.agents/scripts/verify_roadmap_consistency.py`):**
  * **Suite:** `tests/test_verify_roadmap_consistency.unit.py` (21 pruebas unitarias).
  * **Ejecución Efímera:** `docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/tmp -v "${PWD}:/app:ro" -w /app sinfallas/base-python-uv:3.15 python3 tests/test_verify_roadmap_consistency.unit.py`
  * **Cobertura Alcanzada:** **100% de aserciones aprobadas** (21/21 pruebas pasando).
  * **Aserciones Validadas:** Parseo de tablas de resumen de hitos enteros y decimales, conteo de tareas en secciones, detección de hitos 100% completados marcados como Pendientes (caso Hito 4), detección de hitos sin tareas marcados como Completados, asimetría de iconos en encabezados (`## ✅` vs `## ⏳`), validación de `ACTIVE_TASK.md` con tareas pendientes en `COMPLETED (100%)`, exención proporcional `ROADMAP.md: legacy_preserved` manteniendo `ACTIVE_TASK.md` auditado y ejecución determinista CLI.

* **Generador y Validador de Manifiesto Criptográfico (`scripts/generar-manifiesto.py`):**
  * **Suite:** `tests/test_generar_manifiesto.unit.py` (17 pruebas unitarias).
  * **Ejecución Efímera:** `docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/tmp -e COVERAGE_FILE=/tmp/.coverage -v "${PWD}:/app:ro" -w /app sinfallas/base-python-uv:3.15 pytest -q --import-mode=importlib --cov=scripts --cov-report=term-missing tests/test_generar_manifiesto.unit.py`
  * **Cobertura Alcanzada:** **97%** (superando el umbral innegociable del `>= 95%`).
  * **Aserciones Validadas:** Algoritmo de hashing SHA-256 sobre **328** artefactos rastreados en `manifest.json` (incl. `9` `.agents/schemas/*.schema.json`), categorización de `target_name` y `merge_strategy` para los 16 stacks y `architecture/`, detección estricta de derivas con `--check` y robustez de entrada CLI.

* **Instalador Universal de Skills QA 11X (`scripts/install-skill.sh`):**
  * **Suites de Pruebas:**
    * **Python Unit y Meta-QA:** `tests/*.unit.py` (incl. `tests/test_v329_governance_and_scripts.unit.py`, `tests/test_curia_tally.unit.py`, `tests/test_convergence_loop_ctl.unit.py`, `tests/test_polyglot_frameworks_wave6.unit.py`, `tests/test_cross_repo_schemas.unit.py`, `tests/test_sarif_baseline.unit.py`, `tests/test_ast_incremental_mutation.unit.py` y `tests/test_wave5_sarif_squawk_cosign.unit.py` cubriendo los `12` contratos `.agents/schemas/*.schema.json` Draft 2020-12, baseline SARIF M45, mutación incremental AST M46, Squawk/OpenGrep/Cosign M47–M49, bucle Skill #14 y Curia Skill #15) + `tests/meta_qa/` + `vibe-rescue/tests/` (**546 pruebas recolectadas**, **99.1%+** cobertura líneas+ramas con `ruff CC <= 5` y `mypy --strict`).
    * **BATS-core y ShellCheck (`sinfallas/base-bash-qa`, rootless `--cap-drop=ALL --security-opt=no-new-privileges:true`):** `bash-scripts/test/ejemplo_mock.bats`, `tests/bats/{test_audit_edge,test_auditar_sast,test_ci_make_escape,test_graphify_and_calm,test_install_skill,test_limpieza,test_package_antigravity_plugin,test_pagespeed,test_repo_scripts}.bats` (**157 pruebas BATS**, kcov normalizado y ShellCheck con 0 advertencias).
  * **Ejecución Efímera:**
    * `docker run --rm --restart=no --network none --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" -e HOME=/tmp -e COVERAGE_FILE=/tmp/.coverage -e UV_CACHE_DIR=/tmp/uv-cache -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=.agents/scripts:vibe-rescue:. -v "${PWD}:/app:ro" -w /app sinfallas/base-python-uv:3.15 pytest -q --import-mode=importlib --cov=.agents/scripts --cov-fail-under=95 tests/*.unit.py tests/meta_qa/test_*.py`
    * `docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" -e HOME=/tmp -e _USER=qa -v "${PWD}:/repo:ro" -w /repo/bash-scripts sinfallas/base-bash-qa bash -c "shellcheck -x ../scripts/*.sh ../.agents/scripts/*.sh ../*/limpieza.sh ../mcp-server/example/verify-v2.sh ../instalar-hooks.sh ./*.sh && bats test/*.bats ../tests/bats/*.bats"`
  * **Cobertura y Métricas:** **100% de aserciones aprobadas** (**157** pruebas BATS, **546** pruebas Python unitarias + Meta-QA + Vibe-Rescue al **99.1%+**) y **0 errores / 0 advertencias** en ShellCheck.
  * **Aserciones Validadas:** Auto-detección inteligente sin contaminar `$HOME/.agents`, resolución de destinos (`auto`, `workspace`, `antigravity`, `gemini-cli`, `claude`, `cursor`, `windsurf`, `codex`, `hermes`, `opencode`, `copilot`, `agents`, `all`), instalación del catálogo completo de las 15 skills modulares (`qa-11x-architect`, `refactoring-ui`, `docker-trivy-keydb-hardening`, `graphify-ast-navigator`, `qa-11x-docker-certifier`, `qa-11x-devsecops-hardener`, `qa-11x-systematic-debugging`, `qa-11x-screenplay-builder`, `qa-11x-llm-evaluator`, `qa-11x-vibe-rescue`, `tactical-patterns-11x`, `qa-11x-reverse-specs`, `qa-11x-spec-driven`, `qa-11x-convergence-loop`, `qa-11x-curia`) más `.agents/schemas/`, verificación criptográfica SHA-256 contra `manifest.json`, detección estricta de manipulaciones/tampering (abortando con código de salida 1 bajo DISA STIG `V-222513`), y verificación de flag `--help`.

* **Servidor MCP e Instalador de Skills Node.js / TypeScript (`mcp-server/`):**
  * **Suites de Pruebas Unitarias:**
    * `tests/github-fetcher.unit.ts` (24 pruebas): Hidratación remota, validación condicional `ETag` (304), verificación SHA-256 (`DISA STIG V-222513`), detección de tampering, fallback offline, rechazo de `cacheDir`/`$HOME/.cache` symlink, escritura atómica CSPRNG `wx` y local path override.
    * `tests/surgical-merger.unit.ts` (31 pruebas): Fusión quirúrgica no destructiva de `package.json`, `pyproject.toml`, `Makefile`, `.gitignore` y `.npmrc`, inyección de `--max-warnings 0`, asignación de permisos `0o755` a scripts y modo `dryRun`.
    * `tests/inspect-project.unit.ts` (22+ pruebas): Detección automática de los 16 stacks (`python`, `fastapi`, `vue3`, `react-frontend`, `node-backend`, `php`, `bash-scripts`, `ai-evals`, `mobile-appium`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, `iac`), banderas estrictas (`mypy`, `tsconfig`, `npmrc`), archivos 11X ausentes y `update_available`.
    * `tests/tools-and-resources.unit.ts` (56 pruebas) + `tests/promptGuard.test.ts` + `tests/session-flight-recorder.unit.ts` + `tests/ecosystem-specs.unit.ts`: Los recursos base v1 + 3 v2.0 + `blueprint://skills/tactical-patterns-11x` (`13` totales en `blueprint://*`), 20 herramientas (`inspect_project_config`..`analyze_ecosystem_specs`), CLI `quickstart` / `install-skill` con autodetección global Thin-Repo (`auto`), catálogo de skills, `--include-scripts` y servidor `McpServer`.
    * `tests/output-parsers.unit.ts` (34 pruebas): Parsers ahorradores de tokens para cobertura (Pytest, Vitest v8, Kcov), pruebas fallidas (Pytest, Vitest, BATS), linters y complejidad (Radon, Mypy, Ruff, ESLint, ShellCheck multi-línea/GCC), alertas de seguridad (Trivy, Bandit), mutación (Mutmut, Stryker), `tail_log` y condensación `parseQaOutput`.
    * `tests/security-auditor.unit.ts` (51 pruebas): Auditoría estática de seguridad DISA ASD STIG V6R5 + OWASP ASVS 5.0 con reglas `SEC-01` a `SEC-17`, `SEC-CI-*`, `SEC-RSC-01`, `SEC-MOB-01`, `QA-*` y `UI-11X-01..03` (Mass Assignment, Anti-CSWSH, Command Injection, XXE, Unicode NFKC, XSS/`v-html`, Swagger/Actuator/Go timeouts, Cabeceras OSHP, Zero-Trust NPM, Detección de Secretos, Auditoría Semántica Anti-UUID, Continuidad Pre-Auth, Unicode/BiDi/`.mcp.json` y Geometría Visual Anti-JSDOM).
    * `tests/ephemeral-runner.unit.ts` (32 pruebas): Ejecución de targets `qa-${stage}` en Docker efímero bajo Rule Zero con `execFile` seguro (`shell: false`), control de timeouts (código 124), gestión de Makefile ausente, recolección efímera segura de reportes XML/LCOV (`ensureCoverageCacheDir` / `harvestCoverageReports` en `.agents/.cache/coverage/` purgando `<!DOCTYPE coverage ...>` y preservando trampas `<!ENTITY` Anti-XXE) y Fast-Path `DOCS_ONLY` (`isDocsOnlyWorkspaceChange` / `skipIfDocsOnly`).
    * `tests/findings-breaker.unit.ts` (6 pruebas): Normalización de huellas invariante a desplazamiento de líneas, aislamiento de sesiones por `{branch}:{merge_base_sha}` y stage en `.agents/.cache/certify_state.json` (`0700`/`0600`), detección de rachas `>= 3` y oscilaciones `A -> B -> A` (`BREAKER_42`, `exit_code=42`), bloqueo de symlinks/JSON corrupto, respaldo de alerta `formatFailVerboseReport` en `runEphemeralQa` y `--reset-state`.
    * `tests/diff-blast-radius.unit.ts` (14 pruebas): Poda semántica en 4 niveles (`diff-bundle.ts`), colapso de hunks > 80 líneas, ahorro `>= 60%` de tokens, redacción de secretos vía `promptGuard.ts`, cruce de dependientes AST, alerta `MISSING_KARATE_API_FEATURE`, fronteras en `ACTIVE_TASK.md`, rechazo de refs/rutas inseguras y contrato SDK de `inspect_ast_blast_radius` preservando `20` Tools y `13` Resources.
    * `tests/certify-gate.unit.ts` (36 pruebas): Compuerta unificada de certificación 11X verificando archivos `.example`, secret scanning, colisiones JSON, componentes huérfanos UI, paridad ORM vs Alembic, auditoría DISA/OWASP y sincronización documental (`TESTING.md` y `CHANGELOG.md`).
    * `tests/test-pyramid-auditor.unit.ts` (38 pruebas): Auditoría estática de las 14 capas de la pirámide 11X (`L01` a `L14` + `MG-05`/`MG-06`), evaluación trimodal (virgen 0%, brownfield parcial, nominal 100%), inventario de brechas (`orphan_source_files`, `untested_api_endpoints`, `untested_ui_views`), detectores de 3 fases temporales y refresco dual, y generación de planes de acción priorizados con targets `make qa-*` y blueprints recomendados.
    * `tests/init-agents-md.unit.ts` (20 pruebas): Inyector y actualizador aditivo no destructivo de `AGENTS.md` y conector global ligero `buildGlobalGeminiBlock` sin duplicación para `~/.gemini/GEMINI.md` (`Graphify AST-First` en Q&A y pre-cambio), validando creación desde cero con cabecera MIT, adición al final de directivas existentes sin alterar líneas previas, actualización idempotente del bloque conector (`<!-- QA_11X_MCP_CONNECTOR_START -->` ... `<!-- QA_11X_MCP_CONNECTOR_END -->`), simulación `dryRun`, robustez de banderas CLI (`--project-path`, `-p`, `--dry-run`) y ejecución CLI `runInitAgentsCli`.
    * `tests/reconcile-agents.unit.ts` (29 pruebas): Reconciliación automática Thin-Repo y deduplicación de `.agents/`, limpieza de archivos canónicos y skills duplicadas en proyectos consumidores, extracción de reglas de negocio a `domain_<project>_rules.md`, respaldos en `.agents/backups/` y sincronización idempotente de `~/.gemini/GEMINI.md`.
    * `tests/edge-cases.unit.ts` (34 pruebas): Cobertura profunda de casos de borde y ramas extremas en servicios y herramientas.
    * `tests/prepush-ci-parity.unit.ts` (7 pruebas): Sello criptográfico de evidencia `lint` (`.agents/.qa-evidence.json`) en `certify_11x_gate`, stages `migration`/`integration`/`ci`, normalización de template strings dinámicos (`` `/routers${query}` ``, `` `/bridge/${subPath}` ``, `{path:path}`) e invariantes `QA-MYPY-01`, `QA-PG17-RLS` y `QA-COV-01` (`--import-mode=importlib`).
    * `tests/v2-18-i18n-agents.unit.ts` (15 pruebas): Modo de idioma `--lang auto|es|en` (`QA_OUTPUT_LANG`), *Dynamic Language Mirroring*, targets globales `codex` y `windsurf` con autodetección y localización de consola CLI (`init-agents`, `install-skill`, `reconcile-agents`, `completion`).
    * `tests/qa-health-dual-consumer.unit.ts` (28 pruebas): Regla estática `QA-HEALTH-01` (semántica `task.exception()` / `OPTIONAL_WORKERS` en supervisores `asyncio` y contrato de sondas físicas `healthcheck` en `Dockerfile`/`docker-compose*.yml` con exención `# qa-health-ok`) e inferencia + matriz de 3 capas Dual-Consumer en `propose_skill_evolution_pr`.
    * `tests/version-manager.unit.ts` (9 pruebas / 60+ aserciones): Comparación SemVer, sellos `.qa-11x-version` (confinamiento anclado con/sin `confinementRoot`), resolución con caché TTL de 2 h (`latest-version-check.json`, `QA_VERSION_CHECK_TTL_MS`, `QA_OFFLINE=1`, `forceRefresh`) con rechazo de symlinks y *fail-open* offline, matriz contextual de 6 comandos de actualización, unificación de caché en auto-sync silencioso en segundo plano de skills globales por `SHA-256` y campo `update_available` en `inspect_project_config` y `certify_11x_gate`.
    * `tests/docker-guardrails.unit.ts` (17 pruebas): Candado atómico entre procesos (`QA_MAX_CONCURRENT_CONTAINERS=1`, recuperación de PID obsoleto, `COMPOSE_PARALLEL_LIMIT=1`), guardia pasiva Linux de RAM/temperatura (`exit_code = 75` exento de `BREAKER-42`), autorremediación pre-vuelo de CrashLoops y fallo rápido en proyectos ajenos, desmontaje Compose garantizado ante timeout/aborto, regla estática #37 (`QA-DOCKER-LOOP-01`), remediación de contenedores en `clean_workspace_11x` y telemetría `docker_health` en `qa-11x doctor`.
    * `tests/companion-sarif-toolset.unit.ts` (11 pruebas): Descubrimiento de Companion MCPs en 6 categorías incl. `persistent_memory` (`engram`, JSON/JSONC/TOML/YAML ignorando comentarios `#` y entradas deshabilitadas), bloqueo estricto `Rule Zero` en `doctor` (`exitCode = 1`), ingestión SARIF `2.1.0` endurecida y round-trip de `partialFingerprints` (`R6`), `confidence` + supresión auditable en línea `qa-11x-ignore`, runner Docker efímero no-root serializado para escáneres externos (`semgrep`/`trivy`/`codeql`/`opengrep`), TDD `expect_red` (`[TDD-TAUTOLOGY]` vs sello RED exento de `BREAKER-42`), evidencia dual `lint`+`unit` en certificación y filtrado `--toolset core|auto|full`.
    * **Nuevas Suites CLI, Protocolo en Vivo, Móvil, Políglota y Seguridad (67 suites restantes de 90 suites Vitest):** `tests/remote-workspace-runner.unit.ts`, `tests/changelog-detail-warning.unit.ts`, `tests/mygit-proposal-hardening.unit.ts`, `tests/v329-p0-l14-metagates.unit.ts`, `tests/stryker-calm-ci-config-hardening.unit.ts`, `tests/engram-companion-handoff.unit.ts`, `tests/fail-closed-http.unit.ts`, `tests/polyglot-frameworks-wave6.unit.ts`, `tests/wave55-core-hardening.unit.ts`, `tests/mutation-hardening-m05.unit.ts`, `tests/sarif-baseline.unit.ts`, `tests/fleet-lock-doctor.unit.ts`, `tests/diagnose-session.unit.ts`, `tests/ola3-core-remediations.unit.ts`, `tests/ola3-review-and-guards.unit.ts`, `tests/ola1b-active-r036.unit.ts`, `tests/ola1b-api-parity-ecosystem.unit.ts`, `tests/ola1b-cleanup-and-hardening.unit.ts`, `tests/ola1b-coverage-karate-inventory.unit.ts`, `tests/ola1b-diff-and-branch-closure.unit.ts`, `tests/ola1b-gates-cli-gov-junit.unit.ts`, `tests/ola1b-orm-and-sdd.unit.ts`, `tests/v319-unicode-and-mcp-pinning.unit.ts`, `tests/v319-ci-rls-rsc-mobile.unit.ts`, `tests/certify-spec-conformance.unit.ts`, `tests/spec-coverage.unit.ts`, `tests/fastify-parity.unit.ts`, `tests/hito39-node-nuxt.unit.ts`, `tests/hito38-flask-ai.unit.ts`, `tests/polyglot-ecosystems.unit.ts`, `tests/ola1-real-runtime.unit.ts`, `tests/ola0-remediations.unit.ts`, `tests/red-green-evidence.unit.ts`, `tests/scorecard-formatter.unit.ts`, `tests/cli-uninstall.unit.ts`, `tests/hooks-and-plugins.unit.ts`, `tests/session-update-notifier.unit.ts`, `tests/hito33-wave2.unit.ts`, `tests/hito33-wave1.unit.ts`, `tests/v3-9-compliance-opencode-edge.unit.ts`, `tests/audit-remediation-wave-c.unit.ts`, `tests/audit-hardening.unit.ts`, `tests/cli-certify-audit.unit.ts`, `tests/cli-doctor-upgrade.unit.ts`, `tests/cli-dx-tools.unit.ts`, `tests/live-mcp-protocol.test.ts` (transporte real `InMemoryTransport` + `StdioClientTransport`), `tests/mobileBlueprint.test.ts`, `tests/path-real-resolver.unit.ts`, `tests/ide-config-paths.unit.ts`, `tests/v2-16-invariants.unit.ts`, `tests/a2a.test.ts`, `tests/agents28.test.ts`, `tests/aiTools.test.ts`, `tests/bootstrap-merge.unit.ts`, `tests/calm.test.ts`, `tests/diagnosticFormatter.test.ts`, `tests/fetch-bundle.unit.ts`, `tests/lifecycle_resilience.test.ts`, `tests/propose-evolution-pr.unit.ts`, `tests/quickstart.test.ts`, `tests/releaseGate.test.ts`, `tests/tmsSyncCli.test.ts`, `tests/vibeRescue.test.ts` y `tests/workspace-path-validator.unit.ts`.
    * `example/run-example-e2e.mjs` + `example/verify-v2.sh` + `scripts/probar-mcp-example.sh` (Arnés E2E Real sobre `stdio` Clean-Room + tarball `.tgz`): Clona el repositorio sin `node_modules` ni `dist`, compila y empaqueta `dist/index.js` en Docker efímero y conecta un cliente MCP oficial (`StdioClientTransport`) contra el tarball limpio en `/tmp` y la copia temporal de `mcp-server/example/` (`FastAPI + Vue 3`), certificando sin mocks los **13 recursos `blueprint://*`**, las **20 tools** (casos negativos y limpios) y los **13 subcomandos CLI** (`quickstart`, `install-skill`, `init-agents`, `reconcile-agents`, `tms-sync`, `doctor`, `upgrade`, `certify`, `audit`, `blast-radius`, `mcp-config`, `completion`, `uninstall`, `--version`, `QA-CLI-TTY-01`); bloquea automáticamente `publicar-mcp.sh`, CI, `pre-push` y `make test-example`.
    * `mcp-server/test/mcp_cli_test.feature` (**81 escenarios Karate BDD**, incluyendo los **Escenarios 50–81** contrato de subcomandos CLI, `--git-signals`, rutas IDE compartidas, `QA-DOCKER-LOOP-01`, Companion MCPs, SARIF 2.1.0, `expect_red`, `--toolset`, `server.json` del MCP Registry, cumplimiento de 28 agentes / `SEC-10` en `.env.example`, Hito 33 tiers explícitos `.qa-11x.json` v3 y gobernanza asistida, Tool #20 `analyze_ecosystem_specs` v2.1.0 + Skill #12 `qa-11x-reverse-specs`, remediaciones de auditoría del Hito 35, `uninstall` / hook `SubagentStart` / `gemini-extension.json` / `QA-IGNORE-EXPIRED` / `Not checked:` de 4 campos, Hito 36 Scorecard `--share`/`--badge`, visibilidad PR *sticky* `comment-on-pr`, `docs/demos/hero-audit.tape` y keywords SEO, Escenario 62 compuerta criptográfica opt-in `RED -> GREEN`, Escenario 63 `analyze_ecosystem_specs` v2.1.0 OpenAPI 3.1 + `.NET/C#/MAUI` + Explorador de Impacto offline, Escenario 64 ecosistemas políglotas Ola 3, Escenario 65 compuerta `QA-GITIGNORE-TEST-01` anti-pruebas ignoradas, Escenario 66 Hito 38 Flask + 5 frameworks IA, Escenario 67 Hito 39 NestJS/Koa/Hono HTTP-OpenAPI y Nuxt 3–4 / Nitro, Escenario 68 endurecimiento post-v3.16 M1–M4, paridad Fastify Zero-New-Image, guía unificada upgrade/limpieza y Upstream Lab Gate, Escenario 69 Hito 40 `v3.18.0` Skill #13 `qa-11x-spec-driven`, `verify_spec_conformance.py`, `spec_path`, `spec_coverage` y Roadmap Vivo Patrón A, Escenario 70 Hito 41 `v3.19.0` OWASP ASVS 5.0, `mcp_tools_catalog_sha256`, catálogo ampliado (48 reglas estáticas en `v3.29.0`), OpenVEX y dogfooding SDD, Escenario 71 M44 `--fleet-lock`, Escenario 72 M45 Baseline Brownfield SARIF Día-1, Escenario 73 M46 Mutación Incremental AST Graphify, Escenario 74 M47 Squawk PG17 Gate 7, Escenario 75 M48 OpenGrep SAST offline, Escenario 76 M49 Cosign offline en sidecars separados, Escenario 77 frameworks políglotas Ola 6, Escenario 78 Skill #14 `qa-11x-convergence-loop` y Escenario 79 Skill #15 `qa-11x-curia` y `curia_tally.py`): Alineación documental/contractual para `doctor` (`status` + `docker_daemon_ok` + `docker_health`), `upgrade` quirúrgico (`cache-clean`), `certify` (`--strict` / `--release-gate` / `--no-require-unit-evidence` / `--require-red-green-evidence` / `--share` / `--badge`), `audit --sarif` (`security|pyramid|vibe|calm|all`, `--share`, `--badge`), `blast-radius` (`--changed-since`, `--git-signals`), `mcp-config` (`--client <id> --install --pin-version --toolset`), `completion <fish|bash|zsh>`, `uninstall` (`--scope`, `--dry-run`, `--json`) y `--version --verbose|--json`.
  * **Ejecución Efímera (`mcp-server/Makefile`):**
    * `make -C mcp-server qa-lint`
    * `make -C mcp-server qa-typecheck`
    * `make -C mcp-server qa-unit`
    * `make -C mcp-server build`
    * `make -C mcp-server qa-example && make -C mcp-server qa-e2e` (o `./scripts/probar-mcp-example.sh`)
  * **Cobertura y Métricas Alcanzadas:**
    * **100% de aserciones aprobadas** (**1183** pruebas Vitest distribuidas en **90 suites Vitest** + **81** escenarios Karate BDD incluyendo los **Escenarios 50–81** de contratos CLI, `git-signals`, `.claude-plugin/`, hook `SubagentStart`, `gemini-extension.json`, rutas IDE, `QA-DOCKER-LOOP-01`, Companion MCPs, SARIF 2.1.0, `expect_red`, `--toolset`, `server.json`, contratos de 28 agentes / `SEC-10`, Hito 33 tiers/gobernanza, `analyze_ecosystem_specs` v2.1.0 / `qa-11x-reverse-specs`, remediaciones del Hito 35, `uninstall` / deuda `qa-11x-ignore` / `Not checked:` 4 campos, Hito 36 Scorecard `--share`/`--badge` & visibilidad PR *sticky*, Escenario 62 compuerta criptográfica opt-in `RED -> GREEN`, Escenario 63 `analyze_ecosystem_specs` v2.1.0 OpenAPI 3.1 + `.NET/C#/MAUI` + Explorador de Impacto offline, Escenario 64 ecosistemas políglotas Ola 3 + IaC (`iac/` OpenTofu 1.13 / Terraform 1.17), Escenario 65 compuerta `QA-GITIGNORE-TEST-01` anti-pruebas ignoradas, Escenario 66 Hito 38 Flask + 5 frameworks IA, Escenario 67 Hito 39 NestJS/Koa/Hono HTTP-OpenAPI y Nuxt 3–4 / Nitro, Escenario 68 endurecimiento post-v3.16 M1–M4, paridad Fastify Zero-New-Image, guía unificada upgrade/limpieza y Upstream Lab Gate, Escenario 69 Hito 40 `v3.18.0` Skill #13 `qa-11x-spec-driven`, `verify_spec_conformance.py`, `spec_path`, `spec_coverage` y Roadmap Vivo Patrón A, Escenario 70 Hito 41 `v3.19.0` Endurecimiento Multientorno 2025–2026, OWASP ASVS 5.0, `mcp_tools_catalog_sha256`, catálogo ampliado (48 reglas estáticas en `v3.29.0`), OpenVEX y dogfooding SDD, Escenario 71 M44 `--fleet-lock`, Escenario 72 M45 Baseline Brownfield SARIF Día-1, Escenario 73 M46 Mutación Incremental AST Graphify, Escenarios 74–76 M47–M49 Squawk/OpenGrep/Cosign, Escenario 77 frameworks políglotas Ola 6, Escenario 78 Skill #14 `qa-11x-convergence-loop` y Escenario 79 Skill #15 `qa-11x-curia` y `curia_tally.py` + **517** pruebas Python unitarias y Meta-QA + **40** AI Offline (4 live omitidas) + **157** BATS + **29** Vibe-Rescue + E2E real sobre `stdio` + suites reales Compose/Playwright/Axe/CALM/Trivy/Graphify).
    * **99.77% de cobertura de líneas / 99.05% de sentencias y 95.16% de cobertura de ramas** (superando el umbral de `>= 95%` bajo cobertura AST v8 de Vitest 4).
    * **99.51% de cobertura de funciones**.
    * **0 errores de ESLint (`--max-warnings 0`, `complexity <= 15`), SonarJS (Cognitiva `<= 15`) y TypeScript (`strict: true`)**.

* **Script Universal de Limpieza y Saneamiento (`scripts/limpieza.sh`):**
  * **Suites de Pruebas:** `tests/test_stacks_hydration_smoke.unit.py` (aislado sin `docker`), `tests/bats/test_limpieza.bats`, `mcp-server/tests/tools-and-resources.unit.ts`, `mcp-server/tests/v2-16-invariants.unit.ts` y Escenario 27 de `mcp-server/test/mcp_cli_test.feature`.
  * **Validación de Calidad de Scripts:** ShellCheck y `shfmt` en contenedor efímero `sinfallas/base-bash-qa` certificando **0 errores y 0 advertencias** (código de salida 0) en `scripts/limpieza.sh`, `scripts/probar-mcp-example.sh` y los 16 scripts canónicos `limpieza.sh` por stack (`fastapi/`, `vue3/`, `react-frontend/`, `node-backend/`, `python/`, `php/`, `bash-scripts/`, `mobile-appium/`, `ai-evals/`, `vibe-rescue/`, `dotnet/`, `java/`, `go/`, `flutter/`, `rust/`, `iac/`) junto con `architecture/` y `mcp-server/` (**18 entornos de matriz**).
  * **Aserciones Validadas en Docker Efímero:**
    * Detención ordenada de contenedores efímeros (todos los perfiles Compose), redes y contenedores huérfanos *clean-room* (`docker compose --profile "*" down --remove-orphans` en Nivel 1 preservando volúmenes nombrados de caché, o `down -v --remove-orphans` en `make down-caches` / `--deep` + purga selectiva por label `working_dir`) sin eliminar imágenes Docker.
    * Separación en 3 niveles: **Nivel 1 (por defecto y auto-limpiado por `run_ephemeral_qa` tras `PASSED`)** erradica cachés técnicas efímeras (`.pytest_cache/`, `.ruff_cache/`, `.deepeval/`, `.promptfoo/`, `.mutmut-cache/`, `.trivycache/`, `.agents/.cache/tmp/`, `/tmp/qa11x-certify.*`, `qa_mcp_cleanroom_*`, `qa-11x-mcp-example-e2e-*`) y archivos bloqueados por Docker `UID 0`/`10001` sin `sudo` mediante fallback Alpine fijado; **Nivel 2 (`--include-reports` / `include_reports: true`)** purga logs y reportes humanos (`reports/`, `playwright-report/`, `test-results/`, `htmlcov/`, `coverage/`, `allure-results/`, `target/`, `wdio-logs/`, `errorShots/`, `.agents/artifacts/`, `release-readiness.*`, `sbom*.json`, `cbom*.json`, `*.log`), preservados por defecto.
    * Barrido recursivo de basura de SO/editores (`.DS_Store`, `Thumbs.db`, `Desktop.ini`, `*.swp`, `*.bak`, `*.orig`, `*.rej`) y `./ACTIVE_TASK.md` mal ubicado en raíz, normalizando permisos a `$(id -u):$(id -g)`.
    * Preservación estricta en limpieza por defecto de reportes humanos Nivel 2 más `.agents/ACTIVE_TASK.md`, `.agents/.cache/coverage/`, `.agents/.cache/session_checkpoint.json`, `.agents/.cache/certify_state.json`, `.agents/.cache/qa-11x-last-failure.json`, `mcp-server/dist`, `.qa-11x-version` y `graphify-out/{GRAPH_REPORT.md,graph.html,graph.json,manifest.json}` (purgando residuos internos de `graphify-out/`).
    * Soporte opcional de poda profunda con `--deep` (Nivel 3: `prometheus_data/`, `.agents/{backups,proposals,.qa-evidence.json,.cache/coverage,.cache/tmp,.cache/sarif}`, `~/.cache/qa-11x-blueprints`, preservando `certify_state.json`, `session_checkpoint.json`, `.agents/.cache/qa-11x-last-failure.json` e imágenes Docker); la poda de imágenes/sistema Docker requiere `--docker-prune --yes` explícito.

* **Auditor de Cobertura Diferencial Multi-Stack (`.agents/scripts/verify_diff_coverage.py` / `make diff-cov`):**
  * **Suite:** `tests/test_verify_diff_coverage.unit.py` (26 pruebas unitarias en `sinfallas/base-python-uv:3.15`, **100.00%** de cobertura de líneas y ramas sobre `verify_diff_coverage.py`, `ruff C901 <= 5` y `mypy --strict`).
  * **Aserciones Validadas:** Bloqueo Anti-XXE (`<!DOCTYPE`/`<!ENTITY` -> `exit 12`), contención contra traversal/symlinks fuera del workspace y `--base-ref` inseguros, parser Cobertura XML (`<sources>`, `/app/` -> workspace) y LCOV (`BRDA`, reescritura por stem de reporte ej. `mcp-server.info`), bloqueo Anti-Evasión (`# pragma: no cov`+`er`, `// v8 ig`+`nore`, `/* c8 ig`+`nore */`, `@codeCoverageIg`+`nore` -> `exit 11`) con exención auditada `QA11X-APPROVED-EXCLUSION(<motivo>)`, rechazo de archivos nuevos productivos sin reporte (`SIN_REPORTE`, `exit 12`) y Fast-Path `DOCS_ONLY` (`exit 0`).
* **Memoria Determinista de Hallazgos y Cortacircuitos Anti-Loop (`.agents/scripts/track_findings_state.py`):**
  * **Suites:** `tests/test_track_findings_state.unit.py` (10 pruebas unitarias en `sinfallas/base-python-uv:3.15`, **100.00%** cobertura de líneas/ramas, `ruff C901 <= 5` y `mypy --strict`), `mcp-server/tests/findings-breaker.unit.ts` y Escenario 35 de Karate Labs BDD (`mcp-server/test/mcp_cli_test.feature`).
  * **Aserciones Validadas:** Fingerprinting SHA-256 invariante a desplazamiento de líneas, aislamiento de sesiones por `{branch}:{merge_base_sha}` y stage en `.agents/.cache/certify_state.json` (`0700`/`0600`), tope de 10 corridas retenidas, máquina de estados `RESOLVED`/`PERSISTENT`/`REGRESSION_OSCILLATION`/`NEW`, disparo `exit 42` (`[BREAKER-42]`) ante `consecutive_streak >= 3` u oscilación `A -> B -> A`, integración en `certify_task_completion.sh` / `run_ephemeral_qa` y `--reset-state`.
* **Exportador Ejecutivo de Veredicto PR (`.agents/scripts/generate_pr_verdict.py` / `make pr-verdict`):**
  * **Suites:** `tests/test_generate_pr_verdict.unit.py` (10 pruebas en `sinfallas/base-python-uv:3.15`, `100%` líneas delta, `ruff C901 <= 5` y `mypy --strict`) y Escenario 36 de Karate Labs BDD (`mcp-server/test/mcp_cli_test.feature`).
  * **Aserciones Validadas:** Consolidación sin duplicar parsers de `release_readiness_gate.py`, `.agents/.qa-evidence.json`, `certify_state.json` (`BREAKER-42`), `verify_diff_coverage.py` y dependientes AST; clasificación de riesgo `BAJO`/`MEDIO`/`ALTO`, veredictos `APTO PARA MERGE`/`BLOQUEADO`, emisión `.agents/artifacts/PR_VERDICT.md` + `pr_verdict_attestation.json` (`0600`) con `SHA-256` canónico y `HMAC-SHA256` opcional (`QA11X_ATTESTATION_KEY`), bloqueo Anti-XXE/traversal/symlink/divergencia con `exit 30` y target `make pr-verdict`.
