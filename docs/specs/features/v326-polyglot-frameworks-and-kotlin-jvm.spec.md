<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: v3.26 — Level-1 Frameworks (Astro, Remix/RRv7/TanStack Start, Drizzle/TypeORM, Litestar, Blazor/Razor, Quarkus/Micronaut/Ktor) & First-Class Kotlin JVM

- **Spec-ID:** SPEC-CORE-V326-POLYGLOT-FRAMEWORKS-KOTLIN
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `mcp-server/src/**`, `.agents/scripts/**`, `java/**`, `scripts/actualizar-grafos-graphify.sh`, `mcp-server/tests/**`, `tests/**`, `manifest.json`
- **Updated:** 2026-12-25

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven`): WHEN a repository declares Astro (`astro` dependency or `astro.config.{mjs,ts,js,cjs}`) or exposes `src/pages/api/**/*.{ts,js,mts,mjs}` endpoints (`export const|async function GET|POST|PUT|PATCH|DELETE|ALL`) and `.astro` components, THE SYSTEM SHALL detect `react-frontend` (+ `node-backend` when `src/pages/api` exists), extract API routes and `.astro` UI/HTTP parity identically in TypeScript (`certifyFrameworkParity.ts`, `apiOrphans.ts`, `uiOrphans.ts`, `ecosystem-specs`) and Python (`_api_parity_frameworks.py`, `verify_no_orphan_api_endpoints.py`, `verify_zero_orphan_vue_components.py`), exclude `.astro` L1 caches, and track `*.astro` in `scripts/actualizar-grafos-graphify.sh`.
- **REQ-002** `[MUST]` (`Event-driven`): WHEN a repository uses Remix / React Router v7 (`@remix-run/{node,react}`, `@react-router/{node,dev}`, `react-router.config.*`) or TanStack Start (`@tanstack/{react-start,start}`), THE SYSTEM SHALL detect `react-frontend` (+ SSR/HTTP server evidence), extract Remix/RRv7 resource routes (`app/routes/**/api*.{ts,tsx,js,jsx}` `loader` -> `GET`, `action` -> `POST|PUT|PATCH|DELETE`, flat-route `$param` normalization, excluding HTML page routes with `export default`) and TanStack Start API routes (`createAPIFileRoute` / `createFileRoute` server handlers) identically in TypeScript and Python, exempt framework shells (`root.tsx`, `__root.tsx`, `entry.{client,server}.tsx`), and exclude `.react-router` / `.tanstack` L1 caches.
- **REQ-003** `[MUST]` (`Event-driven` + `Unwanted`): WHEN a Node.js/TypeScript repository declares Drizzle ORM tables (`pgTable`, `mysqlTable`, `sqliteTable`, `pgSchema(...).table`) or TypeORM `@Entity(...)` classes, THE SYSTEM SHALL validate table parity against Drizzle SQL migrations (`drizzle/**/*.sql` / `drizzle.config.*` `out`) and TypeORM `MigrationInterface.up(...)` operations (`queryRunner.query(...)` SQL DDL and `new Table({ name })`/`createTable`/`dropTable`/`renameTable`, ignoring `down(...)`) identically in `certifyPolyglotOrmParity.ts` and `verify_alembic_orm_parity.py`; IF any declared table has no matching migration THEN the gate SHALL fail closed.
- **REQ-004** `[MUST]` (`Event-driven`): WHEN a Python repository uses Litestar (`litestar` in `pyproject.toml`/`requirements.txt` or `from litestar`), THE SYSTEM SHALL detect the `fastapi` async Python stack (`hasApi: true` in `projectDiscovery.ts`), extract routes from `@get`/`@post`/`@put`/`@patch`/`@delete`/`@route`, `Controller` subclasses (`path = "..."`), and `Router(path=..., route_handlers=[...])` / `Litestar(route_handlers=[...])` with typed parameter normalization (`{id:uuid}` -> `{id}`, `{rest:path}` -> `{rest:path}`) identically in `certifyWebFrameworksParity.ts`, `_api_parity_web_frameworks.py`, and `providerExtractor.ts`.
- **REQ-005** `[MUST]` (`Event-driven`): WHEN a .NET repository contains Blazor/Razor components or pages (`.razor`, `.cshtml`, `Microsoft.NET.Sdk.BlazorWebAssembly`, `Microsoft.NET.Sdk.Razor`), THE SYSTEM SHALL recognize `.razor`/`.cshtml` in `stackRegistry.ts`, `projectDiscovery.ts` (`hasWeb: true`), `security-auditor/shared.ts`, and `actualizar-grafos-graphify.sh`, extract `@page "/..."` views and `@code` `HttpClient` calls in `dotnetExtractor.ts` and API parity checks, and audit non-shell `.razor` components against bUnit `*Test(s).cs` (`RenderComponent<T>`/`Render<T>`) identically in TS and Python.
- **REQ-006** `[MUST]` (`Event-driven`): WHEN a JVM repository uses Quarkus/JAX-RS (`@Path` + `@GET`/`@POST`/`@PUT`/`@PATCH`/`@DELETE`), Micronaut (`@Controller` + `@Get`/`@Post`/`@Put`/`@Patch`/`@Delete`), or Ktor Kotlin DSL (`routing { ... }`, nested `route("/...") { ... }`, `get`/`post`/`put`/`patch`/`delete`), THE SYSTEM SHALL detect API/OpenAPI capabilities and extract all routes identically in `certifyFrameworkParity.ts`, `_api_parity_frameworks.py`, and `polyglotExtractors.ts`.
- **REQ-007** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL support Kotlin JVM Backend as a first-class language inside the existing `java` stack (`16` stacks, `0` new Docker images, `20/20` MCP tools) covering `*Test.kt`/`*Tests.kt`/`*Spec.kt`/`*IT.kt` test discovery, Detekt/ktlint L1 probes, `-Werror`/`allWarningsAsErrors` L2 typing, Kotlin `data class`/`open class` JPA & JetBrains Exposed ORM parity, Kotlin `data class`/`enum class`/`sealed class` DTO extraction, Kotlin SQL string-template injection SAST (`SEC-03`), `java/detekt.yml.example`, Kotlin-aware `java/Makefile.example` lint/incremental PITest, bilingual docs/README matrices, and embedded/upstream lab scenarios; IF any cognitive budget (`_budgets.py`), `CC <= 5`, `>= 95%` coverage, or `QA-GIT-GATE-01` invariant is violated THEN verification SHALL fail closed.

---

## 2. Out of Scope (Anti-YAGNI)

- Creating new Docker base images or increasing canonical stack count beyond `16` or MCP tools beyond `20`.
- Adding Ansible support to `qa-11x` (`iac/` remains OpenTofu 1.13 + Terraform 1.17; Ansible is out of scope per `ops-11x` v2.0.0 boundary).
- Automated `git push`, tag push, or package publication (`QA-GIT-GATE-01`).

---

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `mcp-server/src/tools/certifyModernJsParity.ts:L71`, `scripts/actualizar-grafos-graphify.sh:L226` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L42`, `tests/test_polyglot_frameworks_wave6.unit.py:L33` | Astro detection, `src/pages/api/**`, `.astro` UI/HTTP parity & Graphify |
| REQ-002 | MUST | PASS | `mcp-server/src/tools/certifyModernJsParity.ts:L138`, `.agents/scripts/_api_parity_frameworks.py:L1331` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L90`, `tests/test_polyglot_frameworks_wave6.unit.py:L33` | Remix / RRv7 `loader`/`action` & TanStack Start route parity |
| REQ-003 | MUST | PASS | `mcp-server/src/tools/certifyNodeOrmParity.ts:L113`, `.agents/scripts/verify_alembic_orm_parity.py:L1229` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L138`, `tests/test_polyglot_frameworks_wave6.unit.py:L67` | Drizzle ORM & TypeORM Gate 7 parity (TS + Python) |
| REQ-004 | MUST | PASS | `mcp-server/src/tools/certifyLitestarParity.ts:L282`, `.agents/scripts/_api_parity_web_frameworks.py:L1055` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L193`, `tests/test_polyglot_frameworks_wave6.unit.py:L103` | Litestar detection & decorator/Controller/Router parity |
| REQ-005 | MUST | PASS | `mcp-server/src/tools/ecosystem-specs/dotnetExtractor.ts:L1154`, `mcp-server/src/tools/certify/uiOrphans.ts:L110` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L239`, `tests/test_polyglot_frameworks_wave6.unit.py:L140` | Blazor/Razor `@page` views, `@code` HTTP & bUnit parity |
| REQ-006 | MUST | PASS | `mcp-server/src/tools/certifyJvmRoutesParity.ts:L196`, `.agents/scripts/_api_parity_frameworks.py:L1640` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L282`, `tests/test_polyglot_frameworks_wave6.unit.py:L126` | Quarkus/JAX-RS, Micronaut & Ktor routes (TS + Python + specs) |
| REQ-007 | MUST | PASS | `java/detekt.yml.example:L1`, `java/Makefile.example:L20`, `mcp-server/src/tools/security-auditor/coreSecRules.ts:L299` | `mcp-server/tests/polyglot-frameworks-wave6.unit.ts:L282`, `tests/lab/scenarios/07-polyglot-frameworks-and-kotlin-jvm/expected-findings.json:L1` | First-class Kotlin JVM inside `java` stack (`16` stacks, `0` new images) |
