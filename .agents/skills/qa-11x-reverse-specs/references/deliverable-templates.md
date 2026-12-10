# Deliverable Templates & Quality Contracts (`qa-11x-reverse-specs` v2.1)

> Load this reference on demand when synthesizing the 6 deliverables (`00..05-*.md`) and Layer-2 OpenAPI enrichments from `<outputDir>/.skeletons/*.skeleton.md`, `<outputDir>/ecosystem-inventory.json`, `<outputDir>/contracts/*.openapi.yaml`, and `<outputDir>/ecosystem-impact.json`. Translate headings and prose to the **user's single prompt language** without duplicating `.es.md` mirrors.

---

## 1. `<outputDir>/00-resumen-ecosistema.md`
Required sections:
1. **Ecosystem Purpose & Scope Notice:** 1–2 paragraphs explaining what the workspace builds + explicit note confirming Zero-Footprint analysis and zero vulnerability audit scope.
2. **Project Catalog Table:** `Slug | Path | Role | Stacks | API Docs | Endpoints | Models | Enums | Calls | Views | AST Nodes | Cycles` (preserve 100% of rows from `.skeletons/00-resumen-ecosistema.skeleton.md`).
3. **Architecture Topology Diagram:** Valid ` ```mermaid ` `flowchart LR` showing consumers, API providers, shared DB tables, realtime channels, async queues, and external 3P SDKs.
4. **Integration & Findings Scorecard:** Table of all 8 finding categories with pre-truncation `findings_total_counts` and truncation status.
5. **Interactive Explorer & Generated OpenAPI Contracts:** Links to `<outputDir>/impact-explorer.html`, `<outputDir>/ecosystem-impact.json`, and any generated `<outputDir>/contracts/<slug>.openapi.yaml` files.
6. **Executive Top-5 Priorities:** Concise summary referencing `05-inconsistencias-y-mejoras.md` (`P1`/`P2`/`P3`).

## 2. `<outputDir>/01-specs-<slug>.md` (One File Per Project)
Required sections:
1. **Functional Responsibilities, Stack Profile & API Docs Status:** Manifest files (`package.json`, `pyproject.toml`, `composer.json`, `*.csproj`/`*.sln`, `pom.xml`/`build.gradle*`, `go.mod`, `pubspec.yaml`, `Cargo.toml`), role, stacks (incl. `dotnet`/`java`/`go`/`flutter`/`rust`), `api_docs.status` (`static_spec` | `runtime_swagger` | `none`), generated OpenAPI YAML link (if any), and business scope (`[INFERRED]` tagged if deduced).
2. **Modular Architecture (`GRAPH_REPORT.md`):** AST communities (`communities[]`), top hub nodes (`top_hub_nodes[]`), and module boundaries.
3. **API Endpoints Contract Table (for providers):** `Method | Path | Handler | Path/Query Params | Request DTO | Response DTO | Status | Functional Auth/Guards | Citation`. Never omit routes (including ASP.NET Core Controllers & Minimal APIs).
4. **UI Views, Screens & Routes (for web/mobile/MAUI):** `Name | Kind | Consumed Endpoints | Citation` (including MAUI `*.xaml` screens paired with `.xaml.cs` code-behind).
5. **Realtime Channels, Async Jobs & External Integrations:** WebSocket/Socket.IO/SSE paths, Celery/BullMQ/Laravel/NestJS jobs, and external HTTP/SDK integrations (`file:L<line>`).
6. **Environment Configuration Table (Sanitized):** `Key | Category | Source | Sample (non-secret / [REDACTED]) | Citation` (including redacted `appsettings*.json` / `ConnectionStrings`).
7. **Internal AST Health:** Symbol cycles, file cycles, and god-module candidates (`Ca`, `Ce`, `I`).

## 3. `<outputDir>/02-modelo-de-datos-y-estados.md`
Required sections:
1. **Entity-Relationship Diagram:** Valid ` ```mermaid ` `erDiagram` derived from extracted `relations[]` (`belongs_to`, `has_many`, `many_to_many`, `references`, EF Core `[ForeignKey]`).
2. **Data Dictionary by Project:** For each model/DTO/ORM/EF Core entity (`DbSet<T>`, `[Table]`, `.ToTable()`), list `table_name` (if any), `file:L<line>`, and full field table (`Field | Type | Required | Constraints`).
3. **Enums & Domain Lifecycle State Machines:** Complete enum catalog (`values[]` + `file:L<line>`) and ` ```mermaid ` `stateDiagram-v2` diagrams for status/lifecycle enums verified against transition code windows.

## 4. `<outputDir>/03-flujos-funcionales-e2e.md`
Required sections:
1. **End-to-End Traceability Matrix:** Every `FLOW-XX` from `functional_flows[]` (`Flow ID | Consumer | UI/MAUI Entry | Consumer Call | Provider Endpoint | Handler/Service | Domain Models / EF Tables`).
2. **Critical Functional Sequence Diagrams:** Valid ` ```mermaid ` `sequenceDiagram` blocks for the top user journeys (e.g., `MAUI Screen -> HttpClient -> ASP.NET Core Controller -> EF Table`) showing exact HTTP methods, paths, DTOs, error/retry behavior, and persisted models.

## 5. `<outputDir>/04-integracion-y-contratos.md`
Required sections:
1. **Verified HTTP/REST Integration Matrix:** 100% of `integration_edges[]` (`Consumer | Channel | Method | Path | Consumer Source | Provider | Provider Source`).
2. **Web vs Mobile Channel Parity Matrix:** Aligned endpoints vs `WEB_ONLY_ENDPOINT`, `MOBILE_ONLY_ENDPOINT`, and `METHOD_OR_VERSION_DIVERGENCE`.
3. **Shared Database Tables, Async Queues & Realtime Channels (`shared_integration_edges[]`):** Cross-repo matrix of `SHARED_TABLE` (ORM + SQL `FROM|JOIN|INTO|UPDATE`), `SHARED_ASYNC_CHANNEL`, and `SHARED_REALTIME_CHANNEL` with all participating `slug/file:Lline` citations.
4. **OpenAPI 3.1 Contract Generation Status (`openapi_contracts[]`):** Per-project detection (`static_spec`, `runtime_swagger`, `none`), generated `<outputDir>/contracts/<slug>.openapi.yaml` paths, or explicit skip reasons.
5. **Environment & Base URL Alignment Table:** Consumer API base URLs/ports vs provider `PORT`/prefix declarations.
6. **External Third-Party Integration Matrix:** External HTTP hosts and 3P SDK clients.

## 6. `<outputDir>/05-inconsistencias-y-mejoras.md`
Required sections:
1. **Scope Disclaimer:** Reiterate strictly functional/contractual/AST scope (ZERO vulnerability/CVE/STIG/OWASP findings).
2. **Categorized Findings Tables (All 8 Categories):**
   - `BROKEN_CONSUMER_CALL` (`404`/`405`)
   - `ORPHAN_PROVIDER_ENDPOINT`
   - `CHANNEL_ASYMMETRY`
   - `ENV_CONFIG_DRIFT`
   - `AST_STRUCTURAL_FINDINGS` (symbol cycles, file cycles, god-modules)
   - `SPEC_VS_CODE_DRIFT`
   - `PAYLOAD_SCHEMA_DRIFT` (`MISSING_REQUIRED_FIELD`, `CASING_MISMATCH`, `UNDECLARED_CONSUMER_FIELD`)
   - `UNHANDLED_PAGINATION_OR_ERROR_CONTRACT`
   Report both shown count and `findings_total_counts` whenever a category was truncated.
3. **Prioritized Engineering Improvement Roadmap (`P1` / `P2` / `P3`):** `IMP-01..IMP-08` using 4 elements per item (concrete `file:line` evidence, concrete contractual/AST problem, minimal fix, and **`If Skipped (Functional Impact)`**).
4. **Mandatory Closure (`## Not Checked / Scope Exclusions`):** Preserve truncated category totals, projects with skipped/missing AST graphs, and the strict documentation/integration-only scope boundary (zero vulnerability/security audit terms).

## 7. Layer-2 Enrichment Contract for `<outputDir>/contracts/<slug>.openapi.yaml`
When `openapi_contracts[]` includes `status: "GENERATED"` entries:
1. Preserve OpenAPI `3.1.0` structure, all `x-qa11x-source` citations, real `{param}` templates, nullable `type: [T, "null"]` unions, and resolvable `$ref` schemas produced by Layer 1.
2. From bounded `40–80L` handler/validator reads, add domain error responses (`400`, `403`, `404`, `409`, `500` error envelopes) and realistic domain JSON examples.
3. Mark any inferred status code, description, or example field with `x-qa11x-inferred: true` and keep inferred entries **`<= 20%`**.
