<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Evolution `QA-MOCK-PARITY-01` & Static Rule #47 `SEC-FAIL-CLOSED-HTTP`

- **Spec-ID:** SPEC-CORE-QA-MOCK-PARITY-FAIL-CLOSED-HTTP
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `.agents/skills/qa-11x-architect/**`, `.agents/skills/qa-11x-devsecops-hardener/SKILL.md`, `.agents/rules/ground_truth_fixtures_and_negative_invariants.md`, `.agents/README.md`, `mcp-server/src/tools/security-auditor.ts`, `mcp-server/src/tools/security-auditor/failClosedHttpRules.ts`, `mcp-server/src/server/resourcesRegistry.ts`, `mcp-server/src/cli/commandCatalog.ts`, `mcp-server/src/tools/standardReadiness.ts`, `mcp-server/src/utils/companionMcpDetector.ts`, `mcp-server/tools-catalog.json`, `mcp-server/tests/**`, `mcp-server/test/mcp_cli_test.feature`, `mcp-server/README.{md,es.md}`, `.agents/scripts/_docs_invariants_config.py`, `.agents/scripts/_docs_invariants_counts.py`, `tests/test_verify_docs_invariants.unit.py`, `tests/test_ola1b_security_blueprints.unit.py`, `docs/**`, `SECURITY.{md,es.md}`, `README.{md,es.md}`, `RESOURCES.{md,es.md}`, `FAQ.{md,es.md}`, `TESTING.{md,es.md}`, `CHANGELOG.{md,es.md}`, `catalogs/**`, `llms.txt`, `llms-full.txt`, `AGENTS.md`, `manifest.json`
- **Updated:** 2026-12-25

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `audit_security_stig_owasp` scans non-test source files (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.go`, `.java`, `.kt`, `.cs`, `.php`, `.rs`) containing a reactive fallback or fail-closed error-classification guard (`catch`/`except` block or error-guard helper) that branches on symbolic auth/permission error codes (`PERMISSION_DENIED`, `UNAUTHORIZED`, `FORBIDDEN`, `ACCESS_DENIED`, `UNAUTHENTICATED`, `AUTH_FAILED`, `AUTH_DENIED`, `INSUFFICIENT_PERMISSIONS`) to rethrow/fail-closed OR branches to fallback logic on transport-wrapper error codes (`TRANSPORT_ERROR`, `HTTP_CLIENT_ERROR`, `REQUEST_ERROR`), THE SYSTEM SHALL emit finding `SEC-FAIL-CLOSED-HTTP` (`severity: "HIGH"`, `confidence: "MEDIUM"`, `DISA APSC-DV-002310 / CWE-636`) whenever the enclosing guard omits numeric HTTP `401` and `403` status/message checks (`40[13]`, `401` + `403`, or equivalent HTTP auth helper); IF the guard checks both `401` and `403` (or maps a domain error directly to an HTTP `401`/`403` response rather than executing a fallback) OR carries an inline `qa-11x-ignore SEC-FAIL-CLOSED-HTTP:` / `sec-fail-closed-http-ok` exemption THEN THE SYSTEM SHALL emit `0` findings for that handler.
- **REQ-002** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL evolve Layer 1 AI governance (`.agents/skills/qa-11x-architect/references/01-core-13-layers.md`, `.agents/skills/qa-11x-architect/references/02-security-disa-owasp-22.md`, `.agents/skills/qa-11x-architect/SKILL.md`, `.agents/skills/qa-11x-devsecops-hardener/SKILL.md`, `.agents/rules/ground_truth_fixtures_and_negative_invariants.md`, `AGENTS.md`, `.agents/README.md`) to mandate (a) `QA-MOCK-PARITY-01` real OS/API telemetry field parity (distinct Linux `MemAvailable`/`memory.available` vs `MemFree`/`memory.free` vs `used`) and degraded/unsupported backend capability paths (e.g. `dir`/`raw` storage lacking snapshot support), and (b) `SEC-FAIL-CLOSED-HTTP` fail-closed reactive fallback assertions against wrapped HTTP `401`/`403` responses and `UPID_TIMEOUT`/timeout errors; IF any cognitive cap in `_budgets.py` (`SKILL.md <= 12288` B, `.agents/rules/*.md <= 36864` B, `AGENTS.md <= 8192` B) is exceeded THEN `make lint-docs` SHALL fail closed (`rc != 0`).
- **REQ-003** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL synchronize Layer 3 bilingual human documentation (EN canonical + 1:1 ES mirror per Spec 19) across `docs/01_ARQUITECTURA_PIRAMIDE_11X.{md,es.md}`, `docs/02_BUENAS_PRACTICAS_PROGRAMACION_11X.{md,es.md}`, `docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.{md,es.md}`, `SECURITY.{md,es.md}` (§4.40), `docs/05_ARQUITECTURA_Y_GOBERNANZA_AGENTES_IA.{md,es.md}`, `docs/ai-integration.{md,es.md}`, `README.{md,es.md}`, `RESOURCES.{md,es.md}`, `FAQ.{md,es.md}`, `TESTING.{md,es.md}`, `mcp-server/README.{md,es.md}`, `catalogs/agenticskills-submission.md`, `mcp-server/tools-catalog.json`, `mcp-server/src/server/resourcesRegistry.ts`, and `CHANGELOG.{md,es.md}` (`## [Unreleased]`), aligning the derived static scanner count to `47` static scanner rules and recomputing `manifest.json` (`mcp_tools_catalog_sha256` and SHA-256 digests) via `make sync-governance`; IF any scanner rule ID or bilingual pair drifts THEN `verify_docs_invariants.py` SHALL fail closed (`rc != 0`).
- **REQ-004** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline unit, governance, and Karate BDD suites (`mcp-server/tests/`, `tests/test_verify_docs_invariants.unit.py`, `mcp-server/test/mcp_cli_test.feature`) covering trimodal `SEC-FAIL-CLOSED-HTTP` fixtures (vulnerable error-code-only JS/TS and Python fallbacks, vulnerable `TRANSPORT_ERROR` fallback, compliant `401`/`403` + `UPID_TIMEOUT` guard, compliant HTTP error-to-403 response mapper, `qa-11x-ignore` suppression, and `0` false positives across `qa-testing-blueprints`), enforcing `>= 95%` coverage, `100%` diff line coverage, `CC <= 5` / SonarJS `<= 15`, `20/20` MCP tools, `13/13` resources, Graphify AST refresh, `../qa-11x-lab/harness/run-lab.sh all`, and `10/10` `certify_task_completion.sh`; IF any gate fails or any remote `git push` is attempted (`QA-GIT-GATE-01`) THEN certification SHALL fail closed.

---

## 2. Out of Scope (Anti-YAGNI)

- Adding new MCP tools beyond `20`, new resources beyond `13`, new skills beyond `13`, or new Docker base images.
- Adding noisy heuristic static regexes for domain-specific OS/API mock field names (`MemAvailable`, `dir`/`raw`), which remain governed behaviorally under `QA-MOCK-PARITY-01` (`01-core-13-layers.md`, `ground_truth_fixtures_and_negative_invariants.md`, `docs/02`).
- Altering cognitive budgets in `.agents/scripts/_budgets.py` or executing automated `git push` / `npm publish` (`QA-GIT-GATE-01`).
- Editing tracked files inside sibling `docs-11x` (only dropping an optional Markdown proposal into `/home/sinfallas/webs/docs-11x/propuestas/` after local certification).

---

## 3. Contracts & Behavioral Invariants

- **New Scanner Rule (`#47`):** `SEC-FAIL-CLOSED-HTTP` (`severity: "HIGH"`, `confidence: "MEDIUM"`, `stig_owasp_ref: "DISA STIG V6R5 APSC-DV-002310 / OWASP ASVS 5.0 / CWE-636 (Fail-Closed HTTP 401/403 & Timeout Reactive Fallback)"`).
- **Remediation Guidance:** Must explicitly guard wrapped numeric HTTP `401`/`403` status codes and transport message patterns (`/\bHTTP\s*40[13]\b/i`) plus timeout errors (`UPID_TIMEOUT`/`TIMEOUT`/`ETIMEDOUT`/`AbortError`/`408`/`504`) before executing reactive fallback paths, and verify fail-closed rethrow with unit tests.
- **Cognitive & Surface Budgets:** `qa-11x-architect/SKILL.md <= 12,288` B, `.agents/rules/*.md <= 36,864` B, `AGENTS.md <= 8,192` B, `20` MCP tools, `13` MCP resources, `13` skills, `16` stacks, `47` static scanner rules.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `mcp-server/src/tools/security-auditor/failClosedHttpRules.ts:L394`, `mcp-server/src/tools/security-auditor.ts:L402` | `mcp-server/tests/fail-closed-http.unit.ts:L33` | Rule #47 `SEC-FAIL-CLOSED-HTTP` (`HIGH`/`MEDIUM`, TS/Python/Go/polyglot, `100%` lines, `>=97%` branches, `0` FP repo-wide) |
| REQ-002 | MUST | PASS | `.agents/skills/qa-11x-architect/references/01-core-13-layers.md:L148`, `.agents/rules/ground_truth_fixtures_and_negative_invariants.md:L27` | `tests/test_verify_docs_invariants.unit.py:L2606` | `QA-MOCK-PARITY-01` telemetry/capability matrix + `SEC-FAIL-CLOSED-HTTP` across Layer 1 within `_budgets.py` caps |
| REQ-003 | MUST | PASS | `docs/02_BUENAS_PRACTICAS_PROGRAMACION_11X.md:L25`, `SECURITY.md:L324`, `mcp-server/tools-catalog.json:L19` | `tests/test_verify_docs_invariants.unit.py:L2606` | Bilingual EN/ES manuals, `SECURITY.{md,es.md}` §4.40, `47` static rules, `manifest.json` SHA-256 & `mcp_tools_catalog_sha256` synced |
| REQ-004 | MUST | PASS | `mcp-server/src/tools/security-auditor/failClosedHttpRules.ts:L394` | `mcp-server/tests/fail-closed-http.unit.ts:L33` | `1120` Vitest tests (`84` suites), `520` Python/Meta-QA, `77` Karate BDD, diff-cov `100%`, Graphify AST, `qa-11x-lab`, `10/10` certify |
