<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Milestone 46 — Graphify AST-Scoped Incremental Mutation Testing & Conditional Attestation Telemetry

- **Spec-ID:** SPEC-M46-AST-INCREMENTAL-MUTATION
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `.agents/scripts/select_tests_by_blast_radius.py`, `.agents/scripts/generate_pr_verdict.py`, `.agents/schemas/mutation-summary.v1.schema.json`, `.agents/schemas/pr-verdict-attestation.v1.schema.json`, `node-backend/Makefile.example`, `react-frontend/Makefile.example`, `vue3/Makefile.example`, `python/Makefile.example`, `fastapi/Makefile.example`, `java/Makefile.example`, `rust/Makefile.example`, `go/Makefile.example`, `dotnet/Makefile.example`, `tests/`, `manifest.json`, `ROADMAP.md`, `ROADMAP.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `TESTING.md`, `TESTING.es.md`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 15 (`4.3`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-003** of `qa-11x-ecosystem/docs/specs/ecosystem/wave4-v110-adoption-and-compliance.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/select_tests_by_blast_radius.py` is invoked with `--emit-mutation-targets` (supporting `--changed-files`, `--changed-files-file`, `--base-ref`, `--graph`, `--branch`, `--full`, and `--json`), THE SYSTEM SHALL compute the deterministic sorted union of modified production source files from the diff plus their 1-hop direct caller files resolved from `graphify-out/graph.json` (ignoring test files, docs, and `STRUCTURAL_AST_RELATIONS`), outputting structured JSON `{mode: "incremental" | "full", escalation_reasons: [...], files: [...], changed_production_files: [...], direct_caller_files: [...], direct_callers_count: int, min_msi_pct: 80}`; IF `--emit-mutation-targets` is NOT passed THEN existing CLI output keys (`OUTPUT_KEYS`) and exit codes SHALL remain `100%` unchanged.
- **REQ-002** `[MUST]` (`Unwanted`): IF any of the following fail-closed escalation triggers holds during `--emit-mutation-targets`: (a) `direct_callers_count >= MODERATE_BLAST_CALLERS_THRESHOLD` (`5`, imported directly from `_budgets.py` without modifying `_budgets.py`), (b) any changed or 1-hop caller path matches `SECURITY_BLAST_KEYWORDS` (`vault`, `auth`, `token`, `rls`, `security`, `csrf`, `secret`, `session`, `rbac`) or `CRITICAL_EXACT` / `CRITICAL_PREFIXES`, (c) `graphify-out/graph.json` is missing, unreadable, malformed JSON, or escapes `SEC-PATH-01`, (d) `--branch` (or resolved `git rev-parse --abbrev-ref HEAD`) is `main`, `master`, or matches `release/*`, (e) `--event` is `push` on protected branches or `schedule`/`workflow_dispatch`, or (f) `--full` is explicitly supplied THEN THE SYSTEM SHALL auto-escalate fail-closed to `mode: "full"` with explicit non-empty `escalation_reasons[]` and empty target filter (`files: []`, signaling full-repo mutation scope).
- **REQ-003** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `qa-mutation` runs in stack blueprints supporting targeted mutation (`node-backend`, `react-frontend`, `vue3` via Stryker `--mutate`; `python`, `fastapi` via Mutmut `--paths-to-mutate`; `java` via PITest `-DtargetClasses`; `rust` via `cargo-mutants --file`; `go` via `gremlins` package scope; `dotnet` via Stryker.NET `--mutate`), THE SYSTEM SHALL support optional `QA_MUTATION_MODE=incremental|full` (defaulting safely to `full` when `select_tests_by_blast_radius.py` or `graphify-out/graph.json` is unavailable, honoring incremental scoped target lists when `mode == "incremental"` while keeping `MSI >= 80%` threshold intact, and writing `.agents/artifacts/mutation_summary.json` via `--write-summary`); IF `mode == "incremental"` yields `0` production files (e.g., docs/test-only change) THEN the blueprint SHALL skip mutation cleanly with explicit `SKIPPED` output and `status: "SKIPPED"` rather than forging a pass (*Zero Hardcoded Pass*).
- **REQ-004** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/select_tests_by_blast_radius.py --emit-mutation-targets` is invoked with `--write-summary <path>` (e.g., `.agents/artifacts/mutation_summary.json`), THE SYSTEM SHALL write a dedicated `schema_version: "1.0"` JSON artifact conforming strictly to `.agents/schemas/mutation-summary.v1.schema.json` (`additionalProperties: false`, containing `mutation_mode`, `mutation_msi_pct`, `min_msi_pct`, `status`, `escalation_reasons`, `scope_files`, `changed_production_files`, `direct_caller_files`, `direct_callers_count`, optional `mutator`) under `SEC-PATH-01` containment and atomic write; WHEN `.agents/scripts/generate_pr_verdict.py` generates `.agents/artifacts/pr_verdict_attestation.json` (`schema_version: 1`), THE SYSTEM SHALL preserve `pr_verdict_attestation.json` root `100%` immutable (`I1` — ZERO `mutation_msi_pct`/`mutation_mode` root keys so `qa-11x-hub` `v1.0.0` `extra="forbid"` and `ops-11x` never suffer `HTTP 422`), validate optional `.agents/artifacts/mutation_summary.json` strictly (`SEC-PATH-01`, duplicate-key rejection, `schema_version == "1.0"`, finite `[0..100]` MSI or `null` when `SKIPPED`/`PLANNED`), and render mutation metrics exclusively in human `PR_VERDICT.md`; IF `.agents/artifacts/mutation_summary.json` exists but is malformed, out of range, has an invalid mode/status, or contains duplicate JSON keys THEN `generate_pr_verdict.py` SHALL fail closed (`rc != 0`).
- **REQ-005** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve `0` modifications to `_budgets.py` constants (`HIGH_BLAST_CALLERS_THRESHOLD = 15`, `MODERATE_BLAST_CALLERS_THRESHOLD = 5`), `20/20` canonical MCP tools (`mcp_tools_catalog_sha256`), Python 3.15 stdlib purity (`CC <= 5`, `mypy --strict`, `>= 95%` branch coverage), and serialized Rule Zero Docker execution (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none`); IF `_budgets.py` limits or `CANONICAL_MCP_TOOLS` are altered THEN `make lint-docs` and `make test-python` SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline regression tests (`QA-TEST-SYNC-01`) across Pytest, BATS, and `qa-11x-lab` covering: (a) incremental target resolution (`changed_files + 1-hop callers`, excluding tests/docs), (b) each fail-closed `--full` escalation trigger (`callers >= 5`, security/auth/RLS keyword, missing/corrupt `graph.json`, `main`/`release/*` branch, explicit `--full`), (c) dedicated `.agents/artifacts/mutation_summary.json` (`"1.0"`) emission validated against `.agents/schemas/mutation-summary.v1.schema.json` + zero root mutation of `pr_verdict_attestation.json` (`I1`) + human `PR_VERDICT.md` display, (d) malformed `mutation_summary.json` and `SEC-PATH-01` escape fail-closed rejection, and (e) `../qa-11x-lab/harness/run-lab.sh all` + `ecosystem` (`E2E-01`/`E2E-02`) passing with zero regressions; IF any test fails THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Modifying `_budgets.py` thresholds (`HIGH_BLAST_CALLERS_THRESHOLD = 15`, `MODERATE_BLAST_CALLERS_THRESHOLD = 5`) or adding new canonical MCP tools beyond `20`.
- Updating `qa-11x-hub` backend/frontend or `qa-11x-ci-adapters` `ci_gate_result.json` ingestion of `mutation_msi_pct`/`mutation_mode` (scheduled for Wave 5 Step 20).
- Lowering the mandatory `MSI >= 80%` threshold in incremental mode.
- Adding selective file-filtering flags to `flutter` (`mutation_test.xml`) or `php` (`infection`) beyond safe fallback to full mutation mode.

---

## 3. Contracts & Behavioral Invariants

- **CLI JSON Contract (`select_tests_by_blast_radius.py --emit-mutation-targets --json`):**
  ```json
  {
    "mode": "incremental",
    "escalation_reasons": [],
    "files": ["src/billing/calc.py", "src/billing/service.py"],
    "changed_production_files": ["src/billing/calc.py"],
    "direct_caller_files": ["src/billing/service.py"],
    "direct_callers_count": 1,
    "min_msi_pct": 80
  }
  ```
- **Dedicated Mutation Summary Contract (`.agents/schemas/mutation-summary.v1.schema.json` — `I1` Zero-422 Guard):**
  - Dedicated artifact `.agents/artifacts/mutation_summary.json` (`schema_version: "1.0"`, `additionalProperties: false`) holding `mutation_mode` (`"full" | "incremental"`), `mutation_msi_pct` (`number(0..100) | null`), `min_msi_pct`, `status` (`"PASSED" | "FAILED" | "SKIPPED" | "PLANNED"`), `escalation_reasons`, `scope_files`, `changed_production_files`, `direct_caller_files`, `direct_callers_count`, and optional `mutator`.
  - `.agents/schemas/pr-verdict-attestation.v1.schema.json` and `.agents/artifacts/pr_verdict_attestation.json` root remain `100%` immutable (`0` new root keys), guaranteeing `HTTP 422 = 0` against `qa-11x-hub` `v1.0.0` (`ConfigDict(extra="forbid")`); `mutation_msi_pct`/`mutation_mode` propagation in `ci_gate_result.json` happens strictly in Wave 5 Step 20 (Consumer-First: Hub → Schema → Producer).
- **Mutator CLI Mapping:**
  - JS/TS (`node-backend`, `react-frontend`, `vue3`): Stryker `--mutate "<csv>"`.
  - Python (`python`, `fastapi`): Mutmut `--paths-to-mutate "<csv>"`.
  - Java (`java`): PITest `-DtargetClasses="<csv>"`.
  - Rust (`rust`): `cargo-mutants` `--file <path>` per target.
  - Go (`go`): `gremlins unleash --threshold-efficacy 80 --workers 1 <pkg...>`.
  - .NET (`dotnet`): `dotnet stryker --mutate "<csv>"`.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `.agents/scripts/select_tests_by_blast_radius.py:L727` | `tests/test_ast_incremental_mutation.unit.py:L55`, `tests/meta_qa/test_governance_scripts.py:L2680` | `--emit-mutation-targets` diff + 1-hop callers JSON; default CLI keys unchanged |
| REQ-002 | MUST | PASS | `.agents/scripts/select_tests_by_blast_radius.py:L712`, `.agents/scripts/select_tests_by_blast_radius.py:L751` | `tests/test_ast_incremental_mutation.unit.py:L88`, `tests/meta_qa/test_governance_scripts.py:L2680` | Fail-closed `--full` escalation (`callers>=5`, security/RLS, missing/corrupt graph, `main`/`release/*`, `--full`) |
| REQ-003 | MUST | PASS | `node-backend/Makefile.example:L1`, `python/Makefile.example:L1`, `fastapi/Makefile.example:L1`, `java/Makefile.example:L1`, `rust/Makefile.example:L1`, `go/Makefile.example:L1`, `dotnet/Makefile.example:L1` | `tests/test_ast_incremental_mutation.unit.py:L207`, `mcp-server/test/mcp_cli_test.feature:L2450` | `QA_MUTATION_MODE=incremental\|full` wired across 9 stack blueprints (`MSI>=80%`, explicit `SKIPPED` on 0 prod files) |
| REQ-004 | MUST | PASS | `.agents/schemas/mutation-summary.v1.schema.json:L1`, `.agents/scripts/select_tests_by_blast_radius.py:L780`, `.agents/scripts/generate_pr_verdict.py:L820` | `tests/test_ast_incremental_mutation.unit.py:L200`, `mcp-server/test/mcp_cli_test.feature:L2450` | Dedicated `.agents/artifacts/mutation_summary.json` (`"1.0"`); zero root mutation on `pr_verdict_attestation.json` (`I1` `HTTP 422 = 0`); human display in `PR_VERDICT.md` |
| REQ-005 | MUST | PASS | `.agents/scripts/select_tests_by_blast_radius.py:L39`, `.agents/scripts/_budgets.py:L1` | `tests/test_ast_incremental_mutation.unit.py:L231`, `tests/bats/test_repo_scripts.bats:L3068` | Zero `_budgets.py` edits (`MODERATE_BLAST_CALLERS_THRESHOLD=5`), `20/20` MCP tools, pure stdlib (`CC<=5`, `mypy --strict`) |
| REQ-006 | MUST | PASS | `.agents/scripts/select_tests_by_blast_radius.py:L727`, `.agents/scripts/generate_pr_verdict.py:L820` | `tests/test_ast_incremental_mutation.unit.py:L1`, `tests/bats/test_repo_scripts.bats:L3068`, `mcp-server/test/mcp_cli_test.feature:L2450` | Pytest, Meta-QA (`98%+`), BATS (`150/150`), Karate (`73/73`) & `qa-11x-lab` verified offline |
