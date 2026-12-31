# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# Mandatory Directive: QA 11X Pyramid & Continuous Documentation Sync

> **SCOPE:** Applies to all AI agents and human developers. Follow Spec 19 language mirroring (respond in prompt language unless `--lang es|en`; EN canonical `*.md` + 1:1 ES mirror `*.es.md`; `.agents/**` concise English).

## 1. Mandatory 11X Test Creation & Co-Evolution (`QA-TEST-SYNC-01`)

Any change in source code, MCP tools, scripts, catalogs, or `.agents/{skills,rules,schemas}/` MUST create and synchronize tests across all applicable 11X layers:

1. **Unit Layer (`>= 95.0%` line/branch):** Pytest, Vitest v8, Pest/PHPUnit, BATS+kcov, or `node --test`. Strict network/IO isolation (zero outbound calls).
   - **`QA-COV-01` & `QA-MYPY-01`:** Never pass `-o addopts=""` to `pytest` without `--import-mode=importlib --cov=src --cov-fail-under=95`, `-e COVERAGE_FILE=/tmp/.coverage`, and `-e PYTHONPATH=/app/src`. When `pyproject.toml` defines `[tool.mypy]`, chain `mypy --strict --cache-dir=/tmp/mypy src/` with `ruff check` and `ruff format --check`.
2. **DB & Migration Parity:** Generate and validate migrations against a real ephemeral DB container (`.agents/scripts/verify_alembic_orm_parity.py` for SQLAlchemy/Alembic & Django `models.Model` migrations, `artisan migrate` for Laravel, or `doctrine:schema:validate` for Symfony/Doctrine); zero schema drift.
3. **Contract Integration & Cross-Module Invariants:** Validate live HTTP payloads and persistence against ephemeral API/DB instances. Enforce Anti-Silo cross-module propagation, 3-phase temporal assertions, `>= 180s` heavy-transfer timeouts with `0-byte` purge, per-item `results[].status` batch checks, and `SEC-16` continuous pre-auth KeyDB/Redis flows (canonical details in `ground_truth_fixtures_and_negative_invariants.md` & `secure_development_and_testing_guidelines.md`).
4. **Proportional API / Acceptance BDD:**
   - **`FULL_11X` Multi-Service:** Karate Labs BDD (`sinfallas/karatelabs:2.1.4`) with dynamic `Idempotency-Key` UUIDs per mutating call is mandatory for multi-service, stateful, or full-stack UI+API contracts.
   - **Lightweight / CLI / Library Modules:** Pure libraries, CLI/MCP tools, or `<= 3`-endpoint stacks (`python/`, `bash-scripts/`, `ai-evals/`, `mobile-appium/`, `vibe-rescue/`) may certify contracts with JVM-free ephemeral runners (`pytest+httpx/pact`, `bats`, `vitest`/Playwright/WDIO) preserving Rule Zero and `>= 95%` coverage.
5. **Zero-Orphan UI Components & Multi-Framework API Route Parity:** Every `.vue`/`.tsx`/`.jsx`/`.svelte`/`*.component.ts` component MUST have dedicated unit test coverage (`.agents/scripts/verify_zero_orphan_vue_components.py`), and bidirectional frontend-to-backend route parity MUST hold across FastAPI, Node.js, Django/DRF, Laravel, Symfony, Vue 3, React, Next.js (App Router/RSC), Angular, and SvelteKit (`.agents/scripts/verify_no_orphan_api_endpoints.py` + `_api_parity_frameworks.py`).
6. **Mutation Testing:** Kill logical mutations (`MSI >= 80%`) via Mutmut, Stryker, or Infection.
7. **Zero-Warning Static Analysis:** Enforce `--max-warnings 0` (ESLint) and strict modes (Ruff `CC <= 5`, Mypy strict, PHPStan `level: max`, Psalm `--taint-analysis`, ShellCheck). Load `tactical-patterns-11x` on demand for complexity/concurrency refactors.
8. **Zero Hardcoded Pass Stubs:** Quality gates, runners, and auditors MUST NEVER return hardcoded `true`/`PASSED` without executing real verification. Return explicit `SKIPPED` (`detected: false`) when not applicable.
9. **Existing Test Co-Evolution (`QA-TEST-SYNC-01`):** Trace impacted tests before/after changes via `inspect_blast_radius.py` and targeted searches across `tests/`, `test/`, `*.feature`, `*.bats`. Sync legitimate inventory/contract shifts without deleting or weakening valid regression tests, and re-run every affected suite (including `test-karate` when `mcp-server/`, `.agents/skills/`, or `manifest.json` changes) inside Docker before committing.
10. **Differential Coverage, Cryptographic TDD `RED -> GREEN` & Fresh `lint`+`unit` Evidence:** Productive deltas require `100%` line and `>= 90%` branch coverage (`verify_diff_coverage.py`). Verify new tests fail first (`run_ephemeral_qa` `expect_red: true`, exempt from `BREAKER-42`) before implementing fixes, and ensure fresh `lint` + `unit` stamps (plus opt-in `require_red_green_evidence` / `--require-red-green-evidence`) match the dirty tree before `certify_11x_gate`. Unapproved `# pragma: no cover` / `v8 ignore` / `@codeCoverageIgnore` fail (`exit 11`) without `QA11X-APPROVED-EXCLUSION(<reason>)`; missing reports, XXE (`<!DOCTYPE`/`<!ENTITY`), or traversal abort (`exit 12`).

## 2. Rule Zero & 3-Path Execution (`DOCS_ONLY` / `MICRO_CHANGE` / `FULL_11X`)

- **Rule Zero:** Run all tests/linters/migrations/builds in serialized non-root ephemeral Docker (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL`, `--network none` offline; frozen lockfiles honoring `QA_OFFLINE=1`; Companion MCPs excepted). See `AGENTS.md` §2 & §5 for exact 3-Path (`DOCS_ONLY` / `MICRO_CHANGE` / `FULL_11X`) steps.
- **Production `--no-dev` Cleanliness:** `src/` MUST never import dev-only dependencies (`pytest`, `radon`, `mutmut`).

## 3. Continuous Documentation, Manifest & Closure Sync

After every code change, autonomously synchronize:
1. **Bilingual Docs & Specs:** Update affected EN canonical (`*.md`) + 1:1 ES mirror (`*.es.md`) manuals (`docs/*.{md,es.md}`, `docs/specs/{README,19+}.{md,es.md}`; historical `01..18_*.md` remain Spanish per Spec 19 §3.4).
2. **`CHANGELOG.{md,es.md}` (Hybrid):** Under one `## [Unreleased]` header (repo lang; EN/ES mirrors if bilingual; no duplicate versions; honor `starter` opt-out if absent/`declined`), write `1–2` concrete lines with path on `MICRO_CHANGE` (`<= 3` files) or Keep a Changelog subsections (`### Fixed|Security|Changed|Added|Breaking Changes`) with files, root cause, fix, impact & verification on `FULL_11X`/audits (`0` links to `docs/QA_11X_HANDOFF.md`; `[CHANGELOG-DETAIL-01]` warns on `>= 4` code files).
3. **`TESTING.{md,es.md}` & Living `ROADMAP.{md,es.md}` (Pattern A):** Sync `TESTING.md` when test counts/coverage change; keep `ROADMAP.md` strictly active/planned (`🚧`/`⏳`), graduating `100%` milestones to `CHANGELOG.md` (`## [Unreleased]`) and removing them via `verify_roadmap_consistency.py --graduate <N> --apply` (empty roadmap valid; `roadmapPolicy: "living"` blocks ungraduated `100%` milestones while honoring `legacy_preserved`).
4. **Zero-LLM Governance Sync:** Run `make sync-governance` (`sync_governance.py`) to compute SHA-256 digests, sizes, and budgets in `manifest.json` deterministically.
5. **AST Refresh, 10/10 Gate, Safe Cleanup & Local Commit (`QA-GIT-GATE-01`):** Run `./scripts/actualizar-grafos-graphify.sh`, verify `./.agents/scripts/certify_task_completion.sh` passes (`exit 0`), run safe Level-1 cache cleanup (`clean_workspace_11x(dry_run=false)` / `make clean`, preserving human reports and Docker images), then record a local `git commit` (NEVER auto-`git push`).
