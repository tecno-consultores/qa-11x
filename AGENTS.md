# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# 🤖 AI Agent Directives & Technical Governance — qa-11x (Standard 11X)

All AI assistants and developers in this monorepo MUST enforce Level-11X governance defined here and in `.agents/rules/`.

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING (Spec 19):** Respond in user's prompt language (`--lang es|en` overrides). Human docs (`*.md` + `*.es.md`) keep EN canonical + 1:1 ES mirrors (`docs/specs/01..18_*.md` exempt in ES). `.agents/**` & `AGENTS.md` stay concise English; script logs stay Spanish.

---

## 1. Active Rules in `.agents/rules/`

1. [mandatory_qa_pyramid_and_doc_sync.md](.agents/rules/mandatory_qa_pyramid_and_doc_sync.md): 11X pyramid (`>=95%` cov, zero-orphan UI/API, Karate BDD + `Idempotency-Key`), `QA-TEST-SYNC-01`, Anti-Silo, Living Roadmap, Spec 19 sync.
2. [secure_development_and_testing_guidelines.md](.agents/rules/secure_development_and_testing_guidelines.md): STIG V6R5 & ASVS 5.0 (PG17 RLS `NOBYPASSRLS`+`after_begin`+`security_invoker`, AES-256-GCM Vault, Service RBAC, WORM, OSHP/SBOM, `COVERAGE_FILE=/tmp/.coverage`, non-root UID, Anti-JSDOM).
3. [frontend_parity_and_closure.md](.agents/rules/frontend_parity_and_closure.md): Terminal ↔ UI parity, actionable tables, dual auto+manual refresh, per-item `results[].status`, clean ephemeral closure.
4. [continuous_agent_evolution.md](.agents/rules/continuous_agent_evolution.md): Autonomous 3-layer Dual-Consumer updates (`.agents/` + MCP auditors + bilingual `docs/`), Thin-Repo separation, Consumer Fast-Path.
5. [anti_regression_and_side_effects_guardrail.md](.agents/rules/anti_regression_and_side_effects_guardrail.md): Graphify AST blast-radius (`./scripts/actualizar-grafos-graphify.sh`), Token Economy, Objective Pre-Execution Critique (no sycophancy; never debate routine cmds).
6. [ground_truth_fixtures_and_negative_invariants.md](.agents/rules/ground_truth_fixtures_and_negative_invariants.md): Trimodal fixtures (Virgin/Nominal/Degraded), 3-phase clock tests, `>=180s` binary transfer timeouts.
7. [active_task_and_planning_resilience.md](.agents/rules/active_task_and_planning_resilience.md): `/plan` + atomic `checkpoint_ctl.py` / `session_flight_recorder` (`.agents/ACTIVE_TASK.md <=40L`).
8. [git_closure_gate.md](.agents/rules/git_closure_gate.md): **`QA-GIT-GATE-01`** — stop at certified local `git commit`; NEVER auto-`git push`, tag-push, or publish.

---

## 2. Rule Zero: Mandatory Ephemeral Docker Execution

Docker Engine is a **mandatory prerequisite** (`mcp-qa-11x doctor` fails if absent). **NEVER** run tests, migrations, compilers, linters, or SAST/SCA on host OS. Unless delegated to a Companion MCP (`playwright`, `chrome-devtools`, `semgrep`, `serena`, `sonarqube`, `snyk`, `trivy`, `appium`), run in non-root ephemeral Docker (`Makefile`/`docker-compose.qa.yml`/`run_ephemeral_qa`), **serialized 1 container at a time** (`QA_MAX_CONCURRENT_CONTAINERS=1`; `--rm --restart=no --network none --cap-drop=ALL` offline; frozen lockfiles honoring `QA_OFFLINE=1`; opt-in `expect_red`/`require_red_green_evidence`; `QA-DOCKER-LOOP-01`).

---

## 3. Skills Catalog in `.agents/skills/` (15 Modular Skills)

1. `qa-11x-architect` (`<=12 KB` + 20 refs): 14-layer pyramid, 10 laws, 11 UAT rules, 22 STIG/ASVS 5.0 controls, 48 scanner rules, Token Economy.
2. `qa-11x-docker-certifier`: Ephemeral Docker QA (`>=95%` cov, SonarJS, Karate, Stryker/Mutmut).
3. `docker-trivy-keydb-hardening`: Container hardening (Trivy HIGH/CRITICAL=0), KeyDB, non-root runtime.
4. `graphify-ast-navigator`: Bidirectional AST Knowledge Graph & `.agents/boundaries.json`.
5. `refactoring-ui`: Visual hierarchy, OKLCH WCAG 2.1 AA, dark mode, Anti-JSDOM layout (9 refs).
6. `qa-11x-devsecops-hardener`: PG17 RLS, WORM hash-chains, FIPS crypto, mutating MCP approvals.
7. `qa-11x-systematic-debugging`: 4-phase root-cause debugging (`Rule Zero` -> AST -> hypothesis -> RED->GREEN).
8. `qa-11x-screenplay-builder`: Screenplay Pattern, ARIA locators, Anti-Silo & 3-phase clock E2E.
9. `qa-11x-llm-evaluator`: Offline `$0` deterministic contracts + live DeepEval/Promptfoo red-teaming.
10. `qa-11x-vibe-rescue`: 5-stage Vibe-to-Enterprise prototype rescue (`CC<=5`, RLS, `>=95%` cov).
11. `tactical-patterns-11x` (`<=2.5 KB`): JIT refactors (`CC<=5`, `SonarJS<=15`, `max-params:4`, `max-depth:3`, Outbox).
12. `qa-11x-reverse-specs`: Zero-footprint multi-repo reverse specs & `00..05` deliverables (no vuln audit).
13. `qa-11x-spec-driven`: SDD/EARS (`author` -> approval -> `spec_path` -> `verify` -> `backfill` `DRAFT`).
14. `qa-11x-convergence-loop`: Sequential 8-axis full-repo audit loop, real-world proof, Phase 0 triad, 4-layer anti-cycle (`convergence_loop_ctl.py`), decoupled `curia` ledger.
15. `qa-11x-curia`: Multi-perspective odd-sized advisory panel (`3`/`5` isolated read-only seats), deterministic IRV + single anonymized `curia-arbiter` (`curia_tally.py`), `DRAFT`-only spec guard.

---

## 4. Automation Scripts in `.agents/scripts/` (42 Gates & Utilities)

> **Surface Inventory:** `13` scripts in `scripts/`, `42` files in `.agents/scripts/` (`41` Python total incl. `scripts/generar-manifiesto.py`), `63` files in `tests/`.

`_budgets.py`, `_common.py`, `_bash_lexer.py`, `_sarif_sanitizer.py`, `_api_parity_frameworks.py`, `_api_parity_web_frameworks.py`, `checkpoint_ctl.py`, `convergence_loop_ctl.py`, `curia_tally.py`, `certify_task_completion.sh`, `bump_version_11x.py`, `sync_governance.py`, `verify_roadmap_consistency.py`, `verify_spec_conformance.py`, `verify_docs_invariants.py` (+ `_docs_invariants_{config,counts,bilingual,catalogs}.py`), `verify_alembic_orm_parity.py`, `verify_pg_migration_safety.py`, `verify_zero_orphan_vue_components.py`, `verify_no_orphan_api_endpoints.py`, `verify_json_no_duplicate_keys.py`, `inspect_blast_radius.py`, `select_tests_by_blast_radius.py`, `verify_topological_health.py`, `verify_diff_coverage.py`, `track_findings_state.py`, `sarif_baseline.py`, `cosign_sidecar.py`, `generate_pr_verdict.py`, `lint_test_antipatterns.py`, `lint_workflows.py`, `lint_docs_gate.py`, `normalize_kcov_cobertura.py`, `compact_context_11x.py`, `release_readiness_gate.py`, `audit_pagespeed_insights.py`, `find_test_polluter.py`, `socketless_chaos_proxy.py`, `validate_calm_architecture.sh`.

---

## 5. 3-Path Execution & 11-Step Closure Protocol

- **`DOCS_ONLY` (human `*.md`/`docs/` only; excludes `.agents/{skills,rules,schemas}/`):** Skip `run_ephemeral_qa`/AST rebuild; sync docs/`CHANGELOG.{md,es.md}`, run `make sync-governance` (when tracked) + `make lint-docs` + `./.agents/scripts/certify_task_completion.sh`, commit locally.
- **`MICRO_CHANGE` (`<=3` files, 0 API/ORM, `LOW <5` callers):** 3-line plan, `inspect_blast_radius.py`, co-evolve tests (`QA-TEST-SYNC-01`), run stack Docker QA, refresh stack AST, sync changelog, certify, clean L1 caches (`clean_workspace_11x` / `make clean`, preserving reports & images), commit locally.
- **`FULL_11X`:** (1) `/plan`; (2) `checkpoint_ctl.py`/`session_flight_recorder`; (3) `inspect_blast_radius.py`; (4) sync governance/`.gitignore`; (5) co-evolve 11X & Karate tests (`QA-TEST-SYNC-01`); (6) full ephemeral Docker QA (`Rule Zero`); (7) sync bilingual docs/specs; (8) sync `CHANGELOG.{md,es.md}`; (9) `verify_roadmap_consistency.py`; (10) `./scripts/actualizar-grafos-graphify.sh`; (11) `certify_task_completion.sh` (`10/10`), `CERTIFIED_CLEAN`, clean L1 caches (`clean_workspace_11x`), `propose_skill_evolution_pr`, local `git commit` (`QA-GIT-GATE-01`).
- **Upstream Lab Gate (`qa-11x` dev only):** After medium/large changes + `make build`, run `../qa-11x-lab/harness/run-lab.sh all` (Rule Zero) before certifying/committing.
