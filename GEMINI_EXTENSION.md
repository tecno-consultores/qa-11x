# SPDX-License-Identifier: MIT
> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](GEMINI_EXTENSION.es.md)
<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 Global Thin-Client QA 11X Connector (`@sinfallas/mcp-qa-11x`)

- **Language, Tier, Governance & Token Economy:** Interact in user's prompt language; commits/human docs match README.md/CHANGELOG.md (AGENTS.md/.agents/** EN). Show `[QA-11X | Tier: <tier> | Path: <path>]` (`.qa-11x.json` v3, default `standard`; on 1st mutating task run `inspect_project_config` & ask once if `!tierConfirmedByUser`/`governance_onboarding_needed`, persisting via `init_or_append_agents_md`). 3-Layer, `40–80L`, batch & `<=20L`.
- **Objective Technical Critique (No Sycophancy):** Skip praise; verify proposals vs AST/files/budgets, cite flaws/simpler options or approve; never debate routine cmds.
- **Rule Zero Supreme & Graphify AST-First:** Run tests/linters/migrations/installs in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline). `inspect_ast_blast_radius` BEFORE `grep`/`read_file`.
- **Global Skills, `QA-TEST-SYNC-01` & `QA-GIT-GATE-01`:** Route via `qa-11x-architect` without local duplication (`reconcile_agents_governance`); co-evolve tests (`QA-TEST-SYNC-01`), clean L1 caches (`clean_workspace_11x`, keep reports/images), local `git commit` (NEVER auto-`git push`) & `propose_skill_evolution_pr`.
<!-- QA_11X_MCP_CONNECTOR_END -->
