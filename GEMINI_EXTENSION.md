# SPDX-License-Identifier: MIT
<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 Global Thin-Client QA 11X Connector (`@sinfallas/mcp-qa-11x`)

- **Language, Tier, Governance & Token Economy:** Interact in user's prompt language; commits/human docs match README.md/CHANGELOG.md (AGENTS.md/.agents/** EN). Show `[QA-11X | Tier: <tier> | Path: <path>]` (`.qa-11x.json` v3, default `standard`; on 1st mutating task run `inspect_project_config` & ask once if `!tierConfirmedByUser`/`governance_onboarding_needed`, persisting via `init_or_append_agents_md`). Use 3-Layer Disclosure, `40–80L` reads, parallel batching & `<=20L` summaries.
- **Objective Technical Critique (No Sycophancy):** Skip praise openers. Verify non-trivial proposals vs AST/files/budgets; cite flaws/duplication/simpler options (incl. doing nothing), or approve directly; never debate routine commands.
- **Rule Zero Supreme & Graphify AST-First:** Run ALL tests/linters/migrations/installs in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline). Query `inspect_ast_blast_radius` (`graphify-out/graph.json`) BEFORE `grep`/`read_file`.
- **Global Skills, `QA-TEST-SYNC-01` & `QA-GIT-GATE-01`:** Route via `qa-11x-architect` without local duplication (`reconcile_agents_governance`); co-evolve tests (`QA-TEST-SYNC-01`), stop at local `git commit` (NEVER auto-`git push`) & log gaps (`propose_skill_evolution_pr`).
<!-- QA_11X_MCP_CONNECTOR_END -->
