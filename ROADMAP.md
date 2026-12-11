# 🗺️ Master Living Roadmap (ROADMAP.md) — Zero-Clone Ecosystem: Skill + MCP Server (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** qa-11x (`tecno-consultores/qa-11x`)  
**Target Architecture:** Zero-Clone Distribution in Node.js (`npx -y @sinfallas/mcp-qa-11x@latest`) + Modular Cognitive Skills (`13` skills) + On-Demand Hydration from GitHub with SHA-256 Verification (`manifest.json`)  
**Target Executor Model:** Frontier Coding Model (Gemini / Claude / Antigravity)

> **LIVING ROADMAP POLICY (Pattern A):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so AI agents and maintainers always see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize user-facing deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and [`CHANGELOG.es.md`](CHANGELOG.es.md)) and graduate it out of `ROADMAP.{md,es.md}` via `.agents/scripts/verify_roadmap_consistency.py --graduate <N> --apply`.
> 3. **Delivered History (`Milestones 1–41`, `v1.0.0–v3.19.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`docs/specs/README.md`](docs/specs/README.md), and `git log -p ROADMAP.md`.

---

## 📊 Active & Planned Milestones

| Milestone | Milestone Name | Associated Specification | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 42** | Multi-Marketplace Plugins, SessionStart Hook, Behavioral Pressure Evals & Forensic CLI | [`v320-superpowers-behavioral-and-plugin-parity.spec.md`](docs/specs/features/v320-superpowers-behavioral-and-plugin-parity.spec.md) | 🚧 In Progress | `20%` |

---

## 🚧 Milestone 42: Multi-Marketplace Plugins, SessionStart Hook, Behavioral Pressure Evals & Forensic CLI

- [x] **42.1 (Wave 1):** Native multi-marketplace plugin manifests (Antigravity, Cursor, Codex, Devin, Hermes), `scripts/package-antigravity-plugin.sh`, cross-platform Node `hooks/qa-11x-session-start.cjs` (`startup|clear|compact`), `bump_version_11x.py` & `_docs_invariants_catalogs.py` validation, and `>= 95%` hook coverage in `make test-mcp`.
- [ ] **42.2 (Wave 2):** Positive-Instruction audit + compact `| Excuse | Reality |` tables across `qa-11x-docker-certifier`, `qa-11x-systematic-debugging`, `qa-11x-spec-driven`, and `qa-11x-architect`, plus 6 adversarial pressure scenarios in `tests/evals/promptfoo_skills_matrix.yaml` and offline `$0` checks in `tests/evals/test_skill_adherence.py`.
- [ ] **42.3 (Wave 3):** Scoped multi-subagent review & code-review reception playbook (`subagent-execution-and-review.md`), cross-harness tool map & worktree guard (`16-harness-tools-and-worktrees.md`), and Docker-encapsulated `O(log N)` `.agents/scripts/find_test_polluter.py` + `test-pollution-and-waiting.md`.
- [ ] **42.4 (Wave 4):** Deterministic offline CLI `qa-11x diagnose-session` (`5` dimensions with `path:line` citations, `3`-level `0600` redacted bundle export reusing `promptGuard`/`diagnosticFormatter`), CLI catalog/completions, `>= 95%` Vitest suite, and `session-forensics-playbook.md`.
- [ ] **42.5 (Wave 5):** Spec 19 bilingual EN/ES sync (`README`, `docs/agent-setup`, `TESTING`, `CHANGELOG`, `ROADMAP`), `manifest.json` sync, Graphify AST refresh, `../qa-11x-lab/harness/run-lab.sh all`, `make certify` (`10/10`), and local `QA-GIT-GATE-01` closure.
