# 🗺️ Master Living Roadmap (ROADMAP.md) — Zero-Clone Ecosystem: Skill + MCP Server (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** qa-11x (`tecno-consultores/qa-11x`)  
**Target Architecture:** Zero-Clone Distribution in Node.js (`npx -y @sinfallas/mcp-qa-11x@latest`) + Modular Cognitive Skills (`14` skills) + On-Demand Hydration from GitHub with SHA-256 Verification (`manifest.json`)  
**Target Executor Model:** Frontier Coding Model (Gemini / Claude / Antigravity)  
**Ecosystem Control Tower:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) (global 12-step wave order, contracts registry & suite changelog across all `10` repos)

> **LIVING ROADMAP POLICY (Pattern A):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so AI agents and maintainers always see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize user-facing deliverables under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) (and its Spanish mirror `CHANGELOG.es.md`) and graduate it out of `ROADMAP.{md,es.md}` via `.agents/scripts/verify_roadmap_consistency.py --graduate <N> --apply`.
> 3. **Delivered History (`Milestones 1–49` & `v3.24–v3.25` Hardening, `v1.0.0–v3.25.0`):** Permanently preserved in [CHANGELOG.md](CHANGELOG.md), [docs/specs/README.md](docs/specs/README.md), and `git log -p ROADMAP.md`.

---

## 📊 Active & Planned Milestones

| Milestone | Milestone Name | Spec & Scope | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 50** | Engram Persistent Memory Companion MCP & `SEC-06` Flight-Recorder Handoff | [`engram-companion-mcp-and-handoff.spec.md`](docs/specs/features/engram-companion-mcp-and-handoff.spec.md) (`REQ-001`–`REQ-005`, `0` new MCP tools) | ⏳ Pending | 0% |

---

## ⏳ Milestone 50: Engram Persistent Memory Companion MCP & `SEC-06` Flight-Recorder Handoff

**Priority:** P1 | **Spec:** [`docs/specs/features/engram-companion-mcp-and-handoff.spec.md`](docs/specs/features/engram-companion-mcp-and-handoff.spec.md) (`SPEC-CORE-ENGRAM-COMPANION-HANDOFF`, design ratified `2026-12-27`; flip `DRAFT -> APPROVED` at implementation start) | **Dependencies:** None (`0` new MCP tools, `0` new npm runtime deps, frozen `session_checkpoint.schema.json` `"1.0"` untouched).  
**Verifiable Exit Criteria:** `make build`, `make sync-governance`, `make lint-docs`, `make test-mcp` (`>= 95%` coverage, `100%` diff coverage, `CC <= 5`, `20/20` canonical tools & `14/14` skills unchanged), `make test-py`, Graphify AST refresh (`./scripts/actualizar-grafos-graphify.sh`), `../qa-11x-lab/harness/run-lab.sh all`, and `./.agents/scripts/certify_task_completion.sh` (`10/10`) all exit `0` inside non-root ephemeral Docker (Rule Zero), stopping at certified local `git commit` (`QA-GIT-GATE-01`).

- [ ] (`REQ-001`) Add 6th Companion MCP category `persistent_memory` (`engram`) in `mcp-server/src/types.ts` and `mcp-server/src/utils/companionMcpDetector.ts` (JSON/JSONC/TOML/YAML, ignoring `#` comments and disabled servers), inspecting strictly non-secret `--tools` args / `ENGRAM_PROFILE` (zero raw `env` disclosure, `SEC-06`) to emit optional `info` advisories (`COMPANION_MEMORY_INSTALL` when absent, `COMPANION_MEMORY_TRIM_PROFILE` when unconstrained/`all`/`agent`/`> 8` tools, recommending `engram mcp --tools=core,mem_session_summary,mem_session_start`, and `0` advisories on lean profiles `<= 8` tools).
- [ ] (`REQ-002`) Surface `persistent_memory` (`engram`) and optional localized (`EN`/`ES`) `companion_mcps.advisories` in `inspect_project_config` and `mcp-qa-11x doctor` (text + `--json`) without ever setting `exitCode = 1`, adding blockers, or displacing the `<= 3` critical items in `collectDoctorNextSteps`.
- [ ] (`REQ-003`) Emit additive `SEC-06`-redacted `memory_handoff_hint` (`recommended_tool: "mem_session_summary"`, `task_id`, `branch`, `intent_140chars`, `completed_steps`, pre-clear `spec_path`, `reason`, `summary_text <= 500` chars via `sanitizeCommandSecrets`) on `session_flight_recorder(action="clear")` across both `native-ts` and `python-ctl` backends when a prior checkpoint existed, omitting it on `save`/`recover`/empty `clear` and keeping on-disk `session_checkpoint.json` (`"1.0"`) unchanged.
- [ ] (`REQ-004`) Synchronize Layer 1/3 bilingual docs (`.agents/skills/qa-11x-architect/SKILL.md` `<= 12,288` B, `README.{md,es.md}`, `TESTING.{md,es.md}`, `mcp-server/README.{md,es.md}`, `CHANGELOG.{md,es.md}` under `## [Unreleased]`) and `manifest.json` (`make sync-governance` + `make lint-docs`), preserving `20/20` tools, `13/13` resources, `14/14` skills, and `mcp_tools_catalog_sha256`.
- [ ] (`REQ-005`) Co-evolve `companion-sarif-toolset.unit.ts`, `session-flight-recorder.unit.ts`, and dedicated `engram-companion-handoff.unit.ts` tagged with `REQ-001`–`REQ-005` (trimodal fixtures, `SEC-06`, EN/ES `doctor`, both flight-recorder backends), refresh Graphify AST, pass `../qa-11x-lab/harness/run-lab.sh all` + `10/10` `certify_task_completion.sh`, clean L1 caches, and update local `~/.gemini/config/mcp_config.json` Engram args to `--tools=core,mem_session_summary,mem_session_start`.

---

## 🧪 Laboratory Design

- **Primary Upstream Ground-Truth Testbed (`../qa-11x-lab`):** All core changes are validated strictly inside non-root ephemeral Docker (`--rm --restart=no --network none --cap-drop=ALL`, `QA_MAX_CONCURRENT_CONTAINERS=1`, zero `/var/run/docker.sock`) via `../qa-11x-lab/harness/run-lab.sh all` (`22` scenarios, `20/20` MCP tools, `13/13` resources, `14/14` CLI subcommands, `reverse-specs` negative-mutant self-test).
- **Core Internal Contract & Schema Verification:** Offline schema validation tests in `tests/` and `mcp-server/tests/` exercise trimodal fixtures (**Virgin**: missing optional artifacts / consumer repo without `manifest.json`; **Nominal**: valid `.qa-11x.json` v3, `pr_verdict_attestation.json` v1 with `manifest_sha256: null`, `diagnose-session` v1.0.0 `case.json`, SARIF 2.1.0 with `partialFingerprints`; **Degraded**: duplicate JSON keys, missing required fields, malformed `schema_version`, `100644` script mode violating `QA-GIT-MODE-01`).
- **Cross-Repo E2E Gate (Wave 3+):** Dedicated immutable scenario `qa-11x-lab/scenarios/23-ecosystem-e2e-golden` (`:ro`) feeds `E2E-01` (`golden-chain-offline`, `< 90s`, 9 sequential host-orchestrated steps incl. Stage 9 `ops-11x`) and `E2E-02` (`adversarial-chain-fail-closed`), permanently guarding regressions `R1–R6` with Zero-Footprint verification across all `9` repositories.
- **Execution Command (Rule Zero):** `make test-mcp test-py test-bats lint-docs certify` followed by `../qa-11x-lab/harness/run-lab.sh all` (and `ecosystem` in Wave 3) serialized 1 container at a time (`run_ephemeral_qa` / `Makefile`).

---

## 🔗 Integration Contracts & Non-Regression

- **Canonical Surface Invariants (Non-Negotiable):** Preserve exactly `20` canonical MCP tools (`CANONICAL_MCP_TOOLS`, `tools-catalog.json`, `manifest.json#mcp_tools_catalog_sha256`), `13` resources, `14` modular skills, and all `_budgets.py` cognitive caps (`SKILL_MAX_BYTES < 20480`, `ARCHITECT <= 12288`, `TACTICAL <= 2560`, `REPO_AGENTS_MD <= 8192`, `CONNECTOR <= 1536`, `RULES_TOTAL <= 36864`, `ACTIVE_TASK <= 40L`).
- **Core-Owned Contracts Frozen for Satellites:**
  - `.qa-11x.json` (`schemaVersion: 3`, additive; `governanceDocs` enum `enabled|declined|legacy_preserved`) → all `9` sibling repositories.
  - `manifest.json` (`schema_version: "1.0.0"`, SHA-256 + `mcp_tools_catalog_sha256`, auto-tracking `.agents/schemas/*.schema.json`) → `qa-11x-website`, `qa-11x-lab`, `qa-11x-fleet-sync`, `qa-11x-ci-adapters`.
  - `pr_verdict_attestation.json` (`schema_version: 1` int, canonical JSON + HMAC-SHA256, `manifest_sha256: string | null`, frozen immutable root `I1` + optional detached `.cosign.bundle` sidecar via `.agents/scripts/cosign_sidecar.py`) + dedicated `.agents/.cache/mutation_summary.json` (`schema_version: "1.0"`, `mutation-summary.v1.schema.json`) → `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ui`, `qa-11x-ci-adapters`.
  - `*.sarif` under `.agents/{artifacts,.cache/sarif}` (`"2.1.0"`, zero source snippets via shared `_sarif_sanitizer.py`, `SEC-06` redacted, 4-level severity precedence, `partialFingerprints`, ignoring `status: "rejected"`, incl. `squawk-migrations.sarif` from Gate 7 and `opengrep.sarif` from `scripts/auditar-sast.sh`) + `.agents/sarif-baseline.json` (`schema_version: "1.0"`, TTL `<= 90d`, automatic ratchet, fail-closed `CRITICAL`/secret ban) → `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui`.
  - `diagnose-session` (`schema_version: "1.0.0"`, `.agents/.cache/forensics/case.json` `{schema_version, redact, report}` and `--json`) → `qa-11x-ui`.
  - `session_checkpoint.json` (`"1.0"`), `certify_state.json` (`2`), `graphify-out/graph.json`, `docs/specs/features/*.spec.md`, `architecture/*.calm.json`, and `sbom.cyclonedx.json` → `qa-11x-ui`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`.
- **Non-Regression Guarantees:** Zero breaking changes to existing `schema_version` integer/string types (`1` vs `"1.0"` vs `3`); zero executable-bit drift (`QA-GIT-MODE-01`); zero automated `git push`, publish, or deploy actions in CI (`QA-GIT-GATE-01`); `audit_security_stig_owasp` and `certify_11x_gate` remain 100% deterministic offline.

---

## 🚫 Out of Scope / Non-Goals

- **No New MCP Tools Beyond 20:** Satellite capabilities (fleet rotation, Hub ingestion, compliance bundling, Studio UI, benchmark leaderboards) remain decoupled in their dedicated repositories and CLI entrypoints to preserve zero LLM context bloat.
- **No Shared PyPI/npm Utility Package Between Core and Satellites:** Cross-repo alignment is enforced strictly via versioned `.agents/schemas/*.schema.json` contracts and `qa-11x-lab` E2E tests, avoiding supply-chain coupling and keeping Python satellites pure stdlib.
- **No New Dedicated Docker Image for CI Adapters:** All CI adapter flows reuse existing pinned `sinfallas/*` images (`base-bash-qa`, `base-python-uv:3.15`, `base-node-ionic:26`, `remote-graphify`).
- **No Automated Publish/Deploy CI (`QA-GIT-GATE-01`):** GitHub Actions runs verification-only gates; npm publishing, Git tagging, and `git push` stay 100% manual and local.
- **No Runtime External Dependencies in Core Python Governance Scripts:** `.agents/scripts/` remains pure Python 3.15 stdlib for deterministic offline container execution.
