<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Engram Persistent Memory Companion MCP & `SEC-06` Flight-Recorder Handoff

- **Spec-ID:** SPEC-CORE-ENGRAM-COMPANION-HANDOFF
- **Status:** APPROVED
- **Origin:** FORWARD
- **Milestone:** Milestone 50 (`ROADMAP.md` / `ROADMAP.es.md`)
- **Scope:** `mcp-server/src/types.ts`, `mcp-server/src/utils/companionMcpDetector.ts`, `mcp-server/src/cli/doctor.ts`, `mcp-server/src/tools/sessionFlightRecorder.ts`, `mcp-server/tests/companion-sarif-toolset.unit.ts`, `mcp-server/tests/session-flight-recorder.unit.ts`, `mcp-server/tests/engram-companion-handoff.unit.ts`, `.agents/skills/qa-11x-architect/SKILL.md`, `README.{md,es.md}`, `TESTING.{md,es.md}`, `mcp-server/README.{md,es.md}`, `CHANGELOG.{md,es.md}`, `manifest.json`
- **Updated:** 2026-12-27

> **Ratification & Delivery Note (SDD / Gate 9):** Ratified by human review on `2026-12-27` and implemented under **Milestone 50** (`FULL_11X`).

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `detectCompanionMcps` scans active IDE MCP configs (JSON, JSONC, TOML, YAML, ignoring `#` comments and disabled entries with `disabled: true` or `enabled: false`), THE SYSTEM SHALL evaluate a 6th Companion MCP category `persistent_memory` matching `engram` (`matched_servers: ["engram"]`) with a delegation directive separating durable cross-repo memory (`engram`) from live repo task state (`session_flight_recorder`), and SHALL classify the configured Engram tool profile strictly from non-secret command arguments (`--tools=<value>` / `--tools <value>`) and `ENGRAM_PROFILE`:
  - IF no active `engram` server is detected THEN THE SYSTEM SHALL append an informational advisory (`code: "COMPANION_MEMORY_INSTALL"`, `category: "persistent_memory"`, `severity: "info"`, `recommended_command: "engram mcp --tools=core,mem_session_summary,mem_session_start"`) to `companion_mcps.advisories`.
  - IF an active `engram` server is detected with an unconstrained or broad profile (missing `--tools`/`ENGRAM_PROFILE`, profile `all`, profile `agent`, `admin` combined with `agent`/`all`, or an explicit list with `> 8` tools) THEN THE SYSTEM SHALL append an informational advisory (`code: "COMPANION_MEMORY_TRIM_PROFILE"`, `category: "persistent_memory"`, `severity: "info"`, `recommended_command: "engram mcp --tools=core,mem_session_summary,mem_session_start"`).
  - IF an active `engram` server is detected with a lean profile (`core`, `core` plus `<= 2` extra explicit tools, or an explicit list of `<= 8` individual tools excluding `all`/`agent`/`admin`) THEN THE SYSTEM SHALL emit `0` `persistent_memory` advisories.
  - IF any IDE config entry contains arbitrary `env` variables/secrets THEN THE SYSTEM SHALL NOT include or echo raw `env` keys/values in `companion_mcps` outputs or advisories (`SEC-06`).
- **REQ-002** `[MUST]` (`State-driven` + `Unwanted`): WHILE `inspect_project_config` or `mcp-qa-11x doctor` reports environment readiness, THE SYSTEM SHALL surface `persistent_memory` (`engram`) under `companion_mcps` and render any `companion_mcps.advisories` as optional tips (`EN` and `ES`) in `doctor` text output and in `doctor --json`; IF `engram` is absent or configured with a broad profile THEN `mcp-qa-11x doctor` SHALL NOT set `exitCode = 1`, SHALL NOT add a blocker to `blockers`, and SHALL NOT displace mandatory items in `collectDoctorNextSteps` (capped at `<= 3` steps).
- **REQ-003** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `session_flight_recorder` executes `action: "clear"` against a workspace with an existing checkpoint (across both `native-ts` and `python-ctl` backends), THE SYSTEM SHALL return an additive `memory_handoff_hint` object (`recommended_tool: "mem_session_summary"`, `task_id`, `branch`, `intent_140chars`, `completed_steps`, optional `spec_path` captured prior to clearing, optional `reason`, and `summary_text <= 500` chars) with every string field deterministically redacted via `sanitizeCommandSecrets` (`SEC-06`: credentials, tokens, PEM blocks, URL userinfo, PII, ANSI escapes, and newlines removed); IF `action` is `"save"` or `"recover"`, OR IF `action` is `"clear"` with no prior checkpoint THEN `memory_handoff_hint` SHALL be omitted (`undefined`), AND `.agents/.cache/session_checkpoint.json` on disk SHALL remain strictly compliant with frozen `session_checkpoint.schema.json` (`"1.0"`) with zero added keys.
- **REQ-004** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve exact canonical MCP surface invariants (`20/20` tools, `13/13` resources, `14/14` skills, `2` runtime npm dependencies, `mcp_tools_catalog_sha256`), synchronize bilingual documentation (`README.{md,es.md}`, `TESTING.{md,es.md}`, `mcp-server/README.{md,es.md}`, `CHANGELOG.{md,es.md}` under `## [Unreleased]`), update `.agents/skills/qa-11x-architect/SKILL.md` within `_budgets.py` caps (`<= 12,288` B), and recompute `manifest.json` via `make sync-governance`; IF any cognitive cap, tool count, or bilingual invariant drifts THEN `make lint-docs` SHALL fail closed (`rc != 0`).
- **REQ-005** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline unit suites (`mcp-server/tests/companion-sarif-toolset.unit.ts`, `mcp-server/tests/session-flight-recorder.unit.ts`, `mcp-server/tests/engram-companion-handoff.unit.ts`) tagged with literal `REQ-001`..`REQ-005` tokens covering trimodal Companion MCP fixtures (Virgin, Broad/Degraded, Lean/Nominal, disabled, TOML/YAML, secret-bearing `env`), `doctor` non-blocking advisory rendering (EN/ES + `--json`), and `session_flight_recorder` `clear` handoff + `SEC-06` redaction (both backends), passing `>= 95%` coverage, `100%` diff coverage, `CC <= 5`, SonarJS `<= 15`, Graphify AST refresh (`./scripts/actualizar-grafos-graphify.sh`), `../qa-11x-lab/harness/run-lab.sh all`, `10/10` `certify_task_completion.sh`, and L1 cleanup (`clean_workspace_11x`); IF any gate fails or an automated `git push` is attempted (`QA-GIT-GATE-01`) THEN certification SHALL fail closed.

---

## 2. Out of Scope (Anti-YAGNI)

- Adding a 21st MCP tool to `@sinfallas/mcp-qa-11x` or reimplementing SQLite/FTS5 persistent memory storage inside `mcp-server`.
- Installing, spawning, proxying, or automatically editing third-party MCP server binaries from inside `qa-11x` tools.
- Altering the frozen on-disk `.agents/.cache/session_checkpoint.json` schema (`schema_version: "1.0"`) or `.agents/ACTIVE_TASK.md` 40-line cap.
- Making Engram mandatory for `qa-11x` users or blocking `doctor`/`certify` when Engram is absent.
- Running automated `git push`, tagging, or npm publishing (`QA-GIT-GATE-01`), or editing sibling `docs-11x` tracked files directly.

---

## 3. Contracts & Behavioral Invariants

- **Companion MCP Category (`#6`):** `'persistent_memory'` on `CompanionMcpCapabilitySummary['category']`, matching server ID `'engram'`.
- **Advisory Contract (`CompanionMcpAdvisory`):** Additive `advisories?: readonly CompanionMcpAdvisory[]` on `CompanionMcpDiscoverySummary` with `{ code: 'COMPANION_MEMORY_INSTALL' | 'COMPANION_MEMORY_TRIM_PROFILE', category: CompanionMcpCapabilitySummary['category'], severity: 'info', message: string, recommended_command: string }`.
- **Recommended Lean Engram Profile:** `engram mcp --tools=core,mem_session_summary,mem_session_start` (`8` tools, preserving `mem_session_summary` and shared-daemon workspace session binding via `mem_session_start`; `--tools=core` = `6` tools also accepted as lean).
- **Flight Recorder Handoff Contract (`MemoryHandoffHint`):** Additive `memory_handoff_hint?: MemoryHandoffHint` strictly on `FlightRecorderResult` for `action === 'clear'` when a prior checkpoint existed, redacted with `sanitizeCommandSecrets`, `summary_text.length <= 500`, zero mutations to on-disk `session_checkpoint.json` keys.
- **Security (`SEC-06`):** Zero raw `env` values emitted in `companion_mcps`; zero raw tokens/PEM/URL credentials/PII emitted in `memory_handoff_hint`.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `mcp-server/src/utils/companionMcpDetector.ts:L600` | `mcp-server/tests/engram-companion-handoff.unit.ts:L41` | 6th category `persistent_memory` (`engram`), JSON/JSONC/TOML/YAML, lean/broad/virgin profiles, `SEC-06` zero raw env leakage |
| REQ-002 | MUST | PASS | `mcp-server/src/cli/doctor.ts:L802` | `mcp-server/tests/engram-companion-handoff.unit.ts:L248` | Optional EN/ES tips in `doctor` & `--json`, zero blockers/exitCode=1, `collectDoctorNextSteps` `<=3` preserved |
| REQ-003 | MUST | PASS | `mcp-server/src/tools/sessionFlightRecorder.ts:L741` | `mcp-server/tests/engram-companion-handoff.unit.ts:L358` | `SEC-06`-redacted `memory_handoff_hint` (`<=500` chars) on `clear` in `native-ts` & `python-ctl`; frozen v1.0 disk schema intact |
| REQ-004 | MUST | PASS | `.agents/skills/qa-11x-architect/SKILL.md:L21` | `mcp-server/tests/engram-companion-handoff.unit.ts:L497` | 20 tools / 13 resources / 14 skills / 2 deps preserved, `SKILL.md <= 12,288` B, EN/ES docs & `manifest.json` synced |
| REQ-005 | MUST | PASS | `mcp-server/src/types.ts:L199` | `mcp-server/tests/engram-companion-handoff.unit.ts:L497` | Full Vitest (`>=95%` branch, `100%` diff), AST refresh, `qa-11x-lab`, `10/10` certify, local commit (`QA-GIT-GATE-01`) |
