# 🗺️ Master Living Roadmap (ROADMAP.md) — Zero-Clone Ecosystem: Skill + MCP Server (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** qa-11x (`tecno-consultores/qa-11x`)  
**Target Architecture:** Zero-Clone Distribution in Node.js (`npx -y @sinfallas/mcp-qa-11x@latest`) + Modular Cognitive Skills (`13` skills) + On-Demand Hydration from GitHub with SHA-256 Verification (`manifest.json`)  
**Target Executor Model:** Frontier Coding Model (Gemini / Claude / Antigravity)  
**Ecosystem Control Tower:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) (global 12-step wave order, contracts registry & suite changelog across all `10` repos)

> **LIVING ROADMAP POLICY (Pattern A):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so AI agents and maintainers always see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize user-facing deliverables under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) (and its Spanish mirror `CHANGELOG.es.md`) and graduate it out of `ROADMAP.{md,es.md}` via `.agents/scripts/verify_roadmap_consistency.py --graduate <N> --apply`.
> 3. **Delivered History (`Milestones 1–42`, `v1.0.0–v3.20.1`):** Permanently preserved in [CHANGELOG.md](CHANGELOG.md), [docs/specs/README.md](docs/specs/README.md), and `git log -p ROADMAP.md`.

---

## 📊 Active & Planned Milestones

| Milestone | Milestone Name | Wave, Priority & Dependencies | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 43** | Cross-Repo Contract Schemas, Forensic Versioning & SARIF Fingerprints | Wave 1 · P0 · No upstream blockers | ⏳ Pending | 0% |
| **Milestone 44** | Opt-In Fleet Lock Verification & Ecosystem v1.0 Certification | Wave 3 · P1 · Depends on Milestone 43 + `qa-11x-fleet-sync` v0.2.0 + Wave 2 satellites | ⏳ Pending | 0% |

---

## ⏳ Milestone 43: Cross-Repo Contract Schemas, Forensic Versioning & SARIF Fingerprints (Wave 1)

**Priority:** P0 | **Wave:** 1 (Core & Base Contracts) | **Dependencies:** None (unblocks Wave 2 across `qa-11x-hub`, `qa-11x-ui`, `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, and Wave 3 `qa-11x-lab` / `qa-11x-website`).  
**Verifiable Exit Criteria:** `make build`, `make sync-governance`, `make lint-docs`, `make test-mcp` (`>= 95%` coverage, `20/20` canonical tools unchanged, `_budgets.py` intact), `make test-py`, `make test-bats`, `../qa-11x-lab/harness/run-lab.sh all`, and `./.agents/scripts/certify_task_completion.sh` all exit `0` inside non-root ephemeral Docker (Rule Zero), with [TESTING.md](TESTING.md) and `TESTING.es.md` scoreboards synced (`QA-TEST-SYNC-01`).

- [ ] Author and approve EARS feature specification (`docs/specs/features/m43-cross-repo-contracts.spec.md`, `REQ-NNN`) via `qa-11x-spec-driven` before implementation, and synchronize the unified `10`-repo Ecosystem section (`tecno-consultores/*`, positioning `qa-11x-website` as the official suite portal and `qa-11x-ecosystem` as Control Plane) across `README.{md,es.md}`.
- [ ] Publish versioned JSON Schemas in `.agents/schemas/` (`qa-11x-config.v3.schema.json`, `qa-evidence.v1.schema.json`, `pr-verdict-attestation.v1.schema.json` codifying `manifest_sha256: string | null`, `session-diagnosis.v1.schema.json`, and `sarif-profile.v1.schema.json`) and verify automatic SHA-256 tracking via `make sync-governance` (`manifest.json`).
- [ ] Add additive `schema_version: "1.0.0"` to `qa-11x diagnose-session` outputs (`case.json` `{schema_version, redact, report}` under `.agents/.cache/forensics/` and `--json` `{schema_version, mode, redact, report, exported_files}`) without altering existing keys or adding MCP tools.
- [ ] Emit deterministic SARIF 2.1.0 `partialFingerprints` (SHA-256 of `ruleId|uri|startLine`) in `mcp-server/src/utils/sarifFormatter.ts`, preserving zero source snippets and `SEC-06` redaction via `redactPiiAndSecrets`.
- [ ] Document the canonical 4-level SARIF profile (`CRITICAL|HIGH|MEDIUM|LOW`, precedence `result.properties.severity > security-severity > rule.properties > level`, ignoring `status: "rejected"` suppressions) in `sarif-profile.v1.schema.json` and co-evolve Vitest + Python unit tests (`QA-TEST-SYNC-01`).
- [ ] Synchronize exact test/suite counts in [TESTING.md](TESTING.md) and `TESTING.es.md`, verify `mcp_tools_catalog_sha256` stability (`20/20` tools, `0` `_budgets.py` drift), and pass `make lint-docs` + `certify_11x_gate`.

---

## ⏳ Milestone 44: Opt-In Fleet Lock Verification & Ecosystem v1.0 Certification (Wave 3)

**Priority:** P1 | **Wave:** 3 (Ecosystem Integration) | **Dependencies:** Milestone 43 + `qa-11x-fleet-sync` `v0.2.0` (`dist/fleet.lock.json` `schema_version: "1.0"`) + Wave 2 satellite parity (`R1–R6`) + `qa-11x-lab` `scenarios/23-ecosystem-e2e-golden`.  
**Verifiable Exit Criteria:** `qa-11x doctor --fleet-lock <path>` verified in Vitest + Karate BDD + `qa-11x-lab` (`cli`, `E2E-01`, `E2E-02`), `mcp-server/README.{md,es.md}` CLI catalog parity passes `_check_cli_catalog_in_readmes`, `20/20` MCP tools and `_budgets.py` remain untouched, and `certify_11x_gate` passes offline.

- [ ] Author and approve EARS feature specification (`docs/specs/features/m44-fleet-lock-doctor.spec.md`, `REQ-NNN`) before implementation.
- [ ] Add opt-in `--fleet-lock <path>` flag to existing CLI subcommand `qa-11x doctor` (0 new MCP tools, 0 new CLI subcommands) validating pinned `@sha256:` image digests against `qa-11x-fleet-sync` `fleet.lock.json` (`schema_version: "1.0"`) offline with fail-closed digest drift reporting.
- [ ] Document the `--fleet-lock` flag in `mcp-server/README.md` and `mcp-server/README.es.md` so `_check_cli_catalog_in_readmes` and `make lint-docs` pass with zero drift.
- [ ] Co-evolve unit, BATS, and Karate BDD regression tests covering valid, drifted, and uncertified `fleet.lock.json` inputs plus `SEC-06` / path containment guards (`QA-TEST-SYNC-01`).
- [ ] Certify end-to-end compatibility across all `9` ecosystem repositories via `../qa-11x-lab/harness/run-lab.sh ecosystem` (`E2E-01` golden chain + `E2E-02` adversarial fail-closed, `0` `docker.sock`, Zero-Footprint).

---

## 🧪 Laboratory Design

- **Primary Upstream Ground-Truth Testbed (`../qa-11x-lab`):** All core changes are validated strictly inside non-root ephemeral Docker (`--rm --restart=no --network none --cap-drop=ALL`, `QA_MAX_CONCURRENT_CONTAINERS=1`, zero `/var/run/docker.sock`) via `../qa-11x-lab/harness/run-lab.sh all` (`22` scenarios, `20/20` MCP tools, `13/13` resources, `14/14` CLI subcommands, `reverse-specs` negative-mutant self-test).
- **Core Internal Contract & Schema Verification:** Offline schema validation tests in `tests/` and `mcp-server/tests/` exercise trimodal fixtures (**Virgin**: missing optional artifacts / consumer repo without `manifest.json`; **Nominal**: valid `.qa-11x.json` v3, `pr_verdict_attestation.json` v1 with `manifest_sha256: null`, `diagnose-session` v1.0.0 `case.json`, SARIF 2.1.0 with `partialFingerprints`; **Degraded**: duplicate JSON keys, missing required fields, malformed `schema_version`, `100644` script mode violating `QA-GIT-MODE-01`).
- **Cross-Repo E2E Gate (Wave 3):** Dedicated immutable scenario `qa-11x-lab/scenarios/23-ecosystem-e2e-golden` (`:ro`) feeds `E2E-01` (`golden-chain-offline`, `< 90s`, 8 sequential host-orchestrated steps) and `E2E-02` (`adversarial-chain-fail-closed`), permanently guarding regressions `R1–R6` with Zero-Footprint verification across all `9` repositories.
- **Execution Command (Rule Zero):** `make test-mcp test-py test-bats lint-docs certify` followed by `../qa-11x-lab/harness/run-lab.sh all` (and `ecosystem` in Wave 3) serialized 1 container at a time (`run_ephemeral_qa` / `Makefile`).

---

## 🔗 Integration Contracts & Non-Regression

- **Canonical Surface Invariants (Non-Negotiable):** Preserve exactly `20` canonical MCP tools (`CANONICAL_MCP_TOOLS`, `tools-catalog.json`, `manifest.json#mcp_tools_catalog_sha256`), `13` resources, `13` modular skills, and all `_budgets.py` cognitive caps (`SKILL_MAX_BYTES < 20480`, `ARCHITECT <= 12288`, `TACTICAL <= 2560`, `REPO_AGENTS_MD <= 8192`, `CONNECTOR <= 1536`, `RULES_TOTAL <= 36864`, `ACTIVE_TASK <= 40L`).
- **Core-Owned Contracts Frozen for Satellites:**
  - `.qa-11x.json` (`schemaVersion: 3`, additive; `governanceDocs` enum `enabled|declined|legacy_preserved`) → all `8` sibling repositories.
  - `manifest.json` (`schema_version: "1.0.0"`, SHA-256 + `mcp_tools_catalog_sha256`, auto-tracking `.agents/schemas/*.schema.json`) → `qa-11x-website`, `qa-11x-lab`, `qa-11x-fleet-sync`, `qa-11x-ci-adapters`.
  - `pr_verdict_attestation.json` (`schema_version: 1` int, canonical JSON + HMAC-SHA256, `manifest_sha256: string | null`) → `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ui`, `qa-11x-ci-adapters`.
  - `*.sarif` under `.agents/{artifacts,.cache/sarif}` (`"2.1.0"`, zero source snippets, `SEC-06` redacted, 4-level severity precedence, `partialFingerprints`, ignoring `status: "rejected"`) → `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui`.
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
