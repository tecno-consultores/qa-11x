# 🗼 QA-11X Ecosystem Waves — Coordination Control Tower

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ecosystem-waves.es.md)

**Scope:** All `9` repositories of the QA-11X ecosystem (`3` core + `6` satellites)  
**Active Wave:** `Wave 1` (`0/12` steps completed)  
**Next Step in Queue:** **Step 1** — `qa-testing-blueprints` (`Milestone 43`)  
**Canonical Core Roadmap:** [ROADMAP.md](../ROADMAP.md) · **History:** [CHANGELOG.md](../CHANGELOG.md)

> **Purpose:** Each repository owns its detailed Pattern A `ROADMAP.{md,es.md}` so humans and AI agents can work autonomously inside any single repo. This lightweight file is the **single coordination control tower** answering three questions in 10 seconds: **(1) what is active now**, **(2) what is unlocked next**, and **(3) which shared contracts are frozen**.

---

## 🧭 Current Status Snapshot

| Dimension | Current State |
| :--- | :--- |
| **Active Wave** | `Wave 1` — Core contracts, lab isolation, fleet lock fix, and website hygiene |
| **Overall Progress** | `0 / 12` steps completed (`Wave 1: 0/4` · `Wave 2: 0/5` · `Wave 3: 0/3`) |
| **Next Recommended Step** | **Step 1** (`qa-testing-blueprints` `Milestone 43` — unblocks `5` satellites at once) |
| **Parallelizable Right Now** | **Steps 1, 2, 3, 4** have zero mutual dependencies (can run sequentially or via `/swarm`, keeping Docker serialized `QA_MAX_CONCURRENT_CONTAINERS=1`) |

---

## 📋 Master 12-Step Execution Queue

Status legend: `🟢 Ready` (all upstream dependencies satisfied) · `🚧 In Progress` (currently active) · `✅ Done` (merged/committed and gate-verified) · `⏳ Blocked` (waiting on upstream step).

| Step | Wave | Repository | Milestone / Target | Status | Depends On | Unlocks | Primary Exit Gate |
| :---: | :---: | :--- | :--- | :---: | :--- | :--- | :--- |
| **1** | Wave 1 | `qa-testing-blueprints` | `Milestone 43` (Core schemas, `diagnose-session` `v1.0.0`, SARIF `partialFingerprints`) | 🟢 Ready | None | Steps 5, 6, 7, 8, 12 | `make sync-governance lint-docs test-mcp test-py certify` (`20` tools & `_budgets.py` intact) |
| **2** | Wave 1 | `qa-11x-fleet-sync` | `Milestone 1` (`v0.2.0`: fix `rotate → export-lock`, freeze `fleet.lock.json` `"1.0"`, `tests/lab/`) | 🟢 Ready | None | Steps 5, 6, 7, 12 | `make qa-all` + `make qa-mutation` (`>= 80%`) + `make qa-lab` (`< 60s` offline) |
| **3** | Wave 1 | `qa-11x-lab` | `Milestone 1` (`v0.2.0`: remove `docker.sock`, pin `@sha256:`, `results.json` `"1.2.0"` 64-hex) | 🟢 Ready | None | Steps 9, 11 | `./harness/run-lab.sh all` + `benchmark-selftest` (`0` `docker.sock`, `@sha256:`) |
| **4** | Wave 1 | `qa-11x-website` | `Milestone 2` (Hygiene: restore `100755/+x`, rotate `@sha256:`, snapshot `3.20.1`, verification CI) | 🟢 Ready | None | Step 10 | `certify_11x_gate` (`QA-GIT-MODE-01` pass, `0` deploy hooks, `QA-GIT-GATE-01`) |
| **5** | Wave 2 | `qa-11x-ci-adapters` | `Milestone 1–2` (`v0.2.0–v0.3.0`: runner dist without new OCI, `CodeAnalysisLogs`, `ci_gate_result.json` `"1.0.0"`, `R6`, `tests/lab/`) | ⏳ Blocked | Steps 1, 2 | Steps 6, 7, 8, 11 | `make qa-all` + `make qa-lab` (`< 60s` offline, `@sha256:` strict, `zizmor` rules) |
| **6** | Wave 2 | `qa-11x-compliance-bundle` | `Milestone 1–2` (`v0.2.0–v0.3.0`: `sbom.cyclonedx.json`, OSCAL `1.1.3` `back-matter`, `R5/R6`, `.tar.gz` verify, `ci_gate_result.json`, `tests/lab/`) | ⏳ Blocked | Steps 1, 2, 5 | Steps 7 (`v0.3.0`), 11 | `make qa-all` + `make qa-lab` (`< 60s` bit-for-bit deterministic, `0` source code) |
| **7** | Wave 2 | `qa-11x-hub` | `Milestone 1–2` (`v0.2.0–v0.3.0`: `manifest_sha256\|null`, real `fleet.lock.json`, SARIF `rejected` fix, Nginx `3m`, KPIs `> 100`, `tests/lab/`) | ⏳ Blocked | Steps 1, 2 *(+ 5, 6 for `v0.3.0`)* | Step 11 | `make qa-all` + `make qa-lab` (`< 60s` offline) + `make qa-lab-live` (`internal: true`) |
| **8** | Wave 2 | `qa-11x-ui` | `Milestone 1–2` (`v0.2.0–v0.3.0`: `forensicsReader` `{report}` + `.cache/forensics`, `_meta.ui.csp`, `attestation_sha256`, N-hop SVG, `tests/lab/`) | ⏳ Blocked | Step 1 *(+ 5 for `v0.3.0`)* | Step 11 | `make qa-all` + `make qa-lab` (`< 60s` MCP stdio `:ro`, `< 2 MiB`, `1` model tool) |
| **9** | Wave 2 | `qa-11x-bench` | `Milestone 1–2` (`v0.2.0–v0.3.0`: ingest `lab` `"1.2.0"` 64-hex, unbiased `pass^k`, remove `ipc: host`, `tests/lab/`) | ⏳ Blocked | Step 3 | Steps 10, 11 | `make qa-all` + `make qa-lab` (`< 60s`, `$0` offline) + valid `dist/leaderboard.json` |
| **10** | Wave 3 | `qa-11x-website` | `Milestone 3` (Bilingual SSG `/ecosystem/` + `/benchmarks/` + `sync-leaderboard.mjs` offline) | ⏳ Blocked | Steps 4, 9 | Step 11 | Offline SSG build verifying `index_sha256`, `0` runtime fetch, `0 v-html`, `0 <form>` |
| **11** | Wave 3 | `qa-11x-lab` | `Milestone 2–3` (`scenarios/23-ecosystem-e2e-golden` `:ro` + `E2E-01`/`E2E-02` `< 90s` + `--with-live-hub` opt-in) | ⏳ Blocked | Steps 3, 5, 6, 7, 8, 9, 10 | Step 12 | `./harness/run-lab.sh ecosystem` passes `E2E-01` + `E2E-02` with Zero-Footprint on `9/9` repos |
| **12** | Wave 3 | `qa-testing-blueprints` + `6` Satellites | `Milestone 44` (`qa-11x doctor --fleet-lock`) + Satellites `v1.0.0` contract freeze | ⏳ Blocked | Steps 1, 2, 11 | Ecosystem `v1.0` | `9/9` repos pass `E2E-01`/`E2E-02` and `certify_11x_gate` (`QA-TEST-SYNC-01`) |

### Wave 1 Gate (Unlock Wave 2)
- Core `.agents/schemas/*.schema.json` published and SHA-256 tracked in `manifest.json` with `20/20` canonical MCP tools and `_budgets.py` intact.
- `qa-11x-fleet-sync` emits certified `dist/fleet.lock.json` (`"1.0"`) post-`rotate --apply` (`R2` producer fixed).
- `qa-11x-lab` runs with zero `/var/run/docker.sock`, pinned `@sha256:` images, and emits `results.json` `"1.2.0"` with full 64-hex `arm_fingerprints` and `runner` enum `claude | codex | custom` (`R4` producer fixed).
- `qa-11x-website` passes `QA-GIT-MODE-01` (`100755/+x` restored on scripts), uses current `@sha256:` digests, and has zero auto-deploy hooks (`QA-GIT-GATE-01`).

### Wave 2 Gate (Unlock Wave 3)
- All `6` regressions discovered in `v0.1.0` (`R1`–`R6`) are closed with permanent negative regression tests.
- All `6` satellites ship an embedded `tests/lab/` suite running via `make qa-lab` in `< 60s` offline (`--network none`, `QA_MAX_CONCURRENT_CONTAINERS=1`, Zero-Footprint).
- `qa-11x-bench` produces a verified `dist/leaderboard.json` (`"1.0.0"`) directly from real `qa-11x-lab` output (`$0` offline).

### Wave 3 Gate (Ecosystem v1.0 Certification)
- `qa-11x-website` builds `/ecosystem/` and `/benchmarks/` offline from `dist/leaderboard.json` validating `index_sha256`.
- `qa-11x-lab` passes both `E2E-01` (`golden-chain-offline`, `< 90s`) and `E2E-02` (`adversarial-chain-fail-closed`) across all `9` sibling repos mounted `:ro`.
- `qa-testing-blueprints` (`Milestone 44`) and all `6` satellites freeze their `v1.0.0` schemas with `certify_11x_gate` clean.

---

## 🔐 Shared Contracts Registry & Freeze Status

Status legend: `🟡 Pending Wave 1` · `🟠 Pending Wave 2` · `✅ Frozen` (schema published, producer & consumer tests green).

| Contract / Artifact | Owner | Consumers | Target Version | Guarded Regression | Contract Status |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `.qa-11x.json` | `qa-testing-blueprints` | All `8` sibling repos | `3` (int) | Enum `enabled\|declined\|legacy_preserved` | 🟡 Pending Wave 1 (Step 1) |
| `manifest.json` | `qa-testing-blueprints` | `website`, `lab`, `fleet-sync`, `ci-adapters` | `"1.0.0"` | `mcp_tools_catalog_sha256` + schemas | ✅ Frozen (additive sync in Step 1) |
| `pr_verdict_attestation.json` | `qa-testing-blueprints` | `hub`, `compliance-bundle`, `ui`, `ci-adapters` | `1` (int) | `R1` (`manifest_sha256: str\|null`) | 🟡 Pending Wave 1–2 (Steps 1, 7) |
| `*.sarif` (`.agents/{artifacts,.cache/sarif}`) | `qa-testing-blueprints` | `ci-adapters`, `compliance-bundle`, `hub`, `ui` | `"2.1.0"` | `R6` (4 levels, ignore `rejected`, `SEC-06`, `partialFingerprints`) | 🟡 Pending Wave 1–2 (Steps 1, 5–8) |
| `session_checkpoint.json` / `certify_state.json` / `graph.json` | `qa-testing-blueprints` | `ui`, `ci-adapters` | `"1.0"` / `2` / n/a | Read-only additive stability | ✅ Frozen |
| `diagnose-session` (`case.json` / `--json`) | `qa-testing-blueprints` | `ui` | `"1.0.0"` | `R3` (`.agents/.cache/forensics/` + `{report}`) | 🟡 Pending Wave 1–2 (Steps 1, 8) |
| EARS `*.spec.md`, CALM, SBOM | `qa-testing-blueprints` | `compliance-bundle` | EARS / CALM / CDX | `R5` (`sbom.cyclonedx.json` + `*.cdx.json`) | 🟠 Pending Wave 2 (Step 6) |
| `dist/fleet.lock.json` | `qa-11x-fleet-sync` | `hub`, `compliance-bundle`, `ci-adapters`, `core` | `"1.0"` | `R2` (`rotate → export-lock` + `hub` parity) | 🟡 Pending Wave 1–2 (Steps 2, 7) |
| `ci_gate_result.json` | `qa-11x-ci-adapters` | `compliance-bundle`, `hub`, `ui` | `"1.0.0"` | Valid escaped JSON (zero raw `printf`) | 🟠 Pending Wave 2 (Step 5) |
| `bundle-manifest.json` / OSCAL / `provenance.intoto.jsonl` | `qa-11x-compliance-bundle` | `hub` (manifest only), auditors | `1` / `1.1.3` / in-toto v1 | Deterministic `mtime=0`, `0` source code | 🟠 Pending Wave 2 (Step 6) |
| `results.json` → `index.json` → `dist/leaderboard.json` | `qa-11x-lab` → `qa-11x-bench` | `bench`, `website` | `"1.2.0"` → `"1.0.0"` | `R4` (64-hex + `selftest_passed` + `claude\|codex\|custom`) | 🟡 Pending Wave 1–2 (Steps 3, 9) |

---

## ⚙️ Coordination Protocol (Zero-Bloat Operating Rules)

- **One Active Wave at a Time:** Focus execution exclusively on the active wave (`Wave 1` today). Do not start a consumer milestone in `Wave 2` before its producer contract in `Wave 1` passes its exit gate.
- **Additive-Only Contract Evolution:** Never rename, delete, or change existing `schema_version` scalar types (`int` vs `str`) within `v0.x`/`v1.x`. Producers publish optional additive fields first; consumers adopt them asynchronously without lockstep releases.
- **Single Control Tower, Autonomous Repo Roadmaps:** Detailed task checkboxes live strictly inside each repository's `ROADMAP.{md,es.md}` (Pattern A). This file tracks only the **12-step wave order**, **current/next step**, and **contract freeze table** — never duplicate task checklists here.
- **Close-the-Loop Update Habit:** Whenever a step finishes and commits locally, update only three fields here (and in `ecosystem-waves.es.md`): flip the step row to `✅ Done`, update **Current Status Snapshot** with the next `🟢 Ready` step, and flip any newly stabilized contract to `✅ Frozen`.
- **Non-Negotiable Ecosystem Guardrails:** Preserve local sovereignty (`QA-GIT-GATE-01`: local `git commit` only, zero auto-`git push` or deploy CI), Rule Zero (`--rm --restart=no --network none`, serialized `QA_MAX_CONCURRENT_CONTAINERS=1`, zero `docker.sock`), `20` canonical MCP tools, `_budgets.py` limits, and zero source-code leakage (`SEC-06`).
