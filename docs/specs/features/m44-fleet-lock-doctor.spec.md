<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Milestone 44 — Opt-In `qa-11x doctor --fleet-lock <path>` Offline Digest Parity Check

- **Spec-ID:** SPEC-QA11X-M44-FLEET-LOCK-DOCTOR
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `mcp-server/src/cli/doctor.ts`, `mcp-server/src/cli/commandCatalog.ts`, `mcp-server/src/cli/fleetLockCheck.ts`, `mcp-server/tests/doctor.unit.ts`, `mcp-server/README.md`, `mcp-server/README.es.md`, `tests/test_bats.bats`, `tests/karate/`, `ROADMAP.md`, `ROADMAP.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`
- **Updated:** 2026-12-15

> **Cross-References:** Implements **Milestone 44** of [`ROADMAP.md`](../../../ROADMAP.md) and **REQ-001** of `qa-11x-ecosystem/docs/specs/ecosystem/wave3-step12-v100-freeze.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN a user invokes `qa-11x doctor --fleet-lock <path>` (or `--fleet-lock=<path>`), THE SYSTEM SHALL extend the existing `doctor` CLI subcommand without adding any canonical MCP tool (`20/20` locked in `CANONICAL_MCP_TOOLS` and `manifest.json#mcp_tools_catalog_sha256`) or any new CLI subcommand (`14/14` locked), reading `<path>` strictly offline (`0` network calls) via safe file inspection (`O_NOFOLLOW` symlink rejection, `SEC-PATH-01` normalization, strict duplicate JSON key rejection) and validating `fleet.lock.json` (`schema_version === "1.0"`, valid `manifest_sha256`, non-empty `images[]` entries with `repo`, `tag`, `digest` matching `sha256:<64-hex>`, and `certified` boolean); IF `<path>` is missing, unreadable, a symlink escape, contains duplicate JSON keys, has an unsupported `schema_version`, or declares `certified !== true` on any lockfile entry matching the project THEN `qa-11x doctor --fleet-lock` SHALL report a fail-closed check failure and exit with a non-zero exit code.
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `qa-11x doctor --fleet-lock <path>` scans target project infrastructure files (`docker-compose*.yml`, `docker-compose*.yaml`, `Makefile`, `Dockerfile*`, `.agents/docker-compose.qa.yml`) inside `--dir <target>` (default `cwd`), THE SYSTEM SHALL compare every image reference matching a `repo:tag` declared in `fleet.lock.json` against the lockfile's canonical `@sha256:<64-hex>` digest and report matched, drifted, unpinned, and uncertified findings deterministically in both human EN/ES output and `--json` output (redacting any accidental credential/URI tokens via `SEC-06`); IF any referenced fleet image is unpinned (missing `@sha256:`), pinned to a different digest than `fleet.lock.json`, or mapped to an uncertified lockfile entry THEN `doctor` SHALL return a failing exit status (`exitCode !== 0`) while leaving zero writes in the scanned workspace.
- **REQ-003** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL register `--fleet-lock <path>` in `mcp-server/src/cli/commandCatalog.ts` (EN + ES help text) and document `--fleet-lock` in both `mcp-server/README.md` and `mcp-server/README.es.md` so `_check_cli_catalog_in_readmes` and `make lint-docs` pass with zero drift and all `_budgets.py` cognitive limits remain green; IF `--fleet-lock` is omitted from help or bilingual READMEs THEN `make lint-docs` SHALL fail closed.
- **REQ-004** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline regression tests (`QA-TEST-SYNC-01`) across Vitest (`mcp-server/tests/`), BATS, and Karate BDD covering: (a) Virgin project with `0` fleet images (`PASS` with explicit zero-drift count), (b) Nominal project matching certified `fleet.lock.json` `"1.0"` (`PASS`), (c) Drifted `@sha256:` digest (`FAIL`), (d) Unpinned `repo:tag` missing `@sha256:` (`FAIL`), (e) Uncertified lockfile entry (`certified: false`, `FAIL`), and (f) Degraded lockfile inputs (duplicate JSON keys, invalid `schema_version`, symlink/traversal `SEC-PATH-01`, `FAIL`); IF any test case is omitted or fails under serialized Rule Zero Docker THEN `make test-mcp`, `make test-bats`, and `certify_task_completion.sh` SHALL block certification.
- **REQ-005** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `make build` completes in `qa-testing-blueprints`, THE SYSTEM SHALL pass end-to-end validation inside `../qa-11x-lab/harness/run-lab.sh all` and `../qa-11x-lab/harness/run-lab.sh ecosystem` (`E2E-01` + `E2E-02`, `0` `docker.sock`, Zero-Footprint `:ro` across all `9` functional repos) and graduate Milestone 44 cleanly into `CHANGELOG.{md,es.md}` / `ROADMAP.{md,es.md}` stopping at a certified local `git commit` (`QA-GIT-GATE-01`).

---

## 2. Out of Scope (Anti-YAGNI)

- Adding a new MCP tool beyond `20` or modifying `tools-catalog.json` / `mcp_tools_catalog_sha256`.
- Making live network/OCI registry calls from `qa-11x doctor --fleet-lock` (OCI inspection belongs exclusively to `qa-11x-fleet-sync`).
- Mutating project files automatically from `doctor` (atomic digest rotation belongs exclusively to `qa-11x-fleet-sync rotate --apply`).
- Modifying existing `doctor` default behavior when `--fleet-lock` is not passed.

---

## 3. Contracts & Behavioral Invariants

- **Consumed Contract:** `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`, `manifest_sha256`, `certified_at`, `images[{id, group, repo, tag, digest, platforms, certified, source_dir?}]`).
- **Additive JSON Output:** When `--fleet-lock <path>` is passed with `--json`, `doctor` adds a structured `fleet_lock` check result (`status`, `lockfile_path`, `lockfile_schema_version`, `matched_count`, `drifted[]`, `unpinned[]`, `uncertified[]`) without altering any existing `doctor --json` fields when `--fleet-lock` is absent.
- **Rule Zero & Complexity:** Zero external runtime npm packages; strict TypeScript (`tsc --noEmit`), ESLint (`CC <= 5`), `>= 95%` coverage, zero writes to scanned workspace.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `mcp-server/src/cli/fleetLockCheck.ts:L1`, `mcp-server/src/cli/doctor.ts:L80` | `mcp-server/tests/fleet-lock-doctor.unit.ts:L79`, `tests/bats/test_repo_scripts.bats:L3022`, `mcp-server/test/mcp_cli_test.feature:L2403` | Offline `--fleet-lock <path>`, `O_NOFOLLOW`, `SEC-PATH-01`, duplicate JSON key rejection, `20/20` MCP tools locked |
| REQ-002 | MUST | PASS | `mcp-server/src/cli/fleetLockCheck.ts:L320`, `mcp-server/src/cli/doctor.ts:L905` | `mcp-server/tests/fleet-lock-doctor.unit.ts:L98`, `mcp-server/tests/fleet-lock-doctor.unit.ts:L140` | Compose/Makefile/Dockerfile/`.agents/docker-compose.qa.yml` digest parity, EN/ES + `--json` output, zero writes |
| REQ-003 | MUST | PASS | `mcp-server/src/cli/commandCatalog.ts:L487`, `mcp-server/README.md:L74`, `mcp-server/README.es.md:L74` | `mcp-server/tests/fleet-lock-doctor.unit.ts:L72`, `tests/bats/test_repo_scripts.bats:L3022` | `--fleet-lock` registered in EN/ES help and bilingual `mcp-server/README.{md,es.md}` (`_check_cli_catalog_in_readmes` clean) |
| REQ-004 | MUST | PASS | `mcp-server/src/cli/fleetLockCheck.ts:L419`, `mcp-server/src/cli/doctor.ts:L929` | `mcp-server/tests/fleet-lock-doctor.unit.ts:L196`, `tests/bats/test_repo_scripts.bats:L3022`, `mcp-server/test/mcp_cli_test.feature:L2403` | Trimodal Virgin/Nominal/Drifted/Unpinned/Uncertified/Degraded Vitest + BATS + Karate BDD (`100%` diff line cov) |
| REQ-005 | MUST | PASS | `ROADMAP.md:L1`, `ROADMAP.es.md:L1`, `CHANGELOG.md:L9`, `CHANGELOG.es.md:L9` | `mcp-server/tests/fleet-lock-doctor.unit.ts:L51`, `mcp-server/test/mcp_cli_test.feature:L2403` | Certified via offline Rule Zero Docker, `qa-11x-lab` `all` + `ecosystem`, and local commit (`QA-GIT-GATE-01`) |
