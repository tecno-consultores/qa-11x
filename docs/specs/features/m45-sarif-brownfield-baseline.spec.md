<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Milestone 45 — Day-1 Brownfield SARIF Baseline (`.agents/sarif-baseline.json`)

- **Spec-ID:** SPEC-M45-SARIF-BROWNFIELD-BASELINE
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `.agents/schemas/sarif-baseline.schema.json`, `.agents/scripts/sarif_baseline.py`, `.agents/scripts/track_findings_state.py`, `.agents/scripts/certify_task_completion.sh`, `mcp-server/src/security/sarifBaseline.ts`, `mcp-server/src/tools/security-auditor.ts`, `mcp-server/src/tools/certify-gate.ts`, `mcp-server/src/cli/audit-cli.ts`, `tests/`, `mcp-server/tests/`, `manifest.json`, `ROADMAP.md`, `ROADMAP.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `TESTING.md`, `TESTING.es.md`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 14 (`4.2`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-002** of `qa-11x-ecosystem/docs/specs/ecosystem/wave4-v110-adoption-and-compliance.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL publish a canonical Draft 2020-12 JSON Schema at `.agents/schemas/sarif-baseline.schema.json` defining `schema_version` as `"1.0"` (string), `additionalProperties: false`, and an `entries[]` array where each entry requires `fingerprint` (64-hex lowercase SHA-256 matching SARIF `2.1.0` `partialFingerprints.primaryLocationLineHash`), `rule_id` (non-empty string), `severity` (`HIGH | MEDIUM | LOW` only), `owner` (non-empty string), `reason` (non-empty string `>= 8` chars), `created_at` (ISO-8601 UTC timestamp), and `expires_at` (ISO-8601 UTC timestamp), registered in `manifest.json` via `make sync-governance`; IF `.agents/sarif-baseline.json` contains unknown properties, duplicate JSON keys, malformed timestamps, non-64-hex fingerprints, or escapes workspace containment via symlinks/`..` (`SEC-PATH-01`) THEN the Python and TypeScript baseline loaders SHALL reject the baseline fail-closed (`QA-BASELINE-INVALID`, `rc != 0`).
- **REQ-002** `[MUST]` (`Unwanted`): IF any `.agents/sarif-baseline.json` entry declares `severity: "CRITICAL"`, targets a prohibited secret/injection rule (`SEC-03`, `SEC-04`, `SEC-06`, `SEC-10`), matches an active finding whose evaluated severity is `CRITICAL`, or sets `expires_at` later than `created_at + 90` days (or `expires_at <= created_at`) THEN THE SYSTEM SHALL reject the baseline fail-closed with diagnostic code `QA-BASELINE-FORBIDDEN` (`rc != 0`) without suppressing any finding.
- **REQ-003** `[MUST]` (`State-driven` + `Unwanted`): WHILE a valid `.agents/sarif-baseline.json` exists in a workspace and every entry satisfies `now_utc <= expires_at`, WHEN SARIF `2.1.0` findings are evaluated by `.agents/scripts/sarif_baseline.py`, `certify_task_completion.sh`, `audit_security_stig_owasp`, `qa-11x audit`, or `certify_11x_gate`, THE SYSTEM SHALL partition findings deterministically by `partialFingerprints.primaryLocationLineHash` into `baselined` (non-blocking legacy debt) and `new_or_unbaselined` (blocking per tier rules) while preserving `0` source-code snippets and `SEC-06` secret redaction; IF any entry has `now_utc > expires_at` THEN THE SYSTEM SHALL fail closed with diagnostic code `QA-BASELINE-EXPIRED` (`rc != 0`) and treat expired entries as unbaselined active findings.
- **REQ-004** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/sarif_baseline.py` runs with `--prune` (or when baseline evaluation compares active fingerprints against `.agents/sarif-baseline.json`), THE SYSTEM SHALL detect every baseline entry whose `fingerprint` no longer appears in the active SARIF findings (automatic ratchet) and, under `--prune`, atomically rewrite `.agents/sarif-baseline.json` via `tempfile.mkstemp` + `os.replace` removing resolved entries so baselined technical debt only decreases monotonically; IF a target write path escapes workspace root or resolves through a symlink (`SEC-PATH-01`) THEN `--prune` SHALL abort fail-closed (`rc != 0`) without modifying disk state.
- **REQ-005** `[MUST]` (`Event-driven` + `Unwanted`): WHEN a repository has no `.agents/sarif-baseline.json` file (default greenfield / Gold-Standard behavior), THE SYSTEM SHALL preserve `100%` existing behavior across `audit_security_stig_owasp`, `certify_11x_gate`, `track_findings_state.py`, and `certify_task_completion.sh` with `0` extra MCP tools (`20/20` locked in `CANONICAL_MCP_TOOLS` and `manifest.json#mcp_tools_catalog_sha256`), `0` changes to `_budgets.py` constants, and `45/45` canonical static scanner rules intact; IF `CANONICAL_MCP_TOOLS` or `_budgets.py` limits change THEN `make lint-docs` and `make test-mcp` SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL enforce pure Python 3.15 stdlib (`CC <= 5`, `mypy --strict`, `>= 95%` branch coverage) for `.agents/scripts/sarif_baseline.py`, strict TypeScript (`tsc --noEmit`, ESLint `CC <= 5`, `>= 95%` coverage) for `mcp-server/src/security/sarifBaseline.ts`, and co-evolve offline tests (`QA-TEST-SYNC-01`) across Pytest, Vitest, BATS, Karate BDD, and `qa-11x-lab` covering: (a) absent baseline (no-op), (b) valid legacy `HIGH`/`MEDIUM` baselined finding (`PASS`), (c) newly introduced finding alongside valid baseline (`FAIL`), (d) expired TTL (`QA-BASELINE-EXPIRED`, `FAIL`), (e) forbidden `CRITICAL` or `SEC-03`/`SEC-04`/`SEC-06`/`SEC-10` entry (`QA-BASELINE-FORBIDDEN`, `FAIL`), (f) TTL `> 90` days (`FAIL`), (g) duplicate JSON keys / symlink traversal (`FAIL`), and (h) automatic ratchet `--prune` removing resolved fingerprints; IF any test case fails under serialized Rule Zero Docker (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none`) THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Adding any new canonical MCP tool beyond `20` or adding a new CLI top-level subcommand beyond `14`.
- Suppressing `CRITICAL` vulnerabilities or secret/injection rules (`SEC-03`, `SEC-04`, `SEC-06`, `SEC-10`) under any flag or override.
- Auto-generating `.agents/sarif-baseline.json` silently during `certify` without explicit operator invocation (`--init` / explicit CLI action only).
- Consuming Wave 5 SARIF producers (`squawk-migrations.sarif`, `opengrep.sarif`) before Wave 5 implementation (they will automatically work once they emit SARIF `2.1.0` `partialFingerprints`).

---

## 3. Contracts & Behavioral Invariants

- **New Frozen Schema (`.agents/schemas/sarif-baseline.schema.json`):**
  ```json
  {
    "schema_version": "1.0",
    "entries": [
      {
        "fingerprint": "<64-hex sha256 primaryLocationLineHash>",
        "rule_id": "SEC-05",
        "severity": "MEDIUM",
        "owner": "team-platform",
        "reason": "Legacy parser scheduled for migration in Q2",
        "created_at": "2026-12-16T00:00:00Z",
        "expires_at": "2027-03-16T00:00:00Z"
      }
    ]
  }
  ```
- **Deterministic Fingerprint Anchor:** Uses `partialFingerprints.primaryLocationLineHash = sha256("${ruleId}|${normalizedUri}|${startLine}")` from `sarif-profile.v1.schema.json` (`R6`).
- **Dual-Consumer Parity:** Both Python (`.agents/scripts/sarif_baseline.py`) and TypeScript (`mcp-server/src/security/sarifBaseline.ts`) enforce the exact same forbidden rule set (`SEC-03`, `SEC-04`, `SEC-06`, `SEC-10`), forbidden severity (`CRITICAL`), max TTL (`90` days = `7776000` seconds), and diagnostic codes (`QA-BASELINE-INVALID`, `QA-BASELINE-FORBIDDEN`, `QA-BASELINE-EXPIRED`).
- **Surface Inventory Sync:** Adding `.agents/scripts/sarif_baseline.py` and `.agents/schemas/sarif-baseline.schema.json` requires updating `manifest.json` (`make sync-governance`) and bilingual surface counts verified by `verify_docs_invariants.py`.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `.agents/schemas/sarif-baseline.schema.json:L1`, `.agents/scripts/sarif_baseline.py:L218`, `mcp-server/src/security/sarifBaseline.ts:L320` | `tests/test_sarif_baseline.unit.py:L253`, `mcp-server/tests/sarif-baseline.unit.ts:L156` | Draft 2020-12 `"1.0"` schema in `manifest.json`, strict duplicate-key & `SEC-PATH-01` containment |
| REQ-002 | MUST | PASS | `.agents/scripts/sarif_baseline.py:L299`, `mcp-server/src/security/sarifBaseline.ts:L236` | `tests/test_sarif_baseline.unit.py:L113`, `mcp-server/tests/sarif-baseline.unit.ts:L110` | Fail-closed `QA-BASELINE-FORBIDDEN` on `CRITICAL`, `SEC-03`/`04`/`06`/`10`, TTL `> 90d` |
| REQ-003 | MUST | PASS | `.agents/scripts/sarif_baseline.py:L659`, `.agents/scripts/certify_task_completion.sh:L226`, `mcp-server/src/tools/security-auditor.ts:L555`, `mcp-server/src/cli/audit-cli.ts:L445`, `mcp-server/src/tools/certify-gate.ts:L1969` | `tests/test_sarif_baseline.unit.py:L146`, `mcp-server/tests/sarif-baseline.unit.ts:L182` | Deterministic fingerprint partitioning, `SEC-06` redaction, fail-closed `QA-BASELINE-EXPIRED` |
| REQ-004 | MUST | PASS | `.agents/scripts/sarif_baseline.py:L606`, `.agents/scripts/sarif_baseline.py:L686` | `tests/test_sarif_baseline.unit.py:L186`, `mcp-server/tests/sarif-baseline.unit.ts:L69` | Automatic ratchet detection & atomic `mkstemp` + `os.replace` `--prune` |
| REQ-005 | MUST | PASS | `mcp-server/src/security/sarifBaseline.ts:L503`, `mcp-server/src/tools/security-auditor.ts:L555` | `tests/test_sarif_baseline.unit.py:L223`, `mcp-server/tests/sarif-baseline.unit.ts:L61`, `tests/bats/test_repo_scripts.bats:L3038` | Absent baseline 100% no-op; `20/20` MCP tools & `45/45` scanner rules & `_budgets.py` locked |
| REQ-006 | MUST | PASS | `.agents/scripts/sarif_baseline.py:L1`, `mcp-server/src/security/sarifBaseline.ts:L1` | `tests/test_sarif_baseline.unit.py:L1`, `mcp-server/tests/sarif-baseline.unit.ts:L56`, `mcp-server/test/mcp_cli_test.feature:L2427` | Offline Pytest (`>=95%`), Vitest (`96.44%`), BATS (`150/150`), Karate (`73/73`) & `qa-11x-lab` |
