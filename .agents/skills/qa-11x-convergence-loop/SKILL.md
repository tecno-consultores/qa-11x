---
name: qa-11x-convergence-loop
description: >-
  Sequential full-repository convergence audit, remediation, documentation, and local-commit loop
  (@sinfallas/mcp-qa-11x). Use whenever running iterative 8-axis forensic audits with real-world
  behavioral test proof, Phase 0 CHANGELOG/Specs/ROADMAP alignment, 4-layer anti-ping-pong cycle
  detection, and decoupled curia decision ledgers until the repository reaches a stable state.
---

# Sequential Convergence Audit & Hardening Loop (`qa-11x-convergence-loop`)

> **OUTPUT LANGUAGE POLICY:** Interact in the **user's prompt language** (unless `AGENTS.md` fixes it). Write round/final reports in the user's prompt language while keeping `.agents/**` governance in concise English.

This modular skill orchestrates a deterministic, strictly sequential **Audit -> Decide -> Remediate -> Verify -> Document -> Local Commit** convergence loop across **100% of repository files on every round**, backed by pure Python stdlib controller `.agents/scripts/convergence_loop_ctl.py`, `.agents/schemas/convergence-state.v1.schema.json`, and `.agents/schemas/curia-decision.v1.schema.json`.

---

## 1. Non-Negotiable Preconditions & Safety Guardrails

1. **Clean Git Tree & Dedicated Branch (`QA-GIT-GATE-01`):**
   - Refuse to start on a dirty working tree (`rc=2`, `DIRTY_WORKING_TREE`) unless explicitly invoked with `--audit-only` (read-only Round 1).
   - Create and switch to a dedicated branch `qa-11x/converge-<run-id>` before any edit.
   - Close every committed round with a **certified local `git commit` ONLY**. Automatic `git push`, tag pushing, or release publishing is **STRICTLY FORBIDDEN**.
2. **Strictly Sequential Rounds & Serialized Rule Zero Docker:**
   - Never overlap rounds: Round `N` (report -> decisions -> remediation -> Docker QA -> docs -> local commit) MUST complete before Round `N+1` starts.
   - **Rule Zero (`QA_MAX_CONCURRENT_CONTAINERS=1`):** Subagents MAY parallelize read-only inspection (`0` Docker) and edits on strictly disjoint file sets (`0` Docker), but **ALL Docker executions MUST take strictly serialized turns** through a single coordinator.
   - **Agent-Agnostic Degradation:** When the host runtime lacks subagents, execute the exact same state machine sequentially in a single agent using fresh file reads per round.
3. **Fresh-Context Auditor Isolation & 100% Scan Per Round:**
   - Every round `1..max_rounds` (default `5`, range `1..20`) MUST scan **100% of tracked repository files** (code, scripts, tests, Dockerfiles, Compose, CI, packaging, schemas, specs, docs) using a fresh-context auditor (or clean audit pass) that receives ONLY the repository files, `baseline_intent`, and the immutable Decision Ledger — never the remediator's conversational bias.
4. **Thin-Repo Script Lookup:**
   - Run `./.agents/scripts/convergence_loop_ctl.py` inside ephemeral Python Docker (`sinfallas/base-python-uv:3.15` / repo QA container). In Thin-Repos where `.agents/scripts/convergence_loop_ctl.py` is absent locally, hydrate scripts once via `npx -y @sinfallas/mcp-qa-11x install-skill --include-scripts` or `bootstrap_or_merge_11x` before running.
5. **Protected State & Gitignored Reports (`SEC-06`):**
   - Deterministic state persists atomically (`0600`) at `.agents/.cache/convergence_state.json` (protected in `clean_workspace_11x` `PROTECTED_BREAKER_REL_PATHS`).
   - Round and final Markdown reports persist at `.agents/artifacts/convergence/<run-id>/round-NN.md` and `final-report.md` (gitignored, preserved by Level-1 `clean_workspace_11x`, redacted against `SEC-06`).

---

## 2. Phase 0 — Intent Triad Baseline Alignment (`CHANGELOG` + `Specs` + `ROADMAP`)

Before Round 1, load [`references/01-phase0-triad-and-curia-contract.md`](references/01-phase0-triad-and-curia-contract.md) and align all three sources of truth without certifying latent bugs:

1. **Initialize State:** Run `convergence_loop_ctl.py init --workspace . --run-id <id> --max-rounds 5` (add `--audit-only`, `--on-missing-curia ask`, or `--include-pending-roadmap` only if requested).
2. **Inspect the Intent Triad:**
   - **`CHANGELOG.md` (Past Delivered):** Read bounded window `## [Unreleased]` + latest `2–3` releases (consult older releases only on-demand for ADR/historical ambiguity).
   - **`docs/specs/features/*.spec.md` (Active Contract):** Run `qa-11x-spec-driven` (`verify`) + `.agents/scripts/verify_spec_conformance.py`.
   - **`ROADMAP.md` (Active Present & Future Boundaries):** Run `.agents/scripts/verify_roadmap_consistency.py` when present (honoring Living Roadmap Pattern A empty roadmaps and `starter` repos without `ROADMAP.md`).
3. **Resolve Baseline Gaps (Anti-Bug-Certification):**
   - `🚧 In Progress` milestone lacking `.spec.md` -> author via `qa-11x-spec-driven` (`author`) and ratify (`APPROVED`) via `curia`/human before Round 1.
   - `⏳ Pending` milestone lacking `.spec.md` -> author as **`Status: DRAFT`** without scheduling implementation (unless `--include-pending-roadmap` is enabled).
   - Unspecced existing code/changelog feature -> `BACKFILL_AS_BUILT` (`DRAFT`), isolating anomalies as `DEFECT_CANDIDATE`.
   - **FORBIDDEN:** NEVER weaken an `APPROVED` spec or delete a `CHANGELOG.md` contract to hide broken code — inject the mismatch as a `CRITICAL`/`HIGH` finding in Round 1.
4. **Persist Snapshot:** Run `convergence_loop_ctl.py record-baseline ...` capturing `changelog_scope`, `active_specs`, `draft_pending_specs`, `out_of_scope_guards`, and `roadmap_status`.

---

## 3. Sequential Round Protocol (`Round 1..max_rounds`)

Load [`references/02-real-world-behavioral-proof-matrix.md`](references/02-real-world-behavioral-proof-matrix.md) and [`references/03-sequential-rounds-and-report-template.md`](references/03-sequential-rounds-and-report-template.md) for the full 8-axis rubric, real-world test matrix, rollback protocol, and report templates.

1. **Step A — Fresh 100% Read-Only Forensic Audit (`8` Axes):**
   - Audit every file across: (1) `inconsistency`, (2) `abnormality`, (3) `error`, (4) `contradiction`, (5) `orphan`, (6) `improvement`, (7) `omission`, (8) `real_behavior_gap` (every UI button/timeout/chart, CLI flag/exit code, script, Compose/systemd/syslog config, API/DB handler, and timer MUST have a real-world observable test, not a mock-only or exit-0 stub).
   - Run serialized read-only deterministic checks (`inspect_project_config`, `audit_test_pyramid_gaps`, `audit_security_stig_owasp`, `validate_calm_architecture`, plus targeted `:ro` Docker checks as needed).
   - Emit structured findings JSON and render `.agents/artifacts/convergence/<run-id>/round-NN.md`.
2. **Step B — Decoupled Decision Contract (`curia` -> `LOCKED` Ledger):**
   - Route any design trade-off, ambiguity, `Delta Spec`, or `UNFIXABLE_ACCEPTED` waiver through `curia-decision.v1.schema.json` (`DecisionRequest -> DecisionVerdict`).
   - When `curia` is available, invoke it for non-human-only categories; **`SECURITY_CRITICAL_WAIVER` and `DESTRUCTIVE_BREAKING_CHANGE` MUST ALWAYS route to `DEFERRED_HUMAN`**.
   - When `curia` is absent, default to `defer` (`DEFERRED_HUMAN`, continue autonomously) unless `--on-missing-curia ask` was set.
   - Persist every verdict with `convergence_loop_ctl.py record-decision ...`. Reversing a `LOCKED` verdict without a reproducible `override_poc` fails closed (`rc=42`, `LOCKED_DECISION_CONFLICT`).
   - `UNFIXABLE_ACCEPTED` findings MUST cite a `LOCKED` ledger `decision_ref` (never self-waived by the remediator).
3. **Step C — Deterministic Wave & Stopping Check (`decide`):**
   - Severity waves: remediate **`CRITICAL`/`HIGH`** (+ real-world proofs) first -> **`MEDIUM`** next -> at most **`1` bounded `LOW` pass** once `CRITICAL`/`HIGH`/`MEDIUM == 0`.
   - Terminal states: `CONVERGED` (`0` open findings), `STABLE_RESIDUAL` (`0` open `CRITICAL`/`HIGH`/`MEDIUM` with only ledger-approved residuals / post-LOW-cap suggestions), `MAX_ROUNDS`, `CYCLE_DETECTED` (`rc=42`), or `STOP_FAILED` (`rc=1`).
4. **Step D — Remediation, Serialized Docker QA, Docs & Local Commit:**
   - Fix only the active severity wave in disjoint file partitions (`0` Docker in parallel subagents). Never close a functional finding with a shallow mock/exit-0 test (`REAL_BEHAVIOR_GAP`).
   - Coordinator serially executes Rule Zero Docker QA (`run_ephemeral_qa` / `make`), updates docs (`CHANGELOG` with traceable Keep a Changelog blocks citing files, root cause, impact & verification — `0` links to ephemeral handoff files; `TESTING`; spec conformance matrix; Graphify AST), runs `certify_11x_gate`, and records **structured atomic local `git commit`s** (4-field body: `Why / Root cause`, `Changes`, `Impact / Breaking`, `Verified`, separating product fixes/tests from QA-11X scaffolding).
   - Run `convergence_loop_ctl.py record-round ...` (checks **4-layer anti-ping-pong**: `tree_sha`, `blob_sha` on code/config, exact `hunk_reversal` without `override_poc`, and `OPEN -> FIXED -> OPEN` oscillation; excludes docs/changelog/manifest/`QA_11X_HANDOFF.md` from churn false positives) followed by `convergence_loop_ctl.py decide`.
5. **Step E — Rollback & Retry Discipline:**
   - On **`CYCLE_DETECTED` (`rc=42`)**: revert that round cleanly (`git reset --hard <prev-commit>`), render `final-report.md`, and **HALT immediately (`0` retries)**.
   - On technical **`FAILED_ROUND`** (broken tests / `certify` failure): revert dirty changes cleanly back to previous commit, call `convergence_loop_ctl.py record-failed-round --reason ...`, and allow **at most `1` bounded retry** before halting (`STOP_FAILED`) while preserving all prior clean round commits on `qa-11x/converge-<run-id>`.
6. **Step F — Final Closure (Enriched Report & Strictly Opt-In Handoff):**
   - Render enriched `final-report.md` (`convergence_loop_ctl.py render-report --final`), containing TL;DR (`< 10` lines), Commit Map (`Product Fix | Tests | QA-11X Scaffolding`), consolidated findings, partitioned changed files, and Decision Ledger.
   - **Strictly Opt-In Tracked Handoff:** ONLY when explicitly requested by the user (e.g., delivering the branch to a third party without a PR), pass `--write-handoff` (default `docs/QA_11X_HANDOFF.md`, customizable via `--handoff-out`, overwritable in place, `SEC-06` redacted, `0` files written outside `.agents/artifacts/` when omitted) and commit it cleanly on `qa-11x/converge-<run-id>`.
   - Run `clean_workspace_11x(dry_run=false)` (preserves `.agents/artifacts/convergence/` and `.agents/.cache/convergence_state.json`), and present branch `qa-11x/converge-<run-id>`, commits, and `DEFERRED_HUMAN` items for human review/push decision.

---

## 4. Rationalization Prevention (Convergence Discipline)

| Excuse | Reality |
| :--- | :--- |
| "Coverage is >= 95% and linters pass, so the repo is clean" | Static coverage misses cross-file contradictions, compose/syslog regressions, and mock-only tests; always run the 8-axis real-world audit. |
| "I can skip re-scanning untouched folders on Round 2 to save time" | Cross-file regressions hide outside the immediate diff; every round scans 100% of repository files with a fresh-context auditor. |
| "This bug is hard, let's mark it `UNFIXABLE_ACCEPTED` and converge" | `UNFIXABLE_ACCEPTED` fails closed (`rc=2`) without verifiable evidence and a `LOCKED` `curia`/human ledger verdict. |
| "Let's update the spec/CHANGELOG to match the buggy code in Phase 0" | Anti-Bug-Certification forbids weakening specs/changelog; mismatches become `CRITICAL`/`HIGH` findings in Round 1. |
| "Two subagents can run Docker tests in parallel to finish faster" | Rule Zero mandates `QA_MAX_CONCURRENT_CONTAINERS=1`; subagents take strictly serialized turns via the coordinator. |
| "All 5 rounds converged, let's push the branch automatically" | `QA-GIT-GATE-01` strictly forbids automatic `git push`; stop at local certified commits and report for human approval. |

> **Sibling 11X Ecosystem Docs:** For canonical cross-project references (`QA-11X`, `Ops-11X`, `mygit`, frozen schemas), consult `https://docs-11x.tecnoconsultores.net/llms.txt` (`<= 4 KB` index; portal `https://docs-11x.tecnoconsultores.net/`, ES `/es/`) first.
