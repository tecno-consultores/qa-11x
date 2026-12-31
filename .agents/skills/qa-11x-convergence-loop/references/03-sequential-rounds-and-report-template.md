# Reference 03: Sequential Round Execution, 4-Layer Anti-Ping-Pong & Reports

> **ON-DEMAND PROGRESSIVE DISCLOSURE MODULE (`0` prompt overhead until loaded)**
> Defines exact CLI orchestration commands, subagent turns, rollback recovery, and Markdown report contracts.

---

## 1. End-to-End Deterministic CLI Loop (`convergence_loop_ctl.py`)

Execute inside ephemeral Python Docker (Rule Zero, `QA_MAX_CONCURRENT_CONTAINERS=1`):

```bash
# 1) Initialize run (fails closed rc=2 if Git tree is dirty unless --audit-only)
python3 .agents/scripts/convergence_loop_ctl.py init \
  --workspace . --run-id conv-20261227 --max-rounds 5 --json

# 2) Create dedicated convergence branch (skip if --audit-only)
git checkout -b qa-11x/converge-conv-20261227

# 3) Record Phase 0 triad baseline snapshot
python3 .agents/scripts/convergence_loop_ctl.py record-baseline \
  --workspace . --changelog-scope "Unreleased + last 3 releases" \
  --roadmap-status ALIGNED --active-spec docs/specs/features/<slug>.spec.md --json

# 4) Record any curia / human / deferred verdict into immutable LOCKED ledger
python3 .agents/scripts/convergence_loop_ctl.py record-decision \
  --workspace . --input .agents/tmp/verdict.json --json

# 5) After remediating active severity wave, certifying, and creating LOCAL git commit:
python3 .agents/scripts/convergence_loop_ctl.py record-round \
  --workspace . --findings-file .agents/tmp/round-01-findings.json \
  --wave CRITICAL_HIGH --json

# 6) Render per-round report & compute deterministic next action
python3 .agents/scripts/convergence_loop_ctl.py render-report --workspace . --round 1 --json
python3 .agents/scripts/convergence_loop_ctl.py decide --workspace . --json

# 7) At terminal state (CONVERGED | STABLE_RESIDUAL | MAX_ROUNDS | CYCLE_DETECTED | STOP_FAILED):
#    Default writes ONLY gitignored .agents/artifacts/convergence/<run-id>/final-report.md
python3 .agents/scripts/convergence_loop_ctl.py render-report --workspace . --final --json

# 7b) Strictly opt-in tracked handoff for third-party / direct-branch delivery (overwrites in place):
python3 .agents/scripts/convergence_loop_ctl.py render-report --workspace . \
  --final --write-handoff --handoff-out docs/QA_11X_HANDOFF.md --json
```

---

## 2. Subagent Concurrency vs Single-Agent Execution

| Phase | Multi-Subagent Host (e.g., Antigravity / Claude Code) | Single-Agent Host |
| :--- | :--- | :--- |
| **Audit (Read-Only, 100% files)** | Parallel read-only subagents partitioned by domain (source code, scripts/packaging, infra/compose/CI, tests/real-behavior, docs/specs) — **`0` Docker calls in parallel**. | Sequential domain-by-domain read-only pass across 100% of files with fresh file reads. |
| **Deterministic Checks (Docker)** | Single coordinator executes serialized Docker QA (`QA_MAX_CONCURRENT_CONTAINERS=1`). | Same serialized Docker execution (`1` container at a time). |
| **Remediation (Active Wave)** | Parallel editor subagents ONLY on strictly disjoint file sets (`0` Docker inside subagents); coordinator merges and runs serialized Docker verification. | Sequential edits on active severity wave, followed by serialized Docker verification. |
| **Round N+1 Auditor** | Always spawned as a **brand-new fresh-context subagent** reading only current repo + `baseline_intent` + Decision Ledger. | Explicitly re-read modified and surrounding files from disk without relying on prior-turn assumptions. |

---

## 3. 4-Layer Anti-Ping-Pong Detector (`rc=42`) & Rollback Rules

`convergence_loop_ctl.py record-round` automatically halts with **`exit 42` (`CYCLE_DETECTED`)** whenever any of 4 layers fires (excluding `CHANGELOG*`, `TESTING*`, `ROADMAP*`, `README*`, `AGENTS.md`, `manifest.json`, `llms*.txt`, `docs/**`, and `.agents/{artifacts,.cache}/**` to avoid doc-sync false positives):

1. **`TREE_SHA_CYCLE`:** Committed `HEAD^{tree}` SHA equals `initial_tree_sha` or any prior committed round's `tree_sha`.
2. **`BLOB_SHA_CYCLE`:** Any modified code/config file reverts to a `blob_sha` already seen in `baseline_file_blobs` or any earlier committed round `j < k`.
3. **`HUNK_REVERSAL`:** Computed from whitespace-insensitive diffs (`git show -w --unified=0`) preserving per-hunk symbol scopes (`@@ ... @@ <symbol>`) after cancelling same-commit relocated/re-indented lines and ignoring comments, pure punctuation (`}`, `});`, `};`, `;;`), isolated closing/control keywords (`fi`, `done`, `esac`, `else`, `try`, `finally`, `pass`, `return`), bare scalar `return`/`exit` literals, and bare single-identifier argument lines (e.g., `policy,`). Fires without `--override-poc` only on substantive reversals: re-adding `>= 2` non-trivial deleted lines from round `j < k`, performing a same-hunk/same-scope mutual single-line swap where the prior round's added lines do not survive as a preserved branch extension in the resulting commit file (`git show <commit>:<rel>`), reverting a same-scope pure deletion, or deleting a prior round's added substantive block with zero replacement.
4. **`FINDING_OSCILLATION` / `LOCKED_DECISION_CONFLICT`:** A finding fingerprint transitions `OPEN -> FIXED -> OPEN`, or a decision attempts to reverse a `LOCKED` ledger verdict without `--override-poc`.

### Mandatory Recovery Actions

- **`CYCLE_DETECTED` (`rc=42`):** Revert the offending round cleanly to the previous round's commit (`git reset --hard HEAD~1`), render `final-report.md`, and **stop immediately (`0` retries)**.
- **Technical `FAILED_ROUND` (broken tests / `certify_11x_gate` failure):** Revert dirty edits back to the previous clean commit (`git checkout -- .` / clean untracked files created by that round), run `convergence_loop_ctl.py record-failed-round --reason "<cause>"`:
  - `rc=0` (`retry_allowed: true`): allow **1 bounded retry** using the root-cause diagnosis.
  - `rc=1` (`STOP_FAILED`): halt immediately preserving all clean commits `1..N-1` on `qa-11x/converge-<run-id>`, render `final-report.md`, and hand off to human.

---

## 4. Artifact Locations, Enriched Final Report & Opt-In Branch Handoff

- **State (`0600`, gitignored):** `.agents/.cache/convergence_state.json` (stores optional `initial_commit_sha` captured at `init` for exact `base..HEAD` range extraction; protected in `clean_workspace_11x`).
- **Local Reports (`SEC-06` redacted, gitignored):**
  - `.agents/artifacts/convergence/<run-id>/round-01.md` .. `round-NN.md`
  - `.agents/artifacts/convergence/<run-id>/final-report.md` — consolidated dual Human + AI-Agent summary (`< 10`-line TL;DR, Commit Map classified into `Product Fix` / `Tests` / `QA-11X Scaffolding`, consolidated findings table, changed files partitioned across `Product Code & Config` / `Tests` / `QA-11X Governance & Tooling`, and Decision Ledger). Accepts optional `--base-ref <ref>` (fallback: `initial_commit_sha` -> `base_branch`).
- **Opt-In Tracked Branch Handoff (`--write-handoff`, strictly on-demand):**
  - Never written by default (`0` files created outside `.agents/artifacts/` unless `--write-handoff` is passed).
  - Writes/overwrites a single workspace-contained (`SEC-PATH-01`, no `..`, no symlinks), `SEC-06`-redacted file (default `docs/QA_11X_HANDOFF.md`, customizable via `--handoff-out`; excluded from anti-ping-pong churn) using the canonical 6-block + `< 10`-line TL;DR format (see `qa-11x-architect/references/16-harness-tools-and-worktrees.md` §3.3 for Thin-Repo usage).
  - **Zero Dead Links:** Keep `CHANGELOG.md` self-contained without linking to `docs/QA_11X_HANDOFF.md`, so external maintainers can safely delete the handoff (`git rm docs/QA_11X_HANDOFF.md`) before merging.
- **Final Handoff & Commits:** Use atomic Conventional Commits with 4-field bodies (`Why / Root cause`, `Changes`, `Impact / Breaking`, `Verified`) separating product fixes/tests from QA-11X scaffolding. Report branch `qa-11x/converge-<run-id>`, terminal status, commit SHAs, locked decisions, `UNFIXABLE_ACCEPTED` items with ledger refs, and `DEFERRED_HUMAN` items. Never execute `git push` without explicit human authorization (`QA-GIT-GATE-01`).
