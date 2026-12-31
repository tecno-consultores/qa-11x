# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# Cross-Harness Tool Map & Safe Git Worktree Guard (`qa-11x-architect`)

On-demand translation layer mapping QA-11X abstract workflow actions to concrete runtime primitives across supported AI harnesses, plus safe `git worktree` detection honoring `QA-GIT-GATE-01`.

---

## 1. Cross-Harness Action-to-Tool Mapping

| Abstract Action | Antigravity (`agy` / IDE) | Claude Code | OpenAI Codex | Cursor | Gemini CLI | Hermes / OpenCode |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Read file (40–80L)** | `read_file` (`StartLine`/`EndLine`) | `Read` | `read_file` / shell `sed -n` | `Read` | `read_file` | `read_file` / `read` |
| **Surgical edit** | `edit_file` | `Edit` | `apply_patch` | `StrReplace` | `replace` | `edit_file` / `edit` |
| **Run Docker / shell** | `run_command` | `Bash` | `shell` | `Shell` | `run_shell_command` | `terminal` / `bash` |
| **Checklist / plan progress** | `update_steps` or task artifact *(**NOT** `manage_task`, which manages background processes)* | `TodoWrite` | `update_plan` | `TodoWrite` | `write_todos` / `ACTIVE_TASK.md` | `ACTIVE_TASK.md` via `session_flight_recorder` |
| **Read-only subagent** | `invoke_subagent` (`TypeName: "research"`) | `Agent` / `Task` (read-only) | `spawn_agent` | `Task` | Subagent / single-pass audit | Subagent / single-pass audit |
| **Full-capability subagent** | `invoke_subagent` (`TypeName: "self"`, `Workspace: "share"` or `"branch"`) | `Agent` / `Task` | `spawn_agent` | `Task` | Single-agent sequential | Single-agent sequential |
| **Ask clarifying choice** | `ask_question` | `AskUserQuestion` | Direct concise question | Direct concise question | Direct concise question | Direct concise question |
| **MCP QA-11X tool** | `call_mcp_tool` (`ServerName: "qa-11x"`) | `mcp__qa-11x__*` | `qa-11x.*` | `qa-11x.*` | `qa-11x.*` | `qa-11x.*` |

> **Antigravity Warning:** `manage_task` operates on background shell tasks (`list`, `status`, `send_input`, `kill`)—never call it as a todo list. Use `update_steps` and `session_flight_recorder` (`.agents/ACTIVE_TASK.md`).

---

## 2. Safe `git worktree` Detection & Isolation Protocol

Before isolating feature work in a branch worktree, detect existing isolation first and avoid fighting native harness worktrees:

### Step 0 — Detect Linked Worktree vs. Submodule

```bash
GIT_DIR="$(cd "$(git rev-parse --git-dir)" 2>/dev/null && pwd -P)"
GIT_COMMON="$(cd "$(git rev-parse --git-common-dir)" 2>/dev/null && pwd -P)"
SUPERPROJECT="$(git rev-parse --show-superproject-working-tree 2>/dev/null || true)"
```

- **Submodule guard:** if `SUPERPROJECT` is non-empty, you are inside a Git submodule (not a worktree); treat as a normal checkout.
- **Already isolated:** if `GIT_DIR != GIT_COMMON` and `SUPERPROJECT` is empty, do **not** create a nested worktree; report the active branch (or detached HEAD) and proceed.
- **Normal checkout (`GIT_DIR == GIT_COMMON`):** ask explicit user consent before creating a new worktree, preferring native harness worktree capabilities (`Workspace: "share"`/`"branch"`, `EnterWorktree`, `--worktree`) before falling back to `git worktree add`.

### Closure Boundary (`QA-GIT-GATE-01`)

Regardless of normal checkout or worktree isolation:
1. Run `make certify` (`certify_11x_gate`) and `clean_workspace_11x(dry_run=false)` inside ephemeral Docker (`Rule Zero`).
2. Stop at a certified **local `git commit`** on the active branch.
3. **NEVER** auto-run `git push`, `gh pr create`, or destructive branch deletion without explicit operator authorization.

---

## 3. Hybrid `CHANGELOG.md` Contract, Structured Commits & Opt-In Branch Handoff

Use this discipline across `qa-11x-architect`, `qa-11x-convergence-loop`, and `qa-11x-vibe-rescue` (including Thin-Repos without local Python scripts) so external developers and non-QA-11X AI agents can review a pushed branch without reverse-engineering raw diffs.

### 3.1. Hybrid `CHANGELOG.md` Contract (`## [Unreleased]`, Always-On)

- **Language:** Match the target repository's `README.md` / `CHANGELOG.md` language (prompt override allowed; maintain 1:1 EN/ES mirrors in bilingual Spec 19 repos).
- **`MICRO_CHANGE` (`<= 3` files):** Add `1–2` concrete lines naming the affected file/module path and behavioral fix.
- **`FULL_11X` / Multi-File Remediations / Audit Branches:** Group entries under Keep a Changelog subsections (`### Fixed`, `### Security`, `### Changed`, `### Added`, `### Breaking Changes`), with **one traceable block per logical topic/module**:
  ```markdown
  ### Fixed
  - **Auth Session Refresh (`src/auth/refresh.ts`, `tests/auth.unit.ts`):** Expired refresh tokens previously fell through to a `500` error instead of revoking the session. Enforced fail-closed `401` expiry validation and atomic token revocation. Operational impact: none (`0` env/DB changes). Verified via `make test-unit` (`42/42` passing).
  ```
- **Zero Fragile Links:** Keep `CHANGELOG.md` 100% self-contained — **NEVER** link from `CHANGELOG.md` to ephemeral `docs/QA_11X_HANDOFF.md` so maintainers can `git rm docs/QA_11X_HANDOFF.md` before merging with `0` broken links.
- **Non-Blocking Gate Warning (`[CHANGELOG-DETAIL-01]`):** When `>= 4` productive/config code files change and `CHANGELOG.md` exists (exempt in `starter` when absent), `certify_11x_gate` (`warnings[]`) and `certify_task_completion.sh` Gate 10 (`⚠️ [WARN]`, `rc=0`) warn if `## [Unreleased]` lacks new entries, a Keep a Changelog subsection, or technical module/file references.

### 3.2. Structured Atomic Commits & Product vs. QA-11X Separation (Always-On)

- **Subject (`lefthook.yml` parity):** Conventional Commits (`feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert|security(scope): subject`, first line `<= 100` chars).
- **`MICRO_CHANGE`:** Descriptive scoped subject is sufficient.
- **`FULL_11X` / Multi-File / Audit Branches:** Use atomic commits with a compact **4-field body**:
  ```text
  fix(auth): revoke expired refresh tokens fail-closed

  Why / Root cause: refresh handler accepted stale tokens without expiry guard, causing 500s.
  Changes: src/auth/refresh.ts, tests/auth.unit.ts
  Impact / Breaking: None (existing active sessions unaffected).
  Verified: Docker unit suite (42/42 PASS, 98.2% branch coverage).
  ```
- **Product vs. QA-11X Separation (Third-Party Hygiene):** Always commit **product fixes and product tests** separately from **QA-11X governance/scaffolding files** (`AGENTS.md`, `.qa-11x.json`, `TESTING*.md`, `SECURITY*.md`, `docker-compose.qa.yml`, QA `Makefile` targets). This allows external maintainers to `git cherry-pick` product fixes cleanly or discard QA scaffolding without merge conflicts.

### 3.3. Opt-In Tracked Branch Handoff (`docs/QA_11X_HANDOFF.md`, Strictly On-Demand)

- **Activation Rule:** **NEVER create by default** on routine or owner-maintained repositories (`0` extra files). Create or overwrite `docs/QA_11X_HANDOFF.md` (customizable via `--handoff-out`) **ONLY** when explicitly requested by the user (*"generate handoff for external review/branch delivery"*) or when `--write-handoff` is passed to `convergence_loop_ctl.py render-report --final`.
- **Single Overwriteable Latest File:** Re-running handoff on a later audit branch overwrites `docs/QA_11X_HANDOFF.md` in place for the new `base..HEAD` delta so stale audit files never accumulate or mislead downstream AI agents.
- **Security Hygiene (`SEC-06` & `SEC-PATH-01`):** Redact all credentials, tokens, emails/private IPs, and host-local absolute paths; confine target path strictly inside the workspace (no `..`, no symlinks).
- **Canonical 6-Block + `< 10`-Line TL;DR Template (Human + Non-QA-11X Agent Readable):**

```markdown
# QA-11X Branch Handoff (`<base_ref>..<work_branch>`)

> **Ephemeral Delivery Guide (Safe to Delete or Overwrite):** Summarizes changes on `<work_branch>` relative to `<base_ref>`. Maintainers may keep it (subsequent opt-in handoffs overwrite it cleanly) or remove it before merging via `git rm docs/QA_11X_HANDOFF.md` (`0` broken links in `CHANGELOG.md`).

## 0. TL;DR (For Reviewers & AI Agents)
- **Range:** `<base_ref>..<work_branch>` | **Status:** `<status>` | **Generated:** `<YYYY-MM-DD>`
- **Summary:** `<1-2 line overview of what failed before and works now>`
- **Breaking Changes / Env / Migrations:** `None` (or explicit bullet)
- **QA-11X Scaffolding Added:** `Yes (isolated in dedicated commit)` / `None`

## 1. Commit Map (Product Fixes vs. Tests vs. QA-11X Scaffolding)
| Commit | Category | Summary |
| :--- | :---: | :--- |
| `<sha>` | `Product Fix` | `<subject>` |
| `<sha>` | `Tests` | `<subject>` |
| `<sha>` | `QA-11X Scaffolding` | `<subject>` |

## 2. Before vs. After (Product Fixes & Security Hardening)
| Symptom / Root Cause | Change Applied | Files |
| :--- | :--- | :--- |
| `<what failed before & why>` | `<concrete fix>` | `` `path/to/file` `` |

## 3. Tests Added/Updated & Reproducible Verification
- **Suites Updated:** `` `tests/...` ``
- **Commands Run (Rule Zero Docker):** `<exact reproducible commands + pass counts>`

## 4. QA-11X Support & Governance Files (Optional at Merge)
- Listed separately from product code so maintainers can keep or discard cleanly:
  - `` `AGENTS.md` ``, `` `.qa-11x.json` ``, `` `TESTING.md` ``, `` `docker-compose.qa.yml` `` (or `None`).

## 5. Operational Impact & Deferred / Not Checked
- **Operational Impact (`.env`, DB migrations, dependencies):** `None` (or exact action required).
- **Deferred / Accepted / Not Checked:** List any `DEFERRED_HUMAN`, `UNFIXABLE_ACCEPTED` (with ledger refs), or excluded runtime/path checks.
```
