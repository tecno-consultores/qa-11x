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
