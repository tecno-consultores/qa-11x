<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Strict AI Token Economy (`QA-AI-TOKEN-ECON-01`)

> Applies transversely to every QA-11X CLI, wrapper, validator, MCP server, and AI documentation surface (`SPEC-ECOSYSTEM-AI-TOKEN-ECONOMY`). Complements `QA-CLI-DUAL-UX-01` (human `--help` + deterministic `--json`).

## 1. Pass-Quiet / Fail-Verbose Bounded Output

- **`PASS` (`exit 0`):** Emit `1–3` human lines or compact minified `--json` `<= 2048 B` (`summary-first` by default; full arrays behind `--full` / `--full-json` or `--limit 0`).
- **`FAIL` (`exit 1`):** Emit only actionable findings (`file:line`, `rule_id`, 1-line remediation) bounded to `--limit` (default `15–20` items) so default `FAIL --json <= 8192 B`.
- **Overflow Contract:** Whenever findings or items exceed `--limit`, truncate stdout cleanly and emit `"truncated":true,"remaining":N` plus `"report_path"` pointing to the full on-disk artifact under `.agents/.cache/` (never dump raw SARIF, SBOM, OSCAL, or raw logs to `stdout`/MCP).

## 2. Compact JSON & Zero-Noise Hygiene

- Serialize CLI `--json` stdout strictly minified (`separators=(",", ":")` in Python, `JSON.stringify(obj)` in Node/TS; never pretty-print stdout JSON).
- Strip all ANSI escape sequences (`\x1b[...]`) and honor `NO_COLOR=1` whenever `!isatty(stdout)` or `--json` is active.
- Emit zero ASCII banners, progress spinners, or decorative prose on `stdout` in `--json` mode.
- Preserve bit-for-bit on-disk schema & determinism contracts (`bundle-manifest.json`, `oscal-assessment-results.json`, `fleet.lock.json`, `pr_verdict_attestation.json`, `mutation_summary.json`, `sarif-baseline.json`).

## 3. Lean MCP `tools/list` Surface

- Enforce hard tool-count ceilings: `@sinfallas/mcp-qa-11x = 20` canonical tools, `@sinfallas/qa-11x-ui = 1` model-visible tool (`+ 5` `app_*` loaders).
- Enforce per-schema description caps so `tools/list` never inflates every LLM turn:
  - Every tool `description <= 160` characters.
  - Every parameter `description <= 80` characters (delegate prose/examples to `references/*.md`).
- Byte budgets verified in automated tests:
  - `mcp-qa-11x` `--toolset=full`: `<= 22,528 B` (`--toolset=core`: `<= 14,336 B`).
  - `qa-11x-ui`: `<= 4,096 B`.
- Recompute `mcp_tools_catalog_sha256` via `python3 scripts/generar-manifiesto.py` after any `tools-catalog.json` update.

## 4. Progressive AI Documentation Budgets

- Root `llms.txt <= 4096 B` across all `10/10` repositories (dense English index for AI agents: CLI subcommands, `--json` flags, exit codes, schemas; move long narrative to `llms-full.txt`).
- Root `AGENTS.md <= 8192 B` across all `10/10` repositories (`_budgets.py` constants unchanged).
- Deep operational guides live on-demand in `.agents/skills/qa-11x-architect/references/*.md`.

## 5. Offline Verification Gates (`tests/lab/` + `qa-11x-lab`)

Every satellite `make qa-lab` and `qa-11x-lab` runs offline (`--network none`, `$0`, Zero-Footprint) assertions checking:
1. `PASS --json <= 2048 B` and `0` ANSI escape sequences (`\x1b[`).
2. Synthetic massive `FAIL --json <= 8192 B` with `truncated: true` and `remaining > 0`.
3. Root `llms.txt <= 4096 B` and `AGENTS.md <= 8192 B`.
4. MCP `tools/list` byte caps and `<= 160c` tool / `<= 80c` parameter caps.

## 6. Optional Token-Efficient Git CLI (`mygit-cli` >= 2.0.0; `--workers` >= 2.2.0)

- **Detection & Opt-In Install (User Approval Mandatory):**
  1. Check availability once per session: `command -v mygit && mygit capabilities --json`.
  2. If `mygit` is missing, **NEVER install it silently**. Ask the user once for explicit permission to install `mygit-cli` from PyPI (`https://pypi.org/project/mygit-cli/`):
     - Preferred isolated install: `uv tool install mygit-cli` or `pipx install mygit-cli` (zero external runtime deps, Python 3.11+).
     - Alternative on Ubuntu 24.04/26.04: `sudo add-apt-repository -y ppa:sinfallas/stuff && sudo apt update && sudo apt install -y mygit`.
     - If the user declines, fall back silently to standard `git` without asking again.
- **When `mygit` is available, prefer `--json` commands over verbose raw `git` output:**
  - Repo orientation (1 call `<= 4 KB`, replaces `status`/`branch`/`remote`/`stash`/`log`): `mygit context --recent 5 --with-diff-stat --json`
  - Inspect diffs (skips lockfiles & binaries, strict byte cap): `mygit diff-summary --json` (or `--staged` / `--base <ref>`)
  - Compact history: `mygit log-compact -n 10 --json`
  - Multi-repo workspace overview: `mygit status-all --only-dirty --json` (add `--workers 4` only when `"--workers"` appears in `status-all.flags` from `mygit capabilities --json`, `mygit-cli >= 2.2.0`)
  - Parallel subagent worktrees: `mygit wt create <branch> --base <ref> --json`, `mygit wt list --json`, `mygit wt clean --merged --json`
- **Guardrails & `QA-GIT-GATE-01` Compliance:**
  - Export `MYGIT_READ_ONLY=1` for read-only/research subagents (blocks all mutations with exit code `6`).
  - Because `mygit up` commits **and pushes**, keep local-only commits with `git commit` per `QA-GIT-GATE-01`; use `mygit up "<msg>" --staged --quiet-ok --json`, `mygit push --quiet-ok --json`, or `mygit mirror sync --quiet-ok --json` **only when the user explicitly requests pushing/mirroring**.
  - On exit code `6` (guardrail blocked), stop and report to the user; never pass `--allow-risky`, `--allow-protected`, `--force`, or `--yes` without explicit authorization.
