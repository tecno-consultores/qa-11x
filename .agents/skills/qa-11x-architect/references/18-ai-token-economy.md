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
