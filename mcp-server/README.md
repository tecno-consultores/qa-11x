<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](https://github.com/tecno-consultores/qa-11x/blob/main/mcp-server/README.es.md)

# `@sinfallas/mcp-qa-11x` — Official MCP Server & Skill Installer for qa-11x

[![npm version](https://img.shields.io/npm/v/%40sinfallas%2Fmcp-qa-11x)](https://www.npmjs.com/package/@sinfallas/mcp-qa-11x)
[![Node.js >=24](https://img.shields.io/badge/node-%3E%3D24.0.0-brightgreen)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/tecno-consultores/qa-11x/blob/main/mcp-server/LICENSE)
[![QA-11X MCP server](https://mcprush.com/badge/qa-testing-blueprints-qa-11x-mcp/compact.svg)](https://mcprush.com/to/qa-testing-blueprints-qa-11x-mcp?ref=badge)

**Stop AI Slop, Broken Mocks & Host Pollution — Ephemeral Docker QA, AST Blast-Radius & DevSecOps Shield for 28 AI Coding Agents.**

Official Model Context Protocol (**MCP**) server and zero-friction CLI installer for [**qa-11x (QA-11X v3.30 — v3.30.0)**](https://github.com/tecno-consultores/qa-11x).

Designed for AI coding agents (**Google Antigravity**, **Claude Code / Desktop**, **Cursor**, **Windsurf**, **OpenAI Codex CLI**, **VS Code Copilot**, **Hermes Agent**, **OpenCode**, and **28 agents**) to onboard repositories in **< 30 seconds**, audit **20 MCP tools**, query **13 cryptographic `blueprint://*` resources** (11 static URIs + 2 URI templates), and enforce **Rule Zero** (zero host contamination via pre-baked non-root ephemeral Docker containers serialized under `QA_MAX_CONCURRENT_CONTAINERS=1`), **DISA ASD STIG V6R5**, **OWASP ASVS 5.0**, **FINOS CALM**, and **Dual-Mode AI Evals** without cloning the full blueprints repository.

---

## ⚡ 30-Second Quickstart & CLI Subcommands

### 0. Instant Read-Only Preview (Zero Files Written)
```bash
npx -y @sinfallas/mcp-qa-11x@latest audit --mode all --fail-on none --share
npx -y @sinfallas/mcp-qa-11x@latest blast-radius --git-signals
npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run
```

### 1. Zero-Friction Project Onboarding (`quickstart`)
```bash
npx -y @sinfallas/mcp-qa-11x@latest quickstart
# Optional progressive tiers, language & CI scaffold:
npx -y @sinfallas/mcp-qa-11x@latest quickstart --tier standard --lang en --agents auto --ci github
```

### 2. Full Thin-Repo Skill & Connector Sync (`install-skill`)
```bash
# Install global skills, operational scripts, and thin AGENTS.md connector (auto-detects IDEs):
npx -y @sinfallas/mcp-qa-11x@latest install-skill --init-agents --include-scripts --reconcile
```

### 3. Upgrade MCP & Clean Repositories (`upgrade` / `reconcile-agents`)
```bash
# Clean stale @sinfallas/mcp-qa-11x caches + re-sync global skills (then reload MCP in your IDE):
npx -y @sinfallas/mcp-qa-11x@latest upgrade
# All-in-one on a single repo (caches + skills + .agents/ dedupe + scripts + AGENTS.md):
npx -y @sinfallas/mcp-qa-11x@latest upgrade --dir /path/to/repo --reconcile --include-scripts --init-agents
# Batch governance cleanup across multiple repos (dry-run by default; add --apply --prune-bridges to write):
npx -y @sinfallas/mcp-qa-11x@latest reconcile-agents --scan-workspaces ~/path/to/repos
```
See Step 3 in [`docs/agent-setup.md`](https://github.com/tecno-consultores/qa-11x/blob/main/docs/agent-setup.md) for the full upgrade, multi-repo cleanup, and 3-level workspace sanitation guide.

> **Prerequisites:** **Node.js `>= 24.0.0`** and an active **Docker Engine** (**mandatory physical prerequisite** under `Rule Zero`: `mcp-qa-11x doctor` fails hard with `exit 1` if the Docker daemon is missing or stopped, and any delegated external CLI scanner such as `Semgrep`, `Trivy`, or `CodeQL` runs strictly inside non-root ephemeral containers `--rm --restart=no --network none` serialized under `QA_MAX_CONCURRENT_CONTAINERS=1`).

### Supported Environments & Frameworks (At a Glance)

Verify auto-detection on your repository in 10 seconds with `npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run`:

- **Python Backend (`sinfallas/base-python-uv`):** FastAPI (async + PostgreSQL 17 FORCE RLS + Alembic), Pytest, Django / DRF (ORM & route parity), and Flask (Blueprint & route parity).
- **Node.js / TypeScript Backend (`sinfallas/base-node-ionic`):** Express.js, Fastify, NestJS, Koa, and Hono (**HTTP/OpenAPI**; excludes typed RPC `hc<AppType>()`).
- **Frontend & SSR (`sinfallas/base-node-ionic`):** Vue 3, Nuxt 3–4 / Nitro (`server/api/**` + SSR hydration), React, Next.js (App Router / RSC), Angular, and SvelteKit.
- **Enterprise & Systems:** PHP 8.2–8.5 (Laravel & Symfony), C# / .NET 10–11 (ASP.NET Core + EF Core), Java 21/25 (Spring Boot, Maven & Gradle), Go 1.26/1.27, and Rust Stable.
- **Mobile & DevOps:** Flutter 3.50 / Dart, Native/Hybrid Mobile (Android/iOS/Ionic/RN via Appium 3 + WDIO v9), and Bash / POSIX (`BATS-core`, `ShellCheck`, `kcov`).
- **Agentic AI & Prototype Rescue (`sinfallas/base-python-uv`):** Offline `$0` trace adapters & SAST guardrails (`SEC-03`/`SEC-07`) for LangChain, LangGraph, LlamaIndex, CrewAI, and AutoGen (plus on-demand DeepEval / Promptfoo red-teaming), and 5-stage Vibe-Rescue (Bolt.new, Lovable, v0, Replit).
- **Any Other Stack (`--tier starter`):** Even without a dedicated blueprint, any Git repository with Docker gets secret scanning, Trivy IaC/FS, 48 static STIG/OWASP rules, Graphify AST blast-radius, FINOS CALM validation, and `QA-GIT-GATE-01`.

Available CLI commands & flags (**14 CLI subcommands**):
- `quickstart [dir] [-T|--tier starter|standard|enterprise] [--lang|-l auto|en|es] [--agents|-a auto|all|<csv>] [--ci github|none] [--governance-docs <csv|all|core>] [--decline-governance-docs <csv>] [--bilingual-mirrors] [--force|-f] [--dry-run] [--json] [--help|-h]` — Auto-detects stack (FastAPI, Python / Pytest / Django & DRF / Flask, Node — Express.js / Fastify / NestJS / Koa / Hono HTTP/OpenAPI, Vue 3 / Nuxt 3–4 Nitro, React / Next.js App Router / Angular / SvelteKit, PHP / Laravel & Symfony, Bash, Mobile, AI Evals — LangChain / LangGraph / LlamaIndex / CrewAI / AutoGen, Vibe, .NET, Java, Go, Flutter, Rust), prompts for tier on interactive TTY (defaulting to `standard` non-interactively), writes `.qa-11x.json` v3, scaffolds QA-11X configs, and optionally generates contextual governance templates without overwriting existing files.
- `install-skill` (alias: `install`) `[--target|-t auto|workspace|antigravity|gemini-cli|claude|cursor|windsurf|codex|hermes|opencode|copilot|agents|all] [--lang|-l auto|en|es] [--agents|-a auto|all|<csv>] [--project-path|--dir|-p <dir>] [--init-agents] [--include-scripts] [--reconcile] [--dry-run] [--help|-h]` — Defaults to `--target auto` and `--lang auto` when `--init-agents` is set; runs in safe global `$HOME` mode when invoked from `$HOME` without explicit `--project-path`/`--dir`/`-p` (installing global skills only and skipping project writes, while explicit `-p ~`/`--dir ~` stays blocked by `SEC-PATH-01`).
- `init-agents` (alias: `init-agents-md`) `[dir] [--project-path|--dir|-p <dir>] [-T|--tier starter|standard|enterprise] [--lang|-l auto|en|es] [--agents|-a auto|all|<csv>] [--governance-docs <csv|all|core>] [--decline-governance-docs <csv>] [--bilingual-mirrors] [--dry-run] [--help|-h]` — Defaults to `--lang auto` (*Dynamic Language Mirroring*), persists explicit tier & governance decisions in `.qa-11x.json` v3, and scaffolds contextual governance templates non-destructively.
- `reconcile-agents [dir] [--project-path|--dir|-p <dir>] [--scan-workspaces <dir>] [--apply] [--prune-bridges] [--allow-dirty] [--dry-run] [--json] [--help|-h]` — Deduplicates global rules/skills out of `.agents/` and isolates domain rules with backups.
- `tms-sync --mode <inventory|push-results|pull-stories> --provider <jira|zephyr|xray|github-issues> [--target-dir <dir>] [--junit-xml <path>] [--base-url <https://...>] [--project-key <key>] [--issue-key <key>] [--test-execution-key <key>] [--repo <owner/repo>] [--required-keys <k1,k2>] [--timeout-ms <ms>] [--dry-run|--live] [--json] [--help|-h]` — Normalizes JUnit XML results into enterprise TMS payloads or pull/inventory traceability reports.
- `doctor` (alias: `status`) `[dir] [--project-path|--dir|-p <dir>] [--fleet-lock <path>] [--offline] [--verbose] [--json] [--lang|-l en|es] [--help|-h]` — Inspects active binary origin, `~/.npm/_npx` caches, global skills stamps, IDE MCP configs across all 21 local MCP clients (compact mode summarizes undetected connectors/IDEs and prints actionable `Next steps:`; pass `--verbose` for the exhaustive list), Antigravity (`~/.gemini/antigravity/mcp_config.json` + `~/.gemini/config/mcp_config.json` fallback), VS Code `mcp.json`, Gemini CLI `~/.gemini/settings.json`, multi-OS Claude Desktop `claude_desktop_config.json`, Claude Code `~/.claude.json`, Cursor, Windsurf, Codex `~/.codex/config.toml` TOML, Hermes `~/.hermes/mcp.json` / `~/.hermes/config.yaml` YAML, OpenCode `~/.config/opencode/opencode.json`, Zed `~/.config/zed/settings.json`, Cline, Roo Code, Kilo Code, Amazon Q, JetBrains Junie, Devin, Augment, Trae, Continue.dev, and Block Goose, project readiness (or global `$HOME` scope when `cwd == $HOME` without explicit dir, while keeping `-p ~`/`--dir ~` blocked), optional offline `@sha256:` image digest parity against `qa-11x-fleet-sync` `fleet.lock.json` (`--fleet-lock <path>`), and Docker daemon.
- `upgrade` (alias: `cache-clean`) `[--cache-only] [--reconcile] [--include-scripts] [--init-agents] [--project-path|--dir|-p <dir>] [--target|-t <env>] [--offline] [--dry-run] [--json] [--lang|-l en|es] [--help|-h]` — Surgically removes only `@sinfallas/mcp-qa-11x` entries in `~/.npm/_npx` plus `~/.cache/qa-11x-blueprints`, reconciles `.agents/` governance (`--reconcile`), optionally updates local `.agents/scripts/` (`--include-scripts`) and `AGENTS.md` (`--init-agents`), and re-syncs global skills (`cache-clean` runs with `--cache-only`).
- `certify [dir] [--project-path|-p <dir>] [--strict] [--require-lint-evidence|--no-require-lint-evidence] [--require-unit-evidence|--no-require-unit-evidence] [--require-red-green-evidence|--no-require-red-green-evidence] [--allow-unmerged-examples] [--release-gate] [--junit-xml <path>] [--offline] [--json] [--share] [--badge] [--lang|-l en|es] [--help|-h]` — Runs the headless 11X gate requiring both fresh `lint` and `unit` evidence on dirty code trees by default (`verification-before-completion`; pass `--no-require-lint-evidence` / `--no-require-unit-evidence` to opt out, `--require-red-green-evidence` or `.qa-11x.json` `"requireRedGreenEvidence": true` to opt into cryptographic `RED -> GREEN` transition verification on the current `HEAD`, `exit 20` on `--strict` skipped checks with inline remediations and `passed | failed | skipped` counts) plus federated `.agents/.cache/sarif/*.sarif` ingestion, optional Release Readiness gate (`exit 30` on `NO_GO`), and opt-in `--share` Agentic Health Scorecard or `--badge` shields.io Markdown snippet (preserving Pass-Quiet by default).
- `audit [dir] [--project-path|-p <dir>] [--mode|-m security|pyramid|vibe|calm|all] [--format|-f text|json|sarif] [--json] [--sarif] [--fail-on critical|high|medium|any|none] [--include-examples] [--strict-ignore-triggers] [--max-findings <n>] [--architecture-path <rel>] [--profile auto|generic|qa-11x-self] [--share] [--badge] [--lang|-l en|es] [--help|-h]` — Executes deterministic Zero-LLM static audits (including `confidence` levels, audited `qa-11x-ignore <RULE>: <reason>` suppressions with expiry/ticket debt tracking, and external SARIF ingestion) with Pass-Quiet text, JSON, SARIF v2.1.0, or opt-in `--share` Scorecard / `--badge` shields.io output.
- `blast-radius [symbol] [--symbol|-s <symbol>] [--project-path|-p <dir>] [--changed-since <ref>] [--auto-build] [--refresh] [--git-signals] [--max-tokens <n>] [--max-items <n>] [--json] [--lang|-l en|es] [--help|-h]` — Inspects bidirectional AST impact, git churn/coupling signals (`--git-signals`), and differential PR routing (`DOCS_ONLY` | `MICRO_CHANGE` | `FULL_11X`).
- `mcp-config [--client|-c auto|antigravity|claude-code|claude-desktop|cursor|vscode|windsurf|codex|gemini-cli|hermes|opencode|zed|cline|roo-code|kilo-code|amazon-q|jetbrains-ai|devin|augment|trae|continue|goose|all] [--toolset core|auto|full] [--print] [--install] [--pin-version|--latest] [--dry-run] [--json] [--lang|-l en|es] [--help|-h]` — Prints or safely merges `mcpServers`/`context_servers`/`mcp` JSON/TOML/YAML configs pinned to the active version (`@sinfallas/mcp-qa-11x@<version>`) by default (use `--client auto` to target only locally detected IDEs, `--latest` to opt into the floating tag, and `--toolset core|auto` to reduce exposed tool schemas) across all 21 local MCP clients with `.11x-backup` (`0600`) or native IDE CLI commands.
- `completion <fish|bash|zsh>` (or `--shell <fish|bash|zsh>`) `[--lang|-l en|es] [--help|-h]` — Emits native shell autocompletion scripts for `mcp-qa-11x` generated from the single declarative CLI catalog (`commandCatalog.ts`).
- `uninstall [--scope project|global|all] [--project-path|--dir|-p <dir>] [--agents|-a auto|all|<csv>] [--clients|-c auto|all|<csv>] [--dry-run] [--no-backup] [--json] [--lang|-l en|es] [--help|-h]` — Surgically removes QA-11X delimited connector/bridge blocks, global canonical skills + `.qa-11x-version` stamps, and `qa-11x` MCP entries across JSON/TOML/YAML client configs (with `.11x-uninstall-backup` `0600` backups and manual notices for CLI clients).
- `diagnose-session [--transcript <path>] [--discover] [--redact skeleton|evidence|full] [--export-dir <dir>] [--json] [--lang|-l en|es] [--help|-h]` — Audits local AI session transcripts across 5 deterministic forensic dimensions (`skill_timeline`, `rule_zero_violations`, `repeated_work`, `token_and_turn_stats`, `plan_and_evidence_gaps`) with `path:line` citations and consent-gated `0600` redacted bundles (`skeleton` | `evidence` | `full`).
- `[--stdio] [--toolset core|auto|full]` — Explicitly forces raw JSON-RPC listener over `stdio` (`QA_FORCE_STDIO=1` also forces headless `stdio`; `QA_11X_TOOLSET=core|auto|full` selects the active toolset profile).
- `--version` / `-v` `[--verbose|--json]` | `--help` / `-h` `[--lang|-l en|es]` (`QA_OUTPUT_LANG`) — Prints active SemVer or bilingual EN/ES CLI help governed by `--lang` / `QA_OUTPUT_LANG` (Spec 19 English default). Supported globally and per subcommand without writing or fetching.

> **Interactive Terminal Guard (`QA-CLI-TTY-01`):** Invoking `npx -y @sinfallas/mcp-qa-11x@latest` directly in an interactive terminal (`process.stdin.isTTY`) prints usage options, syncs global skills safely, and exits cleanly with `exit(0)` in `< 5s` instead of hanging `stdin`. Non-TTY IDE pipes launch the MCP `stdio` server automatically.

---

## 🔌 IDE & AI Agent Registration

* **Claude Code CLI:**
  ```bash
  claude mcp add -s user qa-11x -- npx -y @sinfallas/mcp-qa-11x@latest
  ```
* **VS Code / Copilot:**
  ```bash
  code --add-mcp '{"name":"qa-11x","command":"npx","args":["-y","@sinfallas/mcp-qa-11x@latest"]}'
  ```
* **Antigravity (`~/.gemini/antigravity/mcp_config.json`, fallback `~/.gemini/config/mcp_config.json`) / Cursor (`~/.cursor/mcp.json`) / Claude Desktop (`claude_desktop_config.json` multi-OS) / Windsurf (`~/.codeium/windsurf/mcp_config.json`) / Hermes (`~/.hermes/mcp.json` vs `~/.hermes/config.yaml` YAML) (`mcpServers` JSON):**
  ```json
  {
    "mcpServers": {
      "qa-11x": {
        "command": "npx",
        "args": ["-y", "@sinfallas/mcp-qa-11x@latest"]
      }
    }
  }
  ```

* **Auto-generate or safely merge client configs (`mcp-config`):**
  ```bash
  npx -y @sinfallas/mcp-qa-11x@latest mcp-config --client auto --install
  # Or target a specific client / preview all supported IDE/CLI snippets:
  npx -y @sinfallas/mcp-qa-11x@latest mcp-config --client all --print --pin-version
  ```

See the full 28 client setup matrix in [`docs/agent-setup.md`](https://github.com/tecno-consultores/qa-11x/blob/main/docs/agent-setup.md). Official MCP Registry metadata is defined in [`server.json`](https://github.com/tecno-consultores/qa-11x/blob/main/server.json) (`io.github.tecno-consultores/mcp-qa-11x`).

---

## 🛡️ Security & Lifecycle Runtime Guards (v3.30.0)

* **Fail-Closed `promptGuard` Interceptor:** Wraps `tools/call` across all 20 tools with Unicode `NFKC` canonicalization, zero-width / Trojan Source stripping, prompt-injection & `QA-GIT-GATE-01` (`git push` / `npm publish`) bypass blocking, and PII / secret redaction before dispatching handlers.
* **`SEC-PATH-01` Workspace Path Confinement (`QA11X_WORKSPACE_ROOTS`):** Validates `project_path`, `workspaceRoot`, `targetDir`, `outputDir`, and `projects` via `resolveSafeProjectPath`, blocking directory traversal (`..`), NUL bytes, symlinks outside allowed roots, critical system paths (`/`, `/etc`, `/usr`, ...), `$HOME`, and bare `os.tmpdir()`. Set `QA11X_WORKSPACE_ROOTS` (delimiter-separated paths) to authorize additional workspace roots outside `process.cwd()`.
* **Docker Anti-Saturation & CrashLoop Guardrails (`QA-DOCKER-LOOP-01`):** `run_ephemeral_qa` enforces an atomic cross-process FIFO slot lock (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`), passive Linux RAM (`< 12%`) and ACPI thermal (`>= 85°C`) guardrails (`exit_code = 75`, exempt from `BREAKER-42`), pre-flight CrashLoop detection (auto-stops workspace `restarting` containers; fails fast on foreign CrashLoops), and guaranteed Compose teardown on timeout/abort. `mcp-qa-11x doctor` reports `docker_health` (CrashLoops, custom bridge networks, NetworkManager `veth*` rule, temp/RAM).
* **`TaskStateGuard` & `Fail-Verbose` Diagnostics:** Bounds concurrent MCP tool execution capacity, isolates hung/broken tasks with explicit timeouts (`60s` standard / `>= 180s` heavy transfers), purges 0-byte failed transfer artifacts, bounds interactive TTY skill auto-sync (`< 5s` fail-open to `stderr`), and formats actionable Allure-ready `Fail-Verbose` reports (`diagnosticFormatter.ts`).
* **Offline & Local LLM A2A Card (`@sinfallas/mcp-qa-11x/agent-card`):** Supports air-gapped Ollama / vLLM evaluators and exposes the public ESM subpath export `@sinfallas/mcp-qa-11x/agent-card` (`package.json#exports` -> `dist/a2a/agentCard.js`, implemented in [`src/a2a/agentCard.ts`](https://github.com/tecno-consultores/qa-11x/blob/main/mcp-server/src/a2a/agentCard.ts), `v3.30.0`) as a **programmatic library module** (not exposed as a public MCP tool or resource over `stdio`).

---

## 🤖 15 Modular Skills (`< 20 KB` Token Budget)

Led by `qa-11x-architect` (`< 12 KB`), loading 14 specialized sub-skills on demand (standalone fast-entry points: **`qa-11x-vibe-rescue`** for AI prototype hardening, **`qa-11x-reverse-specs`** for zero-footprint multi-repo reverse specs, **`qa-11x-spec-driven`** for chat-to-spec `REQ-NNN` authoring & conformance, **`qa-11x-convergence-loop`** for sequential 8-axis full-repo convergence audits, and **`qa-11x-curia`** for multi-perspective odd-sized advisory panels with deterministic IRV + single `curia-arbiter` tie-breaking):
`qa-11x-architect`, `qa-11x-docker-certifier`, `qa-11x-devsecops-hardener`, `qa-11x-systematic-debugging`, `qa-11x-screenplay-builder`, `qa-11x-llm-evaluator`, `qa-11x-vibe-rescue`, `docker-trivy-keydb-hardening`, `graphify-ast-navigator`, `refactoring-ui`, JIT `tactical-patterns-11x` (`<= 2.5 KB`), `qa-11x-reverse-specs`, `qa-11x-spec-driven` (SDD/EARS forward authoring, deterministic spec-vs-code verification & `DRAFT` as-built backfill), `qa-11x-convergence-loop` (sequential 8-axis audit loop, real-world proof, Phase 0 triad, 4-layer anti-cycle & `curia` ledger), and `qa-11x-curia` (`3`/`5`-seat isolated read-only advisory panel, IRV tally, single anonymized `curia-arbiter`, `DRAFT`-only spec guard & loop ledger export).

---

## 🛠️ MCP Tools (20 Tools — QA-11X v3.30)

1. **`inspect_project_config`:** Inspects stack markers (`pyproject.toml`, `manage.py`, `package.json`, `angular.json`, `next.config.*`, `nuxt.config.*`, `svelte.config.*`, `composer.json`), `.qa-11x.json` v3 active tier & `tierConfirmedByUser`, `docker-compose.qa.yml`, `docker_daemon_required`, IDE `companion_mcps` discovery (including optional `persistent_memory` `engram` & non-blocking lean-profile advisories), test pyramid status, Graphify AST graph health, and non-destructive `standard_11x_readiness.governance_files` (8 core/contextual governance docs + `governance_onboarding_needed`).
2. **`fetch_blueprint_bundle`:** Streams requested blueprint files from GitHub/local mirror verifying SHA-256 checksums against `manifest.json`.
3. **`bootstrap_or_merge_11x`:** Scaffolds or merges `.example` QA configs, Dockerfiles, Make targets, and workflows safely with `.11x-backup` (`dry_run` defaults to `true`; pass `dry_run: false` to apply disk writes).
4. **`inspect_ast_blast_radius`:** Bidirectional and differential AST dependency lookup (`declaring_files`, callers, callees, `changed_since_ref` blast scope, risk level `LOW`/`MODERATE`/`HIGH`/`CRITICAL`) with optional Graphify rebuild (`auto_build_if_missing`).
5. **`clean_workspace_11x`:** 3-level safe sanitization using Alpine ephemeral fallback without `sudo`: purges Level-1 technical caches (`.pytest_cache`, `.angular`, `.svelte-kit`, `.next`, `.nuxt`, etc.), stops workspace `status=restarting` CrashLoop containers (`found_containers`/`removed_containers`), and prunes orphan Compose networks while **preserving human reports & Docker images by default** (`include_reports: true` / `deep_prune: true` for Levels 2–3).
6. **`audit_security_stig_owasp`:** Scans target files across **22 DISA ASD STIG V6R5 / OWASP ASVS 5.0 reference controls + 48 static scanner rules** (`SEC-01..SEC-17`, `SEC-CI-ACTION-REF`, `SEC-CI-INJECT-01`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `SEC-RSC-01`, `SEC-MOB-01`, `SEC-WS-PUBSUB-01`, `SEC-FAIL-CLOSED-HTTP`, `QA-*`, `QA-DOCKER-LOOP-01`, `QA-CONTRACT-SDK-01`, `QA-DOCKER-LOCK-01`, `QA-PLAYWRIGHT-PIN-01`, `QA-SSR-HYDRATION-01`, `QA-STRYKER-CFG-01`, `QA-IGNORE-EXPIRED`, `QA-IGNORE-NO-TRIGGER`, `QA-IGNORE-FORBIDDEN`, `QA-UI-I18N-01`, `UI-11X-01..03`) with `confidence` (`HIGH`/`MEDIUM`/`HEURISTIC`), auditable line-scoped `qa-11x-ignore` (`VALID`/`NO_TRIGGER`/`EXPIRED` debt tracking), federated SARIF `2.1.0` ingestion (`.agents/.cache/sarif/*.sarif`), configurable `max_findings`, `strict_ignore_triggers`, and optional `include_examples: true`.
7. **`run_ephemeral_qa`:** Executes any of the **16 QA stages** (`lint`, `unit`, `migration`, `integration`, `ci`, `parity`, `orphans`, `contracts`, `bdd`, `mutation`, `dast`, `e2e`, `perf`, `chaos`, `profile`, `all`) strictly inside serialized ephemeral Docker containers (`Rule Zero`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`), supporting TDD `expect_red`, auto-cleaning Level-1 caches on `PASSED` (`auto_clean_caches: true`, preserving human reports & Docker images), thermal/RAM (`exit_code=75`), CrashLoop pre-flight, Compose abort teardown, and `DOCS_ONLY` fast-path.
8. **`certify_11x_gate`:** Runs the **12 core checks + 13th opt-in cryptographic `RED -> GREEN` transition check** (`require_red_green_evidence` / `.qa-11x.json`) covering unmerged `.example`, secrets, JSON integrity, zero ignored test suites (`QA-GITIGNORE-TEST-01`), orphan UI/API (including Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI, Nuxt 3–4 / Nitro, Angular, Next.js App Router/RSC, SvelteKit, Django/DRF, Flask, Laravel, and Symfony), ORM/Alembic & Django migrations parity, AST topology, dual `lint`+`unit` evidence, STIG/OWASP + external SARIF, docs/manifest/Living Roadmap (`roadmapPolicy: "living"`)/active spec conformance (`verify_spec_conformance`, `SPEC-MISSING-01`, `requireFeatureSpecs`), plus version update checks, `strict` mode, and `allow_unmerged_examples` opt-in.
9. **`audit_test_pyramid_gaps`:** Audits projects against the 14 layers of the 11X pyramid (`L01`–`L14`, incl. `L14` Property/Stateful/Metamorphic/Fuzzing + `MG-05`/`MG-06` meta-gates), detecting 3-phase temporal gaps, dual refresh omissions, and informational feature spec coverage (`spec_coverage`, Just-In-Time `DRAFT` backfill recommendations without affecting `pyramid_score_pct`).
10. **`init_or_append_agents_md`:** Injects or updates idempotently bounded `AGENTS.md` / IDE connector blocks using `start/end` HTML markers, persists explicit `tier` and `governanceDocs` (`enabled` / `declined` / `legacy_preserved`) in `.qa-11x.json` v3, and scaffolds contextual governance templates (`governance_docs`, `decline_governance_docs`, `bilingual_mirrors`) non-destructively (`dry_run` defaults to `true`; pass `dry_run: false` to apply writes).
11. **`propose_skill_evolution_pr`:** Generates Dual-Consumer QA-escape evolution proposals (AI rules + MCP + EN/ES docs in `docs/01..05_*.md`), adhering to `QA-GIT-GATE-01` (`dry_run` and `prefer_offline_fallback` default to `true`).
12. **`reconcile_agents_governance`:** Deduplicates promoted global skills/rules out of consumer `.agents/` and isolates domain rules into `.agents/rules/domain_<project>_rules.md` (`dry_run` defaults to `true`; pass `dry_run: false` to apply changes).
13. **`validate_calm_architecture` *(v2.0)*:** Validates **FINOS CALM** JSON architecture-as-code schemas (`profile`: `auto` | `generic` | `qa-11x-self`), typed relationships, and upstream 6-node / 5-edge / 7-control 11X governance when targeting the QA-11X model.
14. **`evaluate_release_gate` *(v2.0)*:** Computes quantitative Release Readiness `GO` / `NO_GO` verdicts from 3 operational signals — JUnit XML test pass rate, observability telemetry (error rate %, p95/p99 latency, active incidents), and open defects / QA escapes (`open_blockers`, `open_criticals`, `qa_escapes`) — returning fail-closed `SKIPPED` in `smoke` mode.
15. **`evaluate_agent_trajectory` *(v2.0)*:** Evaluates multi-step AI agent tool trajectories offline (`AST-First` precedence, compilation/regeneration/hallucination rates, `QA-GIT-GATE-01` compliance, plus native `rawTrace`/`traceFormat` adapters for `LangChain`, `LangGraph`, `LlamaIndex`, `CrewAI`, and `AutoGen`) or via DeepEval in ephemeral Docker.
16. **`run_llm_red_team` *(v2.0)*:** Audits **OWASP LLM Top 10** promptfoo suites, `promptGuard` adversarial probes, and executes live Promptfoo red-teaming when provider credentials are present (`SKIPPED_MISSING_CREDENTIALS` fail-closed otherwise).
17. **`audit_vibe_prototype` *(v2.0)*:** Audits AI-generated prototypes (Bolt.new, Lovable, v0, Replit) for `VIBE-SEC-001..QA-005` risks (including `VITE_*`, `NEXT_PUBLIC_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, `REACT_APP_*`, `NG_APP_*`, `PUBLIC_*`, NestJS `@Post/@Put/@Patch/@Delete`, and `.svelte` client exposure), hardcoding, missing RLS/WORM, and `dryRun` remediation plans.
18. **`sync_enterprise_tms` *(v2.0)*:** Synchronizes bidirectional traceability (`inventory`, `push-results`, `pull-stories`) using JUnit XML against enterprise Test Management Systems (**Jira**, **Zephyr Scale**, **Xray**, **GitHub Issues**) with `TaskStateGuard` retry protection (`dryRun` defaults to `true`).
19. **`session_flight_recorder` *(v3.1 / v3.18)*:** Manages the atomic JSON Flight Recorder (`.agents/.cache/session_checkpoint.json` `0600` + optional `spec_path` binding -> deterministic `<= 40`-line `.agents/ACTIVE_TASK.md` projection + live Git cross-check via `save` | `recover` | `clear`, emitting a `SEC-06`-redacted `memory_handoff_hint` on `clear` for optional `engram` persistent-memory handoff while preserving the frozen `1.0` on-disk schema).
20. **`analyze_ecosystem_specs` *(v3.11 / v3.12 / v2.1)*:** Zero-footprint multi-project reverse-spec & integration analyzer (`detailLevel: "standard"|"deep"|"exhaustive"`, `generateSkeletons: true`, `generateOpenApi: "auto"|"always"|"never"`, `generateImpactExplorer: true`): discovers sibling projects across all **16 QA-11X stacks** (incl. `.NET/C#/EF Core/MAUI`, Java Spring Boot, Go, Flutter/Dart, Rust, IaC OpenTofu/Terraform + OpenAPI + `.env*`/`appsettings*.json`), builds read-only (`:ro`) Graphify AST graphs sequentially into `<outputDir>/.graphs/<slug>/`, extracts endpoints, DTO schemas, enums, realtime/async jobs, external SDKs, and AST-traced E2E UI/MAUI-to-model flows, conditionally emits deterministic OpenAPI 3.1 YAML (`<outputDir>/contracts/<slug>.openapi.yaml`) when no static spec or runtime Swagger exists, builds cross-repo impact artifacts across HTTP, shared DB tables, async queues, and realtime channels (`<outputDir>/ecosystem-impact.json` + 100% offline dual-mode `<outputDir>/impact-explorer.html`), detects 8 functional/AST inconsistency categories into `<outputDir>/ecosystem-inventory.json` (`2.1.0`), and pre-renders deterministic Markdown/Mermaid skeletons (`<outputDir>/.skeletons/00..05-*.skeleton.md`) strictly without vulnerability audits or writes inside client source repos.

---

## 📚 MCP Resources (13 Resources: 11 Static URIs + 2 URI Templates — QA-11X v3.30)

> **Surface Breakdown:** **11 static URIs** returned by `resources/list` + **2 URI templates** (`blueprint://{stack}/readme`, `blueprint://ui/refactoring-ui/{topic}`) returned by `resources/templates/list`.

1. **`blueprint://manifest`:** Real-time SHA-256 index (`manifest.json`) tracking blueprint artifacts across all supported stacks.
2. **`blueprint://core/philosophy`:** Level-11X 14-layer pyramid specification, Rule Zero, 10 Laws, and 11 Anti-Blindness UAT Rules.
3. **`blueprint://security/disa-owasp-22`:** Catalog of 22 DISA ASD STIG V6R5 and OWASP ASVS 5.0 reference controls + 48 static scanner rules.
4. **`blueprint://database/postgres-rls-worm`:** PostgreSQL 17 multi-transaction RLS (`after_begin`) + deterministic WORM audit chain (`seq_num` + `pg_advisory_xact_lock`).
5. **`blueprint://{stack}/readme` *(URI Template)*:** Operational QA guides across all **16 stacks**: `python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust`, and `iac`.
6. **`blueprint://ui/refactoring-ui/{topic}` *(URI Template)*:** Tactical UI design, `tabular-nums`, OKLCH WCAG 2.2 AA, dark mode, and Anti-JSDOM geometry guides.
7. **`blueprint://core/active-task-template`:** Canonical compact session diary template (`.agents/ACTIVE_TASK.md.example`, `<= 40` lines).
8. **`blueprint://core/cleanup-script`:** Canonical non-root Docker cleanup script (`limpieza.sh`) with Alpine fallback.
9. **`blueprint://core/roadmap-validator`:** Bidirectional consistency verifier (`.agents/scripts/verify_roadmap_consistency.py`).
10. **`blueprint://ai/evals-redteam` *(v2.0)*:** Dual-mode DeepEval & Promptfoo OWASP LLM Top 10 blueprint (with embedded offline fallback).
11. **`blueprint://mobile-appium/readme` *(v2.0)*:** Appium 3 / W3C + WebdriverIO Screenplay & biometric/permission QA blueprint (`mobile-appium/`).
12. **`blueprint://vibe-rescue/readme` *(v2.0)*:** 5-stage Vibe-to-Enterprise rescue blueprint, PostgreSQL 17 RLS/WORM templates, and `VIBE-*` hardening rules.
13. **`blueprint://skills/tactical-patterns-11x` *(v3.1)*:** JIT tactical design patterns (`<= 2.5 KB`, `CC <= 5`, `SonarJS <= 15`, `max-params: 4`, offline Port/Adapter, Transactional Outbox) with `?lang=es|en` and offline fallback.

---

> **Clean-Room E2E Verification (`example/` + `verify-v2.sh`):** Every release is certified in an ephemeral non-root Docker container (`./scripts/probar-mcp-example.sh` / `pnpm run test:example`), packing `@sinfallas/mcp-qa-11x` with `npm pack`, installing the `.tgz` into an isolated clean-room workspace in `/tmp`, and asserting **all 14 CLI subcommands** (`quickstart`, `install-skill`, `init-agents`, `reconcile-agents`, `tms-sync`, `doctor`, `upgrade`, `certify`, `audit`, `blast-radius`, `mcp-config`, `completion`, `uninstall`, `diagnose-session`), `QA-CLI-TTY-01`, all **13 resources** (11 static + 2 templates), **20 tools**, `promptGuard`, and hybrid `FastAPI + Vue 3` integration end-to-end before local certification.
