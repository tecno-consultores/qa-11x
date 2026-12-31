<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](https://github.com/tecno-consultores/qa-11x/blob/main/mcp-server/README.md) · **Español (Espejo 1:1)**

# `@sinfallas/mcp-qa-11x` — Servidor MCP Oficial e Instalador de Skills de qa-11x

[![npm version](https://img.shields.io/npm/v/%40sinfallas%2Fmcp-qa-11x)](https://www.npmjs.com/package/@sinfallas/mcp-qa-11x)
[![Node.js >=24](https://img.shields.io/badge/node-%3E%3D24.0.0-brightgreen)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/tecno-consultores/qa-11x/blob/main/mcp-server/LICENSE)
[![QA-11X MCP server](https://mcprush.com/badge/qa-testing-blueprints-qa-11x-mcp/compact.svg)](https://mcprush.com/to/qa-testing-blueprints-qa-11x-mcp?ref=badge)

**Elimina el AI Slop, los Mocks Rotos y la Contaminación del Host — QA en Docker Efímero, AST Blast-Radius y Escudo DevSecOps para 28 Agentes de IA.**

Servidor oficial **Model Context Protocol (MCP)** e instalador CLI de fricción cero para [**qa-11x (QA-11X v3.32 — v3.32.0)**](https://github.com/tecno-consultores/qa-11x).

Diseñado para que agentes de programación IA (**Google Antigravity**, **Claude Code / Desktop**, **Cursor**, **Windsurf**, **OpenAI Codex CLI**, **VS Code Copilot**, **Hermes Agent**, **OpenCode** y **28 agentes**) adopten QA-11X en **< 30 segundos**, ejecuten **20 herramientas MCP**, consulten **13 recursos criptográficos `blueprint://*`** (11 URIs estáticas + 2 plantillas URI) y apliquen **Regla Cero** (cero contaminación del host mediante contenedores Docker efímeros no-root prehorneados serializados bajo `QA_MAX_CONCURRENT_CONTAINERS=1`), **DISA ASD STIG V6R5**, **OWASP ASVS 5.0**, **FINOS CALM** y **AI Evals Dual-Mode** sin clonar el repositorio completo.

---

## ⚡ Quickstart en 30 Segundos y Subcomandos CLI

### 0. Vista Previa Read-Only Instantánea (Cero Archivos Escritos)
```bash
npx -y @sinfallas/mcp-qa-11x@latest audit --mode all --fail-on none --share
npx -y @sinfallas/mcp-qa-11x@latest blast-radius --git-signals
npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run
```

### 1. Adopción Instantánea (`quickstart`)
```bash
npx -y @sinfallas/mcp-qa-11x@latest quickstart
# Con nivel progresivo, idioma y flujo GitHub Actions:
npx -y @sinfallas/mcp-qa-11x@latest quickstart --tier standard --lang es --agents auto --ci github
```

### 2. Sincronización Completa Thin-Repo (`install-skill`)
```bash
# Instala skills globales, scripts operativos y conector AGENTS.md en los IDEs detectados:
npx -y @sinfallas/mcp-qa-11x@latest install-skill --init-agents --include-scripts --reconcile
```

### 3. Actualizar MCP y Limpiar Repositorios (`upgrade` / `reconcile-agents`)
```bash
# Limpia solo cachés obsoletas de @sinfallas/mcp-qa-11x + resincroniza skills globales (luego recarga el MCP en tu IDE):
npx -y @sinfallas/mcp-qa-11x@latest upgrade
# Todo en uno sobre un único repo (cachés + skills + deduplicación .agents/ + scripts + AGENTS.md):
npx -y @sinfallas/mcp-qa-11x@latest upgrade --dir /ruta/al/repo --reconcile --include-scripts --init-agents
# Limpieza de gobernanza en lote sobre varios repos (dry-run por defecto; añade --apply --prune-bridges para aplicar):
npx -y @sinfallas/mcp-qa-11x@latest reconcile-agents --scan-workspaces ~/ruta/a/tus/repos
```
Consulta el Paso 3 en [`docs/agent-setup.es.md`](https://github.com/tecno-consultores/qa-11x/blob/main/docs/agent-setup.es.md) para la guía completa de actualización, limpieza multi-repo y saneamiento de 3 niveles.

> **Prerrequisitos:** **Node.js `>= 24.0.0`** y un demonio **Docker Engine** activo (**prerrequisito físico obligatorio** bajo `Rule Zero`: `mcp-qa-11x doctor` falla con `exit 1` si el demonio Docker falta o está apagado, y cualquier escáner CLI externo delegado como `Semgrep`, `Trivy` o `CodeQL` se ejecuta exclusivamente dentro de contenedores efímeros no-root `--rm --restart=no --network none` serializados bajo `QA_MAX_CONCURRENT_CONTAINERS=1`).

### Entornos y Frameworks Soportados (De un Vistazo)

Verifica la autodetección sobre tu repositorio en 10 segundos con `npx -y @sinfallas/mcp-qa-11x@latest quickstart --dry-run`:

- **Backend Python (`sinfallas/base-python-uv`):** FastAPI (asíncrono + PostgreSQL 17 FORCE RLS + Alembic), Pytest, Django / DRF (paridad ORM y rutas) y Flask (paridad de Blueprints y rutas).
- **Backend Node.js / TypeScript (`sinfallas/base-node-ionic`):** Express.js, Fastify, NestJS, Koa y Hono (**HTTP/OpenAPI**; excluye RPC tipado `hc<AppType>()`).
- **Frontend y SSR (`sinfallas/base-node-ionic`):** Vue 3, Nuxt 3–4 / Nitro (`server/api/**` + hidratación SSR), React, Next.js (App Router / RSC), Angular y SvelteKit.
- **Enterprise y Sistemas:** PHP 8.2–8.5 (Laravel y Symfony), C# / .NET 10–11 (ASP.NET Core + EF Core), Java 21/25 (Spring Boot, Maven y Gradle), Go 1.26/1.27 y Rust Stable.
- **Móvil y DevOps:** Flutter 3.50 / Dart, Móvil Nativo/Híbrido (Android/iOS/Ionic/RN vía Appium 3 + WDIO v9) y Bash / POSIX (`BATS-core`, `ShellCheck`, `kcov`).
- **IA Agéntica y Rescate de Prototipos (`sinfallas/base-python-uv`):** Adaptadores offline de trazas a `$0` y reglas SAST (`SEC-03`/`SEC-07`) para LangChain, LangGraph, LlamaIndex, CrewAI y AutoGen (más red-teaming DeepEval / Promptfoo bajo demanda) y Vibe-Rescue en 5 etapas (Bolt.new, Lovable, v0, Replit).
- **Cualquier Otro Stack (`--tier starter`):** Incluso sin blueprint dedicado, cualquier repositorio Git con Docker obtiene escaneo de secretos, Trivy IaC/FS, 48 reglas estáticas STIG/OWASP, Graphify AST blast-radius, validación FINOS CALM y `QA-GIT-GATE-01`.

Subcomandos y flags disponibles (**14 subcomandos CLI**):
- `quickstart [dir] [-T|--tier starter|standard|enterprise] [--lang|-l auto|en|es] [--agents|-a auto|all|<csv>] [--ci github|none] [--governance-docs <csv|all|core>] [--decline-governance-docs <csv>] [--bilingual-mirrors] [--force|-f] [--dry-run] [--json] [--help|-h]` — Detecta el stack automáticamente (FastAPI, Python / Pytest / Django y DRF / Flask, Node — Express.js / Fastify / NestJS / Koa / Hono HTTP/OpenAPI, Vue 3 / Nuxt 3–4 Nitro, React / Next.js App Router / Angular / SvelteKit, PHP / Laravel y Symfony, Bash, Mobile, AI Evals — LangChain / LangGraph / LlamaIndex / CrewAI / AutoGen, Vibe, .NET, Java, Go, Flutter, Rust), solicita el tier en TTY interactivo (por defecto `standard` en modo no interactivo), escribe `.qa-11x.json` v3, genera el andamiaje QA-11X y opcionalmente crea plantillas contextuales de gobernanza sin sobrescribir archivos existentes.
- `install-skill` (alias: `install`) `[--target|-t auto|workspace|antigravity|gemini-cli|claude|cursor|windsurf|codex|hermes|opencode|copilot|agents|all] [--lang|-l auto|en|es] [--agents|-a auto|all|<csv>] [--project-path|--dir|-p <dir>] [--init-agents] [--include-scripts] [--reconcile] [--dry-run] [--help|-h]` — Usa `--target auto` y `--lang auto` por defecto al activar `--init-agents`; se ejecuta en modo global seguro `$HOME` cuando se invoca desde `$HOME` sin `--project-path`/`--dir`/`-p` explícito (instalando solo skills globales sin escribir archivos de proyecto, mientras `-p ~`/`--dir ~` explícito sigue bloqueado por `SEC-PATH-01`).
- `init-agents` (alias: `init-agents-md`) `[dir] [--project-path|--dir|-p <dir>] [-T|--tier starter|standard|enterprise] [--lang|-l auto|en|es] [--agents|-a auto|all|<csv>] [--governance-docs <csv|all|core>] [--decline-governance-docs <csv>] [--bilingual-mirrors] [--dry-run] [--help|-h]` — Usa `--lang auto` por defecto (*Dynamic Language Mirroring*), persiste decisiones explícitas de tier y gobernanza en `.qa-11x.json` v3 y genera plantillas contextuales de gobernanza de forma no destructiva.
- `reconcile-agents [dir] [--project-path|--dir|-p <dir>] [--scan-workspaces <dir>] [--apply] [--prune-bridges] [--allow-dirty] [--dry-run] [--json] [--help|-h]` — Deduplica reglas/skills globales fuera de `.agents/` y aísla reglas de dominio con respaldos.
- `tms-sync --mode <inventory|push-results|pull-stories> --provider <jira|zephyr|xray|github-issues> [--target-dir <dir>] [--junit-xml <path>] [--base-url <https://...>] [--project-key <key>] [--issue-key <key>] [--test-execution-key <key>] [--repo <owner/repo>] [--required-keys <k1,k2>] [--timeout-ms <ms>] [--dry-run|--live] [--json] [--help|-h]` — Normaliza resultados JUnit XML para sincronización bidireccional o reportes de trazabilidad TMS.
- `doctor` (alias: `status`) `[dir] [--project-path|--dir|-p <dir>] [--fleet-lock <path>] [--offline] [--verbose] [--json] [--lang|-l en|es] [--help|-h]` — Inspecciona el origen del binario activo, cachés `~/.npm/_npx`, sellos de skills globales, configuraciones MCP en los 21 clientes MCP locales (el modo compacto resume conectores/IDEs ausentes e imprime `Siguientes pasos:` accionables; pasa `--verbose` para el listado exhaustivo), Antigravity (`~/.gemini/antigravity/mcp_config.json` + fallback `~/.gemini/config/mcp_config.json`), VS Code `mcp.json`, Gemini CLI `~/.gemini/settings.json`, Claude Desktop multi-OS `claude_desktop_config.json`, Claude Code `~/.claude.json`, Cursor, Windsurf, Codex `~/.codex/config.toml` TOML, Hermes `~/.hermes/mcp.json` / `~/.hermes/config.yaml` YAML, OpenCode `~/.config/opencode/opencode.json`, Zed `~/.config/zed/settings.json`, Cline, Roo Code, Kilo Code, Amazon Q, JetBrains Junie, Devin, Augment, Trae, Continue.dev y Block Goose, estado del proyecto (o ámbito global `$HOME` cuando `cwd == $HOME` sin directorio explícito, manteniendo `-p ~`/`--dir ~` bloqueado), paridad offline opcional de digests `@sha256:` contra `fleet.lock.json` de `qa-11x-fleet-sync` (`--fleet-lock <path>`) y demonio Docker.
- `upgrade` (alias: `cache-clean`) `[--cache-only] [--reconcile] [--include-scripts] [--init-agents] [--project-path|--dir|-p <dir>] [--target|-t <env>] [--offline] [--dry-run] [--json] [--lang|-l en|es] [--help|-h]` — Limpia quirúrgicamente solo entradas de `@sinfallas/mcp-qa-11x` en `~/.npm/_npx` más `~/.cache/qa-11x-blueprints`, reconcilia la gobernanza `.agents/` (`--reconcile`), actualiza opcionalmente los scripts locales `.agents/scripts/` (`--include-scripts`) y `AGENTS.md` (`--init-agents`), y resincroniza skills globales (`cache-clean` aplica `--cache-only`).
- `certify [dir] [--project-path|-p <dir>] [--strict] [--require-lint-evidence|--no-require-lint-evidence] [--require-unit-evidence|--no-require-unit-evidence] [--require-red-green-evidence|--no-require-red-green-evidence] [--allow-unmerged-examples] [--release-gate] [--junit-xml <path>] [--offline] [--json] [--share] [--badge] [--lang|-l en|es] [--help|-h]` — Ejecuta la compuerta headless 11X exigiendo por defecto evidencia fresca tanto de `lint` como de `unit` sobre cambios sucios de código (`verification-before-completion`; pase `--no-require-lint-evidence` / `--no-require-unit-evidence` para desactivar, `--require-red-green-evidence` o `"requireRedGreenEvidence": true` en `.qa-11x.json` para activar la verificación criptográfica opt-in de transición `RED -> GREEN` en el `HEAD` actual, `exit 20` si `--strict` detecta controles `SKIPPED` con remediaciones en línea y conteo `passed | failed | skipped`), más ingestión federada de `.agents/.cache/sarif/*.sarif`, compuerta opcional Release Readiness (`exit 30` en `NO_GO`) y salida opt-in `--share` (Scorecard de Salud Agéntica) o `--badge` (snippet Markdown shields.io), preservando Pass-Quiet por defecto.
- `audit [dir] [--project-path|-p <dir>] [--mode|-m security|pyramid|vibe|calm|all] [--format|-f text|json|sarif] [--json] [--sarif] [--fail-on critical|high|medium|any|none] [--include-examples] [--strict-ignore-triggers] [--max-findings <n>] [--architecture-path <rel>] [--profile auto|generic|qa-11x-self] [--share] [--badge] [--lang|-l en|es] [--help|-h]` — Ejecuta auditorías estáticas deterministas Zero-LLM (incluyendo niveles `confidence`, supresiones auditables `qa-11x-ignore <REGLA>: <motivo>` con control de expiración/ticket e ingestión SARIF externa) con salida texto Pass-Quiet, JSON, SARIF v2.1.0 o `--share` Scorecard / `--badge` shields.io bajo demanda.
- `blast-radius [symbol] [--symbol|-s <symbol>] [--project-path|-p <dir>] [--changed-since <ref>] [--auto-build] [--refresh] [--git-signals] [--max-tokens <n>] [--max-items <n>] [--json] [--lang|-l en|es] [--help|-h]` — Inspecciona impacto bidireccional AST, señales git de churn/acoplamiento (`--git-signals`) y enrutamiento diferencial de PR (`DOCS_ONLY` | `MICRO_CHANGE` | `FULL_11X`).
- `mcp-config [--client|-c auto|antigravity|claude-code|claude-desktop|cursor|vscode|windsurf|codex|gemini-cli|hermes|opencode|zed|cline|roo-code|kilo-code|amazon-q|jetbrains-ai|devin|augment|trae|continue|goose|all] [--toolset core|auto|full] [--print] [--install] [--pin-version|--latest] [--dry-run] [--json] [--lang|-l en|es] [--help|-h]` — Imprime o fusiona de forma segura configuraciones `mcpServers`/`context_servers`/`mcp` JSON/TOML/YAML fijadas por defecto a la versión activa (`@sinfallas/mcp-qa-11x@<version>`, usa `--client auto` para detectar IDEs instalados localmente, `--latest` para etiqueta flotante y `--toolset core|auto` para reducir esquemas MCP expuestos) en los 21 clientes MCP locales con respaldo `.11x-backup` (`0600`) o comandos nativos de CLI para IDEs.
- `completion <fish|bash|zsh>` (o `--shell <fish|bash|zsh>`) `[--lang|-l en|es] [--help|-h]` — Emite scripts nativos de autocompletado de shell para `mcp-qa-11x` generados desde el catálogo declarativo único (`commandCatalog.ts`).
- `uninstall [--scope project|global|all] [--project-path|--dir|-p <dir>] [--agents|-a auto|all|<csv>] [--clients|-c auto|all|<csv>] [--dry-run] [--no-backup] [--json] [--lang|-l en|es] [--help|-h]` — Remueve quirúrgicamente bloques conectores/puentes QA-11X, skills globales canónicas + sellos `.qa-11x-version` y entradas MCP `qa-11x` en configs JSON/TOML/YAML (con respaldos `.11x-uninstall-backup` `0600` y avisos manuales para clientes CLI).
- `diagnose-session [--transcript <path>] [--discover] [--redact skeleton|evidence|full] [--export-dir <dir>] [--json] [--lang|-l en|es] [--help|-h]` — Audita transcripciones locales de sesiones IA en 5 dimensiones forenses deterministas (`skill_timeline`, `rule_zero_violations`, `repeated_work`, `token_and_turn_stats`, `plan_and_evidence_gaps`) con citas `path:line` y bundles redactados `0600` bajo consentimiento (`skeleton` | `evidence` | `full`).
- `[--stdio] [--toolset core|auto|full]` — Fuerza el listener JSON-RPC `stdio` en primer plano (`QA_FORCE_STDIO=1` también fuerza `stdio` headless; `QA_11X_TOOLSET=core|auto|full` selecciona el perfil de herramientas activo).
- `--version` / `-v` `[--verbose|--json]` | `--help` / `-h` `[--lang|-l en|es]` (`QA_OUTPUT_LANG`) — Imprime la versión SemVer activa o ayuda CLI bilingüe EN/ES gobernada por `--lang` / `QA_OUTPUT_LANG` (Spec 19 inglés por defecto). Disponible globalmente y por subcomando sin escribir ni descargar archivos.

> **Guardia Anti-Bloqueo TTY (`QA-CLI-TTY-01`):** Ejecutar `npx -y @sinfallas/mcp-qa-11x@latest` sin subcomandos en una terminal interactiva (`process.stdin.isTTY`) imprime la guía rápida, sincroniza skills globales sin bloquear y termina limpiamente con `exit(0)` en `< 5s` en lugar de bloquear `stdin`. Cuando un IDE abre un *pipe* no-TTY, inicia el servidor MCP `stdio` automáticamente.

---

## 🔌 Registro en IDEs y Agentes de IA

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

* **Generación o fusión segura en clientes (`mcp-config`):**
  ```bash
  npx -y @sinfallas/mcp-qa-11x@latest mcp-config --client auto --install
  # O selecciona un cliente específico / previsualiza todos los snippets IDE/CLI soportados:
  npx -y @sinfallas/mcp-qa-11x@latest mcp-config --client all --print --pin-version
  ```

Consulta la matriz completa de 28 clientes en [`docs/agent-setup.es.md`](https://github.com/tecno-consultores/qa-11x/blob/main/docs/agent-setup.es.md). Los metadatos del MCP Registry oficial residen en [`server.json`](https://github.com/tecno-consultores/qa-11x/blob/main/server.json) (`io.github.tecno-consultores/mcp-qa-11x`).

---

## 🛡️ Escudo de Seguridad y Resiliencia Operativa (v3.32.0)

* **Interceptor `promptGuard` *Fail-Closed*:** Protege `tools/call` en las 20 herramientas con canonicalización `NFKC`, purga zero-width / Trojan Source, bloqueo de inyección de prompts y evasiones `QA-GIT-GATE-01` (`git push` / `npm publish`), y redacción PII/secretos antes de despachar cualquier handler.
* **Confinamiento de Rutas `SEC-PATH-01` (`QA11X_WORKSPACE_ROOTS`):** Valida `project_path`, `workspaceRoot`, `targetDir`, `outputDir` y `projects` mediante `resolveSafeProjectPath`, bloqueando traversal (`..`), bytes NUL, symlinks fuera de raíces permitidas, rutas críticas del sistema (`/`, `/etc`, `/usr`, ...), `$HOME` y `os.tmpdir()` raíz. Configure `QA11X_WORKSPACE_ROOTS` (rutas separadas por delimitador de PATH) para autorizar workspaces adicionales fuera de `process.cwd()`.
* **Guardrails Anti-Saturación Docker y CrashLoop (`QA-DOCKER-LOOP-01`):** `run_ephemeral_qa` impone un semáforo FIFO atómico entre procesos (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`), guardias pasivas Linux de RAM (`< 12%`) y temperatura ACPI (`>= 85°C`) con `exit_code = 75` (exento de `BREAKER-42`), detección pre-flight de CrashLoops (detiene automáticamente contenedores `restarting` del workspace; falla rápido en proyectos ajenos) y desmontaje Compose garantizado ante timeout/aborto. `mcp-qa-11x doctor` reporta `docker_health` (CrashLoops, redes bridge personalizadas, regla `veth*` de NetworkManager, temp/RAM).
* **`TaskStateGuard` y Reportes `Fail-Verbose`:** Limita concurrencia de tareas MCP, aísla timeouts (`60s` estándar / `>= 180s` transferencias pesadas), limpia artefactos truncados de `0 bytes`, acota el auto-sync TTY (`< 5s` fail-open hacia `stderr`) y formatea trazas `Fail-Verbose` sanitizadas compatibles con Allure (`diagnosticFormatter.ts`).
* **LLMs Locales y A2A Agent Card (`@sinfallas/mcp-qa-11x/agent-card`):** Compatible con evaluadores air-gapped **Ollama / vLLM** y expone el subpath export ESM público `@sinfallas/mcp-qa-11x/agent-card` (`package.json#exports` -> `dist/a2a/agentCard.js`, implementado en [`src/a2a/agentCard.ts`](https://github.com/tecno-consultores/qa-11x/blob/main/mcp-server/src/a2a/agentCard.ts), `v3.32.0`) como **módulo de librería programático** (no expuesto como herramienta ni recurso MCP público sobre `stdio`).

---

## 🤖 15 Skills Modulares (Presupuesto Cognitivo `< 20 KB`)

Lideradas por `qa-11x-architect` (`< 12 KB`), cargando 14 sub-skills especializadas bajo demanda (puertas de entrada rápidas: **`qa-11x-vibe-rescue`** para endurecer prototipos IA, **`qa-11x-reverse-specs`** para especificaciones inversas multiproyecto con huella cero, **`qa-11x-spec-driven`** para redacción *forward* `REQ-NNN` y conformidad, **`qa-11x-convergence-loop`** para bucles secuenciales de auditoría de convergencia en 8 ejes y **`qa-11x-curia`** para paneles asesores impares multiperspectiva con IRV determinista y árbitro único `curia-arbiter`):
`qa-11x-architect`, `qa-11x-docker-certifier`, `qa-11x-devsecops-hardener`, `qa-11x-systematic-debugging`, `qa-11x-screenplay-builder`, `qa-11x-llm-evaluator`, `qa-11x-vibe-rescue`, `docker-trivy-keydb-hardening`, `graphify-ast-navigator`, `refactoring-ui`, `tactical-patterns-11x` (`<= 2.5 KB` JIT), `qa-11x-reverse-specs`, `qa-11x-spec-driven` (ciclo SDD/EARS, verificación determinista spec-vs-código y `backfill` `DRAFT`), `qa-11x-convergence-loop` (bucle secuencial de 8 ejes, prueba real, tríada Fase 0, anti-ciclos en 4 capas y ledger `curia`) y `qa-11x-curia` (panel asesor impar `3`/`5` de solo lectura, IRV, árbitro único anonimizado `curia-arbiter`, resguardo `DRAFT`-only y exportación al ledger).

---

## 🛠️ Herramientas Expuestas en el Servidor MCP (20 herramientas — QA-11X v3.32)

1. **`inspect_project_config`:** Inspecciona señales de stack (`pyproject.toml`, `manage.py`, `package.json`, `angular.json`, `next.config.*`, `nuxt.config.*`, `svelte.config.*`, `composer.json`), el tier activo y `tierConfirmedByUser` en `.qa-11x.json` v3, `docker-compose.qa.yml`, `docker_daemon_required`, descubrimiento `companion_mcps` en IDE (incluyendo `persistent_memory` opcional `engram` y consejos no bloqueantes de perfil compacto), estado de la pirámide, grafos Graphify AST y el estado no destructivo `standard_11x_readiness.governance_files` (8 archivos core/contextuales de gobernanza + `governance_onboarding_needed`).
2. **`fetch_blueprint_bundle`:** Descarga plantillas solicitadas desde GitHub/espejo local validando su suma SHA-256 contra `manifest.json`.
3. **`bootstrap_or_merge_11x`:** Genera o fusiona configuraciones `.example`, Dockerfiles, Makefile y workflows de forma segura respaldando en `.11x-backup` (`dry_run` es `true` por defecto; pase `dry_run: false` para aplicar escrituras).
4. **`inspect_ast_blast_radius`:** Inspección AST bidireccional y diferencial (`declaring_files`, invocadores, callees, `changed_since_ref` y nivel de riesgo `LOW`/`MODERATE`/`HIGH`/`CRITICAL`) con reconstrucción Graphify (`auto_build_if_missing`).
5. **`clean_workspace_11x`:** Saneamiento seguro en 3 niveles mediante contenedor efímero Alpine sin `sudo`: purga cachés técnicas Nivel 1 (`.pytest_cache`, `.angular`, `.svelte-kit`, `.next`, `.nuxt`, etc.), detiene contenedores `status=restarting` del workspace (`found_containers`/`removed_containers`) y poda redes Compose huérfanas **preservando reportes humanos e imágenes Docker por defecto** (`include_reports: true` / `deep_prune: true` para Niveles 2–3).
6. **`audit_security_stig_owasp`:** Analiza archivos sobre **22 controles de referencia DISA ASD STIG V6R5 / OWASP ASVS 5.0 + 48 reglas del escáner estático** (`SEC-01..SEC-17`, `SEC-CI-ACTION-REF`, `SEC-CI-INJECT-01`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `SEC-RSC-01`, `SEC-MOB-01`, `SEC-WS-PUBSUB-01`, `SEC-FAIL-CLOSED-HTTP`, `QA-*`, `QA-DOCKER-LOOP-01`, `QA-CONTRACT-SDK-01`, `QA-DOCKER-LOCK-01`, `QA-PLAYWRIGHT-PIN-01`, `QA-SSR-HYDRATION-01`, `QA-STRYKER-CFG-01`, `QA-IGNORE-EXPIRED`, `QA-IGNORE-NO-TRIGGER`, `QA-IGNORE-FORBIDDEN`, `QA-UI-I18N-01`, `UI-11X-01..03`) con `confidence` (`HIGH`/`MEDIUM`/`HEURISTIC`), supresión auditable en línea `qa-11x-ignore` (`VALID`/`NO_TRIGGER`/`EXPIRED`), ingestión federada SARIF `2.1.0` (`.agents/.cache/sarif/*.sarif`), límite `max_findings`, `strict_ignore_triggers` y `include_examples: true`.
7. **`run_ephemeral_qa`:** Ejecuta cualquiera de las **16 etapas QA** (`lint`, `unit`, `migration`, `integration`, `ci`, `parity`, `orphans`, `contracts`, `bdd`, `mutation`, `dast`, `e2e`, `perf`, `chaos`, `profile`, `all`) dentro de Docker efímero serializado (`Regla Cero`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`), soportando TDD `expect_red`, auto-limpieza de cachés Nivel 1 tras `PASSED` (`auto_clean_caches: true`, preservando reportes humanos e imágenes Docker), guardias térmicas/RAM (`exit_code=75`), pre-flight CrashLoop, desmontaje Compose ante aborto y vía rápida `DOCS_ONLY`.
8. **`certify_11x_gate`:** Ejecuta las **12 verificaciones base + 13.ª verificación criptográfica opt-in de transición `RED -> GREEN`** (`require_red_green_evidence` / `.qa-11x.json`) cubriendo `.example` sin fusionar, secretos, integridad JSON, cero pruebas ignoradas en `.gitignore` (`QA-GITIGNORE-TEST-01`), UI/API huérfanos (incluyendo Express.js, Fastify, NestJS, Koa, Hono HTTP/OpenAPI, Nuxt 3–4 / Nitro, Angular, Next.js App Router/RSC, SvelteKit, Django/DRF, Flask, Laravel y Symfony), paridad ORM/Alembic y migraciones Django, topología AST, evidencia dual `lint`+`unit`, STIG/OWASP + SARIF externo, docs/manifiesto/Roadmap Vivo (`roadmapPolicy: "living"`)/conformidad de specs activas (`verify_spec_conformance`, `SPEC-MISSING-01`, `requireFeatureSpecs`), más verificación de actualizaciones, modo `strict` y opción `allow_unmerged_examples`.
9. **`audit_test_pyramid_gaps`:** Audita proyectos frente a las 14 capas de la pirámide 11X (`L01`–`L14`, incl. `L14` Property/Stateful/Metamorphic/Fuzzing + meta-compuertas `MG-05`/`MG-06`), detectando vacíos en las 3 fases temporales, refresco dual y cobertura informativa de feature specs (`spec_coverage`, recomendaciones *Just-In-Time* `DRAFT` sin alterar `pyramid_score_pct`).
10. **`init_or_append_agents_md`:** Inyecta o actualiza idempotentemente el bloque conector en `AGENTS.md` / reglas de IDE mediante marcadores HTML, persiste el `tier` explícito y `governanceDocs` (`enabled` / `declined` / `legacy_preserved`) en `.qa-11x.json` v3, y genera plantillas contextuales de gobernanza (`governance_docs`, `decline_governance_docs`, `bilingual_mirrors`) de forma no destructiva (`dry_run` es `true` por defecto; pase `dry_run: false` para aplicar escrituras).
11. **`propose_skill_evolution_pr`:** Genera propuestas *Dual-Consumer* (reglas IA + MCP + documentación EN/ES en `docs/01..05_*.md`) ante escapes QA respetando `QA-GIT-GATE-01` (`dry_run` y `prefer_offline_fallback` son `true` por defecto).
12. **`reconcile_agents_governance`:** Reconcilia `.agents/` en proyectos consumidores, podando duplicados globales y aislando reglas de dominio en `.agents/rules/domain_<project>_rules.md` (`dry_run` es `true` por defecto; pase `dry_run: false` para aplicar cambios).
13. **`validate_calm_architecture` *(v2.0)*:** Valida esquemas **FINOS CALM** (*Architecture-as-Code*, `profile`: `auto` | `generic` | `qa-11x-self`), relaciones tipadas y la gobernanza 11X de 6 nodos / 5 relaciones / 7 controles al validar el modelo QA-11X.
14. **`evaluate_release_gate` *(v2.0)*:** Calcula dictámenes cuantitativos `GO` / `NO_GO` a partir de 3 señales operacionales — tasa de aprobación JUnit XML, telemetría de observabilidad (tasa de error %, latencia p95/p99, incidentes activos) y defectos abiertos / fugas QA (`open_blockers`, `open_criticals`, `qa_escapes`) — devolviendo `SKIPPED` fail-closed en modo `smoke`.
15. **`evaluate_agent_trajectory` *(v2.0)*:** Evalúa trayectorias multi-paso de agentes IA en modo offline determinista (precedencia AST-First, tasas de compilación/alucinación, `QA-GIT-GATE-01` y adaptadores nativos `rawTrace`/`traceFormat` para `LangChain`, `LangGraph`, `LlamaIndex`, `CrewAI` y `AutoGen`) o con DeepEval en Docker.
16. **`run_llm_red_team` *(v2.0)*:** Audita configuraciones Promptfoo **OWASP LLM Top 10**, sondas `promptGuard` y red-teaming en vivo (`SKIPPED_MISSING_CREDENTIALS` si faltan llaves en CI).
17. **`audit_vibe_prototype` *(v2.0)*:** Audita prototipos generados por IA (Bolt.new, Lovable, v0, Replit) detectando riesgos `VIBE-SEC-001..QA-005` (incluyendo exposición cliente de `VITE_*`, `NEXT_PUBLIC_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, `REACT_APP_*`, `NG_APP_*`, `PUBLIC_*`, decoradores mutantes NestJS `@Post/@Put/@Patch/@Delete` y `.svelte`), secretos expuestos, ausencia de RLS/WORM y planes `dryRun`.
18. **`sync_enterprise_tms` *(v2.0)*:** Sincroniza trazabilidad bidireccional (`inventory`, `push-results`, `pull-stories`) usando JUnit XML con sistemas TMS (**Jira**, **Zephyr Scale**, **Xray**, **GitHub Issues**) protegido por `TaskStateGuard` (`dryRun` es `true` por defecto).
19. **`session_flight_recorder` *(v3.1 / v3.18)*:** Gestiona el Flight Recorder atómico (`.agents/.cache/session_checkpoint.json` `0600` + anclaje opcional `spec_path` -> proyección determinista `<= 40` líneas en `.agents/ACTIVE_TASK.md` + estado Git en vivo vía `save` | `recover` | `clear`, emitiendo `memory_handoff_hint` redactado `SEC-06` en `clear` para handoff opcional a memoria persistente `engram` preservando intacto el esquema `1.0` en disco).
20. **`analyze_ecosystem_specs` *(v3.11 / v3.12 / v2.1)*:** Analizador multiproyecto de especificaciones inversas e integración con huella cero (`detailLevel: "standard"|"deep"|"exhaustive"`, `generateSkeletons: true`, `generateOpenApi: "auto"|"always"|"never"`, `generateImpactExplorer: true`): descubre proyectos hermanos en los **16 stacks QA-11X** (incl. `.NET/C#/EF Core/MAUI`, Java Spring Boot, Go, Flutter/Dart, Rust, IaC OpenTofu/Terraform + OpenAPI + `.env*`/`appsettings*.json`), construye grafos Graphify AST secuencialmente en solo lectura (`:ro`) dentro de `<outputDir>/.graphs/<slug>/`, extrae endpoints, esquemas DTO, enums, tiempo real/jobs async, SDKs externos y flujos E2E UI/MAUI-a-modelo por AST, genera condicionalmente contratos YAML OpenAPI 3.1 (`<outputDir>/contracts/<slug>.openapi.yaml`) cuando no existe spec estática ni Swagger en runtime, construye el grafo e interfaz de impacto cross-repo sobre HTTP, tablas compartidas, colas async y canales en tiempo real (`<outputDir>/ecosystem-impact.json` + `<outputDir>/impact-explorer.html` 100% offline en modo dual), detecta 8 categorías de inconsistencias funcionales/AST en `<outputDir>/ecosystem-inventory.json` (`2.1.0`) y pre-renderiza esqueletos deterministas Markdown/Mermaid (`<outputDir>/.skeletons/00..05-*.skeleton.md`) estrictamente sin auditoría de vulnerabilidades ni escrituras en los repositorios fuente del cliente.

---

## 📚 Recursos Expuestos en el Servidor MCP (13 recursos: 11 URIs estáticas + 2 plantillas URI — QA-11X v3.32)

> **Desglose de Superficie:** **11 URIs estáticas** devueltas por `resources/list` + **2 plantillas URI** (`blueprint://{stack}/readme`, `blueprint://ui/refactoring-ui/{topic}`) devueltas por `resources/templates/list`.

1. **`blueprint://manifest`:** Índice SHA-256 en tiempo real (`manifest.json`) para todos los stacks soportados.
2. **`blueprint://core/philosophy`:** Filosofía Nivel-11X de 14 capas, Regla Cero, 10 Leyes y 11 Reglas Anti-Ceguera UAT.
3. **`blueprint://security/disa-owasp-22`:** Catálogo de 22 controles de referencia DISA ASD STIG V6R5 y OWASP ASVS 5.0 + 48 reglas de escáner estático.
4. **`blueprint://database/postgres-rls-worm`:** Referencia PostgreSQL 17 RLS multi-transacción (`after_begin`) + auditoría WORM determinista (`seq_num` + `pg_advisory_xact_lock`).
5. **`blueprint://{stack}/readme` *(Plantilla URI)*:** Guías operativas para los **16 stacks**: `python`, `fastapi`, `node-backend`, `vue3`, `react-frontend`, `bash-scripts`, `php`, `mobile-appium`, `ai-evals`, `vibe-rescue`, `dotnet`, `java`, `go`, `flutter`, `rust` e `iac`.
6. **`blueprint://ui/refactoring-ui/{topic}` *(Plantilla URI)*:** Diseño UI táctico, `tabular-nums`, contraste OKLCH WCAG 2.2 AA, modo oscuro y geometría Anti-JSDOM.
7. **`blueprint://core/active-task-template`:** Plantilla compacta de bitácora viva (`.agents/ACTIVE_TASK.md.example`, `<= 40` líneas).
8. **`blueprint://core/cleanup-script`:** Script oficial de saneamiento sin `root` (`limpieza.sh`) con fallback Alpine.
9. **`blueprint://core/roadmap-validator`:** Validador bidireccional de consistencia (`.agents/scripts/verify_roadmap_consistency.py`).
10. **`blueprint://ai/evals-redteam` *(v2.0)*:** Blueprint dual-mode DeepEval y Promptfoo OWASP LLM Top 10 (con fallback embebido offline).
11. **`blueprint://mobile-appium/readme` *(v2.0)*:** Blueprint Appium 3 / W3C + WebdriverIO Screenplay, biometría y permisos (`mobile-appium/`).
12. **`blueprint://vibe-rescue/readme` *(v2.0)*:** Blueprint de rescate *Vibe-to-Enterprise* en 5 etapas, plantillas PostgreSQL 17 RLS/WORM y reglas `VIBE-*`.
13. **`blueprint://skills/tactical-patterns-11x` *(v3.1)*:** Patrones tácticos JIT (`<= 2.5 KB`, `CC <= 5`, `SonarJS <= 15`, `max-params: 4`, Port/Adapter offline, Outbox transaccional) con `?lang=es|en` y fallback local.

---

> **Certificación Clean-Room E2E (`example/` + `verify-v2.sh`):** Cada publicación se certifica en contenedor Docker efímero no-root (`./scripts/probar-mcp-example.sh` / `pnpm run test:example`) empaquetando el tarball con `npm pack`, instalando en un proyecto aislado bajo `/tmp` y verificando **los 14 subcomandos CLI** (`quickstart`, `install-skill`, `init-agents`, `reconcile-agents`, `tms-sync`, `doctor`, `upgrade`, `certify`, `audit`, `blast-radius`, `mcp-config`, `completion`, `uninstall`, `diagnose-session`), `QA-CLI-TTY-01`, los **13 recursos** (11 estáticos + 2 plantillas), las **20 herramientas**, `promptGuard` y la integración híbrida `FastAPI + Vue 3`.
