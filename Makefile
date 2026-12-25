# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Makefile canónico para desarrollo local, automatización y gobernanza Level-11X

.PHONY: help clean qa-clean audit qa-sast sbom compact-context lint-workflows lint-docs sync-governance version-check validate-calm test-calm-real shellcheck shfmt test test-mcp test-mcp-mutation qa-mutation qa-lab test-example test-karate test-py test-bats diff-cov pr-verdict test-meta-qa test-ai-offline test-frontend-blueprints test-backend-blueprints test-mobile-blueprints test-compose-real test-impact-explorer-e2e test-real-scanners audit-llm audit-psi qa-psi qa-k6 lint build certify publish-mcp publish-mcp-dry publish-mcp-registry publish-mcp-registry-dry

QA_OFFLINE ?= 0
DOCKER_NET_FLAG := $(if $(filter 1,$(QA_OFFLINE)),--network none,)
PNPM_OFFLINE_FLAG := $(if $(filter 1,$(QA_OFFLINE)),--offline,--prefer-offline)
PW_IMG := mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5

DIRECTIVE_11X_COMPLEXITY_MSG := [DIRECTIVE-11X] Complexity/Signature limit exceeded. Do NOT split into pass-through micro-helpers (>4 params). Read '.agents/skills/tactical-patterns-11x/SKILL.md' (or 'blueprint://skills/tactical-patterns-11x') and apply Table-Driven Dispatch, Parameter Object/DTO, Guard Clauses, or Functional Pipeline.
COMPLEXITY_FAILURE_REGEX := C901|PLR0911|PLR0913|max-params|max-depth|sonarjs/cognitive-complexity|complexity.*[0-9]+|Radon

PY_IMG := sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7
NODE_IMG := sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9
MOBILE_IMG := sinfallas/base-mobile-appium:26@sha256:f1ec0210c73ce52feac9c9f86efdcf24f1ff148ebdd5e0dd9e7867ad87469adc
BASH_IMG ?= sinfallas/base-bash-qa:latest@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
ACTIONLINT_IMG := rhysd/actionlint:1.7.7@sha256:887a259a5a534f3c4f36cb02dca341673c6089431057242cdc931e9f133147e9
KARATE_IMG := sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a
K6_IMG := grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276

help:
	@echo "Comandos canónicos de desarrollo y gobernanza para qa-11x:"
	@echo "  make clean           - Limpia artefactos temporales, cachés de Docker y residuos root (./scripts/limpieza.sh)"
	@echo "  make qa-clean        - Alias canónico de make clean"
	@echo "  make audit           - Ejecuta escaneo preventivo de seguridad IaC y dependencias (Trivy en Docker)"
	@echo "  make qa-sast         - Ejecuta SAST semántico multi-lenguaje offline con OpenGrep (./scripts/auditar-sast.sh)"
	@echo "  make sbom            - Emite SBOM CycloneDX JSON + SHA-256/HMAC (./scripts/generar-sbom-cyclonedx.sh)"
	@echo "  make compact-context - Ejecuta compactación Zero-LLM en 2 niveles (.agents/scripts/compact_context_11x.py)"
	@echo "  make lint-workflows  - Valida sintaxis YAML sin claves duplicadas, permissions, timeouts y secretos en workflows"
	@echo "  make lint-docs       - Valida invariantes documentales, consistencia de roadmap y guardia QA-GIT-GATE-01"
	@echo "  make sync-governance - Sincroniza determinísticamente SHA-256 en manifest.json y valida presupuestos cognitivos"
	@echo "  make version-check   - Verifica paridad SemVer y edición QA-11X en manifiestos, catálogos y scripts"
	@echo "  make validate-calm   - Valida arquitectura como código FINOS CALM y controles 11X en Docker efímero"
	@echo "  make test-calm-real  - Ejecuta validación trimodal real FINOS CALM en Docker efímero"
	@echo "  make shellcheck      - Ejecuta ShellCheck (-x) sobre scripts Bash del repositorio en Docker efímero"
	@echo "  make shfmt           - Verifica formato canónico Bash (shfmt -d) en Docker efímero"
	@echo "  make test            - Ejecuta suite integral (lint, docs, version-check, validate-calm, workflows, Bash, MCP, Karate, Pytest, Meta-QA, AI y stacks)"
	@echo "  make test-mcp        - Ejecuta pruebas unitarias Vitest (>=95%) del Servidor MCP en Docker efímero"
	@echo "  make test-mcp-mutation - Ejecuta pruebas de mutación Stryker (MSI >= 80%) del Servidor MCP en Docker efímero"
	@echo "  make test-karate     - Ejecuta contratos BDD Karate Labs del Servidor MCP en Docker efímero"
	@echo "  make test-py         - Ejecuta pruebas unitarias Python de gobernanza y manifiesto (>=95%) en Docker efímero"
	@echo "  make test-bats       - Ejecuta suites BATS-core y emite Cobertura XML (kcov) en .agents/.cache/coverage/bash.xml"
	@echo "  make test-ai-offline - Ejecuta contratos deterministas RAG/Agentes (>=95% cob., ruff CC<=5, mypy) 100% offline"
	@echo "  make test-frontend-blueprints - Valida Screenplay TS estricto en vue3/react-frontend y linter QA-UI-ANTI-001..005"
	@echo "  make test-backend-blueprints  - Valida contratos Pact V4 (FastAPI->Node), k6 smoke y antipatrones"
	@echo "  make test-mobile-blueprints   - Valida sinfallas/base-mobile-appium:26, TSC estricto, WDIO/Screenplay W3C y antipatrones"
	@echo "  make audit-llm       - Ejecuta auditoría probabilística DeepEval + Promptfoo OWASP (requiere API key o Ollama/vLLM)"
	@echo "  make audit-psi       - Ejecuta auditoría Google PageSpeed Insights v5 post-deploy (URL=https://... [STRATEGY=both] [MIN_PERF=0.90])"
	@echo "  make qa-psi          - Alias de make audit-psi (Lab + CrUX sobre dominio HTTPS público)"
	@echo "  make qa-k6           - Smoke test de binario k6 en Docker Compose (--profile k6)"
	@echo "  make test-compose-real       - Valida sintaxis y configuración real de todos los docker-compose.qa.yml"
	@echo "  make test-impact-explorer-e2e - Ejecuta Playwright + Axe WCAG 2.1 AA sobre Impact Explorer (1280x720)"
	@echo "  make test-real-scanners       - Verifica escáneres Docker reales (Trivy/Semgrep/Graphify) bajo Rule Zero"
	@echo "  make test-meta-qa    - Audita scripts de .agents/scripts/ contra fixtures trimodales en Docker efímero"
	@echo "  make diff-cov        - Verifica 100% cobertura delta multi-stack, ramas >=90% y bloqueo anti-evasión"
	@echo "  make pr-verdict      - Exporta .agents/artifacts/PR_VERDICT.md y atestación SHA-256/HMAC QA 11X"
	@echo "  make test-example    - Certifica las 20 tools, 13 resources, quickstart y verify-v2.sh Clean-Room Docker"
	@echo "  make lint            - Ejecuta verificación de tipos y linters (ESLint --max-warnings 0, TypeScript)"
	@echo "  make build           - Compila la distribución de producción del Servidor MCP"
	@echo "  make publish-mcp     - Publica de forma autónoma el Servidor MCP en npmjs usando credenciales de .env"
	@echo "  make publish-mcp-dry - Simula empaquetado y validación previa de publicación (--dry-run)"
	@echo "  make publish-mcp-registry     - Publica server.json en el MCP Registry oficial vía Docker efímero (--registry-only)"
	@echo "  make publish-mcp-registry-dry - Valida server.json con mcp-publisher y paridad mcpName sin publicar (--registry-only --dry-run)"
	@echo "  make certify         - Ejecuta el gate de certificación 11X (.agents/scripts/certify_task_completion.sh)"

clean:
	@./scripts/limpieza.sh

qa-clean: clean

audit:
	@./scripts/auditar-infra.sh

qa-sast:
	@./scripts/auditar-sast.sh --workspace .

sbom:
	@./scripts/generar-sbom-cyclonedx.sh $(if $(OUTPUT),"$(OUTPUT)",)

compact-context:
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/compact_context_11x.py $(COMPACT_ARGS); \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$$(pwd):/app" -w /app $(PY_IMG) python3 .agents/scripts/compact_context_11x.py $(COMPACT_ARGS); \
	fi

lint-workflows:
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/lint_workflows.py --workspace . || exit 1; \
		if command -v actionlint >/dev/null 2>&1; then \
			set --; for wf in .github/workflows/*.yml .github/workflows/*.yaml; do [ -e "$$wf" ] && set -- "$$@" "$$wf"; done; \
			[ "$$#" -eq 0 ] || actionlint -color "$$@" || exit 1; \
		else \
			echo "⚠️ [SKIPPED] actionlint no disponible en contenedor aislado"; \
		fi; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app:ro" -w /app $(PY_IMG) python3 .agents/scripts/lint_workflows.py --workspace /app || exit 1; \
		set --; for wf in .github/workflows/*.yml .github/workflows/*.yaml; do [ -e "$$wf" ] && set -- "$$@" "$$wf"; done; \
		[ "$$#" -eq 0 ] || docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -v "$$(pwd):/repo:ro" -w /repo $(ACTIONLINT_IMG) -color "$$@" || exit 1; \
	fi

lint-docs:
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/lint_docs_gate.py --workspace .; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app:ro" -w /app $(PY_IMG) python3 .agents/scripts/lint_docs_gate.py --workspace /app; \
	fi

sync-governance:
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/sync_governance.py; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$$(pwd):/app" -w /app $(PY_IMG) python3 .agents/scripts/sync_governance.py; \
	fi

version-check:
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/bump_version_11x.py --workspace . --check; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app:ro" -w /app $(PY_IMG) python3 .agents/scripts/bump_version_11x.py --workspace /app --check; \
	fi

validate-calm:
	@./.agents/scripts/validate_calm_architecture.sh

test-calm-real:
	@./tests/e2e/test_calm_trimodal_real.sh

lint:
	@echo "🔍 [Lint] Ejecutando linter y chequeo de tipos en Docker efímero..."
	@if ! out=$$(docker run --rm --restart=no $(DOCKER_NET_FLAG) --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NODE_OPTIONS="--max-old-space-size=3072" -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_verify_deps_before_run=false -e pnpm_config_manage_package_manager_versions=false -v "$$(pwd)/mcp-server:/app" -v "$$(pwd)/mobile-appium:/mobile-appium:ro" -v "$$(pwd)/vibe-rescue:/vibe-rescue:ro" -v "$$(pwd)/.github:/.github:ro" -v "$$(pwd)/architecture:/architecture:ro" -v "$$(pwd)/.agents:/.agents:ro" -w /app $(NODE_IMG) bash -c 'pnpm install --frozen-lockfile $(PNPM_OFFLINE_FLAG) --trust-lockfile --silent && pnpm --silent run lint && pnpm --silent run typecheck' 2>&1); then \
		printf '%s\n' "$$out" >&2; \
		if printf '%s' "$$out" | grep -qE '$(COMPLEXITY_FAILURE_REGEX)'; then printf '\n%s\n' "$(DIRECTIVE_11X_COMPLEXITY_MSG)" >&2; fi; \
		exit 1; \
	fi
	@echo "✔ [Lint & Typecheck] 0 errores ni advertencias."

test-mcp:
	@echo "🧪 [Test MCP] Ejecutando pruebas unitarias Vitest (>= 95%) en Docker efímero..."
	@mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache
	@docker run --rm --restart=no $(DOCKER_NET_FLAG) --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NODE_OPTIONS="--max-old-space-size=3072" -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_verify_deps_before_run=false -e pnpm_config_manage_package_manager_versions=false -v "$$(pwd)/mcp-server:/app" -v "$$(pwd)/.agents/.cache/coverage:/cov-out" -v "$$(pwd)/lefthook.yml:/lefthook.yml:ro" -v "$$(pwd)/manifest.json:/manifest.json:ro" -v "$$(pwd)/mobile-appium:/mobile-appium:ro" -v "$$(pwd)/vibe-rescue:/vibe-rescue:ro" -v "$$(pwd)/.github:/.github:ro" -v "$$(pwd)/architecture:/architecture:ro" -v "$$(pwd)/.agents:/.agents:ro" -v "$$(pwd)/hooks:/hooks:ro" -v "$$(pwd)/.claude-plugin:/.claude-plugin:ro" -v "$$(pwd)/.antigravity-plugin:/.antigravity-plugin:ro" -v "$$(pwd)/.cursor-plugin:/.cursor-plugin:ro" -v "$$(pwd)/.codex-plugin:/.codex-plugin:ro" -v "$$(pwd)/.devin-plugin:/.devin-plugin:ro" -v "$$(pwd)/.hermes-plugin:/.hermes-plugin:ro" -v "$$(pwd)/gemini-extension.json:/gemini-extension.json:ro" -v "$$(pwd)/GEMINI_EXTENSION.md:/GEMINI_EXTENSION.md:ro" -v "$$(pwd)/fastapi:/fastapi:ro" -v "$$(pwd)/python:/python:ro" -v "$$(pwd)/node-backend:/node-backend:ro" -v "$$(pwd)/vue3:/vue3:ro" -v "$$(pwd)/react-frontend:/react-frontend:ro" -v "$$(pwd)/php:/php:ro" -v "$$(pwd)/bash-scripts:/bash-scripts:ro" -v "$$(pwd)/ai-evals:/ai-evals:ro" -v "$$(pwd)/dotnet:/dotnet:ro" -v "$$(pwd)/java:/java:ro" -v "$$(pwd)/go:/go:ro" -v "$$(pwd)/flutter:/flutter:ro" -v "$$(pwd)/rust:/rust:ro" -v "$$(pwd)/iac:/iac:ro" -w /app $(NODE_IMG) bash -c "pnpm install --frozen-lockfile $(PNPM_OFFLINE_FLAG) --trust-lockfile --silent && pnpm --silent run test:unit && if [ -f coverage/lcov.info ]; then sed -E 's|^SF:/app/|SF:mcp-server/|; s|^SF:(src/)|SF:mcp-server/\1|' coverage/lcov.info > /cov-out/mcp-server.info; fi && node --test --experimental-test-coverage --test-coverage-include='/hooks/qa-11x-*.cjs' --test-reporter=lcov --test-reporter-destination=/cov-out/hooks.raw.info /hooks/qa-11x-subagent-guard.test.cjs /hooks/qa-11x-session-start.test.cjs && sed -E 's|^SF:(\.\./)?/?hooks/|SF:hooks/|' /cov-out/hooks.raw.info > /cov-out/hooks.info && rm -f /cov-out/hooks.raw.info && rm -rf coverage .eslintcache"

test-mcp-mutation:
	@echo "👽 [Test MCP Mutation] Ejecutando pruebas de mutación Stryker (MSI >= 80%) en Docker efímero..."
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NODE_OPTIONS="--max-old-space-size=3072" -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_verify_deps_before_run=false -e pnpm_config_manage_package_manager_versions=false -v "$$(pwd):/repo:ro" -v "$$(pwd)/mcp-server:/repo/mcp-server" -w /repo/mcp-server $(NODE_IMG) bash -euo pipefail -c 'mkdir -p /tmp/qa-bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"" "while [ \"\$$#\" -gt 0 ]; do" "  case \"\$$1\" in" "    --ppid) [ \"\$$#\" -ge 2 ] || exit 1; ppid=\"\$$2\"; shift 2 ;;" "    --ppid=*) ppid=\"\$${1#--ppid=}\"; shift ;;" "    *) shift ;;" "  esac" "done" "[ -n \"\$$ppid\" ] || exit 1" "found=0" "for f in /proc/[0-9]*/status; do" "  [ -r \"\$$f\" ] || continue" "  pid=\"\"; cur=\"\"" "  while read -r k v _; do" "    case \"\$$k\" in" "      Pid:) pid=\"\$$v\" ;;" "      PPid:) cur=\"\$$v\"; break ;;" "    esac" "  done < \"\$$f\" 2>/dev/null || true" "  if [ \"\$$cur\" = \"\$$ppid\" ] && [ -n \"\$$pid\" ]; then printf \"%s\\n\" \"\$$pid\"; found=1; fi" "done" "[ \"\$$found\" -eq 1 ]" >/tmp/qa-bin/ps && chmod +x /tmp/qa-bin/ps && trap "rm -rf .stryker-tmp" EXIT && if [ ! -x node_modules/.bin/stryker ]; then echo "❌ mcp-server/node_modules/.bin/stryker ausente; ejecuta primero make lint o make test-mcp." >&2; exit 1; fi && PATH="/tmp/qa-bin:$$PATH" ./node_modules/.bin/stryker run'

qa-mutation: test-mcp-mutation

qa-lab:
	@echo "🔬 [QA-LAB-11X-STD] Ejecutando laboratorio embebido offline (tests/lab/run-lab.mjs --json)..."
	@docker run --rm --restart=no --network none --read-only --tmpfs /tmp:size=512m,noexec,nosuid,nodev --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/repo:ro" -w /repo $(NODE_IMG) node tests/lab/run-lab.mjs --json

test-karate:
	@echo "🎭 [Karate BDD] Ejecutando contratos BDD del MCP Server en Docker efímero..."
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd)/mcp-server/test:/app/src/test/java/examples/test:ro" -v "$$(pwd):/repo:ro" $(KARATE_IMG) mvn -B -q clean test

test-py:
	@echo "🐍 [Pytest] Ejecutando pruebas unitarias de gobernanza y manifiesto en Docker efímero..."
	@mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		COVERAGE_FILE=/tmp/.coverage UV_CACHE_DIR=/tmp/uv-cache PYTHONPATH=.agents/scripts:vibe-rescue:. pytest --cov=.agents/scripts --cov=scripts --cov=vibe-rescue --cov-fail-under=95 --cov-branch --cov-report=xml:.agents/.cache/coverage/python.xml tests/*.unit.py tests/meta_qa/test_*.py vibe-rescue/tests/*.unit.py -q; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -e COVERAGE_FILE=/tmp/.coverage -e UV_CACHE_DIR=/tmp/uv-cache -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=.agents/scripts:vibe-rescue:. -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app" -w /app $(PY_IMG) pytest --cov=.agents/scripts --cov=scripts --cov=vibe-rescue --cov-fail-under=95 --cov-branch --cov-report=xml:/app/.agents/.cache/coverage/python.xml tests/*.unit.py tests/meta_qa/test_*.py vibe-rescue/tests/*.unit.py -q; \
	fi

shellcheck:
	@echo "🐚 [ShellCheck] Auditando scripts Bash (-x) en Docker efímero..."
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/repo:ro" -w /repo $(BASH_IMG) bash -c 'shopt -s nullglob; raw=(scripts/*.sh scripts/*.sh.example .agents/scripts/*.sh instalar-hooks.sh */limpieza.sh bash-scripts/*.sh mcp-server/example/verify-v2.sh tests/e2e/*.sh); if [ "$${#raw[@]}" -gt 0 ]; then mapfile -t files < <(printf "%s\n" "$${raw[@]}" | sort -u); shellcheck -x "$${files[@]}"; fi'
	@echo "✔ [ShellCheck] 0 hallazgos en scripts Bash."

shfmt:
	@echo "📐 [shfmt] Verificando formato Bash (shfmt -i 2 -ci -d) en Docker efímero..."
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/repo:ro" -w /repo $(BASH_IMG) bash -c 'shopt -s nullglob; raw=(scripts/*.sh scripts/*.sh.example .agents/scripts/*.sh instalar-hooks.sh */limpieza.sh bash-scripts/*.sh mcp-server/example/verify-v2.sh tests/e2e/*.sh); if [ "$${#raw[@]}" -gt 0 ]; then mapfile -t files < <(printf "%s\n" "$${raw[@]}" | sort -u); shfmt -i 2 -ci -d "$${files[@]}"; fi'
	@echo "✔ [shfmt] Formato Bash conforme."

test-bats:
	@echo "🦇 [BATS + kcov] Ejecutando pruebas BATS y generando Cobertura XML en Docker efímero..."
	@mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e _USER=qa -v "$$(pwd):/repo:ro" -v "$$(pwd)/.agents/.cache/coverage:/cov-out" -w /repo $(BASH_IMG) python3 -c 'import pathlib, shutil, stat, subprocess, sys; shutil.rmtree("/tmp/kcov-bash", ignore_errors=True); pathlib.Path("/tmp/kcov-env.sh").write_text("if [[ \"$${KCOV_BASH_XTRACEFD:-}\" =~ ^[0-9]+$$ ]] && [ -p \"/proc/$${BASHPID}/fd/$${KCOV_BASH_XTRACEFD}\" ]; then\n  PS4=\x27kcov@$${BASH_SOURCE}@$${LINENO}@\x27\n  BASH_XTRACEFD=\"$${KCOV_BASH_XTRACEFD}\"\n  set -x\nfi\n", encoding="utf-8"); rb = pathlib.Path("/tmp/run-bats.sh"); rb.write_text("#!/usr/bin/env bash\nexport -n BASH_XTRACEFD 2>/dev/null || unset BASH_XTRACEFD\nexport BASH_ENV=/tmp/kcov-env.sh\nexec bats \"$$@\"\n", encoding="utf-8"); rb.chmod(rb.stat().st_mode | stat.S_IXUSR); p = subprocess.run(["kcov", "--bash-dont-parse-binary-dir", "--include-path=/repo,/tmp", "--exclude-pattern=/repo/tests,/repo/bash-scripts/test,/tmp/kcov-bash,/tmp/kcov-env.sh,/tmp/run-bats.sh,.bats.src,/tmp/bats-mock", "/tmp/kcov-bash", "/tmp/run-bats.sh", "tests/bats/", "bash-scripts/test/"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); sys.stdout.write(p.stdout); (sys.stderr.write("\n".join(p.stderr.splitlines()[-40:]) + "\n") if p.returncode != 0 and "\nnot ok " not in ("\n" + p.stdout) else None); sys.exit(p.returncode) if p.returncode != 0 else None; subprocess.run(["/usr/bin/python3", "/repo/.agents/scripts/normalize_kcov_cobertura.py", "--repo", "/repo", "--kcov-dir", "/tmp/kcov-bash", "--output", "/cov-out/bash.xml"], check=True)'
	@echo "✔ [BATS + kcov] Suites BATS OK y reporte Cobertura emitido en .agents/.cache/coverage/bash.xml."

diff-cov:
	@echo "📐 [Diff Coverage] Auditando cobertura diferencial multi-stack y anti-evasión..."
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/verify_diff_coverage.py --workspace . --reports-dir .agents/.cache/coverage $(if $(BASE_REF),--base-ref "$(BASE_REF)",); \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app:ro" -w /app $(PY_IMG) python3 .agents/scripts/verify_diff_coverage.py --workspace /app --reports-dir .agents/.cache/coverage $(if $(BASE_REF),--base-ref "$(BASE_REF)",); \
	fi

pr-verdict:
	@echo "🏛️ [PR Verdict] Generando PR_VERDICT.md y atestación SHA-256/HMAC en Docker efímero..."
	@if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		python3 .agents/scripts/generate_pr_verdict.py --workspace . --output-md .agents/artifacts/PR_VERDICT.md --output-json .agents/artifacts/pr_verdict_attestation.json; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e QA11X_ATTESTATION_KEY -v "$$(pwd):/app" -w /app $(PY_IMG) python3 .agents/scripts/generate_pr_verdict.py --workspace /app --output-md .agents/artifacts/PR_VERDICT.md --output-json .agents/artifacts/pr_verdict_attestation.json; \
	fi

test-meta-qa:
	@cmd='ruff check --select E,F,W,I,UP,B,C901,FLY --config "lint.mccabe.max-complexity=5" .agents/scripts scripts tests vibe-rescue && MYPYPATH=.agents/scripts:ai-evals:vibe-rescue mypy --strict --cache-dir=/tmp/mypy .agents/scripts/*.py scripts/*.py tests/*.unit.py tests/meta_qa/*.py tests/evals/*.py vibe-rescue/*.py vibe-rescue/tests/*.py && PYTHONPATH=.agents/scripts:vibe-rescue pytest --cov=lint_test_antipatterns --cov=select_tests_by_blast_radius --cov=audit_pagespeed_insights --cov=vibe-rescue --cov-branch --cov-fail-under=95 --cov-report=term-missing tests/meta_qa/test_antipattern_linter.py tests/meta_qa/test_governance_scripts.py vibe-rescue/tests/test_audit_vibe_prototype.unit.py -q'; \
	if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		if ! out=$$(PYTHONDONTWRITEBYTECODE=1 RUFF_CACHE_DIR=/tmp/ruff-cache COVERAGE_FILE=/tmp/.coverage UV_CACHE_DIR=/tmp/uv-cache sh -c "$$cmd" 2>&1); then \
			printf '%s\n' "$$out" >&2; \
			if printf '%s' "$$out" | grep -qE '$(COMPLEXITY_FAILURE_REGEX)'; then printf '\n%s\n' "$(DIRECTIVE_11X_COMPLEXITY_MSG)" >&2; fi; \
			exit 1; \
		fi; \
	else \
		if ! out=$$(docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -e COVERAGE_FILE=/tmp/.coverage -e UV_CACHE_DIR=/tmp/uv-cache -e RUFF_CACHE_DIR=/tmp/ruff-cache -e PYTHONDONTWRITEBYTECODE=1 -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app:ro" -w /app $(PY_IMG) sh -c "$$cmd" 2>&1); then \
			printf '%s\n' "$$out" >&2; \
			if printf '%s' "$$out" | grep -qE '$(COMPLEXITY_FAILURE_REGEX)'; then printf '\n%s\n' "$(DIRECTIVE_11X_COMPLEXITY_MSG)" >&2; fi; \
			exit 1; \
		fi; \
	fi; \
	lint_cov=$$(printf '%s\n' "$$out" | awk '/lint_test_antipatterns\.py/{for(i=1;i<=NF;i++) if($$i ~ /%$$/){print $$i; exit}}'); \
	blast_cov=$$(printf '%s\n' "$$out" | awk '/select_tests_by_blast_radius\.py/{for(i=1;i<=NF;i++) if($$i ~ /%$$/){print $$i; exit}}'); \
	vibe_cov=$$(printf '%s\n' "$$out" | awk '/audit_vibe_prototype\.py/{for(i=1;i<=NF;i++) if($$i ~ /%$$/){print $$i; exit}}'); \
	summary=$$(printf '%s\n' "$$out" | grep -E '[0-9]+ passed' | tail -n 1 | sed -E 's/^=+ *//; s/ *=+$$//'); \
	echo "✅ [test-meta-qa] Meta-QA + linter + blast-selector + vibe-rescue OK ($${summary:-0 fallos}, cob_linter=$${lint_cov:-N/A}, cob_blast=$${blast_cov:-N/A}, cob_vibe=$${vibe_cov:-N/A})"

test-frontend-blueprints:
	@fe_cmd='tsc --strict --noImplicitAny --noUnusedLocals --noUnusedParameters --noImplicitReturns --erasableSyntaxOnly --allowImportingTsExtensions --target ES2023 --module ESNext --moduleResolution Bundler --typeRoots /opt/qa11x/node_modules/@types --types node --noEmit vue3/tests/screenplay/Actor.ts react-frontend/tests/screenplay/Actor.ts vue3/tests/utils/semanticLocator.ts react-frontend/tests/utils/semanticLocator.ts tests/frontend_screenplay.test.mts && node tests/frontend_screenplay.test.mts >/dev/null && if [ -x mcp-server/node_modules/.bin/eslint ]; then trap "rm -f /tmp/bp_eslint.mjs" EXIT; printf "%s\n" "import { createRequire } from \"node:module\"; const req = createRequire(process.cwd() + \"/mcp-server/package.json\"); const js = req(\"@eslint/js\"); const tseslint = req(\"typescript-eslint\"); const sonarjs = req(\"eslint-plugin-sonarjs\"); const security = req(\"eslint-plugin-security\"); export default tseslint.config(js.configs.recommended, ...tseslint.configs.recommended, sonarjs.configs.recommended, security.configs.recommended, { files: [\"**/*.ts\"], rules: { complexity: [\"error\", 5], \"max-params\": [\"error\", 4], \"max-depth\": [\"error\", 3], \"sonarjs/cognitive-complexity\": [\"error\", 15], \"sonarjs/no-duplicate-string\": \"off\", \"security/detect-object-injection\": \"off\", \"security/detect-non-literal-regexp\": \"error\", \"@typescript-eslint/no-explicit-any\": \"error\" } });" > /tmp/bp_eslint.mjs && mcp-server/node_modules/.bin/eslint --no-config-lookup --config /tmp/bp_eslint.mjs --max-warnings 0 vue3/tests/screenplay/Actor.ts vue3/tests/utils/semanticLocator.ts vue3/e2e/accessibility.e2e.ts react-frontend/tests/screenplay/Actor.ts react-frontend/tests/utils/semanticLocator.ts react-frontend/e2e/accessibility.e2e.ts >/dev/null; fi'; \
	if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		sh -c "$$fe_cmd" && \
		python3 .agents/scripts/lint_test_antipatterns.py vue3 react-frontend; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/app:ro" -w /app $(NODE_IMG) sh -c "$$fe_cmd" && \
		lint_out=$$(docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$$(pwd):/app:ro" -w /app $(PY_IMG) python3 .agents/scripts/lint_test_antipatterns.py vue3 react-frontend) && \
		echo "✅ [test-frontend-blueprints] TS estricto + Screenplay RBAC + Self-Healing DOM (vue3/react) OK | $$lint_out"; \
	fi

test-backend-blueprints:
	@pact_dir=$$(mktemp -d /tmp/qa11x-pacts.XXXXXX); \
	stub_cid=""; \
	log_file=$$(mktemp /tmp/qa11x-backend-bp.XXXXXX.log); \
	cleanup() { \
		if [ -n "$$stub_cid" ]; then docker rm -f "$$stub_cid" >/dev/null 2>&1 || true; fi; \
		rm -rf "$$pact_dir" "$$log_file" 2>/dev/null || true; \
	}; \
	trap cleanup EXIT; \
	stub_script=$$(printf '%s\n' \
		'import http.server, json' \
		'class H(http.server.BaseHTTPRequestHandler):' \
		'    def _send(self, code, payload, extra=None):' \
		'        self.send_response(code)' \
		'        self.send_header("Content-Type", "application/json")' \
		'        for k, v in (extra or {}).items(): self.send_header(k, v)' \
		'        self.end_headers()' \
		'        self.wfile.write(json.dumps(payload).encode())' \
		'    def do_GET(self):' \
		'        self._send(200, {"status": "ok"}) if self.path == "/health" else self._send(404, {"status": "not_found"})' \
		'    def do_POST(self):' \
		'        _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))' \
		'        key = self.headers.get("Idempotency-Key", "")' \
		'        if self.path == "/api/v1/reservations": self._send(201, {"reservationId": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "status": "CONFIRMED", "unitPrice": "149.95"}, {"Idempotency-Key": key})' \
		'        elif self.path == "/api/v1/reservations/batch": self._send(200, {"results": [{"sku": "ROUTER-CCR2004", "status": "SUCCEEDED"}, {"sku": "SWITCH-CRS326", "status": "SUCCEEDED"}]}, {"Idempotency-Key": key})' \
		'        else: self._send(404, {"error": "unknown"})' \
		'    def log_message(self, *a): pass' \
		'http.server.HTTPServer(("127.0.0.1", 18080), H).serve_forever()' \
	); \
	wait_script=$$(printf '%s\n' \
		'import time, urllib.request' \
		'for _ in range(40):' \
		'    try:' \
		'        with urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=1) as r:' \
		'            if r.status == 200: raise SystemExit(0)' \
		'    except Exception:' \
		'        time.sleep(0.05)' \
		'raise SystemExit(1)' \
	); \
	{ \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e COVERAGE_FILE=/tmp/.coverage -e UV_CACHE_DIR=/tmp/uv-cache -e RUFF_CACHE_DIR=/tmp/ruff-cache -e PYTHONDONTWRITEBYTECODE=1 -e PACT_OUTPUT_DIR=/pacts -v "$$(pwd):/app:ro" -v "$$pact_dir:/pacts" -w /app $(PY_IMG) sh -c 'ruff check --select E,F,W,I,UP,B,C901,FLY --config "lint.mccabe.max-complexity=5" fastapi/tests/contracts/test_pact_consumer.py && mypy --strict --cache-dir=/tmp/mypy fastapi/tests/contracts/test_pact_consumer.py && pytest --cov=fastapi/tests/contracts --cov-fail-under=95 --cov-report=term-missing fastapi/tests/contracts/test_pact_consumer.py' && \
		test -s "$$pact_dir/fastapi-billing-consumer-node-inventory-provider.json" && \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NODE_PATH=/opt/qa11x/node_modules -e PACT_OUTPUT_DIR=/pacts -v "$$(pwd):/app:ro" -v "$$pact_dir:/pacts:ro" -w /app $(NODE_IMG) sh -c 'trap "rm -f /tmp/.prettierrc.json /tmp/bp_eslint.mjs" EXIT; tsc --strict --noImplicitAny --noUnusedLocals --noUnusedParameters --noImplicitReturns --erasableSyntaxOnly --allowImportingTsExtensions --target ES2023 --module NodeNext --moduleResolution NodeNext --typeRoots /opt/qa11x/node_modules/@types --types node --noEmit node-backend/tests/contracts/provider.pact.test.ts && node --test node-backend/tests/contracts/provider.pact.test.ts && cp node-backend/.prettierrc.example /tmp/.prettierrc.json && if command -v prettier >/dev/null 2>&1; then prettier --config /tmp/.prettierrc.json --check node-backend/tests/contracts/provider.pact.test.ts; elif [ -x /app/mcp-server/node_modules/.bin/prettier ]; then /app/mcp-server/node_modules/.bin/prettier --config /tmp/.prettierrc.json --check node-backend/tests/contracts/provider.pact.test.ts; else node -e "const fs=require(\"node:fs\"),ts=require(\"/app/mcp-server/node_modules/typescript\"),f=\"node-backend/tests/contracts/provider.pact.test.ts\",s=fs.readFileSync(f,\"utf8\"),sf=ts.createSourceFile(f,s,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS),bad=[];const v=n=>{if(ts.isStringLiteral(n)){const r=s.slice(n.getStart(sf),n.getEnd());if(r.startsWith(\"\\\"\")&&!r.slice(1,-1).includes(\"\x27\"))bad.push(r)}ts.forEachChild(n,v)};v(sf);if(bad.length){console.error(\"Prettier singleQuote violations:\",bad.length);process.exit(1)}"; fi && if [ -x /app/mcp-server/node_modules/.bin/eslint ]; then printf "%s\n" "import { createRequire } from \"node:module\"; const req = createRequire(\"/app/mcp-server/package.json\"); const js = req(\"@eslint/js\"); const tseslint = req(\"typescript-eslint\"); const sonarjs = req(\"eslint-plugin-sonarjs\"); const security = req(\"eslint-plugin-security\"); export default tseslint.config(js.configs.recommended, ...tseslint.configs.recommended, sonarjs.configs.recommended, security.configs.recommended, { files: [\"**/*.ts\"], rules: { complexity: [\"error\", 5], \"max-params\": [\"error\", 4], \"max-depth\": [\"error\", 3], \"sonarjs/cognitive-complexity\": [\"error\", 15], \"sonarjs/no-duplicate-string\": \"off\", \"security/detect-object-injection\": \"off\", \"security/detect-non-literal-regexp\": \"error\", \"@typescript-eslint/no-explicit-any\": \"error\" } });" > /tmp/bp_eslint.mjs && /app/mcp-server/node_modules/.bin/eslint --no-config-lookup --config /tmp/bp_eslint.mjs --max-warnings 0 node-backend/tests/contracts/provider.pact.test.ts >/dev/null; fi' && \
		stub_cid=$$(docker run -d --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 $(PY_IMG) python3 -c "$$stub_script") && \
		docker exec "$$stub_cid" python3 -c "$$wait_script" && \
		for k6_stack in fastapi python php dotnet go java rust; do \
			docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e K6_PROFILE=smoke -e API_BASE_URL=http://127.0.0.1:18080 -e K6_SUMMARY_PATH="/pacts/k6-$${k6_stack}.json" --network "container:$$stub_cid" -v "$$(pwd)/$${k6_stack}/tests/load:/load:ro" -v "$$pact_dir:/pacts" $(K6_IMG) run -q /load/smoke.k6.js && \
			test -s "$$pact_dir/k6-$${k6_stack}.json" && \
			grep -q '"thresholdsPassed": true' "$$pact_dir/k6-$${k6_stack}.json" || exit 1; \
		done && \
		docker rm -f "$$stub_cid" >/dev/null 2>&1 && stub_cid="" && \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$$(pwd):/app:ro" -w /app $(PY_IMG) sh -c 'python3 -c "import json, xml.etree.ElementTree as ET; json.load(open(\"php/composer.json.example\")); ET.parse(\"php/phpunit.xml.example\")" && python3 .agents/scripts/lint_test_antipatterns.py fastapi/tests/contracts node-backend/tests/contracts python php dotnet go java rust'; \
	} >"$$log_file" 2>&1 || { cat "$$log_file" >&2; exit 1; }; \
	cov=$$(awk '/TOTAL /{print $$NF}' "$$log_file" | tail -n 1); \
	echo "✅ [test-backend-blueprints] Pact V4 (FastAPI->Node) + k6 smoke (7 stacks) + PHP configs + antipatrones OK (cobertura_pact=$${cov:-N/A})"

test-mobile-blueprints:
	@cmd='test -x "$$(command -v java)" && test -x "$$(command -v adb)" && test -x "$$(command -v appium)" && tsc --strict --noImplicitAny --noUnusedLocals --noUnusedParameters --noImplicitReturns --erasableSyntaxOnly --allowImportingTsExtensions --target ES2023 --module NodeNext --moduleResolution NodeNext --typeRoots /opt/qa11x/node_modules/@types --types node --noEmit mobile-appium/wdio.conf.ts mobile-appium/tests/screenplay/MobileActor.ts mobile-appium/tests/mobile_screenplay.spec.ts mobile-appium/tests/e2e/mobile_app_smoke.spec.ts && node --test mobile-appium/tests/mobile_screenplay.spec.ts'; \
	if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		sh -c "$$cmd" && python3 .agents/scripts/lint_test_antipatterns.py mobile-appium; \
	else \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NODE_PATH=/opt/qa11x/node_modules -v "$$(pwd):/app:ro" -w /app $(MOBILE_IMG) sh -c "$$cmd" && \
		lint_out=$$(docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$$(pwd):/app:ro" -w /app $(PY_IMG) python3 .agents/scripts/lint_test_antipatterns.py mobile-appium) && \
		echo "✅ [test-mobile-blueprints] Appium/ADB + TSC estricto + Screenplay W3C + antipatrones OK | $$lint_out"; \
	fi

test-example:
	@./scripts/probar-mcp-example.sh

test-ai-offline:
	@mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache
	@cmd='ruff check --select E,F,W,I,UP,B,C901,FLY --config "lint.mccabe.max-complexity=5" ai-evals tests/evals && MYPYPATH=ai-evals mypy --strict --cache-dir=/tmp/mypy ai-evals tests/evals && PYTHONPATH=ai-evals pytest --cov=ai-evals --cov=tests/evals --cov-branch --cov-fail-under=95 --cov-report=term-missing --cov-report=xml:/app/.agents/.cache/coverage/ai-evals.xml ai-evals tests/evals'; \
	if [ -f /.dockerenv ] && ! command -v docker >/dev/null 2>&1; then \
		cmd_local="$$(printf '%s' "$$cmd" | sed 's|/app/\.agents|.agents|g')"; \
		if ! out=$$(PYTHONDONTWRITEBYTECODE=1 RUFF_CACHE_DIR=/tmp/ruff-cache COVERAGE_FILE=/tmp/.coverage UV_CACHE_DIR=/tmp/uv-cache DEEPEVAL_TELEMETRY_OPT_OUT=YES sh -c "$$cmd_local" 2>&1); then \
			printf '%s\n' "$$out" >&2; \
			if printf '%s' "$$out" | grep -qE '$(COMPLEXITY_FAILURE_REGEX)'; then printf '\n%s\n' "$(DIRECTIVE_11X_COMPLEXITY_MSG)" >&2; fi; \
			exit 1; \
		fi; \
	else \
		if ! out=$$(docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e COVERAGE_FILE=/tmp/.coverage -e UV_CACHE_DIR=/tmp/uv-cache -e RUFF_CACHE_DIR=/tmp/ruff-cache -e DEEPEVAL_TELEMETRY_OPT_OUT=YES -v "$$(pwd):/app:ro" -v "$$(pwd)/.agents/.cache/coverage:/app/.agents/.cache/coverage" -w /app $(PY_IMG) sh -c "$$cmd" 2>&1); then \
			printf '%s\n' "$$out" >&2; \
			if printf '%s' "$$out" | grep -qE '$(COMPLEXITY_FAILURE_REGEX)'; then printf '\n%s\n' "$(DIRECTIVE_11X_COMPLEXITY_MSG)" >&2; fi; \
			exit 1; \
		fi; \
	fi; \
	cov=$$(printf '%s\n' "$$out" | awk '/^TOTAL /{print $$NF}' | tail -n 1); \
	summary=$$(printf '%s\n' "$$out" | grep -E '[0-9]+ passed' | tail -n 1 | sed -E 's/^=+ *//; s/ *=+$$//'); \
	echo "✅ [test-ai-offline] Contratos RAG/Voz/OCR/Skills OK ($${summary:-ok}, cobertura=$${cov:-N/A})"

audit-llm:
	@if [ -z "$${OPENAI_API_KEY:-}$${GEMINI_API_KEY:-}$${ANTHROPIC_API_KEY:-}$${OLLAMA_BASE_URL:-}$${OPENAI_API_BASE:-}" ]; then \
		echo "⚠️ [SKIPPED/MISSING_LLM_CREDENTIALS] Sin proveedor LLM configurado (exporte OPENAI_API_KEY, GEMINI_API_KEY, ANTHROPIC_API_KEY, OLLAMA_BASE_URL u OPENAI_API_BASE)." >&2; \
		exit 2; \
	fi
	@echo "🤖 [audit-llm] Ejecutando evaluación DeepEval en sinfallas/base-python-uv:3.15..."
	@docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e COVERAGE_FILE=/tmp/.coverage -e UV_CACHE_DIR=/tmp/uv-cache -e DEEPEVAL_TELEMETRY_OPT_OUT=YES -e QA_LLM_AUDIT_LIVE="$${QA_LLM_AUDIT_LIVE:-$${RUN_LLM_AUDIT:-1}}" -e RUN_LLM_AUDIT="$${RUN_LLM_AUDIT:-1}" -e PYTHONPATH=ai-evals -e OPENAI_API_KEY -e GEMINI_API_KEY -e ANTHROPIC_API_KEY -e OLLAMA_BASE_URL -e OPENAI_API_BASE -e QA_LLM_MODEL -v "$$(pwd):/app:ro" -w /app $(PY_IMG) pytest ai-evals/rag/test_rag_faithfulness.py ai-evals/voice-realtime/test_voice_websocket_latency.py ai-evals/multimodal-ocr/test_pdf_table_fidelity.py tests/evals/test_skill_adherence.py -k "live"
	@echo "🛡️ [audit-llm] Ejecutando matrices Promptfoo OWASP LLM Top 10 y Skills en sinfallas/base-node-ionic:26..."
	@mkdir -p .agents/artifacts; \
	prov_regex=""; judge="$${PROMPTFOO_JUDGE_PROVIDER:-}"; \
	if [ -n "$${OPENAI_API_KEY:-}" ] || [ -n "$${OPENAI_API_BASE:-}" ]; then prov_regex="$${prov_regex:+$$prov_regex|}openai:"; judge="$${judge:-openai:gpt-4.1-mini}"; fi; \
	[ -n "$${ANTHROPIC_API_KEY:-}" ] && { prov_regex="$${prov_regex:+$$prov_regex|}anthropic:"; judge="$${judge:-anthropic:messages:claude-sonnet-4-5}"; }; \
	[ -n "$${GEMINI_API_KEY:-}" ] && { prov_regex="$${prov_regex:+$$prov_regex|}google:"; judge="$${judge:-google:gemini-2.5-flash}"; }; \
	[ -n "$${OLLAMA_BASE_URL:-}" ] && { prov_regex="$${prov_regex:+$$prov_regex|}ollama:"; judge="$${judge:-ollama:chat:qwen3:8b}"; }; \
	docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PROMPTFOO_DISABLE_TELEMETRY=1 -e PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=1 -e PROMPTFOO_CONFIG_DIR=/tmp/.promptfoo -e PROMPTFOO_JUDGE_PROVIDER="$$judge" -e PF_FILTER="$$prov_regex" -e OPENAI_API_KEY -e GEMINI_API_KEY -e ANTHROPIC_API_KEY -e OLLAMA_BASE_URL -e OPENAI_API_BASE -e QA_LLM_MODEL -v "$$(pwd):/app:ro" -v "$$(pwd)/.agents/artifacts:/artifacts" -w /app $(NODE_IMG) sh -c 'if [ -n "$${PF_FILTER:-}" ]; then set -- --filter-providers "$${PF_FILTER}"; else set --; fi; promptfoo eval -c ai-evals/promptfooconfig.yaml "$$@" --no-cache -o /artifacts/promptfoo-results.json && promptfoo eval -c tests/evals/promptfoo_skills_matrix.yaml "$$@" --no-cache -o /artifacts/promptfoo-skills-results.json'

ENV_PERM_GUARD := if [ -e .env ]; then mode=$$(stat -c '%a' .env 2>/dev/null || echo 777); case "$$mode" in 600|400) ;; *) echo "ERROR [SEC-10]: .env mode $$mode too permissive; move to ~/.config/qa-11x/.env (chmod 600)." >&2; exit 1 ;; esac; fi

qa-k6:
	@$(ENV_PERM_GUARD)
	@docker compose -f docker-compose.qa.yml --profile k6 run --rm -T -u "$$(id -u):$$(id -g)" k6 version

audit-psi:
	@./scripts/auditar-pagespeed.sh \
	  $(if $(URL),--url "$(URL)",) \
	  --strategy "$(or $(STRATEGY),both)" \
	  $(if $(MIN_PERF),--min-performance "$(MIN_PERF)",) \
	  $(if $(PSI_OUTPUT),--output "$(PSI_OUTPUT)",--output "psi-reports/psi-report.json")

qa-psi: audit-psi

test-compose-real:
	@./tests/e2e/test_compose_real_validation.sh

test-impact-explorer-e2e: build
	@echo "🎭 [Impact Explorer E2E] Ejecutando Playwright + Axe WCAG 2.1 AA a 1280x720 en Docker efímero..."
	@bash -c 'set -euo pipefail; trap "rm -rf mcp-server/example/frontend/node_modules mcp-server/example/frontend/dist 2>/dev/null || true" EXIT; \
		docker run --rm --restart=no $(DOCKER_NET_FLAG) --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false -v "$$(pwd)/mcp-server/example/frontend:/app:rw" -w /app $(NODE_IMG) pnpm install --frozen-lockfile $(PNPM_OFFLINE_FLAG) --silent && \
		docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true --ipc=host -u "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$$(pwd):/work:ro" -w /work/mcp-server/example/frontend $(PW_IMG) node /work/tests/e2e/verify_impact_explorer_playwright.mjs'

test-real-scanners: build
	@./tests/e2e/test_real_docker_scanners_and_graphify.sh

test: lint lint-docs version-check validate-calm test-calm-real lint-workflows shellcheck shfmt test-bats build test-mcp test-example test-karate test-py test-meta-qa test-ai-offline test-frontend-blueprints test-backend-blueprints test-mobile-blueprints test-compose-real test-impact-explorer-e2e test-real-scanners

build:
	@echo "📦 [Build] Compilando Servidor MCP en Docker efímero..."
	@docker run --rm --restart=no $(DOCKER_NET_FLAG) --cap-drop=ALL --security-opt=no-new-privileges:true -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e NODE_OPTIONS="--max-old-space-size=3072" -e PNPM_HOME=/tmp/pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_verify_deps_before_run=false -e pnpm_config_manage_package_manager_versions=false -v "$$(pwd)/mcp-server:/app" -w /app $(NODE_IMG) bash -c "pnpm install --frozen-lockfile $(PNPM_OFFLINE_FLAG) --trust-lockfile --silent && pnpm --silent run build"
	@echo "✔ [Build] Servidor MCP compilado en mcp-server/dist/."

publish-mcp:
	@./scripts/publicar-mcp.sh

publish-mcp-dry:
	@./scripts/publicar-mcp.sh --dry-run

publish-mcp-registry:
	@./scripts/publicar-mcp.sh --registry-only

publish-mcp-registry-dry:
	@./scripts/publicar-mcp.sh --registry-only --dry-run

certify:
	@QA11X_STRICT="$${QA11X_STRICT:-0}" ./.agents/scripts/certify_task_completion.sh
