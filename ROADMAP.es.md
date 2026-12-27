# 🗺️ Hoja de Ruta Viva Maestra (ROADMAP.es.md) — Ecosistema Zero-Clone: Skill + Servidor MCP (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** qa-11x (`tecno-consultores/qa-11x`)  
**Arquitectura Objetivo:** Distribución Zero-Clone en Node.js (`npx -y @sinfallas/mcp-qa-11x@latest`) + Skills Cognitivas Modulares (`14` skills) + Hidratación Bajo Demanda desde GitHub con Verificación SHA-256 (`manifest.json`)  
**Modelo Ejecutor Objetivo:** Modelo de Razonamiento Actual (Gemini / Claude / Antigravity)  
**Torre de Control del Ecosistema:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) (orden global de 12 pasos por olas, registro de contratos y changelog de suite en los `10` repos)

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que agentes IA y mantenedores vean siempre las prioridades vigentes sin ruido histórico de tokens.
> 2. Al alcanzar el `100%` en un hito, resume los entregables orientados al usuario bajo `## [Unreleased]` en [CHANGELOG.es.md](CHANGELOG.es.md) (y su par canónico `CHANGELOG.md`), y gradúalo fuera de `ROADMAP.{md,es.md}` mediante `.agents/scripts/verify_roadmap_consistency.py --graduate <N> --apply`.
> 3. **Historial Entregado (`Hitos 1–49` y Endurecimiento `v3.24–v3.25`, `v1.0.0–v3.25.0`):** Preservado permanentemente en [CHANGELOG.es.md](CHANGELOG.es.md), [docs/specs/README.es.md](docs/specs/README.es.md) y `git log -p ROADMAP.es.md`.

---

## 📊 Hitos Activos y Planificados

| Hito | Nombre del Hito | Especificación y Alcance | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 50** | Companion MCP de Memoria Persistente Engram y Handoff `SEC-06` del Flight Recorder | [`engram-companion-mcp-and-handoff.spec.md`](docs/specs/features/engram-companion-mcp-and-handoff.spec.md) (`REQ-001`–`REQ-005`, `0` tools MCP nuevas) | ⏳ Pendiente | 0% |
| **Hito 51** | Skill Modular #15 `qa-11x-curia` — Panel Asesor Multiperspectiva y Motor Determinista de Desempate | [`qa-11x-curia.spec.md`](docs/specs/features/qa-11x-curia.spec.md) (`REQ-001`–`REQ-008`, `0` tools MCP nuevas, `14 -> 15` skills) | ⏳ Pendiente | 0% |

---

## ⏳ Hito 50: Companion MCP de Memoria Persistente Engram y Handoff `SEC-06` del Flight Recorder

**Prioridad:** P1 | **Spec:** [`docs/specs/features/engram-companion-mcp-and-handoff.spec.md`](docs/specs/features/engram-companion-mcp-and-handoff.spec.md) (`SPEC-CORE-ENGRAM-COMPANION-HANDOFF`, diseño ratificado `2026-12-27`; cambiar `DRAFT -> APPROVED` al iniciar implementación) | **Dependencias:** Ninguna (`0` tools MCP nuevas, `0` deps runtime npm nuevas, esquema congelado `session_checkpoint.schema.json` `"1.0"` intacto).  
**Criterios Verificables de Salida:** `make build`, `make sync-governance`, `make lint-docs`, `make test-mcp` (`>= 95%` cobertura, `100%` cobertura diferencial, `CC <= 5`, `20/20` tools canónicas y `14/14` skills intactas), `make test-py`, actualización de grafo AST Graphify (`./scripts/actualizar-grafos-graphify.sh`), `../qa-11x-lab/harness/run-lab.sh all` y `./.agents/scripts/certify_task_completion.sh` (`10/10`) finalizan todos con código `0` dentro de Docker efímero no-root (Regla Cero), deteniéndose en commit local certificado (`QA-GIT-GATE-01`).

- [ ] (`REQ-001`) Añadir la 6.ª categoría Companion MCP `persistent_memory` (`engram`) en `mcp-server/src/types.ts` y `mcp-server/src/utils/companionMcpDetector.ts` (JSON/JSONC/TOML/YAML, ignorando comentarios `#` y servidores deshabilitados), inspeccionando únicamente argumentos no secretos `--tools` / `ENGRAM_PROFILE` (cero exposición de `env`, `SEC-06`) para emitir avisos `info` opcionales (`COMPANION_MEMORY_INSTALL` si falta, `COMPANION_MEMORY_TRIM_PROFILE` si usa perfil sin restricción/`all`/`agent`/`> 8` tools, recomendando `engram mcp --tools=core,mem_session_summary,mem_session_start`, y `0` avisos con perfiles livianos `<= 8` tools).
- [ ] (`REQ-002`) Exponer `persistent_memory` (`engram`) y los `companion_mcps.advisories` opcionales localizados (`EN`/`ES`) en `inspect_project_config` y `mcp-qa-11x doctor` (texto + `--json`) sin poner nunca `exitCode = 1`, sin añadir bloqueadores ni desplazar los `<= 3` pasos críticos de `collectDoctorNextSteps`.
- [ ] (`REQ-003`) Emitir el campo aditivo `memory_handoff_hint` redactado (`SEC-06`: `recommended_tool: "mem_session_summary"`, `task_id`, `branch`, `intent_140chars`, `completed_steps`, `spec_path` capturado antes de limpiar, `reason` y `summary_text <= 500` chars vía `sanitizeCommandSecrets`) en `session_flight_recorder(action="clear")` en ambos backends (`native-ts` y `python-ctl`) cuando existía checkpoint previo, omitiéndolo en `save`/`recover`/`clear` vacío y manteniendo intacto `session_checkpoint.json` (`"1.0"`) en disco.
- [ ] (`REQ-004`) Sincronizar la documentación bilingüe de Capas 1/3 (`.agents/skills/qa-11x-architect/SKILL.md` `<= 12,288` B, `README.{md,es.md}`, `TESTING.{md,es.md}`, `mcp-server/README.{md,es.md}`, `CHANGELOG.{md,es.md}` bajo `## [Unreleased]`) y `manifest.json` (`make sync-governance` + `make lint-docs`), preservando `20/20` tools, `13/13` recursos, `14/14` skills y `mcp_tools_catalog_sha256`.
- [ ] (`REQ-005`) Co-evolucionar `companion-sarif-toolset.unit.ts`, `session-flight-recorder.unit.ts` y la suite dedicada `engram-companion-handoff.unit.ts` etiquetada con `REQ-001`–`REQ-005` (fixtures trimodales, `SEC-06`, `doctor` EN/ES, ambos backends del flight recorder), actualizar el grafo AST Graphify, pasar `../qa-11x-lab/harness/run-lab.sh all` + `certify_task_completion.sh` (`10/10`), limpiar cachés L1 y actualizar localmente los argumentos de Engram en `~/.gemini/config/mcp_config.json` a `--tools=core,mem_session_summary,mem_session_start`.

---

## ⏳ Hito 51: Skill Modular #15 `qa-11x-curia` — Panel Asesor Multiperspectiva y Motor Determinista de Desempate

**Prioridad:** P1 | **Spec:** [`docs/specs/features/qa-11x-curia.spec.md`](docs/specs/features/qa-11x-curia.spec.md) (`SPEC-QA-11X-CURIA`, diseño ratificado `2026-12-27`; cambiar `DRAFT -> APPROVED` al iniciar implementación) | **Dependencias:** Skill #14 `qa-11x-convergence-loop` y `.agents/schemas/curia-decision.v1.schema.json` (ya entregados en `0bda8ec8`; independiente del Hito 50; `0` tools MCP nuevas, `0` imágenes base Docker nuevas).  
**Criterios Verificables de Salida:** `make build`, `make sync-governance`, `make lint-docs`, `make test-mcp`, `make test-py`, `make test-bats`, `make test-karate`, `make test-meta-qa`, `make diff-cov` (`>= 95%` cobertura, `100%` cobertura diferencial, `CC <= 5`, `20/20` tools canónicas, `13/13` recursos, `15/15` skills modulares), actualización de grafo AST Graphify (`./scripts/actualizar-grafos-graphify.sh`), `../qa-11x-lab/harness/verify-cli.mjs` sincronizado (`14 -> 15` skills) pasando `../qa-11x-lab/harness/run-lab.sh all` y `./.agents/scripts/certify_task_completion.sh` (`10/10`) finalizan todos con código `0` dentro de Docker efímero no-root (Regla Cero), deteniéndose en commit local certificado (`QA-GIT-GATE-01`).

- [ ] (`REQ-001`) Redactar la skill canónica #15 `.agents/skills/qa-11x-curia/SKILL.md` (`<= 20,480` B) y sus referencias de divulgación progresiva (`panel-seats-and-rubric.md`, `docket-verdict-and-acta.md`) soportando Modo Automático de Loop (solo dentro de `qa-11x-convergence-loop`) y Modo Asesor Manual (solo por invocación explícita del usuario, esperando confirmación antes de editar archivos).
- [ ] (`REQ-002`) Verificar compatibilidad real con subagentes aislados de solo lectura (`0` escrituras, `0` Docker por asesor, `QA_MAX_CONCURRENT_CONTAINERS=1`), prohibiendo estrictamente la simulación multi-persona en un único contexto y devolviendo `FALLBACK_ASK_USER` (o `DEFERRED_HUMAN` en loops desatendidos) si no hay subagentes aislados o el quórum es `< 3`.
- [ ] (`REQ-003`) Definir el expediente ciego agrupado por ronda (`D-01..D-k`, opciones anónimas `OPT-A/B/...`, evidencia objetiva) y paneles impares en paralelo (`3` asientos por defecto: `spec-guardian`, `security-skeptic`, `pragmatic-maintainer`; `5` asientos de alto impacto sumando `real-world-qa` y `domain-specialist` de catálogo acotado) con boletas JSON estrictas (`rank_order`, `confidence`, `evidence_refs`, `strongest_counterargument`, `blocking_objection` opcional).
- [ ] (`REQ-004`) Implementar el script ejecutable puro Python 3.15 stdlib `.agents/scripts/curia_tally.py` (`100755`, `+x`) y `.agents/schemas/curia-verdict.v1.schema.json` (`0600` en `.agents/.cache/curia/<session-id>/`, `.agents/artifacts/curia/<session-id>/acta.md`, redactado `SEC-06`) soportando `prepare-docket`, `tally` (IRV determinista), `record-arbiter` (único `curia-arbiter` anonimizado ante `rc=10` `TIE_BREAKER_REQUIRED`, tope `<= 1`), `render-acta` y `export-ledger`.
- [ ] (`REQ-005`) Aplicar fail-closed a `ESCALATE_TO_HUMAN` ante vetos con evidencia de seguridad/pérdida de datos, `>= 2` votos de escalado, confianza media ganadora `< 0.60`, fronteras humanas no delegables (`QA-GIT-GATE-01`, breaking changes públicos, dependencias/licencias) y el invariante `DRAFT`-Only para specs (toda spec nueva, `BACKFILL_AS_BUILT`, `PHASE0_RATIFICATION` o `DELTA_SPEC` permanece en `Status: DRAFT` / `DEFERRED_HUMAN`, armonizando `qa-11x-convergence-loop/references/01-phase0-triad-and-curia-contract.md`).
- [ ] (`REQ-006`) Conectar entrada `DecisionRequest` y exportación `DecisionVerdict` 1:1 con `.agents/schemas/curia-decision.v1.schema.json` (`"1.0"`, `resolver: "curia" | "deferred_human"`, `status: "LOCKED" | "DEFERRED_HUMAN" | "OVERRIDDEN_WITH_POC"`) hacia `convergence_loop_ctl.py record-decision --decision-file`, bloqueando con `rc=42` cualquier reapertura de un tópico `LOCKED` sin `override_poc`.
- [ ] (`REQ-007`) Registrar `qa-11x-curia` como skill #15 (`14 -> 15`) en `_docs_invariants_config.py`, `agents-connector.ts`, `agentCard.ts`, `scripts/install-skill.sh`, `qa-11x-architect/SKILL.md`, `AGENTS.md`, `manifest.json` (`make sync-governance`), `../qa-11x-lab/harness/verify-cli.mjs` (`14 -> 15`) y toda la documentación y catálogos bilingües EN/ES (preservando `20` tools y `13` recursos).
- [ ] (`REQ-008`) Añadir y co-evolucionar suites trimodales offline unitarias, de adherencia de skills, BATS y Karate BDD (`test_curia_tally.unit.py`, `test_skill_adherence.py`, `promptfoo_skills_matrix.yaml`, `test_verify_docs_invariants.unit.py`, `test_install_skill.bats`, `mcp-server/tests/**`, `mcp_cli_test.feature`), actualizar grafo AST Graphify, pasar `../qa-11x-lab/harness/run-lab.sh all` y `certify_task_completion.sh` (`10/10`) y limpiar cachés L1.

---

## 🧪 Diseño del Laboratorio

- **Banco de Pruebas Ground-Truth Upstream (`../qa-11x-lab`):** Todo cambio del núcleo se valida estrictamente dentro de Docker efímero no-root (`--rm --restart=no --network none --cap-drop=ALL`, `QA_MAX_CONCURRENT_CONTAINERS=1`, cero `/var/run/docker.sock`) vía `../qa-11x-lab/harness/run-lab.sh all` (`22` escenarios, `20/20` tools MCP, `13/13` recursos, `14/14` subcomandos CLI y autodiagnóstico con mutantes negativos de `reverse-specs`).
- **Verificación Interna de Contratos y Esquemas del Núcleo:** Las suites offline en `tests/` y `mcp-server/tests/` ejercitan fixtures trimodales (**Virgen**: artefactos opcionales ausentes / repo consumidor sin `manifest.json`; **Nominal**: `.qa-11x.json` v3 válido, `pr_verdict_attestation.json` v1 con `manifest_sha256: null`, `diagnose-session` v1.0.0 `case.json`, SARIF 2.1.0 con `partialFingerprints`; **Degradado**: claves JSON duplicadas, campos obligatorios ausentes, `schema_version` malformado, permisos `100644` violando `QA-GIT-MODE-01`).
- **Compuerta E2E Cross-Repo (Ola 3+):** El escenario inmutable dedicado `qa-11x-lab/scenarios/23-ecosystem-e2e-golden` (`:ro`) alimenta `E2E-01` (`golden-chain-offline`, `< 90s`, 9 pasos secuenciales orquestados desde host incl. Etapa 9 `ops-11x`) y `E2E-02` (`adversarial-chain-fail-closed`), protegiendo permanentemente las regresiones `R1–R6` con verificación de Huella Cero en los `9` repositorios.
- **Comando de Ejecución (Regla Cero):** `make test-mcp test-py test-bats lint-docs certify` seguido de `../qa-11x-lab/harness/run-lab.sh all` (y `ecosystem` en Ola 3) serializado 1 contenedor a la vez (`run_ephemeral_qa` / `Makefile`).

---

## 🔗 Contratos de Integración y No-Regresión

- **Invariantes de Superficie Canónica (Innegociables):** Mantener exactamente `20` tools MCP canónicas (`CANONICAL_MCP_TOOLS`, `tools-catalog.json`, `manifest.json#mcp_tools_catalog_sha256`), `13` recursos, `14` skills modulares y todos los topes cognitivos de `_budgets.py` (`SKILL_MAX_BYTES < 20480`, `ARCHITECT <= 12288`, `TACTICAL <= 2560`, `REPO_AGENTS_MD <= 8192`, `CONNECTOR <= 1536`, `RULES_TOTAL <= 36864`, `ACTIVE_TASK <= 40L`).
- **Contratos Propiedad del Núcleo Congelados para Satélites:**
  - `.qa-11x.json` (`schemaVersion: 3`, aditivo; enum `governanceDocs` `enabled|declined|legacy_preserved`) → los `9` repositorios hermanos.
  - `manifest.json` (`schema_version: "1.0.0"`, SHA-256 + `mcp_tools_catalog_sha256`, auto-rastreando `.agents/schemas/*.schema.json`) → `qa-11x-website`, `qa-11x-lab`, `qa-11x-fleet-sync`, `qa-11x-ci-adapters`.
  - `pr_verdict_attestation.json` (`schema_version: 1` int, JSON canónico + HMAC-SHA256, `manifest_sha256: string | null`, raíz inmutable `I1` + sidecar separado opcional `.cosign.bundle` vía `.agents/scripts/cosign_sidecar.py`) + artefacto dedicado `.agents/.cache/mutation_summary.json` (`schema_version: "1.0"`, `mutation-summary.v1.schema.json`) → `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ui`, `qa-11x-ci-adapters`.
  - `*.sarif` bajo `.agents/{artifacts,.cache/sarif}` (`"2.1.0"`, cero snippets de código fuente vía `_sarif_sanitizer.py`, redacción `SEC-06`, precedencia de 4 niveles, `partialFingerprints`, ignorando `status: "rejected"`, incl. `squawk-migrations.sarif` de Gate 7 y `opengrep.sarif` de `scripts/auditar-sast.sh`) + `.agents/sarif-baseline.json` (`schema_version: "1.0"`, TTL `<= 90d`, ratchet automático, prohibición fail-closed de `CRITICAL`/secretos) → `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui`.
  - `diagnose-session` (`schema_version: "1.0.0"`, `.agents/.cache/forensics/case.json` `{schema_version, redact, report}` y `--json`) → `qa-11x-ui`.
  - `session_checkpoint.json` (`"1.0"`), `certify_state.json` (`2`), `graphify-out/graph.json`, `docs/specs/features/*.spec.md`, `architecture/*.calm.json` y `sbom.cyclonedx.json` → `qa-11x-ui`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`.
- **Garantías de No-Regresión:** Cero cambios rupturistas en tipos existentes de `schema_version` (`1` vs `"1.0"` vs `3`); cero deriva de permisos ejecutables (`QA-GIT-MODE-01`); cero automatización de `git push`, publicación o despliegue en CI (`QA-GIT-GATE-01`); `audit_security_stig_owasp` y `certify_11x_gate` permanecen 100% deterministas offline.

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **Sin Nuevas Tools MCP Más Allá de 20:** Las capacidades satelitales (rotación de flota, ingesta Hub, empaquetado de cumplimiento, Studio UI y leaderboards de benchmarks) permanecen desacopladas en sus repositorios y CLIs dedicados para preservar cero inflación de contexto LLM.
- **Sin Paquete Compartido en PyPI/npm Entre Núcleo y Satélites:** La alineación cross-repo se garantiza estrictamente mediante contratos versionados `.agents/schemas/*.schema.json` y pruebas E2E en `qa-11x-lab`, evitando acoplamiento de cadena de suministro y manteniendo satélites Python en stdlib puro.
- **Sin Nueva Imagen Docker Dedicada para CI Adapters:** Todos los flujos de adaptadores CI reutilizan las imágenes `sinfallas/*` ya pineadas (`base-bash-qa`, `base-python-uv:3.15`, `base-node-ionic:26`, `remote-graphify`).
- **Sin CI de Publicación ni Despliegue Automático (`QA-GIT-GATE-01`):** GitHub Actions ejecuta únicamente compuertas de verificación; la publicación en npm, el etiquetado Git y `git push` permanecen 100% manuales y locales.
- **Sin Dependencias Externas en Tiempo de Ejecución en Scripts de Gobernanza Python:** `.agents/scripts/` permanece en Python 3.15 stdlib puro para ejecución offline determinista en contenedores.
