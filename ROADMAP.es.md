# 🗺️ Hoja de Ruta Viva Maestra (ROADMAP.es.md) — Ecosistema Zero-Clone: Skill + Servidor MCP (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** qa-11x (`tecno-consultores/qa-11x`)  
**Arquitectura Objetivo:** Distribución Zero-Clone en Node.js (`npx -y @sinfallas/mcp-qa-11x@latest`) + Skills Cognitivas Modulares (`13` skills) + Hidratación Bajo Demanda desde GitHub con Verificación SHA-256 (`manifest.json`)  
**Modelo Ejecutor Objetivo:** Modelo de Razonamiento Actual (Gemini / Claude / Antigravity)  
**Torre de Control del Ecosistema:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) (orden global de 12 pasos por olas, registro de contratos y changelog de suite en los `10` repos)

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que agentes IA y mantenedores vean siempre las prioridades vigentes sin ruido histórico de tokens.
> 2. Al alcanzar el `100%` en un hito, resume los entregables orientados al usuario bajo `## [Unreleased]` en [CHANGELOG.es.md](CHANGELOG.es.md) (y su par canónico `CHANGELOG.md`), y gradúalo fuera de `ROADMAP.{md,es.md}` mediante `.agents/scripts/verify_roadmap_consistency.py --graduate <N> --apply`.
> 3. **Historial Entregado (`Hitos 1–42`, `v1.0.0–v3.20.1`):** Preservado permanentemente en [CHANGELOG.es.md](CHANGELOG.es.md), [docs/specs/README.es.md](docs/specs/README.es.md) y `git log -p ROADMAP.es.md`.

---

## 📊 Hitos Activos y Planificados

| Hito | Nombre del Hito | Ola, Prioridad y Dependencias | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 43** | Esquemas de Contratos Cross-Repo, Versionado Forense y Fingerprints SARIF | Ola 1 · P0 · Sin bloqueadores upstream | ⏳ Pendiente | 0% |
| **Hito 44** | Verificación Opt-In de Fleet Lock y Certificación Ecosistémica v1.0 | Ola 3 · P1 · Depende de Hito 43 + `qa-11x-fleet-sync` v0.2.0 + satélites Ola 2 | ⏳ Pendiente | 0% |

---

## ⏳ Hito 43: Esquemas de Contratos Cross-Repo, Versionado Forense y Fingerprints SARIF (Ola 1)

**Prioridad:** P0 | **Ola:** 1 (Núcleo y Contratos Base) | **Dependencias:** Ninguna (desbloquea Ola 2 en `qa-11x-hub`, `qa-11x-ui`, `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, y Ola 3 en `qa-11x-lab` / `qa-11x-website`).  
**Criterios de Salida Verificables:** `make build`, `make sync-governance`, `make lint-docs`, `make test-mcp` (`>= 95%` cobertura, `20/20` tools canónicas intactas, `_budgets.py` intacto), `make test-py`, `make test-bats`, `../qa-11x-lab/harness/run-lab.sh all` y `./.agents/scripts/certify_task_completion.sh` terminan en `0` dentro de Docker efímero no-root (Regla Cero), con marcadores en [TESTING.es.md](TESTING.es.md) y `TESTING.md` sincronizados (`QA-TEST-SYNC-01`).

- [ ] Redactar y aprobar la especificación EARS (`docs/specs/features/m43-cross-repo-contracts.spec.md`, `REQ-NNN`) mediante `qa-11x-spec-driven` antes de implementar, y sincronizar el bloque unificado de `10` repositorios del ecosistema (`tecno-consultores/*`, posicionando `qa-11x-website` como portal oficial de la suite y `qa-11x-ecosystem` como Plano de Control) en `README.{md,es.md}`.
- [ ] Publicar JSON Schemas versionados en `.agents/schemas/` (`qa-11x-config.v3.schema.json`, `qa-evidence.v1.schema.json`, `pr-verdict-attestation.v1.schema.json` consagrando `manifest_sha256: string | null`, `session-diagnosis.v1.schema.json` y `sarif-profile.v1.schema.json`) y verificar su registro automático SHA-256 mediante `make sync-governance` (`manifest.json`).
- [ ] Añadir `schema_version: "1.0.0"` aditivo a las salidas de `qa-11x diagnose-session` (`case.json` `{schema_version, redact, report}` bajo `.agents/.cache/forensics/` y `--json` `{schema_version, mode, redact, report, exported_files}`) sin alterar claves existentes ni sumar tools MCP.
- [ ] Emitir `partialFingerprints` deterministas SARIF 2.1.0 (SHA-256 de `ruleId|uri|startLine`) en `mcp-server/src/utils/sarifFormatter.ts`, preservando cero snippets de código fuente y redacción `SEC-06` vía `redactPiiAndSecrets`.
- [ ] Documentar el perfil SARIF canónico de 4 niveles (`CRITICAL|HIGH|MEDIUM|LOW`, precedencia `result.properties.severity > security-severity > rule.properties > level`, ignorando supresiones `status: "rejected"`) en `sarif-profile.v1.schema.json` y co-evolucionar pruebas unitarias Vitest + Python (`QA-TEST-SYNC-01`).
- [ ] Sincronizar conteos exactos de pruebas/suites en [TESTING.es.md](TESTING.es.md) y `TESTING.md`, verificar estabilidad de `mcp_tools_catalog_sha256` (`20/20` tools, `0` deriva en `_budgets.py`) y pasar `make lint-docs` + `certify_11x_gate`.

---

## ⏳ Hito 44: Verificación Opt-In de Fleet Lock y Certificación Ecosistémica v1.0 (Ola 3)

**Prioridad:** P1 | **Ola:** 3 (Integración Ecosistémica) | **Dependencias:** Hito 43 + `qa-11x-fleet-sync` `v0.2.0` (`dist/fleet.lock.json` `schema_version: "1.0"`) + paridad de satélites Ola 2 (`R1–R6`) + `qa-11x-lab` `scenarios/23-ecosystem-e2e-golden`.  
**Criterios de Salida Verificables:** `qa-11x doctor --fleet-lock <path>` verificado en Vitest + Karate BDD + `qa-11x-lab` (`cli`, `E2E-01`, `E2E-02`), paridad del catálogo CLI en `mcp-server/README.{md,es.md}` superando `_check_cli_catalog_in_readmes`, `20/20` tools MCP y `_budgets.py` intactos, y `certify_11x_gate` en verde offline.

- [ ] Redactar y aprobar la especificación EARS (`docs/specs/features/m44-fleet-lock-doctor.spec.md`, `REQ-NNN`) antes de implementar.
- [ ] Añadir flag opt-in `--fleet-lock <path>` al subcomando CLI existente `qa-11x doctor` (0 tools MCP nuevas, 0 subcomandos CLI nuevos) validando digests `@sha256:` fijados contra `fleet.lock.json` (`schema_version: "1.0"`) de `qa-11x-fleet-sync` en modo offline con reporte fail-closed ante deriva.
- [ ] Documentar el flag `--fleet-lock` en `mcp-server/README.md` y `mcp-server/README.es.md` para pasar `_check_cli_catalog_in_readmes` y `make lint-docs` con cero deriva.
- [ ] Co-evolucionar pruebas unitarias, BATS y Karate BDD cubriendo archivos `fleet.lock.json` válidos, con deriva y no certificados junto a guardias `SEC-06` y contención de rutas (`QA-TEST-SYNC-01`).
- [ ] Certificar compatibilidad end-to-end en los `9` repositorios del ecosistema mediante `../qa-11x-lab/harness/run-lab.sh ecosystem` (`E2E-01` cadena dorada + `E2E-02` adversarial fail-closed, `0` `docker.sock`, Huella Cero).

---

## 🧪 Diseño del Laboratorio

- **Banco de Pruebas Ground-Truth Upstream (`../qa-11x-lab`):** Todo cambio del núcleo se valida estrictamente dentro de Docker efímero no-root (`--rm --restart=no --network none --cap-drop=ALL`, `QA_MAX_CONCURRENT_CONTAINERS=1`, cero `/var/run/docker.sock`) vía `../qa-11x-lab/harness/run-lab.sh all` (`22` escenarios, `20/20` tools MCP, `13/13` recursos, `14/14` subcomandos CLI y autodiagnóstico con mutantes negativos de `reverse-specs`).
- **Verificación Interna de Contratos y Esquemas del Núcleo:** Las suites offline en `tests/` y `mcp-server/tests/` ejercitan fixtures trimodales (**Virgen**: artefactos opcionales ausentes / repo consumidor sin `manifest.json`; **Nominal**: `.qa-11x.json` v3 válido, `pr_verdict_attestation.json` v1 con `manifest_sha256: null`, `diagnose-session` v1.0.0 `case.json`, SARIF 2.1.0 con `partialFingerprints`; **Degradado**: claves JSON duplicadas, campos obligatorios ausentes, `schema_version` malformado, permisos `100644` violando `QA-GIT-MODE-01`).
- **Compuerta E2E Cross-Repo (Ola 3):** El escenario inmutable dedicado `qa-11x-lab/scenarios/23-ecosystem-e2e-golden` (`:ro`) alimenta `E2E-01` (`golden-chain-offline`, `< 90s`, 8 pasos secuenciales orquestados desde host) y `E2E-02` (`adversarial-chain-fail-closed`), protegiendo permanentemente las regresiones `R1–R6` con verificación de Huella Cero en los `9` repositorios.
- **Comando de Ejecución (Regla Cero):** `make test-mcp test-py test-bats lint-docs certify` seguido de `../qa-11x-lab/harness/run-lab.sh all` (y `ecosystem` en Ola 3) serializado 1 contenedor a la vez (`run_ephemeral_qa` / `Makefile`).

---

## 🔗 Contratos de Integración y No-Regresión

- **Invariantes de Superficie Canónica (Innegociables):** Mantener exactamente `20` tools MCP canónicas (`CANONICAL_MCP_TOOLS`, `tools-catalog.json`, `manifest.json#mcp_tools_catalog_sha256`), `13` recursos, `13` skills modulares y todos los topes cognitivos de `_budgets.py` (`SKILL_MAX_BYTES < 20480`, `ARCHITECT <= 12288`, `TACTICAL <= 2560`, `REPO_AGENTS_MD <= 8192`, `CONNECTOR <= 1536`, `RULES_TOTAL <= 36864`, `ACTIVE_TASK <= 40L`).
- **Contratos Propiedad del Núcleo Congelados para Satélites:**
  - `.qa-11x.json` (`schemaVersion: 3`, aditivo; enum `governanceDocs` `enabled|declined|legacy_preserved`) → los `8` repositorios hermanos.
  - `manifest.json` (`schema_version: "1.0.0"`, SHA-256 + `mcp_tools_catalog_sha256`, auto-rastreando `.agents/schemas/*.schema.json`) → `qa-11x-website`, `qa-11x-lab`, `qa-11x-fleet-sync`, `qa-11x-ci-adapters`.
  - `pr_verdict_attestation.json` (`schema_version: 1` int, JSON canónico + HMAC-SHA256, `manifest_sha256: string | null`) → `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ui`, `qa-11x-ci-adapters`.
  - `*.sarif` bajo `.agents/{artifacts,.cache/sarif}` (`"2.1.0"`, cero snippets de código fuente, redacción `SEC-06`, precedencia de 4 niveles, `partialFingerprints`, ignorando `status: "rejected"`) → `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui`.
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
