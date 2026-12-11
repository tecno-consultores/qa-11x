# 🗺️ Hoja de Ruta Viva Maestra (ROADMAP.es.md) — Ecosistema Zero-Clone: Skill + Servidor MCP (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** qa-11x (`tecno-consultores/qa-11x`)  
**Arquitectura Objetivo:** Distribución Zero-Clone en Node.js (`npx -y @sinfallas/mcp-qa-11x@latest`) + Skills Cognitivas Modulares (`13` skills) + Hidratación Bajo Demanda desde GitHub con Verificación SHA-256 (`manifest.json`)  
**Modelo Ejecutor Objetivo:** Modelo de Razonamiento Actual (Gemini / Claude / Antigravity)

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que agentes IA y mantenedores vean siempre las prioridades vigentes sin ruido histórico de tokens.
> 2. Al alcanzar el `100%` en un hito, resume los entregables orientados al usuario bajo `## [Unreleased]` en [`CHANGELOG.es.md`](CHANGELOG.es.md) (y su par canónico `CHANGELOG.md`), y gradúalo fuera de `ROADMAP.{md,es.md}` mediante `.agents/scripts/verify_roadmap_consistency.py --graduate <N> --apply`.
> 3. **Historial Entregado (`Hitos 1–41`, `v1.0.0–v3.19.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`docs/specs/README.es.md`](docs/specs/README.es.md) y `git log -p ROADMAP.es.md`.

---

## 📊 Hitos Activos y Planificados

| Hito | Nombre del Hito | Especificación Asociada | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 42** | Plugins Multi-Marketplace, Hook SessionStart, Evals de Presión y CLI Forense | [`v320-superpowers-behavioral-and-plugin-parity.spec.md`](docs/specs/features/v320-superpowers-behavioral-and-plugin-parity.spec.md) | 🚧 En Progreso | `60%` |

---

## 🚧 Hito 42: Plugins Multi-Marketplace, Hook SessionStart, Evals de Presión y CLI Forense

- [x] **42.1 (Ola 1):** Manifiestos nativos multi-marketplace (Antigravity, Cursor, Codex, Devin, Hermes), `scripts/package-antigravity-plugin.sh`, hook cross-platform en Node `hooks/qa-11x-session-start.cjs` (`startup|clear|compact`), validación en `bump_version_11x.py` y `_docs_invariants_catalogs.py`, y cobertura `>= 95%` de hooks en `make test-mcp`.
- [x] **42.2 (Ola 2):** Auditoría *Positive-Instruction* + tablas compactas `| Excuse | Reality |` en `qa-11x-docker-certifier`, `qa-11x-systematic-debugging`, `qa-11x-spec-driven` y `qa-11x-architect`, más 6 escenarios adversarios de presión en `tests/evals/promptfoo_skills_matrix.yaml` y aserciones `$0` offline en `tests/evals/test_skill_adherence.py`.
- [x] **42.3 (Ola 3):** Playbook de revisión acotada multi-subagente y recepción de Code Review (`subagent-execution-and-review.md`), mapa neutral de herramientas por harness y guarda worktree (`16-harness-tools-and-worktrees.md`), y `.agents/scripts/find_test_polluter.py` (`O(log N)` en Docker) + `test-pollution-and-waiting.md`.
- [ ] **42.4 (Ola 4):** Subcomando CLI determinista offline `qa-11x diagnose-session` (`5` dimensiones con citas `path:line`, exportación de bundle redactado `0600` en 3 niveles reutilizando `promptGuard`/`diagnosticFormatter`), catálogo/autocompletado CLI, suite Vitest `>= 95%` y `session-forensics-playbook.md`.
- [ ] **42.5 (Ola 5):** Sincronización bilingüe EN/ES (Spec 19: `README`, `docs/agent-setup`, `TESTING`, `CHANGELOG`, `ROADMAP`), `manifest.json`, refresco AST Graphify, `../qa-11x-lab/harness/run-lab.sh all`, `make certify` (`10/10`) y cierre local `QA-GIT-GATE-01`.
