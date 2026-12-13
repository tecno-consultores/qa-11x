# 🗼 Olas del Ecosistema QA-11X — Torre de Control de Coordinación

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](ecosystem-waves.md) · **Español (Espejo 1:1)**

**Alcance:** Los `9` repositorios del ecosistema QA-11X (`3` núcleo + `6` satélites)  
**Ola Activa:** `Ola 1` (`0/12` pasos completados)  
**Siguiente Paso en Cola:** **Paso 1** — `qa-testing-blueprints` (`Hito 43`)  
**Roadmap Canónico del Núcleo:** [ROADMAP.es.md](../ROADMAP.es.md) · **Historial:** [CHANGELOG.es.md](../CHANGELOG.es.md)

> **Propósito:** Cada repositorio mantiene su propio `ROADMAP.{md,es.md}` detallado (Patrón A) para que personas y agentes IA trabajen de forma autónoma dentro de cualquier repo. Este documento ligero es la **única torre de control** para responder tres preguntas en 10 segundos: **(1) qué está activo ahora**, **(2) qué está desbloqueado a continuación** y **(3) qué contratos compartidos ya están congelados**.

---

## 🧭 Estado Actual

| Dimensión | Estado Vigente |
| :--- | :--- |
| **Ola Activa** | `Ola 1` — Contratos del núcleo, aislamiento de `lab`, fix de `fleet.lock.json` e higiene de `website` |
| **Avance Global** | `0 / 12` pasos completados (`Ola 1: 0/4` · `Ola 2: 0/5` · `Ola 3: 0/3`) |
| **Siguiente Paso Recomendado** | **Paso 1** (`qa-testing-blueprints` `Hito 43` — desbloquea `5` satélites de una vez) |
| **Paralelizable Ahora Mismo** | **Pasos 1, 2, 3 y 4** tienen cero dependencias mutuas (pueden correr en secuencia o con `/swarm`, manteniendo Docker serializado `QA_MAX_CONCURRENT_CONTAINERS=1`) |

---

## 📋 Cola Maestra de Ejecución (12 Pasos)

Leyenda de estado: `🟢 Listo` (dependencias upstream cumplidas) · `🚧 En Progreso` (en ejecución) · `✅ Hecho` (cerrado con commit y compuertas en verde) · `⏳ Bloqueado` (esperando paso upstream).

| Paso | Ola | Repositorio | Hito / Objetivo | Estado | Depende De | Desbloquea | Compuerta Principal de Salida |
| :---: | :---: | :--- | :--- | :---: | :--- | :--- | :--- |
| **1** | Ola 1 | `qa-testing-blueprints` | `Hito 43` (Schemas del núcleo, `diagnose-session` `v1.0.0`, SARIF `partialFingerprints`) | 🟢 Listo | Ninguno | Pasos 5, 6, 7, 8, 12 | `make sync-governance lint-docs test-mcp test-py certify` (`20` tools y `_budgets.py` intactos) |
| **2** | Ola 1 | `qa-11x-fleet-sync` | `Hito 1` (`v0.2.0`: fix `rotate → export-lock`, congelar `fleet.lock.json` `"1.0"`, `tests/lab/`) | 🟢 Listo | Ninguno | Pasos 5, 6, 7, 12 | `make qa-all` + `make qa-mutation` (`>= 80%`) + `make qa-lab` (`< 60s` offline) |
| **3** | Ola 1 | `qa-11x-lab` | `Hito 1` (`v0.2.0`: eliminar `docker.sock`, fijar `@sha256:`, `results.json` `"1.2.0"` 64-hex) | 🟢 Listo | Ninguno | Pasos 9, 11 | `./harness/run-lab.sh all` + `benchmark-selftest` (`0` `docker.sock`, `@sha256:`) |
| **4** | Ola 1 | `qa-11x-website` | `Hito 2` (Higiene: restaurar `100755/+x`, rotar `@sha256:`, snapshot `3.20.1`, CI solo-verificación) | 🟢 Listo | Ninguno | Paso 10 | `certify_11x_gate` (`QA-GIT-MODE-01` verde, `0` deploy hooks, `QA-GIT-GATE-01`) |
| **5** | Ola 2 | `qa-11x-ci-adapters` | `Hito 1–2` (`v0.2.0–v0.3.0`: distribución runner sin nueva imagen OCI, `CodeAnalysisLogs`, `ci_gate_result.json` `"1.0.0"`, `R6`, `tests/lab/`) | ⏳ Bloqueado | Pasos 1, 2 | Pasos 6, 7, 8, 11 | `make qa-all` + `make qa-lab` (`< 60s` offline, `@sha256:` estricto, reglas `zizmor`) |
| **6** | Ola 2 | `qa-11x-compliance-bundle` | `Hito 1–2` (`v0.2.0–v0.3.0`: `sbom.cyclonedx.json`, OSCAL `1.1.3` `back-matter`, `R5/R6`, verify `.tar.gz`, `ci_gate_result.json`, `tests/lab/`) | ⏳ Bloqueado | Pasos 1, 2, 5 | Pasos 7 (`v0.3.0`), 11 | `make qa-all` + `make qa-lab` (`< 60s` determinista bit-a-bit, `0` código fuente) |
| **7** | Ola 2 | `qa-11x-hub` | `Hito 1–2` (`v0.2.0–v0.3.0`: `manifest_sha256\|null`, `fleet.lock.json` real, fix SARIF `rejected`, Nginx `3m`, KPIs `> 100`, `tests/lab/`) | ⏳ Bloqueado | Pasos 1, 2 *(+ 5, 6 para `v0.3.0`)* | Paso 11 | `make qa-all` + `make qa-lab` (`< 60s` offline) + `make qa-lab-live` (`internal: true`) |
| **8** | Ola 2 | `qa-11x-ui` | `Hito 1–2` (`v0.2.0–v0.3.0`: `forensicsReader` `{report}` + `.cache/forensics`, `_meta.ui.csp`, `attestation_sha256`, SVG N-hop, `tests/lab/`) | ⏳ Bloqueado | Paso 1 *(+ 5 para `v0.3.0`)* | Paso 11 | `make qa-all` + `make qa-lab` (`< 60s` MCP stdio `:ro`, `< 2 MiB`, `1` tool modelo) |
| **9** | Ola 2 | `qa-11x-bench` | `Hito 1–2` (`v0.2.0–v0.3.0`: ingerir `lab` `"1.2.0"` 64-hex, `pass^k` insesgado, quitar `ipc: host`, `tests/lab/`) | ⏳ Bloqueado | Paso 3 | Pasos 10, 11 | `make qa-all` + `make qa-lab` (`< 60s`, `$0` offline) + `dist/leaderboard.json` válido |
| **10** | Ola 3 | `qa-11x-website` | `Hito 3` (SSG bilingüe `/ecosystem/` + `/benchmarks/` + `sync-leaderboard.mjs` offline) | ⏳ Bloqueado | Pasos 4, 9 | Paso 11 | Build SSG offline verificando `index_sha256`, `0` fetch runtime, `0 v-html`, `0 <form>` |
| **11** | Ola 3 | `qa-11x-lab` | `Hito 2–3` (`scenarios/23-ecosystem-e2e-golden` `:ro` + `E2E-01`/`E2E-02` `< 90s` + `--with-live-hub` opt-in) | ⏳ Bloqueado | Pasos 3, 5, 6, 7, 8, 9, 10 | Paso 12 | `./harness/run-lab.sh ecosystem` pasa `E2E-01` + `E2E-02` con Huella Cero en `9/9` repos |
| **12** | Ola 3 | `qa-testing-blueprints` + `6` Satélites | `Hito 44` (`qa-11x doctor --fleet-lock`) + congelación de contratos `v1.0.0` en satélites | ⏳ Bloqueado | Pasos 1, 2, 11 | Ecosistema `v1.0` | `9/9` repos superan `E2E-01`/`E2E-02` y `certify_11x_gate` (`QA-TEST-SYNC-01`) |

### Compuerta Ola 1 (Desbloquea Ola 2)
- Schemas `.agents/schemas/*.schema.json` del núcleo publicados y rastreados por SHA-256 en `manifest.json`, manteniendo intactos las `20/20` tools MCP canónicas y `_budgets.py`.
- `qa-11x-fleet-sync` emite `dist/fleet.lock.json` (`"1.0"`) certificado tras `rotate --apply` (productor `R2` corregido).
- `qa-11x-lab` ejecuta con cero `/var/run/docker.sock`, imágenes pineadas por `@sha256:` y emite `results.json` `"1.2.0"` con `arm_fingerprints` 64-hex completos y enum `runner` `claude | codex | custom` (productor `R4` corregido).
- `qa-11x-website` supera `QA-GIT-MODE-01` (`100755/+x` restaurado en scripts), usa digests `@sha256:` vigentes y mantiene cero deploy hooks (`QA-GIT-GATE-01`).

### Compuerta Ola 2 (Desbloquea Ola 3)
- Las `6` regresiones detectadas en `v0.1.0` (`R1`–`R6`) quedan cerradas con pruebas negativas permanentes.
- Los `6` satélites incluyen su suite embebida `tests/lab/` ejecutable mediante `make qa-lab` en `< 60s` offline (`--network none`, `QA_MAX_CONCURRENT_CONTAINERS=1`, Huella Cero).
- `qa-11x-bench` produce un `dist/leaderboard.json` (`"1.0.0"`) verificado directamente desde salidas reales de `qa-11x-lab` (`$0` offline).

### Compuerta Ola 3 (Certificación Ecosistémica v1.0)
- `qa-11x-website` compila `/ecosystem/` y `/benchmarks/` en modo offline desde `dist/leaderboard.json` validando `index_sha256`.
- `qa-11x-lab` supera tanto `E2E-01` (`golden-chain-offline`, `< 90s`) como `E2E-02` (`adversarial-chain-fail-closed`) sobre los `9` repositorios montados `:ro`.
- `qa-testing-blueprints` (`Hito 44`) y los `6` satélites congelan sus esquemas `v1.0.0` con `certify_11x_gate` limpio.

---

## 🔐 Registro de Contratos Compartidos y Estado de Congelación

Leyenda de estado: `🟡 Pendiente Ola 1` · `🟠 Pendiente Ola 2` · `✅ Congelado` (esquema publicado, pruebas productor y consumidor en verde).

| Contrato / Artefacto | Dueño (Owner) | Consumidores | Versión Objetivo | Regresión Cubierta | Estado del Contrato |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `.qa-11x.json` | `qa-testing-blueprints` | Los `8` repos hermanos | `3` (int) | Enum `enabled\|declined\|legacy_preserved` | 🟡 Pendiente Ola 1 (Paso 1) |
| `manifest.json` | `qa-testing-blueprints` | `website`, `lab`, `fleet-sync`, `ci-adapters` | `"1.0.0"` | `mcp_tools_catalog_sha256` + schemas | ✅ Congelado (sync aditivo Paso 1) |
| `pr_verdict_attestation.json` | `qa-testing-blueprints` | `hub`, `compliance-bundle`, `ui`, `ci-adapters` | `1` (int) | `R1` (`manifest_sha256: str\|null`) | 🟡 Pendiente Ola 1–2 (Pasos 1, 7) |
| `*.sarif` (`.agents/{artifacts,.cache/sarif}`) | `qa-testing-blueprints` | `ci-adapters`, `compliance-bundle`, `hub`, `ui` | `"2.1.0"` | `R6` (4 niveles, ignorar `rejected`, `SEC-06`, `partialFingerprints`) | 🟡 Pendiente Ola 1–2 (Pasos 1, 5–8) |
| `session_checkpoint.json` / `certify_state.json` / `graph.json` | `qa-testing-blueprints` | `ui`, `ci-adapters` | `"1.0"` / `2` / n/a | Estabilidad aditiva solo-lectura | ✅ Congelado |
| `diagnose-session` (`case.json` / `--json`) | `qa-testing-blueprints` | `ui` | `"1.0.0"` | `R3` (`.agents/.cache/forensics/` + `{report}`) | 🟡 Pendiente Ola 1–2 (Pasos 1, 8) |
| EARS `*.spec.md`, CALM, SBOM | `qa-testing-blueprints` | `compliance-bundle` | EARS / CALM / CDX | `R5` (`sbom.cyclonedx.json` + `*.cdx.json`) | 🟠 Pendiente Ola 2 (Paso 6) |
| `dist/fleet.lock.json` | `qa-11x-fleet-sync` | `hub`, `compliance-bundle`, `ci-adapters`, `core` | `"1.0"` | `R2` (`rotate → export-lock` + paridad `hub`) | 🟡 Pendiente Ola 1–2 (Pasos 2, 7) |
| `ci_gate_result.json` | `qa-11x-ci-adapters` | `compliance-bundle`, `hub`, `ui` | `"1.0.0"` | JSON escapado válido (cero `printf` crudo) | 🟠 Pendiente Ola 2 (Paso 5) |
| `bundle-manifest.json` / OSCAL / `provenance.intoto.jsonl` | `qa-11x-compliance-bundle` | `hub` (solo manifest), auditores | `1` / `1.1.3` / in-toto v1 | Determinista `mtime=0`, `0` código fuente | 🟠 Pendiente Ola 2 (Paso 6) |
| `results.json` → `index.json` → `dist/leaderboard.json` | `qa-11x-lab` → `qa-11x-bench` | `bench`, `website` | `"1.2.0"` → `"1.0.0"` | `R4` (64-hex + `selftest_passed` + `claude\|codex\|custom`) | 🟡 Pendiente Ola 1–2 (Pasos 3, 9) |

---

## ⚙️ Protocolo de Coordinación (Reglas Operativas Sin Fricción)

- **Una Ola Activa a la Vez:** Concentra el trabajo exclusivamente en la ola activa (`Ola 1` hoy). No inicies un hito consumidor de `Ola 2` antes de que su contrato productor en `Ola 1` pase su compuerta de salida.
- **Evolución de Contratos Solo Aditiva:** Nunca renombrar, eliminar ni cambiar el tipo escalar de `schema_version` (`int` vs `str`) dentro de `v0.x`/`v1.x`. Los productores publican campos opcionales primero y los consumidores los adoptan sin liberar todos los repos el mismo día.
- **Una Torre de Control, Roadmaps Autónomos por Repo:** Los checkboxes detallados viven estrictamente en el `ROADMAP.{md,es.md}` (Patrón A) de cada repositorio. Este archivo solo rastrea el **orden de 12 pasos por olas**, el **paso en curso/siguiente** y el **estado de congelación de contratos**, sin duplicar checklists.
- **Hábito de Cierre:** Al terminar y hacer commit local de un paso, actualiza solo tres datos aquí (y en `ecosystem-waves.md`): cambia el paso a `✅ Hecho`, actualiza **Estado Actual** con el siguiente paso `🟢 Listo`, y marca como `✅ Congelado` el contrato recién estabilizado.
- **Guardrails Innegociables del Ecosistema:** Mantener soberanía local (`QA-GIT-GATE-01`: solo `git commit` local, cero auto-`git push` ni CI de despliegue), Regla Cero (`--rm --restart=no --network none`, serializado `QA_MAX_CONCURRENT_CONTAINERS=1`, cero `docker.sock`), `20` tools MCP canónicas, límites de `_budgets.py` y cero fuga de código fuente (`SEC-06`).
