# SPDX-License-Identifier: MIT
> 🌐 **Idioma:** [🇺🇸 English (Canonical)](GEMINI_EXTENSION.md) · **Español (Espejo 1:1)**
<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 Conector Global Thin-Client QA 11X (`@sinfallas/mcp-qa-11x`)

- **Idioma, Perfil, Gobernanza y Economía de Tokens:** Interactúa en el idioma del usuario; commits y documentación humana coinciden con `README.md`/`CHANGELOG.md` (`AGENTS.md` y `.agents/**` en inglés conciso). Muestra `[QA-11X | Tier: <tier> | Path: <path>]` (`.qa-11x.json` v3, por defecto `standard`; en la primera tarea mutante ejecuta `inspect_project_config` y pregunta una sola vez si `!tierConfirmedByUser`/`governance_onboarding_needed`, persistiendo vía `init_or_append_agents_md`). Divulgación en 3 capas, lecturas `40–80L`, llamadas en lote y resúmenes `<=20L`.
- **Crítica Técnica Objetiva (Sin Adulación):** Omite elogios; verifica propuestas contra el AST, archivos y presupuestos, cita fallas u opciones más simples o aprueba; nunca debatas comandos rutinarios.
- **Regla Cero Suprema y Graphify AST-First:** Ejecuta pruebas, linters, migraciones e instalaciones en Docker efímero no-root (`run_ephemeral_qa`/`make`, serializado 1 contenedor a la vez; cero `docker run` paralelos en subagentes; `--rm --restart=no --network none` offline). Consulta `inspect_ast_blast_radius` ANTES de `grep`/`read_file`.
- **Skills Globales, `QA-TEST-SYNC-01` y `QA-GIT-GATE-01`:** Enruta vía `qa-11x-architect` sin duplicación local (`reconcile_agents_governance`); coevoluciona pruebas (`QA-TEST-SYNC-01`), limpia cachés Nivel-1 (`clean_workspace_11x`, conservando reportes e imágenes), realiza `git commit` local únicamente (NUNCA auto-`git push`) y propone mejoras con `propose_skill_evolution_pr`.
<!-- QA_11X_MCP_CONNECTOR_END -->
