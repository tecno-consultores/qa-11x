<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: v3.25 — SARIF 2.1.0 Zero-Source `codeFlows` / `threadFlows` Sanitizer

- **Spec-ID:** SPEC-CORE-V325-SARIF-CODEFLOWS
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `.agents/scripts/_sarif_sanitizer.py`, `.agents/schemas/sarif-profile.v1.schema.json`, `tests/test_wave5_sarif_squawk_cosign.unit.py`, `manifest.json`
- **Updated:** 2026-12-24

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/_sarif_sanitizer.py` sanitizes a SARIF `2.1.0` result containing `codeFlows[].threadFlows[].locations[]`, THE SYSTEM SHALL preserve the taint/dataflow chain by normalizing every `artifactLocation.uri` to a workspace-contained relative POSIX path (`SEC-PATH-01`), coercing `startLine >= 1`, redacting `message.text` with `redact_secrets` (`SEC-06`), and applying deterministic upper bounds (`<= 5` `codeFlows` per result, `<= 3` `threadFlows` per `codeFlow`, `<= 32` locations per `threadFlow`); IF any node contains `snippet`, `contextRegion`, `contents`, or `rendered` THEN THE SYSTEM SHALL strip them (`0` source-code leakage); IF any URI escapes the workspace THEN THE SYSTEM SHALL fail closed (`SarifSanitizerError`); IF no valid `codeFlows` remain THEN THE SYSTEM SHALL omit `codeFlows` preserving byte-identical baseline output.
- **REQ-002** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL codify `codeFlows`/`threadFlows` bounds and zero-source constraints in `.agents/schemas/sarif-profile.v1.schema.json`, preserve `20/20` MCP tools (`mcp_tools_catalog_sha256`), `0` edits to `_budgets.py`, `CC <= 5`, `mypy --strict`, `>= 95%` Python branch coverage, and synchronize `manifest.json` via `sync_governance.py`; IF any forbidden SARIF field persists or governance parity breaks THEN verification SHALL fail closed (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Modifying the `20` canonical MCP tools, `_budgets.py`, or TypeScript `sarifFormatter.ts`.
- Emitting source code snippets or context regions inside SARIF artifacts.

---

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `.agents/scripts/_sarif_sanitizer.py:L282` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L402` | Sanitized `codeFlows`/`threadFlows` with `SEC-PATH-01`, `SEC-06` redaction, zero snippets, and deterministic bounds `5/3/32` |
| REQ-002 | MUST | PASS | `.agents/schemas/sarif-profile.v1.schema.json:L140`, `manifest.json:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L402` | Schema updated, `manifest.json` synchronized, `CC <= 5`, `mypy --strict`, `>= 95%` branch coverage |
