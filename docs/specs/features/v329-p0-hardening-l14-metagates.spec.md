<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: QA-11X v3.29.0 — P0 Security/Rule-Zero Hardening, Layer 14 (`PBT/MBT/Fuzz`), Layer Enrichments & Transversal Meta-Gates (`MG-05`/`MG-06`)

- **Spec-ID:** SPEC-QA-11X-V329-L14-METAGATES
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `mcp-server/src/**`, `mcp-server/tests/**`, `mcp-server/test/mcp_cli_test.feature`, `mcp-server/tools-catalog.json`, `.agents/scripts/**`, `.agents/skills/qa-11x-architect/**`, `.agents/skills/refactoring-ui/SKILL.md`, `.agents/rules/**`, `fastapi/**`, `python/**`, `node-backend/**`, `vue3/**`, `react-frontend/**`, `php/**`, `go/**`, `rust/**`, `iac/**`, `ai-evals/**`, `tests/**`, `docs/**`, `README.{md,es.md}`, `TESTING.{md,es.md}`, `SECURITY.{md,es.md}`, `CHANGELOG.{md,es.md}`, `AGENTS.md`, `manifest.json`
- **Updated:** 2026-12-29

> **Ratification Note (SDD / Gate 9):** Approved explicitly by the user via `/plan` on `2026-12-29` covering Waves 1–3 (`v3.29.0`, `FULL_11X`).

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `executeProtectedTool` in `mcp-server/src/index.ts` returns tool output, THE SYSTEM SHALL apply `sanitizeUntrustedOutput` across returned text and untrusted string fields in `structuredContent` (preserving structural schema fields and controlled red-team/trajectory fixtures) AND `promptGuard.ts` SHALL enforce a decoded-byte budget (replacing the fixed 64-candidate truncation bypass) and a multi-line sliding exfiltration window (`>= 5` non-empty lines) with URL/hex decoding and cross-script confusable normalization; IF an indirect prompt injection or multi-line secret-exfiltration chain appears in tool input or untrusted output THEN THE SYSTEM SHALL block or redact it deterministically.

- **REQ-002** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve the frozen `m43` contract field `mcp_tools_catalog_sha256` (`{annotations, description, name}`) across `toolsCatalogDigest.ts`, `sync_governance.py`, and `manifest.json`, AND SHALL emit and verify the additive field `mcp_tools_schema_sha256` computed over canonical sorted `inputSchema` definitions of all `20` canonical MCP tools (`0` new MCP tools, `0` new resources); IF `mcp_tools_schema_sha256` is present in `manifest.json` and differs from the live registered tool schemas THEN `verifyMcpToolsCatalogIntegrity`, `doctor`, and `certify_11x_gate` SHALL fail closed with `[MCP-ANTI-RUG-PULL]`.

- **REQ-003** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `audit_security_stig_owasp` scans MCP manifests (`.mcp.json`, `mcp.json`, `mcp_config.json`, `.gemini/settings.json`, `.codex/config.toml`), agentic context files (`AGENTS.md`, `.agents/**`, `.github/ISSUE_TEMPLATE/**`), or code, `sec17UnicodeAndMcpRules.ts` SHALL flag unpinned `uvx`, `bunx`, `pnpx`, unpinned `docker run`, remote HTTP/SSE MCP endpoints without allowlisted pinning, and duplicate/shadowing MCP tool or server names (`SEC-17`), AND SHALL distinguish executable code/tests/YAML/Markdown (where raw BiDi `U+202A..U+202E` and `U+2066..U+2069` are forbidden) from pure i18n data catalogs (`locales/*.json`, `*.po`, `*.arb`, where balanced isolates `FSI/RLI..PDI` are allowed while overrides `U+202D`/`U+202E` and unbalanced isolates remain `CRITICAL`); IF an unpinned MCP launcher, shadowing server, or raw BiDi override in code/agentic markdown is detected THEN `audit_security_stig_owasp` SHALL emit `SEC-17`.

- **REQ-004** `[MUST]` (`Event-driven` + `Unwanted`): WHEN evaluating fail-closed HTTP guards, inline suppressions, and SARIF baselines, `failClosedHttpRules.ts` SHALL strip line and block comments before evaluating `401`/`403` guards and reject un-governed `sec-fail-closed-http-ok` pragmas outside `qa-11x-ignore`, `suppressionDebt.ts` SHALL require an explicit `expires=YYYY-MM-DD` (`<= 90d`) on all `qa-11x-ignore` annotations (never returning `VALID` indefinitely when `expires=` is omitted), and `sarifBaseline.ts` SHALL include `SEC-12`, `SEC-13`, `SEC-17`, `SEC-CI-INJECT-01`, and `SEC-FAIL-CLOSED-HTTP` in `FORBIDDEN_RULES`; IF a comment-only `401/403` trap, missing `expires=`, or forbidden baseline entry is present THEN the auditor SHALL fail closed.

- **REQ-005** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `convergence_loop_ctl.py` records `override_poc` or `--resolver human` on `HUMAN_ONLY_CATEGORIES`, OR WHEN `curia_tally.py` writes and tallies dockets/ballots/verdicts, THE SYSTEM SHALL enforce verifiable non-trivial `override_poc` evidence (`>= 12` chars or existing confined file/hash), explicit `--human-attestation` for human-only overrides, and SHA-256 session integrity chaining (`docket_sha256`, `ballot_sha256`, `session_integrity_sha256`) in `curia_tally.py`; IF a forged ballot, mismatched `docket_sha256`, trivial `override_poc`, or unattested `--resolver human` override is supplied THEN the script SHALL fail closed (`rc=2`).

- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL eliminate live Rule Zero container contradictions across blueprints: replace `/var/run/docker.sock` Pumba defaults in `{fastapi,node-backend,php}/docker-compose.chaos.yml.example` with a non-root pure-stdlib **Socketless Chaos Proxy** (`--read-only`, `cap_drop: [ALL]`, `internal: true`, `0` new Docker images), replace `user: "0:0"` + `SYS_PTRACE` + `seccomp:unconfined` `py-spy` sidecars in `{fastapi,python}/docker-compose.qa.yml` with non-root in-process profiling (`cProfile`/`memray`) plus `qa-profile` in `node-backend/Makefile.example`, and remove `/tmp/.corepack-bin` from `vue3/docker-compose.qa.yml` to support `--tmpfs /tmp:rw,noexec,nosuid,nodev`; IF any blueprint default compose service mounts `/var/run/docker.sock` or requests `SYS_PTRACE` outside explicit legacy comments THEN Meta-QA tests SHALL fail.

- **REQ-007** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL expand the Quality Pyramid from `13` to **`14` layers** by adding **`L14_PROPERTY_STATEFUL_METAMORPHIC`** (`layer_number: 14`, `enterprise`-only, `NOT_APPLICABLE` on pure declarative IaC) in `mcp-server/src/tools/test-pyramid/propertyAndEvolutionLayers.ts`, wired into `auditTestPyramidGaps` and documented in lazy-loaded `.agents/skills/qa-11x-architect/references/20-property-stateful-fuzz-determinism.md` (preserving `ARCHITECT_SKILL_MAX_BYTES <= 12,288` and `RULES_TOTAL_MAX_BYTES <= 36,864`); IF a project uses `starter` (`L01`) or `standard` (`L01..L04`) THEN `L14` SHALL have `required_for_tier: false` and SHALL NOT penalize `pyramid_score_pct`.

- **REQ-008** `[MUST]` (`Event-driven` + `Unwanted`): THE SYSTEM SHALL enrich `L03`, `L04`, `L05`, `L12`, and `ai-evals` Modo 1: (a) `find_test_polluter.py` SHALL support `--victim <test>` `O(log N)` in-memory/DB pollution bisection and `L03` SHALL detect deterministic test-order shuffling (`pytest-randomly`, `--sequence.shuffle`, `-shuffle=on`, `NonDex`); (b) `verify_pg_migration_safety.py` SHALL audit Alembic `downgrade()` (forbidding silent `pass` unless `# qa-11x-irreversible-ok:` is declared) and flag locking DDL missing `lock_timeout`/`statement_timeout`, and `fastapi/Makefile.example` SHALL run `upgrade -> downgrade -1 -> upgrade`; (c) `L05` SHALL recognize offline breaking-change diff tools (`oasdiff`, `buf breaking`, `graphql-inspector`, AsyncAPI); (d) `L12` SHALL recognize Socketless Chaos Proxy / Toxiproxy and OpenTelemetry `InMemorySpanExporter` assertions; and (e) `ai-evals/` SHALL ship offline `$0` metamorphic RAG/guard tests; IF an Alembic migration has an empty unannotated `downgrade()` or locking DDL without `lock_timeout` THEN `verify_pg_migration_safety.py` SHALL emit structured findings (`rc=1`).

- **REQ-009** `[MUST]` (`Event-driven` + `Unwanted`): THE SYSTEM SHALL elevate two transversal meta-gates in `standardReadiness.ts` (`buildPyramidMetaGatesAudit`) and additive optional signals in `evaluateReleaseGate.ts` (preserving `20` canonical MCP tools): (a) **`release_evolution_dr` (`MG-05`)** covering `N-1` compatibility, rollback reversibility, and `pg_dump`/`pg_restore` RTO/RPO + WORM integrity; and (b) **`supply_chain_privacy_mcp` (`MG-06`)** covering offline reproducible builds (`SOURCE_DATE_EPOCH`), SLSA Provenance v1.0 verification (`cosign_sidecar.py verify-provenance`, `verify-reproducible`, `verify-vex-reachability` against `graphify-out/graph.json`), European/global PII redaction in `secretRedactor.ts` (with RFC 2606/5737 synthetic allowlist), and MCP schema integrity; IF `verify-vex-reachability` finds a `not_affected` OpenVEX claim for a symbol reachable in `graph.json` OR `evaluateReleaseGate` receives a failing `evolution_dr` / `supply_chain_compliance` signal THEN the gate SHALL fail closed (`NO_GO` / `rc=1`).

- **REQ-010** `[MUST]` (`Event-driven` + `Unwanted`): THE SYSTEM SHALL enrich `L09`, `L13`, `L07`, and `L01` (`iac/`): (a) add static rule #48 **`QA-UI-I18N-01`** (`frontendI18nRules.ts`, conditionally active when i18n/RTL is declared) flagging physical CSS directional properties; (b) add **`QA-UI-ANTI-006`** (VRT `toHaveScreenshot` missing `animations: 'disabled'`) and **`QA-UI-ANTI-007`** (live `new Date()`/`Date.now()` in temporal specs without fake clock) to `lint_test_antipatterns.py`; (c) upgrade `L09` detection for WCAG 2.2 (`wcag22aa`, `reducedMotion`, `forcedColors`, Reflow `320px`), VRT `$0`, and conditional i18n/pseudo-loc/RTL, `L13` to include `*.e2e.ts` and DST/`timezoneId`/`Intl`, and `L07` to detect offline resilience (`resilience.e2e.ts` in `vue3`/`react-frontend`); and (d) add offline OPA Rego FinOps policy `iac/policy/finops.rego.example` and logical CSS/RTL guidance in `refactoring-ui/SKILL.md`; IF a non-i18n project uses physical CSS properties THEN `QA-UI-I18N-01` SHALL NOT emit false positives.

- **REQ-011** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL synchronize canonical counts (`14` layers, `48` static scanner rules, `20` refs in `qa-11x-architect`, `20` MCP tools, `13` resources, `15` skills, `16` stacks), version `3.29.0`, bilingual EN/ES docs, `CHANGELOG.{md,es.md}`, `manifest.json`, Graphify AST graphs, and all unit/mutation/Karate/Python/BATS/Meta-QA suites (`>= 95%` coverage, `MSI >= 80%`, `100%` diff line coverage, `10/10` `make certify`); IF any doc invariant, budget, mutation gate, or test fails THEN release certification SHALL block.

---

## 2. Out of Scope (Anti-YAGNI)

- Adding any MCP tool beyond `20`, any MCP resource beyond `13`, any skill beyond `15`, or any new Docker base image.
- Creating numbered layers `L15+` (Supply-Chain/Privacy/CRA/AI Act and Evolution N-1/DR remain transversal meta-gates `MG-05`/`MG-06`).
- Mandatory host-privileged eBPF (`Falco`/`Tetragon`), RAPL hardware energy meters, online SaaS (`Infracost` API, `Applitools`, `Percy`, `CodSpeed`, `Rekor` online), full-substrate DST (`Antithesis`), or unbounded fuzzing.
- Modifying tracked files inside single-writer sibling portals (`docs-11x`, `qa-11x-website`).

---

## 3. Contracts & Behavioral Invariants

- Frozen `m43` contract preserved (`mcp_tools_catalog_sha256` unchanged; `mcp_tools_schema_sha256` strictly additive).
- `evaluate_release_gate` signals `evolution_dr` and `supply_chain_compliance` strictly optional and additive (`0` breaking changes).
- `4` unified Rule Zero container profiles (`A` scanners `/tmp:noexec`, `B` compilers/fuzzers/uv `/var/tmp/qa-exec`, `C` Chromium `shm_size=1gb`, `D` multi-service Socketless Chaos Proxy `internal: true`, `0` `docker.sock`, `0` `SYS_PTRACE`).
- Cognitive caps intact (`ARCHITECT <= 12,288 B`, `SKILL <= 20,480 B`, `REPO_AGENTS_MD <= 8,192 B`, `RULES_TOTAL <= 36,864 B`).

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `mcp-server/src/security/outputSanitizer.ts:104` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:62` | Output sanitization + `promptGuard` Base64 byte budget & 5-line exfil |
| REQ-002 | MUST | PASS | `mcp-server/src/services/toolsCatalogDigest.ts:121` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:160` | Frozen `mcp_tools_catalog_sha256` + additive `mcp_tools_schema_sha256` |
| REQ-003 | MUST | PASS | `mcp-server/src/tools/security-auditor/sec17UnicodeAndMcpRules.ts:537` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:218` | `SEC-17` `uvx`/`bunx`/`pnpx`/SSE/shadowing + BiDi vs RTL catalogs |
| REQ-004 | MUST | PASS | `mcp-server/src/tools/security-auditor/failClosedHttpRules.ts:116` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:183` | `failClosedHttpRules` comments/pragma + `suppressionDebt` TTL + `FORBIDDEN_RULES` |
| REQ-005 | MUST | PASS | `.agents/scripts/convergence_loop_ctl.py:426` | `tests/test_v329_governance_and_scripts.unit.py:32` | `convergence_loop_ctl.py` `override_poc`/attestation + `curia_tally.py` SHA-256 chain |
| REQ-006 | MUST | PASS | `.agents/scripts/socketless_chaos_proxy.py:37` | `tests/test_v329_governance_and_scripts.unit.py:219` | Socketless Chaos Proxy (0 `docker.sock`), non-root profiling (0 `SYS_PTRACE`), Vue `/tmp:noexec` |
| REQ-007 | MUST | PASS | `mcp-server/src/tools/test-pyramid/propertyAndEvolutionLayers.ts:152` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:258` | `L14_PROPERTY_STATEFUL_METAMORPHIC` (`enterprise`-only) + `references/20-*.md` |
| REQ-008 | MUST | PASS | `.agents/scripts/find_test_polluter.py:269` | `tests/test_v329_governance_and_scripts.unit.py:264` | `L03` shuffle/`--victim`, `L04` `downgrade()`/`lock_timeout`, `L05` diffs, `L12` OTel, `ai-evals` metamorphic |
| REQ-009 | MUST | PASS | `mcp-server/src/tools/standardReadiness.ts:569` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:294` | `MG-05` (`release_evolution_dr`) + `MG-06` (`supply_chain_privacy_mcp`) + `cosign_sidecar` + PII |
| REQ-010 | MUST | PASS | `mcp-server/src/tools/security-auditor/frontendI18nRules.ts:44` | `mcp-server/tests/v329-p0-l14-metagates.unit.ts:365` | Rule #48 `QA-UI-I18N-01`, `QA-UI-ANTI-006/007`, `L09`/`L13`/`L07` + `iac/policy/finops.rego.example` |
| REQ-011 | MUST | PASS | `mcp-server/tools-catalog.json:19` | `tests/test_v329_governance_and_scripts.unit.py:424` | `v3.29.0` sync (`14` layers, `48` rules, EN/ES docs, AST, `>=95%` cov, `MSI>=80%`, `10/10` certify) |
