<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Milestone 48 — Offline Multi-Language Semantic SAST (`OpenGrep` & `sinfallas/base-sast-opengrep`)

- **Spec-ID:** SPEC-M48-OPENGREP-OFFLINE-SAST
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `docker-qa/base-sast-opengrep/`, `qa-11x-fleet-sync/fleet-manifest.json`, `scripts/auditar-sast.sh`, `.agents/scripts/_sarif_sanitizer.py`, `Makefile`, `{node-backend,react-frontend,vue3,python,fastapi,php,dotnet,java,go,rust}/Makefile.example`, `.agents/skills/qa-11x-architect/references/`, `mcp-server/src/tools/ephemeral-runner.ts`, `tests/`, `manifest.json`, `ROADMAP.md`, `ROADMAP.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `TESTING.md`, `TESTING.es.md`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 18 (`5.2`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-001** / **REQ-003** of `qa-11x-ecosystem/docs/specs/ecosystem/wave5-v120-sast-signing-and-trends.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL define standalone `docker-qa/base-sast-opengrep/` (`Dockerfile`, `docker-bake.hcl`, `build.sh`, `README.md`, rules lock manifest) building a multi-arch (`linux/amd64`, `linux/arm64`) non-root (`USER 10001:10001`) image `sinfallas/base-sast-opengrep` containing a SHA-256-verified native Linux LGPL-2.1 `opengrep` binary, a curated high-precision offline OWASP Top 10 / ASVS 5.0 / CWE Top 25 `security-audit`/taint ruleset under `/opt/opengrep-rules` (covering Python, TypeScript/JavaScript, Java, Go, Rust, PHP, C#, Bash, Dockerfile, and YAML with `0` telemetry and `0` runtime network calls), and passing Trivy `HIGH/CRITICAL = 0`, registered as the 36th image in `qa-11x-fleet-sync/fleet-manifest.json` (`"group": "qa-11x"`, `"source_dir": "base-sast-opengrep"`); IF `opengrep --version` fails as non-root `10001:10001`, `/opt/opengrep-rules` is empty, or runtime telemetry/network access is attempted under `--network none` THEN container runtime probes SHALL fail closed (`rc != 0`).
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `scripts/auditar-sast.sh` (`100755`, ShellCheck/shfmt clean) or `make qa-sast` runs on a workspace, THE SYSTEM SHALL execute pinned `sinfallas/base-sast-opengrep@sha256:...` strictly offline under Rule Zero (`--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$(pwd):/src:ro"`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `0` `/var/run/docker.sock`) scanning `/src` with `--config /opt/opengrep-rules --metrics off --sarif` into a temporary file, and sanitize the raw SARIF via `.agents/scripts/_sarif_sanitizer.py` (`I4`) before atomically writing `.agents/.cache/sarif/opengrep.sarif` (`0o600`); IF raw OpenGrep SARIF contains `snippet`, `contextRegion`, `contents`, `rendered`, `/src/` absolute prefixes, or secret patterns THEN `_sarif_sanitizer.py` SHALL strip all source snippets, normalize URIs to workspace-relative POSIX paths, inject 64-hex `partialFingerprints.primaryLocationLineHash`, redact `SEC-06` secrets, and map to 4-level `R6` severities (failing closed if sanitization fails).
- **REQ-003** `[MUST]` (`State-driven` + `Unwanted`): WHEN `scripts/auditar-sast.sh` evaluates sanitized `.agents/.cache/sarif/opengrep.sarif` against `.qa-11x.json` tier and optional Step 14 `.agents/sarif-baseline.json`, THE SYSTEM SHALL block (`rc != 0`) in `tier: enterprise` whenever `>= 1` active unbaselined `CRITICAL`/`HIGH` finding exists (honoring valid non-expired `.agents/sarif-baseline.json` suppression while failing closed on `QA-BASELINE-FORBIDDEN` for `CRITICAL`/secret rules and `QA-BASELINE-EXPIRED`), and SHALL operate opt-in (explicit `make qa-sast` invocation, exit `0` warning-only unless `--fail-on-high` is set) in `tier: standard`; IF `sinfallas/base-sast-opengrep` is run on any `qa-11x-lab` Gold-Standard compliant scenario (`07`, `13`, `16`, `18`, `20`, `22`, `23`) THEN active `CRITICAL`/`HIGH` false positives SHALL equal `0`.
- **REQ-004** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `qa-sast` is wired into root `Makefile`, stack `Makefile.example` templates (`node-backend`, `react-frontend`, `vue3`, `python`, `fastapi`, `php`, `dotnet`, `java`, `go`, `rust`), and `run_ephemeral_qa` (supporting `stage: "sast"` cleanly without altering `mcp_tools_catalog_sha256` or adding new MCP tools beyond `20`), THE SYSTEM SHALL enforce serialized Rule Zero execution (`QA_MAX_CONCURRENT_CONTAINERS=1`) and keep `.agents/.cache/sarif/opengrep.sarif` directly consumable by `audit_security_stig_owasp`, `certify_11x_gate`, `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, `qa-11x-hub`, and `qa-11x-ui`; IF `make qa-sast` mounts `/var/run/docker.sock` or omits `--network none` THEN static security/BATS checks SHALL fail closed (`rc != 0`).
- **REQ-005** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve `20/20` canonical MCP tools (`mcp_tools_catalog_sha256` unchanged), `0` edits to `_budgets.py`, and `I3` core file byte ceilings (placing detailed `OpenGrep` ruleset, tuning, and triage documentation strictly in `.agents/skills/qa-11x-architect/references/` and `docs/`); IF `_budgets.py` or `verify_docs_invariants.py` byte caps are breached THEN `make lint-docs` SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline regression tests (`QA-TEST-SYNC-01`) across Pytest (`_sarif_sanitizer.py` `>= 95%` branch cov), Vitest (`ephemeral-runner` `sast` stage), BATS+kcov (`scripts/auditar-sast.sh` `>= 95%`), Karate BDD, and `qa-11x-lab` (real `sinfallas/base-sast-opengrep` `--network none` detection on seeded vulnerable scenarios + `0` FP on Gold-Standard + Step 14 baseline + `I4` zero-snippet assertion); IF any test fails THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Fetching rulesets from the Semgrep/OpenGrep online registry at scan time (`--network none` is mandatory).
- Running `docker push` automatically (`QA-GIT-GATE-01` — operator builds and publishes `sinfallas/base-sast-opengrep` manually from `docker-qa/base-sast-opengrep/`).
- Bundling noisy stylistic/correctness rules into `/opt/opengrep-rules` that trigger false positives on Gold-Standard scenarios.
- Adding new canonical MCP tools beyond `20`.

---

## 3. Contracts & Behavioral Invariants

- **OCI Image Contract:** `sinfallas/base-sast-opengrep:<tag>@sha256:<digest>` (`linux/amd64`, `linux/arm64`, `USER 10001:10001`, `/opt/opengrep-rules`, Trivy `HIGH/CRITICAL = 0`, `group: "qa-11x"` in `qa-11x-fleet-sync/fleet-manifest.json` -> `36` images total).
- **SARIF Contract:** `.agents/.cache/sarif/opengrep.sarif` (`version: "2.1.0"`, `I4` sanitized: `0` snippets/`contextRegion`/`contents`/`rendered`, relative POSIX URIs, 64-hex `partialFingerprints.primaryLocationLineHash`, 4-level `R6`, `SEC-06` redacted).
- **Wrapper CLI:** `./scripts/auditar-sast.sh [--workspace .] [--tier enterprise|standard] [--fail-on-high] [--sarif-out .agents/.cache/sarif/opengrep.sarif]` (`100755`).

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `scripts/auditar-sast.sh:L15`, `mcp-server/src/tools/ephemeral-runner/externalScannerRunner.ts:L29` | `tests/bats/test_auditar_sast.bats:L1`, `mcp-server/tests/companion-sarif-toolset.unit.ts:L989` | Standalone `docker-qa/base-sast-opengrep` (`@sha256:25f086e7...`, `0` Trivy CVEs, `0/14` FP) + `qa-11x-fleet-sync` 36th image |
| REQ-002 | MUST | PASS | `scripts/auditar-sast.sh:L1`, `.agents/scripts/_sarif_sanitizer.py:L1` | `tests/bats/test_auditar_sast.bats:L1`, `tests/test_wave5_sarif_squawk_cosign.unit.py:L1` | `scripts/auditar-sast.sh` offline `--network none` + `_sarif_sanitizer.py` (`I4`) |
| REQ-003 | MUST | PASS | `scripts/auditar-sast.sh:L1` | `tests/bats/test_auditar_sast.bats:L1`, `mcp-server/test/mcp_cli_test.feature:L2488` | `enterprise` blocking + Step 14 baseline + `standard` opt-in + `0` Gold-Standard FP |
| REQ-004 | MUST | PASS | `Makefile:L75`, `mcp-server/src/types.ts:L1`, `mcp-server/src/tools/ephemeral-runner/externalScannerRunner.ts:L29` | `mcp-server/tests/companion-sarif-toolset.unit.ts:L989`, `mcp-server/test/mcp_cli_test.feature:L2488` | `Makefile` + 10 stack `Makefile.example` + `run_ephemeral_qa(stage="sast")` (`20/20` tools) |
| REQ-005 | MUST | PASS | `.agents/skills/qa-11x-architect/references/17-wave5-squawk-opengrep-cosign.md:L1`, `.agents/scripts/_budgets.py:L1` | `mcp-server/test/mcp_cli_test.feature:L2488` | `_budgets.py` untouched, `I3` docs in `references/17-wave5-squawk-opengrep-cosign.md` |
| REQ-006 | MUST | PASS | `scripts/auditar-sast.sh:L1`, `.agents/scripts/_sarif_sanitizer.py:L1` | `tests/bats/test_auditar_sast.bats:L1`, `mcp-server/tests/companion-sarif-toolset.unit.ts:L989`, `mcp-server/test/mcp_cli_test.feature:L2488` | Pytest, Vitest, BATS+kcov & Karate BDD (`Scenario 75`) verified offline |
