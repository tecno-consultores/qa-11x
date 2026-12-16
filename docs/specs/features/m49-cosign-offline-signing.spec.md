<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Milestone 49 — Offline Asymmetric Cryptographic Signing (`Cosign`, Detached `.cosign.bundle` Sidecars)

- **Spec-ID:** SPEC-M49-COSIGN-OFFLINE-SIGNING
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `.agents/scripts/cosign_sidecar.py`, `.agents/scripts/generate_pr_verdict.py`, `qa-11x-compliance-bundle/src/compliance_bundle/`, `qa-11x-compliance-bundle/scripts/compliance-bundle.sh`, `qa-11x-fleet-sync/src/fleet_sync/`, `qa-11x-fleet-sync/scripts/fleet-sync.sh`, `.agents/skills/qa-11x-architect/references/`, `tests/`, `manifest.json`, `ROADMAP.md`, `ROADMAP.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `TESTING.md`, `TESTING.es.md`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 19 (`5.3`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-004** of `qa-11x-ecosystem/docs/specs/ecosystem/wave5-v120-sast-signing-and-trends.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/cosign_sidecar.py` (`100755`, pure Python 3.15 stdlib, `CC <= 5`, `mypy --strict`) is invoked to sign an artifact (`sign --artifact <path> --key <pem_path>`) inside pinned non-root `sinfallas/base-python-uv:3.15` (with bundled `cosign`), THE SYSTEM SHALL execute `cosign sign-blob --key <pem_path> --tlog-upload=false --new-bundle-format=true --bundle <artifact>.cosign.bundle <artifact>` strictly offline (`--network none`, `0` Sigstore Fulcio/Rekor network calls), rejecting any private key located inside the Git repository worktree (`SEC-06`/`SEC-10` fail-closed), rejecting symlinks/path escapes (`SEC-PATH-01`), writing `<artifact>.cosign.bundle` atomically (`0o644`), and leaving the target artifact bytes `100%` unchanged (`I1`); IF `--key` points inside the workspace repo, the artifact escapes `SEC-PATH-01`, or `cosign` exits non-zero THEN signing SHALL fail closed (`rc != 0`).
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/cosign_sidecar.py` is invoked to verify (`verify --artifact <path> --pub <pub_pem> [--bundle <path>.cosign.bundle]`), THE SYSTEM SHALL execute `cosign verify-blob --key <pub_pem> --bundle <bundle_path> --offline=true --private-infrastructure=true <artifact>` strictly offline (`--network none`), returning structured JSON `{verified: true|false, artifact, bundle, algorithm, error}`; IF `<artifact>.cosign.bundle` exists and fails cryptographic verification (bit-flip in artifact, bit-flip in bundle, wrong public key, or truncated/corrupt JSON) THEN verification SHALL fail closed (`rc != 0`).
- **REQ-003** `[MUST]` (`Event-driven` + `Unwanted`): WHEN signing/verification is wired opt-in across all `4` ecosystem artifact families: (a) `generate_pr_verdict.py` for `.agents/artifacts/pr_verdict_attestation.json` (`QA11X_COSIGN_KEY` / `--cosign-key`), (b) `qa-11x-compliance-bundle` (`build` & `verify`) for `provenance.intoto.jsonl` and `bundle-manifest.json` (`--cosign-key` / `--cosign-pub`, preserving `v1.0.0`/`v1.1.0` bit-for-bit determinism when unsigned), and (c) `qa-11x-fleet-sync` (`export-lock` & `verify-lock`) for `dist/fleet.lock.json` (`--cosign-key` / `--cosign-pub`), THE SYSTEM SHALL emit ONLY detached `<file>.cosign.bundle` sidecars (`I1` — ZERO mutations to `pr_verdict_attestation.json`, `bundle-manifest.json`, or `fleet.lock.json` roots, preserving `attestation_sha256`, `manifest_sha256`, `lockfile_sha256`, and existing HMAC-SHA256 `v1` sidecars/seals intact); IF a consumer verifies an artifact with no `.cosign.bundle` sidecar AND `--require-cosign` is NOT set THEN verification SHALL succeed in backward-compatible unsigned/HMAC mode; IF `.cosign.bundle` IS present (or `--require-cosign` is set) and verification fails THEN verification SHALL fail closed (`rc != 0`).
- **REQ-004** `[MUST]` (`Optional` + `Unwanted`): WHERE `qa-11x-fleet-sync` (`scripts/fleet-sync.sh verify-cosign --pub <pub_pem> [--manifest fleet-manifest.json] [--group qa-11x]`) is explicitly invoked by the operator for OCI image signature verification, THE SYSTEM SHALL verify pinned `@sha256:` image references with `cosign verify --key <pub_pem> --private-infrastructure=true` (never signing or running `docker push` automatically, `0` `/var/run/docker.sock`); IF an image signature fails verification or an image reference is not pinned by `@sha256:` THEN `verify-cosign` SHALL fail closed (`rc != 0`).
- **REQ-005** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve `20/20` canonical MCP tools (`mcp_tools_catalog_sha256` intact), `0` edits to `_budgets.py`, `I3` core file byte ceilings (placing key-generation, rotation, and offline verification runbooks strictly inside `.agents/skills/qa-11x-architect/references/` and `docs/`), pure Python 3.15 stdlib satellites (`dependencies = []` in `qa-11x-compliance-bundle` and `qa-11x-fleet-sync`), and `QA-GIT-GATE-01`; IF any satellite adds third-party runtime dependencies or breaches `_budgets.py` THEN CI/certification SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline regression tests (`QA-TEST-SYNC-01`) across `qa-testing-blueprints`, `qa-11x-compliance-bundle`, `qa-11x-fleet-sync`, and `qa-11x-lab` using ephemeral test keypairs generated inside `/tmp` (`--network none`) covering: (a) real `cosign sign-blob` + `verify-blob` roundtrip on all `4` artifact types, (b) `I1` zero-mutation byte-identical check on `pr_verdict_attestation.json` & `fleet.lock.json`, (c) bit-flip tamper rejection on artifact and `.cosign.bundle`, (d) wrong public key rejection, (e) rejection of private PEM key located inside repo worktree (`SEC-06`/`SEC-10`), and (f) backward compatibility with unsigned and HMAC-SHA256 `v1` artifacts; IF any test fails THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Sigstore Fulcio keyless OIDC or Rekor public transparency log uploads (`--tlog-upload=false --offline=true` is mandatory).
- Mutating the JSON root schema of `pr_verdict_attestation.json` (`v1`) or `fleet.lock.json` (`"1.0"`) (`I1`).
- Automated `docker push` or automated OCI image signing in CI (`QA-GIT-GATE-01`).
- Committing any private PEM key (real or test) into Git repositories.

---

## 3. Contracts & Behavioral Invariants

- **Detached Sidecar Naming (`I1`):**
  - `.agents/artifacts/pr_verdict_attestation.json` → `.agents/artifacts/pr_verdict_attestation.json.cosign.bundle`
  - `provenance.intoto.jsonl` → `provenance.intoto.jsonl.cosign.bundle`
  - `bundle-manifest.json` → `bundle-manifest.json.cosign.bundle`
  - `dist/fleet.lock.json` → `dist/fleet.lock.json.cosign.bundle`
- **Invisible to `qa-11x-ui` `forensicsReader.ts` (`I8`):** Sidecars end in `.cosign.bundle` (never `.json`), guaranteeing zero collision with `forensicsReader.ts`.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `.agents/scripts/cosign_sidecar.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1`, `mcp-server/test/mcp_cli_test.feature:L2504` | `cosign_sidecar.py sign` offline signing-config (zero Fulcio/Rekor), in-repo key rejection, `I1` byte-identical |
| REQ-002 | MUST | PASS | `.agents/scripts/cosign_sidecar.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1` | `cosign_sidecar.py verify` offline `--insecure-ignore-tlog=true`, fail-closed tamper/wrong-key |
| REQ-003 | MUST | PASS | `.agents/scripts/generate_pr_verdict.py:L1`, `.agents/scripts/cosign_sidecar.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1`, `mcp-server/test/mcp_cli_test.feature:L2504` | Core `generate_pr_verdict.py` wired (`0` root mutation); satellite opt-in wired in `compliance-bundle` & `fleet-sync` |
| REQ-004 | MUST | PASS | `.agents/skills/qa-11x-architect/references/17-wave5-squawk-opengrep-cosign.md:L1` | `mcp-server/test/mcp_cli_test.feature:L2504` | Opt-in `fleet-sync.sh verify-cosign --pub <pem>` documented in core runbook and enforced in `qa-11x-fleet-sync` |
| REQ-005 | MUST | PASS | `.agents/scripts/cosign_sidecar.py:L1`, `.agents/skills/qa-11x-architect/references/17-wave5-squawk-opengrep-cosign.md:L1` | `mcp-server/test/mcp_cli_test.feature:L2504` | Pure stdlib (`CC<=5`), `20/20` tools, `_budgets.py` untouched, `I3` docs in `references/17-wave5-squawk-opengrep-cosign.md` |
| REQ-006 | MUST | PASS | `.agents/scripts/cosign_sidecar.py:L1`, `.agents/scripts/generate_pr_verdict.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1`, `mcp-server/test/mcp_cli_test.feature:L2504` | Real offline `cosign v3.1.6` roundtrip + tamper + in-repo key rejection tests passing |
