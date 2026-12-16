<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Reference 17 — Wave 5 Security & Integrity Gates (M47 Squawk, M48 OpenGrep, M49 Cosign)

This reference documents Milestones 47–49 without increasing core `SKILL.md` or `.agents/rules/*.md` cognitive budgets (`I3`).

## 1. Mandatory `I4` SARIF 2.1.0 Sanitization (`.agents/scripts/_sarif_sanitizer.py`)

Every Wave 5 SARIF emitter (`Squawk`, `OpenGrep`) MUST pass raw results through `_sarif_sanitizer.py` before writing to `.agents/.cache/sarif/<tool>.sarif` (`0o600`, atomic write):
- Strips `snippet`, `contextRegion`, `contents`, and `rendered` (`SEC-06` zero source-code leakage).
- Normalizes `artifactLocation.uri` to workspace-relative POSIX paths (rejects `..` and `/src/` / `/workspace/` / `/app/` prefixes).
- Computes deterministic 64-hex lowercase `partialFingerprints.primaryLocationLineHash = sha256(f"{ruleId}|{relPosixUri}|{startLine}")`.
- Maps severities onto frozen 4-level `R6` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and applies `SEC-06` secret redaction.

## 2. Milestone 47 — PostgreSQL 17 Zero-Downtime Migrations (`Squawk`, Gate 7)

- **Script:** `.agents/scripts/verify_pg_migration_safety.py` (`100755`, pure Python 3.15 stdlib, `QA-CLI-DUAL-UX-01`), chained inside Gate 7 of `.agents/scripts/certify_task_completion.sh`.
- **Scope:** Changed SQL migrations (`migrations/**/*.sql`, `sql/**/*.sql`, `initdb/**/*.sql`, `alembic/**/*.sql`, `db/migrations/**/*.sql`) and Alembic revisions (`**/migrations/versions/*.py`, `**/alembic/versions/*.py`), or `--all`. Exits `20` (`SKIPPED / N/A`) when `0` migration files are in scope.
- **Severity Policy:** Lock/downtime-critical DDL (`require-concurrent-index-creation`, `require-concurrent-index-deletion`, `adding-not-nullable-field`, `adding-field-with-default`, `adding-foreign-key-constraint`, `changing-column-type`, `ban-drop-column`, `ban-drop-table`, `ban-drop-not-null`, `adding-serial-primary-key-field`, `constraint-missing-not-valid`, `renaming-column`, `renaming-table`, `disallowed-unique-constraint`) map to `HIGH` (blocking in `standard` & `enterprise`, honoring Step 14 `.agents/sarif-baseline.json`). Stylistic rules (`prefer-*`, `require-lock-timeout`, etc.) map to `MEDIUM` (advisory unless `--strict-style`).
- **Output:** `.agents/.cache/sarif/squawk-migrations.sarif`.
- **Safe PG17 Patterns:** Use `CREATE INDEX CONCURRENTLY IF NOT EXISTS`, `ALTER TABLE ... ADD CONSTRAINT ... NOT VALID` + `VALIDATE CONSTRAINT`, `server_default` on `NOT NULL` columns, and `SET lock_timeout = '5s'`.

## 3. Milestone 48 — Offline Multi-Language SAST (`OpenGrep` & `sinfallas/base-sast-opengrep`)

- **Image:** `sinfallas/base-sast-opengrep:2.2.0` (`USER 10001:10001`, `LGPL-2.1` OpenGrep `2.2.0` + `39` clean-room `GPL-2.0-only` OWASP/ASVS 5.0/CWE rules in `/opt/opengrep-rules`, zero Commons Clause, zero telemetry, Trivy `HIGH/CRITICAL = 0`, registered as image #36 in `qa-11x-fleet-sync`).
- **Wrapper & Targets:** `./scripts/auditar-sast.sh [--workspace .] [--tier enterprise|standard] [--fail-on-high] [--json]`, `make qa-sast` across root + `10` stack `Makefile.example`, and `run_ephemeral_qa(stage="sast")` (`20/20` MCP tools unchanged).
- **Tier Policy:** Blocking (`exit 1`) on active unbaselined `CRITICAL`/`HIGH` in `tier: enterprise` (honoring `.agents/sarif-baseline.json`); advisory opt-in in `tier: standard` unless `--fail-on-high` is passed.
- **Output:** `.agents/.cache/sarif/opengrep.sarif` (`I4` sanitized, `0` false positives across all `7/7` `qa-11x-lab` Gold-Standard scenarios).

## 4. Milestone 49 — Offline Asymmetric Signing (`Cosign v3`, Detached `.cosign.bundle` Sidecars)

- **Script:** `.agents/scripts/cosign_sidecar.py` (`100755`, pure Python 3.15 stdlib, `QA-CLI-DUAL-UX-01`) powered by `cosign v3.1.6` bundled in `sinfallas/base-python-uv:3.15`.
- **Zero-422 Sidecar Invariant (`I1`):** Emits ONLY detached `<artifact>.cosign.bundle` (`application/vnd.dev.sigstore.bundle.v0.3+json`). Root JSON schemas of `pr_verdict_attestation.json` (`v1`), `bundle-manifest.json` (`v1`), and `fleet.lock.json` (`"1.0"`) remain `100%` byte-identical.
- **Key Generation & Storage Runbook (Air-Gapped, Zero Fulcio/Rekor):**
  ```bash
  # Generate external PEM keypair OUTSIDE any Git repository (e.g. ~/.config/qa-11x-keys/)
  mkdir -p "${HOME}/.config/qa-11x-keys" && chmod 700 "${HOME}/.config/qa-11x-keys"
  docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" -e HOME=/tmp -e COSIGN_PASSWORD="" \
    -v "${HOME}/.config/qa-11x-keys:/keys:rw" -w /keys \
    sinfallas/base-python-uv:3.15 cosign generate-key-pair
  chmod 600 "${HOME}/.config/qa-11x-keys/cosign.key"
  ```
- **Fail-Closed Rules:** Private keys inside a Git worktree are rejected (`QA-COSIGN-KEY-IN-REPO`, `exit 2`). Unsigned artifacts remain backward-compatible unless `--require-cosign` is passed (`exit 20` on CLI); if `<artifact>.cosign.bundle` exists and fails verification, verification fails closed (`exit 1`).
- **Key Rotation:** Generate a new keypair in an external directory, register the new public PEM in `qa-11x-hub` repo config (`cosign_public_key_pem`), sign new releases with the new private key, and revoke/archive the old private key.
