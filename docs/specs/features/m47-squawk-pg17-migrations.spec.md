<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: Milestone 47 — PostgreSQL 17 Zero-Downtime Migration Guard (`Squawk`, Gate 7)

- **Spec-ID:** SPEC-M47-SQUAWK-PG17-MIGRATIONS
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `.agents/scripts/verify_pg_migration_safety.py`, `.agents/scripts/_sarif_sanitizer.py`, `.agents/scripts/certify_task_completion.sh`, `.agents/skills/qa-11x-architect/references/`, `fastapi/Makefile.example`, `tests/`, `manifest.json`, `ROADMAP.md`, `ROADMAP.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `TESTING.md`, `TESTING.es.md`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 17 (`5.1`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-002** of `qa-11x-ecosystem/docs/specs/ecosystem/wave5-v120-sast-signing-and-trends.spec.md`.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `.agents/scripts/verify_pg_migration_safety.py` (`100755`, pure Python 3.15 stdlib, `CC <= 5`, `mypy --strict`) runs in default diff mode (`--base-ref` / `git diff` + untracked migration files) or `--all` mode against a workspace inside pinned non-root `sinfallas/base-python-uv:3.15`, THE SYSTEM SHALL discover changed SQL migrations (`migrations/**/*.sql`, `sql/**/*.sql`, `initdb/**/*.sql`, `alembic/**/*.sql`, `db/migrations/**/*.sql`) and Alembic Python revisions (`**/migrations/versions/*.py`, `**/alembic/versions/*.py`) under strict `SEC-PATH-01` symlink/traversal containment; IF `0` migration files are in scope THEN THE SYSTEM SHALL exit with code `20` (`SKIPPED / N/A`) without creating empty SARIF reports or failing greenfield/non-DB repos.
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN raw `.sql` migration files are in scope, THE SYSTEM SHALL execute bundled `squawk --pg-version 17 --reporter json` (honoring optional workspace-contained `.squawk.toml` via `--config` after `SEC-PATH-01` validation, never downloading network resources); WHEN Alembic Python revisions (`*.py`) are in scope, THE SYSTEM SHALL attempt offline SQL compilation (`alembic upgrade <down_revision>:<revision> --sql` in `fastapi/` / project Alembic config with `--network none`) and fall back deterministically to a pure-stdlib Python AST inspector detecting unsafe DDL operations (`op.create_index` without `postgresql_concurrently=True`, `op.add_column` with `nullable=False` and no `server_default`, `op.create_foreign_key` without `NOT VALID`, `op.alter_column` type change, `op.drop_column`/`op.drop_table` without safety guard, raw `op.execute(...)` SQL forwarded directly to `squawk --pg-version 17`); IF `squawk` binary is missing when SQL/DDL is in scope THEN THE SYSTEM SHALL fail closed (`rc != 0`) instead of silently skipping.
- **REQ-003** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL sanitize all findings via shared pure-stdlib `.agents/scripts/_sarif_sanitizer.py` (`I4`) before writing `.agents/.cache/sarif/squawk-migrations.sarif` (`0o600`, atomic write): (a) SARIF `2.1.0` schema-compliant structure with `0` `snippet`, `contextRegion`, `contents`, or `rendered` fields, (b) workspace-relative POSIX `artifactLocation.uri` (never `/app/...` or `..`), (c) deterministic 64-hex lowercase `partialFingerprints.primaryLocationLineHash = sha256(f"{ruleId}|{uri}|{startLine}")`, (d) `SEC-06` secret/PII redaction on every message, and (e) 4-level `R6` severity mapping where lock/downtime-critical rules (`require-concurrent-index-creation`, `require-concurrent-index-deletion`, `adding-not-nullable-field`, `adding-field-with-default`, `adding-foreign-key-constraint`, `changing-column-type`, `ban-drop-column`, `ban-drop-table`, `ban-drop-not-null`, `adding-serial-primary-key-field`, `constraint-missing-not-valid`, `renaming-column`, `renaming-table`, `disallowed-unique-constraint`) map to `HIGH` and stylistic rules (`prefer-*`, etc.) map to `MEDIUM`; IF sanitized SARIF violates `I4` or contains duplicate JSON keys THEN emission SHALL fail closed (`rc != 0`).
- **REQ-004** `[MUST]` (`State-driven` + `Unwanted`): WHEN `.agents/scripts/verify_pg_migration_safety.py` is chained inside Gate 7 of `.agents/scripts/certify_task_completion.sh` (right after `verify_alembic_orm_parity.py`) and `.agents/sarif-baseline.json` is absent or active (Step 14 M45), THE SYSTEM SHALL block (`rc != 0`) in `standard` and `enterprise` tiers whenever `>= 1` active unbaselined `HIGH`/`CRITICAL` migration finding exists, SHALL NOT block on `MEDIUM` stylistic findings unless `--strict-style` is passed, and SHALL honor valid non-expired Step 14 `.agents/sarif-baseline.json` suppression (still failing closed on `QA-BASELINE-EXPIRED` / `QA-BASELINE-FORBIDDEN`); IF Gate 7 encounters a `HIGH` lock hazard without valid baseline THEN `certify_task_completion.sh` SHALL exit non-zero (`rc != 0`).
- **REQ-005** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve `0` new MCP tools (`20/20` `mcp_tools_catalog_sha256` intact), `0` edits to `_budgets.py`, and `I3` core file byte ceilings (placing detailed `Squawk` PG17 guidance strictly inside `.agents/skills/qa-11x-architect/references/` and `docs/`, adding at most the script filename `<= 30 B` in `AGENTS.md`); IF `_budgets.py` limits or `verify_docs_invariants.py` budgets are exceeded THEN `make lint-docs` SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL co-evolve offline regression tests (`QA-TEST-SYNC-01`) across Pytest (`>= 95%` branch coverage, `100%` diff lines), BATS, Karate BDD, and `qa-11x-lab` covering: (a) `exit 20` N/A on repos without migrations, (b) `HIGH` blocking on unsafe raw `.sql` (`CREATE INDEX` non-concurrent, `ADD COLUMN NOT NULL`, `ALTER COLUMN TYPE`) and unsafe Alembic Python revisions, (c) `MEDIUM`-only stylistic pass + safe concurrent PG17 migration `PASS` (`0` FP on Gold-Standard & `qa-11x-hub`), (d) `I4` SARIF sanitization (`0` snippets, relative POSIX URIs, 64-hex `partialFingerprints`, `SEC-06`), (e) Step 14 `.agents/sarif-baseline.json` integration, and (f) `SEC-PATH-01` symlink/traversal rejection; IF any test fails THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Connecting to a live PostgreSQL instance during Gate 7 (`verify_pg_migration_safety.py` runs 100% offline with `--network none`).
- Adding new canonical MCP tools beyond `20` or modifying `_budgets.py` constants.
- Blocking `standard` or `enterprise` tiers by default on purely stylistic `prefer-*` Squawk warnings.
- Auto-rewriting user SQL or Alembic migration files.

---

## 3. Contracts & Behavioral Invariants

- **CLI Interface:** `python3 .agents/scripts/verify_pg_migration_safety.py [--workspace .] [--base-ref <ref>] [--all] [--strict-style] [--sarif-out .agents/.cache/sarif/squawk-migrations.sarif] [--json]`
- **Exit Codes:** `0` (`PASSED` — `0` active unbaselined `HIGH`/`CRITICAL` findings), `20` (`SKIPPED` — `0` SQL/Alembic migration files in scope), `1` (`BLOCKED` — active `HIGH`/`CRITICAL` lock hazards or expired/forbidden baseline), `2` (`ERROR` — missing `squawk` binary, `SEC-PATH-01` escape, or invalid config).
- **SARIF Output:** `.agents/.cache/sarif/squawk-migrations.sarif` (`version: "2.1.0"`, `I4` sanitized, ingested transparently by `qa-11x-ci-adapters`, `qa-11x-compliance-bundle`, `qa-11x-hub`, and `qa-11x-ui`).

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `.agents/scripts/verify_pg_migration_safety.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1` | Diff/`--all` discovery, `SEC-PATH-01`, `exit 20` N/A |
| REQ-002 | MUST | PASS | `.agents/scripts/verify_pg_migration_safety.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1` | Real `squawk --pg-version 17` + offline Alembic SQL/AST fallback + fail-closed missing binary |
| REQ-003 | MUST | PASS | `.agents/scripts/_sarif_sanitizer.py:L1`, `.agents/scripts/verify_pg_migration_safety.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1`, `mcp-server/test/mcp_cli_test.feature:L2472` | Shared `_sarif_sanitizer.py` (`I4`), `HIGH` vs `MEDIUM` mapping, `0` snippets, 64-hex fingerprints |
| REQ-004 | MUST | PASS | `.agents/scripts/certify_task_completion.sh:L1`, `.agents/scripts/verify_pg_migration_safety.py:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1`, `mcp-server/test/mcp_cli_test.feature:L2472` | Gate 7 chaining in `certify_task_completion.sh` + Step 14 `.agents/sarif-baseline.json` |
| REQ-005 | MUST | PASS | `.agents/skills/qa-11x-architect/references/17-wave5-squawk-opengrep-cosign.md:L1`, `.agents/scripts/_budgets.py:L1` | `mcp-server/test/mcp_cli_test.feature:L2472` | `20/20` MCP tools, `_budgets.py` untouched, `I3` docs in `references/17-wave5-squawk-opengrep-cosign.md` |
| REQ-006 | MUST | PASS | `.agents/scripts/verify_pg_migration_safety.py:L1`, `fastapi/Makefile.example:L1` | `tests/test_wave5_sarif_squawk_cosign.unit.py:L1`, `mcp-server/test/mcp_cli_test.feature:L2472` | Pytest (`>=95%`), Karate BDD (`Scenario 74`) & offline `squawk` verified |
