# Rust Stable Systems & API QA Blueprint (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Enterprise QA-11X blueprint for **Rust Stable** systems & APIs (`Axum`, `Actix-web`, `SQLx`, `Diesel`, `cargo clippy -D warnings`, `cargo-llvm-cov >= 95%`, `cargo-mutants >= 80%`, `cargo-deny` advisories/bans/licenses/sources, `sccache`, PostgreSQL 17 RLS, and KeyDB) running 100% under **Rule Zero** non-root ephemeral Docker.

## Pinned Official Docker Images

- **Rust QA Runner:** `sinfallas/base-rust:stable@sha256:fae4cb147fb81f50b771a59489153ca40ed5fd9c389ab44a51c70e100a1389a9`
- **BDD Black-Box:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Database & Cache:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) and `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated project `CARGO_HOME` and `SCCACHE_DIR` volumes, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Enforces `--locked`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo llvm-cov --cobertura --fail-under-lines 95`, `cargo mutants`, `cargo deny check advisories bans licenses sources`, `cargo cyclonedx`, Karate BDD, `clean` (Level-1 purges `target/` compilation outputs while preserving `target/karate-reports`), `down-caches`, and `QA_OFFLINE=1`.
- `deny.toml.example` — Enforces approved licenses, `yanked = "deny"`, denies wildcards and broken crypto crates (`md-5`, `sha-1`, `des`, `ecb`).
- `gitignore.example` — Canonical `.gitignore` rules for Cargo/mutation outputs, coverage/SBOM artifacts, and the 13 `thin_repo_governance` `.agents/` entries.
- `initdb/01-init-rls-role.sql.example` — Idempotent PostgreSQL 17 role provisioning for `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` & `tests/load/smoke.k6.js` — OWASP ZAP Automation Framework DAST (`reports/zap-report.{html,json}`), Karate Labs BDD contract (`Idempotency-Key` UUIDv4), and declarative k6 SLO profiles (`smoke|load|stress`).
- `limpieza.sh` — 3-level workspace cleanup with Alpine non-root UID recovery.

## Quick Start

```bash
cp Makefile.example Makefile
cp deny.toml.example deny.toml
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
