# Blueprint QA Rust Stable Sistemas y APIs (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantilla corporativa QA-11X para sistemas y APIs **Rust Stable** (`Axum`, `Actix-web`, `SQLx`, `Diesel`, `cargo clippy -D warnings`, `cargo-llvm-cov >= 95%`, `cargo-mutants >= 80%`, `cargo-deny` advisories/bans/licenses/sources, `sccache`, PostgreSQL 17 RLS y KeyDB) bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **Runner QA Rust:** `sinfallas/base-rust:stable@sha256:fae4cb147fb81f50b771a59489153ca40ed5fd9c389ab44a51c70e100a1389a9`
- **BDD Caja Negra:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Base de Datos y Caché:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) y `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, cachés `CARGO_HOME` y `SCCACHE_DIR` aisladas por proyecto, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Exige `--locked`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo llvm-cov --cobertura --fail-under-lines 95`, `cargo mutants`, `cargo deny check advisories bans licenses sources`, `cargo cyclonedx`, Karate BDD, `clean` (Nivel 1 depura compilación en `target/` preservando `target/karate-reports`), `down-caches` y `QA_OFFLINE=1`.
- `deny.toml.example` — Exige licencias permitidas, `yanked = "deny"`, bloquea comodines y crates criptográficos rotos (`md-5`, `sha-1`, `des`, `ecb`).
- `gitignore.example` — Reglas canónicas `.gitignore` para salidas Cargo/mutación, cobertura/SBOM y las 13 entradas `.agents/` de `thin_repo_governance`.
- `initdb/01-init-rls-role.sql.example` — Aprovisionamiento idempotente PostgreSQL 17 del rol `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` y `tests/load/smoke.k6.js` — DAST OWASP ZAP Automation Framework (`reports/zap-report.{html,json}`), contrato BDD Karate Labs (`Idempotency-Key` UUIDv4) y perfiles SLO declarativos k6 (`smoke|load|stress`).
- `limpieza.sh` — Limpieza en 3 niveles con recuperación de UID mediante Alpine efímero.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp deny.toml.example deny.toml
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
