# Blueprint QA Rust Stable Sistemas y APIs (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantilla corporativa QA-11X para sistemas y APIs **Rust Stable** (`Axum`, `Actix-web`, `SQLx`, `Diesel`, `cargo clippy -D warnings`, `cargo-llvm-cov >= 95%`, `cargo-mutants >= 80%`, `cargo-deny` advisories/bans/licenses/sources, `sccache`, PostgreSQL 17 RLS y KeyDB) bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **Runner QA Rust:** `sinfallas/base-rust:stable@sha256:f7ff83096f4243743a3844ec387122d73e5a1e60e155d0aa36df0780c2e3d68b`
- **BDD Caja Negra:** `sinfallas/karatelabs:2.1.4@sha256:f6e88a5936594eb2f64528b177f25a34f55ca21e8b3dac1a7c1d015d7c620465`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Base de Datos y Caché:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) y `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, cachés `CARGO_HOME` y `SCCACHE_DIR` aisladas por proyecto, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Exige `--locked`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo llvm-cov --cobertura --fail-under-lines 95`, `cargo mutants`, `cargo deny check advisories bans licenses sources`, `cargo cyclonedx`, Karate BDD, `clean` (Nivel 1 depura compilación en `target/` preservando `target/karate-reports`), `down-caches` y `QA_OFFLINE=1`.
- `deny.toml.example` — Exige licencias permitidas, bloquea comodines y crates criptográficos rotos (`md-5`, `sha-1`, `des`).
- `limpieza.sh` — Limpieza en 3 niveles con recuperación de UID mediante Alpine efímero.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp deny.toml.example deny.toml
make qa-ci
```
