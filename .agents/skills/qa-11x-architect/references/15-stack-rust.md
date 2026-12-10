# Stack Reference 15 — Rust Stable Systems & APIs (Axum / Actix-web)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Image:** `sinfallas/base-rust:stable@sha256:f7ff83096f4243743a3844ec387122d73e5a1e60e155d0aa36df0780c2e3d68b`

## 1. Rule Zero Toolchain, Lockfile & `sccache`
- Run non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `CARGO_HOME=/cargo`, `RUSTC_WRAPPER=sccache`, `SCCACHE_DIR=/sccache`, `--cap-drop=ALL`, `--read-only`, `--tmpfs /tmp:rw,exec,nosuid,nodev`).
- Always pass `--locked` (plus `--offline` when `QA_OFFLINE=1`) to `cargo fetch`, `cargo clippy`, `cargo test`, `cargo llvm-cov`, and `cargo mutants` (`QA-DOCKER-LOCK-01`). Disable `RUSTC_WRAPPER=""` only during `cargo llvm-cov` instrumentation.

## 2. Static Analysis, Memory Safety & STIG/OWASP Security
- **Linting:** `cargo fmt --all -- --check` and `cargo clippy --all-targets --locked -- -D warnings`.
- **Supply Chain:** `cargo deny check advisories bans licenses sources` (`--offline check bans licenses sources` when `QA_OFFLINE=1`, `deny.toml` banning `md-5`, `sha-1`, `des`, wildcards). Consumer CI should enable CodeQL `rust`.
- **STIG / OWASP Rust Static Checks:**
  - Every `unsafe { ... }` block MUST have an adjacent `// SAFETY:` justification comment.
  - Flag broken cryptographic crates (`md-5`, `sha-1`, `des`, `ecb`), shell command injection (`Command::new("sh")` / `"bash"` with `-c`), and `.unwrap()` / `.expect()` on fallible runtime paths outside tests.

## 3. Testing Pyramid, Coverage, Migrations & Mutation
- **Unit & Coverage (`>= 95%`):** `cargo llvm-cov --locked --cobertura --output-path coverage.xml --fail-under-lines 95` (also exports `coverage/lcov.info`). Flag `#[coverage(off)]` evasions in `verify_diff_coverage.py`.
- **Mutation (`MSI >= 80%`):** `cargo mutants --jobs 1 --output mutants.out -- --locked`.
- **API Parity:** Routes in **Axum** (`Router::new().route(...)` / `.nest(...)`) and **Actix-web** (`#[get(...)]`..`#[delete(...)]`, `web::scope`/`web::resource`) are extracted and audited for 0 orphan routes.
- **ORM / Migration Parity:** **SQLx** (`migrations/*.sql`) and **Diesel** (`migrations/*/up.sql` + `schema.rs` `diesel::table!`) schemas are audited for table parity.
- **Workspace Hygiene:** `target/` compilation outputs are purged at Level-1 while `target/karate-reports/` is preserved at Level-2.
- **SBOM:** `cargo cyclonedx --format json --override-filename sbom.cdx`.

## 4. 2025–2026 Rust Hardening (`v3.19.0`)
- **Edition 2024 & Memory Safety:** Target `edition = "2024"` (strict `unsafe_op_in_unsafe_fn`, `unsafe` `env::set_var` auditability) and declare `#![forbid(unsafe_code)]` at crate root in application services unless isolated in an audited FFI crate verified with **Miri** (`cargo +nightly miri test`).
- **Secret Zeroization & Auditable Supply Chain:** Wrap credentials and keys in **`secrecy`** (`SecretString`/`SecretBox`) backed by **`zeroize`** (never `Debug`-print secrets), build release binaries with **`cargo-auditable`** (embeds dependency graph for Trivy/SBOM), and audit transitive crate changes with **`cargo-vet`** alongside `cargo-deny`.
