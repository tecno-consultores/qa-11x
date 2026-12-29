# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

# Layer 14 (`L14`), Evolutionary Compatibility (`MG-05`), Supply-Chain/Privacy (`MG-06`) & Unified Rule Zero Profiles

This on-demand reference documents **Layer 14 (`L14_PROPERTY_STATEFUL_METAMORPHIC`)**, layer enrichments (`L01`/`L03`/`L04`/`L05`/`L07`/`L09`/`L10`/`L12`/`L13`), transversal meta-gates **`MG-05`** and **`MG-06`**, and the 4-profile Rule Zero container matrix.

---

## 1. Layer 14 — Property-Based, Stateful MBT, Metamorphic & Bounded Fuzzing (`enterprise` only)

`L14` targets defect classes that survive `>= 95%` example-based coverage (`L03`) and `MSI >= 80%` mutation (`L08`): algebraic invariants, stateful transition bugs (WORM `seq_num`, `Idempotency-Key`, Outbox, `SEC-16`, frontend stores), parser edge cases, and oracle-free domains (AI/RAG, i18n, pricing).

| Stack | Canonical Offline Library (`$0`, `--network none`) | Stateful MBT / Bounded Fuzz Pattern |
| :--- | :--- | :--- |
| Python / FastAPI | `hypothesis` (`@given`, `@seed`) | `RuleBasedStateMachine` (`max_examples=50..100` in PR) |
| Node / Vue / React | `fast-check` (`fc.assert`, `fc.property`) | `fc.modelRun` (`ICommand`) over stores & reducers |
| Rust | `proptest` (`proptest!`) | `proptest-state-machine`, versioned `proptest-regressions/` |
| Go | `rapid` / stdlib `testing.F` | `go test -fuzz=. -fuzztime=10s` using `/var/tmp/qa-exec` (`GOTMPDIR`) |
| Java / Kotlin | `jqwik` (`@Property`) | Stateful `ActionChain` |
| C# / .NET | `FsCheck` | `StateMachine` properties |

- **Determinism Rule:** Always log or pin seeds (`@seed`, `seed`, `PROPTEST_CASES`) and commit shrinking regression corpora so PRs never flake.
- **Tier Rule:** `starter` (`L01`) and `standard` (`L01..L04`) set `L14` `required_for_tier: false`; pure declarative `iac/` sets `L14` `NOT_APPLICABLE`.

---

## 2. Layer Enrichments Across `L01`–`L13`

- **`L01` (`iac/` FinOps offline):** Enforce OPA Rego v1 policies over `plan.json` (`iac/policy/finops.rego.example`) without external Pricing API calls.
- **`L03` (Order-Independence):** Enable deterministic test shuffling (`pytest --randomly-seed`, `vitest --sequence.shuffle`, `go test -shuffle=on`, `NonDex`) and isolate memory/DB pollution in `O(log N)` via `.agents/scripts/find_test_polluter.py --victim <test>`.
- **`L04` (Reversible Migrations & Lock Safety):** `.agents/scripts/verify_pg_migration_safety.py` audits Alembic `downgrade()` (forbidding silent `pass` unless annotated `# qa-11x-irreversible-ok: <reason>`) and checks `SET LOCAL lock_timeout`/`statement_timeout` on locking DDL. `fastapi/Makefile.example` runs `alembic upgrade head -> downgrade -1 -> upgrade head` (`< 3s`), verifying `FORCE RLS` + WORM survival.
- **`L05` (Offline Breaking-Change Diffs):** Run `oasdiff breaking` (OpenAPI 3.x), `buf breaking` (gRPC `.proto`), `graphql-inspector diff` (GraphQL), and AsyncAPI/Outbox/DLQ validation against `git show <base_ref>:`.
- **`L07` & `L09` & `L13` (Interaction Capability, VRT `$0`, Conditional i18n/RTL & DST):**
  - `L09`: WCAG 2.2 AA (`wcag22aa`, `reducedMotion`, `forcedColors`, Reflow `200%` at `320x568`), deterministic Playwright VRT (`toHaveScreenshot` with `animations: 'disabled'`, `caret: 'hide'`, `page.clock`, pairwise `3–6` PNGs/route), conditional pseudo-loc (`qps-ploc`, `+35%`) + `dir="rtl"` + static rule #48 `QA-UI-I18N-01` (logical CSS).
  - `L07`: `resilience.e2e.ts` testing `page.route` latency/`503` + `setOffline(true)` without SSR hydration mismatch.
  - `L13`: Include `*.e2e.ts` with `page.clock` + multi-timezone DST transitions (`UTC`, `America/New_York` spring-forward/fall-back) and `Intl` locale formatting.
- **`L10` & `L12` (Zero-Root Profiling & Socketless Chaos + OTel Spans):**
  - `L10`: Replace `user: "0:0"` + `SYS_PTRACE` `py-spy` with non-root in-process profiling (`cProfile`/`pstats`, `memray`, `node --heap-prof`, `go test -benchmem`).
  - `L12`: Replace `/var/run/docker.sock` Pumba with non-root pure-stdlib **Socketless Chaos Proxy** (`.agents/scripts/socketless_chaos_proxy.py`, optional external equivalent: `Toxiproxy`) and OpenTelemetry `InMemorySpanExporter` assertions (`traceparent`, anti-`N+1`, KeyDB cache hit, Outbox span).

---

## 3. Transversal Meta-Gates `MG-05` & `MG-06`

- **`MG-05` (`release_evolution_dr`):** Evaluates `N-1 <-> N` rolling compatibility, migration rollback safety, and `pg_dump`/`pg_restore` DR drills (`RTO < 30s`, `RPO = 0`, `relforcerowsecurity = true`, WORM hash chain verified) via `evaluate_release_gate` (`evolution_dr` additive signal).
- **`MG-06` (`supply_chain_privacy_mcp`):** Evaluates offline reproducible builds (`SOURCE_DATE_EPOCH`, `cosign_sidecar.py verify-reproducible`), SLSA Provenance v1.0 (`cosign_sidecar.py verify-provenance`), OpenVEX reachability against `graphify-out/graph.json` (`cosign_sidecar.py verify-vex-reachability`), European/global PII redaction (`secretRedactor.ts` with RFC 2606/5737 synthetic allowlist), and additive MCP schema integrity (`mcp_tools_schema_sha256` + `SEC-17` anti-shadowing).

---

## 4. Unified 4-Profile Rule Zero Container Matrix

Common baseline: `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" --cpus --memory --pids-limit`, `@sha256:`, `0` `/var/run/docker.sock`, `QA_MAX_CONCURRENT_CONTAINERS=1`, default rootless `seccomp`.

- **Profile A (Scanners / MCP / CLI / Evaluators):** `--read-only --tmpfs /tmp:rw,noexec,nosuid,nodev`.
- **Profile B (Compilers / Fuzzers / `uv` / JVM):** Profile A + bounded scratch `--tmpfs /var/tmp/qa-exec:rw,exec,nosuid,nodev,size=512m` (`GOTMPDIR`, `CARGO_TARGET_DIR`, `UV_PROJECT_ENVIRONMENT`, `java.io.tmpdir`).
- **Profile C (Playwright / Chromium):** Profile A + `--shm-size=1gb` (`0` `ipc: host`), `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, direct `./node_modules/.bin/playwright` (no `/tmp/.corepack-bin`).
- **Profile D (Multi-Service / Chaos / Profiling):** Compose `internal: true`, `QA_OFFLINE=1`, Socketless Chaos Proxy (`0` `docker.sock`), non-root in-process profiling (`0` `SYS_PTRACE`).

---

## 5. Opt-In Heavy & Formal Profiles (Outside Default PR Gate)

- **Lightweight Formal Verification (mission-critical protocols / `unsafe` crates):** `TLA+` / `Quint` paired with FINOS CALM, `Kani` (Rust model checker), `Loom` / `Shuttle` (deterministic Rust concurrency), `Porcupine` (Go linearizability).
- **Endurance / Soak (`>= 30m` nightly):** Sustained k6/Locust load verifying bounded RSS, file descriptors, and connection-pool recovery.
