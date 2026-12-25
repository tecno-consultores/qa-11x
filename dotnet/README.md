# C# / .NET 10–11 QA Blueprint (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Enterprise QA-11X blueprint for **C# / .NET 10 (LTS) & .NET 11 (STS)** backends and web UIs (`ASP.NET Core`, `Blazor / Razor`, `EF Core`, `xUnit`, `bUnit`, `Coverlet`, `Stryker.NET`, PostgreSQL 17 RLS, and KeyDB) running 100% under **Rule Zero** non-root ephemeral Docker.

## Pinned Official Docker Images

- **SDK & QA Runner:** `sinfallas/base-dotnet:11@sha256:bd71d80f1e62c81a0044a17d8749a69438b06341fd63ed8c6cea5f2e5f18f26a` (`.NET 10 LTS` also available at `sinfallas/base-dotnet:10@sha256:8710b22e66e5e903ae16c02edcd143fa9c530fe4b3af2b31fb69fd4f7ee50a22`)
- **BDD Black-Box:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Database & Cache:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) and `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated project NuGet cache, `TZ=${TZ:-UTC}`).
- `Makefile.example` — `qa-lint`, `qa-unit` (Cobertura `>= 95%`), `qa-migration` (EF Core), `qa-integration`, `qa-mutation` (Stryker.NET `MSI >= 80%`), `qa-bdd`, `qa-dast`, `qa-load`, `qa-sbom`, `clean` (Level-1 without `-v`), `down-caches`, and `QA_OFFLINE=1` support.
- `Directory.Build.props.example` — Enforces `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<Nullable>enable</Nullable>`, `<AnalysisLevel>latest-all</AnalysisLevel>`, and `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`.
- `.editorconfig.example` — Promotes SDK-native Roslyn security analyzers (`CA2100`, `CA3001`, `SYSLIB0011`, `CA5350`, `CA5351`, `CA5394`, `CA1502`) to build errors.
- `stryker-config.json.example` — Serialized container-safe mutation testing (`concurrency: 1`, `break: 80`).
- `gitignore.example` — Canonical `.gitignore` rules for .NET build outputs, coverage/SBOM artifacts, and the 13 `thin_repo_governance` `.agents/` entries.
- `initdb/01-init-rls-role.sql.example` — Idempotent PostgreSQL 17 role provisioning for `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` & `tests/load/smoke.k6.js` — OWASP ZAP Automation Framework DAST (`reports/zap-report.{html,json}`), Karate Labs BDD contract (`Idempotency-Key` UUIDv4), and declarative k6 SLO profiles (`smoke|load|stress`).
- `limpieza.sh` — 3-level workspace cleanup with Alpine non-root UID recovery.

## Quick Start

```bash
cp Makefile.example Makefile
cp Directory.Build.props.example Directory.Build.props
cp .editorconfig.example .editorconfig
cp stryker-config.json.example stryker-config.json
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
