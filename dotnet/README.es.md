# Blueprint QA C# / .NET 10–11 (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantilla corporativa QA-11X para backends e interfaces web **C# / .NET 10 (LTS) y .NET 11 (STS)** (`ASP.NET Core`, `Blazor / Razor`, `EF Core`, `xUnit`, `bUnit`, `Coverlet`, `Stryker.NET`, PostgreSQL 17 RLS y KeyDB) bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **SDK y Runner QA:** `sinfallas/base-dotnet:11@sha256:bd71d80f1e62c81a0044a17d8749a69438b06341fd63ed8c6cea5f2e5f18f26a` (`.NET 10 LTS` disponible en `sinfallas/base-dotnet:10@sha256:8710b22e66e5e903ae16c02edcd143fa9c530fe4b3af2b31fb69fd4f7ee50a22`)
- **BDD Caja Negra:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Base de Datos y Caché:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) y `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, caché NuGet aislada por proyecto, `TZ=${TZ:-UTC}`).
- `Makefile.example` — `qa-lint`, `qa-unit` (Cobertura `>= 95%`), `qa-migration` (EF Core), `qa-integration`, `qa-mutation` (Stryker.NET `MSI >= 80%`), `qa-bdd`, `qa-dast`, `qa-load`, `qa-sbom`, `clean` (Nivel 1 sin `-v`), `down-caches` y soporte `QA_OFFLINE=1`.
- `Directory.Build.props.example` — Exige `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<Nullable>enable</Nullable>`, `<AnalysisLevel>latest-all</AnalysisLevel>` y `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`.
- `.editorconfig.example` — Eleva los analizadores Roslyn de seguridad del SDK (`CA2100`, `CA3001`, `SYSLIB0011`, `CA5350`, `CA5351`, `CA5394`, `CA1502`) a error de compilación.
- `stryker-config.json.example` — Mutación segura en contenedor (`concurrency: 1`, `break: 80`).
- `gitignore.example` — Reglas canónicas `.gitignore` para salidas .NET, cobertura/SBOM y las 13 entradas `.agents/` de `thin_repo_governance`.
- `initdb/01-init-rls-role.sql.example` — Aprovisionamiento idempotente PostgreSQL 17 del rol `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` y `tests/load/smoke.k6.js` — DAST OWASP ZAP Automation Framework (`reports/zap-report.{html,json}`), contrato BDD Karate Labs (`Idempotency-Key` UUIDv4) y perfiles SLO declarativos k6 (`smoke|load|stress`).
- `limpieza.sh` — Limpieza en 3 niveles con recuperación de UID mediante Alpine efímero.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp Directory.Build.props.example Directory.Build.props
cp .editorconfig.example .editorconfig
cp stryker-config.json.example stryker-config.json
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
