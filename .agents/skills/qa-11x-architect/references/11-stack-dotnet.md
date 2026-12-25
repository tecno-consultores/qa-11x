# Stack Reference 11 — C# / .NET 10–11 (ASP.NET Core & EF Core)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Image:** `sinfallas/base-dotnet:11@sha256:bd71d80f1e62c81a0044a17d8749a69438b06341fd63ed8c6cea5f2e5f18f26a` (`.NET 10 LTS`: `sinfallas/base-dotnet:10@sha256:8710b22e66e5e903ae16c02edcd143fa9c530fe4b3af2b31fb69fd4f7ee50a22`)

## 1. Rule Zero Toolchain & Offline Lockfile Policy
- Always run non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `DOTNET_CLI_HOME=/tmp`, `NUGET_PACKAGES=/nuget/packages`, `--cap-drop=ALL`, `--read-only`, `--tmpfs /tmp:rw,exec,nosuid,nodev`).
- Enable `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` in `Directory.Build.props` and restore with `dotnet restore --locked-mode` (`--source /nuget/packages` + `QA_OFFLINE=1` setting `<NuGetAudit Condition="'$(QA_OFFLINE)' == '1'">false</NuGetAudit>`).

## 2. Static Analysis, Types & Security (Roslyn SDK-Native)
- Enforce `<Nullable>enable</Nullable>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<AnalysisLevel>latest-all</AnalysisLevel>`, `<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>`, `<GenerateDocumentationFile>true</GenerateDocumentationFile>`.
- Promote SDK-native Roslyn security & complexity rules to `error` in `.editorconfig`: `CA2100` (SQL injection), `CA3001` (SQL injection review), `SYSLIB0011` (`BinaryFormatter`), `CA5350`/`CA5351` (weak SHA1/MD5), `CA5394` (insecure `Random`), `CA1502` (cyclomatic complexity).
- Run `dotnet format --verify-no-changes --no-restore` and `dotnet list package --vulnerable --include-transitive`. Consumer CI should include GitHub CodeQL `csharp`.

## 3. Testing Pyramid, Coverage & Mutation
- **Unit (`>= 95%` Cobertura):** `dotnet test --no-restore --filter "Category!=Integration" --logger "trx" --collect:"XPlat Code Coverage" -- DataCollectionRunSettings.DataCollectors.DataCollector.Configuration.Format=cobertura`. Never abuse `[ExcludeFromCodeCoverage]` (flagged by `verify_diff_coverage.py`).
- **Mutation (`MSI >= 80%`):** `dotnet stryker -f stryker-config.json` with `concurrency: 1` inside Docker.
- **ORM Parity:** `DbSet<T>` entities (`[Table]` / `.ToTable()`) MUST match `Migrations/*.cs` (`CreateTable`/`DropTable`/`RenameTable`) and `dotnet ef migrations has-pending-model-changes`.
- **API Parity & Blazor/Razor:** ASP.NET Core `[ApiController]` + `[Route]` + `[HttpGet..Delete]` (including `[controller]`/`[action]` tokens) and Minimal APIs (`MapGroup`/`MapGet..Delete`) are audited for 0 orphan routes; Blazor/Razor (`.razor`, `.cshtml`) `@page "/..."` views, `@code` `HttpClient` calls, and bUnit component coverage (`RenderComponent<T>`/`Render<T>`, exempting `_Imports.razor`/`App.razor`/`Routes.razor`/`MainLayout.razor`/`NavMenu.razor`) are audited in TS + Python and indexed by Graphify AST.
- **PG17 RLS:** Set `SET LOCAL app.current_tenant_id` inside `DbTransactionInterceptor.TransactionStartedAsync` (never connection-scoped `ConnectionOpenedAsync`, which leaks across connection pools) using the `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` role (`app_runtime_user`).
- **SBOM:** `dotnet CycloneDX <solution.sln> -F Json -o reports -fn sbom.cdx.json --disable-package-restore` (adding `--disable-github-licenses` when `QA_OFFLINE=1|true`; run `dotnet restore` first).

## 4. 2025–2026 .NET Hardening (`v3.19.0`)
- **Transitive Vulnerability Auditing & CPM:** Enable `<NuGetAuditMode Condition="'$(QA_OFFLINE)' != '1'">all</NuGetAuditMode>` in `Directory.Build.props` alongside Central Package Management (`Directory.Packages.props` + `<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>`).
- **Deterministic Clocks & Async Safety (`BannedSymbols.txt`):** Register `Microsoft.CodeAnalysis.BannedApiAnalyzers` banning `DateTime.Now`/`DateTime.UtcNow` (enforce injected `TimeProvider` / `FakeTimeProvider` for 3-phase clock tests) and blocking `.Result`/`.Wait()` on `Task` to prevent thread-pool starvation.
