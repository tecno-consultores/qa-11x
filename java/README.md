# Java 21 / 25 & Kotlin JVM QA Blueprint — Maven & Gradle (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Enterprise QA-11X blueprint for **Java 21 (LTS), Java 25 (LTS) & Kotlin JVM** services (**Spring Boot**, **Quarkus / JAX-RS**, **Micronaut**, and **Ktor**) supporting **automatic detection of Maven (`pom.xml`) and Gradle (`build.gradle` / `build.gradle.kts`)** under **Rule Zero** non-root ephemeral Docker.

## Pinned Official Docker Images

- **JDK + QA Runner:** `sinfallas/base-java:25@sha256:c61892c772a97cfd2bcb9e3ff4ab627167ae870f76bf1d0db0122fa21a16b25a` (`JDK 21 LTS` also available at `sinfallas/base-java:21@sha256:c706b94e2ea4737aa6b355c223dcfc92b49209ca18b851f18058402645d7a033`)
- **BDD Black-Box:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Database & Cache:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) and `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated Maven `/m2/repository` and Gradle `/gradle/cache` volumes, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Unified Maven (`-o` offline) & Gradle (`--offline --no-daemon`) auto-detection for `qa-lint` (Checkstyle, PMD, SpotBugs + FindSecBugs `-exitcode`), `qa-unit` (JUnit 5 + JaCoCo `>= 95%`), `qa-migration` (Flyway/Liquibase), `qa-integration`, `qa-mutation` (PITest `MSI >= 80%`), `qa-bdd`, `qa-dast`, `qa-load`, `qa-sbom`, `clean` (preserves `target/site/jacoco`, `target/pit-reports`, `target/karate-reports`, `build/reports`), and `down-caches`.
- `checkstyle.xml.example`, `pmd-ruleset.xml.example` & `detekt.yml.example` — Enforces `CyclomaticComplexity <= 5`, `CognitiveComplexity <= 15`, `ParameterNumber <= 4`, `NestedBlockDepth <= 3`, and Java/Kotlin security rules (`Detekt`/`ktlint` + Kotlin SQL template `SEC-03` + JPA/Exposed ORM parity).
- `gitignore.example` — Canonical `.gitignore` rules for Maven/Gradle outputs, coverage/SBOM artifacts, and the 13 `thin_repo_governance` `.agents/` entries.
- `initdb/01-init-rls-role.sql.example` — Idempotent PostgreSQL 17 role provisioning for `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` & `tests/load/smoke.k6.js` — OWASP ZAP Automation Framework DAST (`reports/zap-report.{html,json}`), Karate Labs BDD contract (`Idempotency-Key` UUIDv4), and declarative k6 SLO profiles (`smoke|load|stress`).
- `limpieza.sh` — 3-level workspace cleanup preserving human coverage/mutation/BDD reports by default.

## Quick Start

```bash
cp Makefile.example Makefile
cp checkstyle.xml.example checkstyle.xml
cp pmd-ruleset.xml.example pmd-ruleset.xml
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
