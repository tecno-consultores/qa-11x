# Blueprint QA Java 21 / 25 Spring Boot — Maven y Gradle (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantilla corporativa QA-11X para servicios **Java 21 (LTS) y Java 25 (LTS) / Spring Boot** con **autodetección unificada de Maven (`pom.xml`) y Gradle (`build.gradle` / `build.gradle.kts`)** bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **JDK y Runner QA:** `sinfallas/base-java:25@sha256:f142ea1f89f41b8d2cdae9d1d42bea4b57234a6929d8d8a6d86b47ea3de10edd` (`JDK 21 LTS` disponible en `sinfallas/base-java:21@sha256:0c7d648dab97c5fc9feaf53a472dca33e5f626dc6e53fd05d55d0422b525d1ed`)
- **BDD Caja Negra:** `sinfallas/karatelabs:2.1.4@sha256:f6e88a5936594eb2f64528b177f25a34f55ca21e8b3dac1a7c1d015d7c620465`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Base de Datos y Caché:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) y `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, cachés Maven `/m2/repository` y Gradle `/gradle/cache` aisladas por proyecto, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Autodetección Maven (`-o` offline) y Gradle (`--offline --no-daemon`) para `qa-lint` (Checkstyle, PMD, SpotBugs + FindSecBugs `-exitcode`), `qa-unit` (JUnit 5 + JaCoCo `>= 95%`), `qa-migration` (Flyway/Liquibase), `qa-integration`, `qa-mutation` (PITest `MSI >= 80%`), `qa-bdd`, `qa-dast`, `qa-load`, `qa-sbom`, `clean` (preserva `target/site/jacoco`, `target/pit-reports`, `target/karate-reports`, `build/reports`) y `down-caches`.
- `checkstyle.xml.example` y `pmd-ruleset.xml.example` — Exigen `CyclomaticComplexity <= 5`, `CognitiveComplexity <= 15`, `ParameterNumber <= 4` y reglas de seguridad PMD.
- `gitignore.example` — Reglas canónicas `.gitignore` para salidas Maven/Gradle, cobertura/SBOM y las 13 entradas `.agents/` de `thin_repo_governance`.
- `initdb/01-init-rls-role.sql.example` — Aprovisionamiento idempotente PostgreSQL 17 del rol `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` y `tests/load/smoke.k6.js` — DAST OWASP ZAP Automation Framework (`reports/zap-report.{html,json}`), contrato BDD Karate Labs (`Idempotency-Key` UUIDv4) y perfiles SLO declarativos k6 (`smoke|load|stress`).
- `limpieza.sh` — Limpieza en 3 niveles preservando reportes humanos de cobertura/mutación/BDD por defecto.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp checkstyle.xml.example checkstyle.xml
cp pmd-ruleset.xml.example pmd-ruleset.xml
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
