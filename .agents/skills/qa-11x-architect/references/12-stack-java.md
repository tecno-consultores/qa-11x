# Stack Reference 12 — Java 21 / 25 & Kotlin JVM (Spring Boot / Quarkus / Micronaut / Ktor — Maven & Gradle)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Image:** `sinfallas/base-java:25@sha256:c61892c772a97cfd2bcb9e3ff4ab627167ae870f76bf1d0db0122fa21a16b25a` (`JDK 21 LTS`: `sinfallas/base-java:21@sha256:c706b94e2ea4737aa6b355c223dcfc92b49209ca18b851f18058402645d7a033`)

## 1. Rule Zero Toolchain & Unified Maven/Gradle Auto-Detection
- Run non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `MAVEN_OPTS="-Duser.home=/tmp -Dmaven.repo.local=/m2/repository"`, `GRADLE_USER_HOME=/gradle/cache`, `--cap-drop=ALL`, `--read-only`).
- `java/Makefile.example` auto-detects **Maven** (`pom.xml`, `-B -ntp`, adding `-o` when `QA_OFFLINE=1`) and **Gradle 9** (`build.gradle` / `build.gradle.kts`, `--no-daemon`, adding `--offline` when `QA_OFFLINE=1`). Pin Maven versions / Gradle `gradle.lockfile`.

## 2. Static Analysis, Complexity & STIG/OWASP Security
- **Checkstyle + PMD + Detekt/ktlint (Kotlin):** Enforce `CyclomaticComplexity <= 5`, `CognitiveComplexity <= 15`, `ParameterNumber <= 4`, `NestedIfDepth <= 3` (`java/detekt.yml.example` + Kotlin `allWarningsAsErrors`/`-Werror`).
- **SpotBugs + FindSecBugs:** Always run with `-exitcode` (`spotbugs -textui -exitcode target/classes` / `build/classes/{java,kotlin}/main`).
- **DISA STIG / OWASP static checks:** Forbid unsafe `ObjectInputStream` deserialization, `Runtime.getRuntime().exec` / unsanitized `ProcessBuilder`, concatenated SQL in `Statement.executeQuery` and Kotlin SQL string-template interpolation (`$var`/`${expr}` in `executeQuery`/`prepareStatement`/`createNativeQuery`/`exec`), weak `MessageDigest.getInstance("MD5"|"SHA-1")`, and require Spring Security OSHP headers. Consumer CI should enable CodeQL `java-kotlin`.

## 3. Testing Pyramid, Coverage, Migrations & Mutation
- **Unit (`>= 95%` JaCoCo XML):** `mvn test jacoco:report jacoco:check` or `gradle test jacocoTestReport jacocoTestCoverageVerification`. `verify_diff_coverage.py` natively parses `jacoco.xml` (`<package><sourcefile><line nr="..." ci="..."/>`).
- **Mutation (`MSI >= 80%`):** `mvn org.pitest:pitest-maven:mutationCoverage` / `gradle pitest`.
- **ORM & Migration Parity:** JPA `@Entity` / `@Table` (Java & Kotlin `data class`/`open class`) and **JetBrains Exposed** (`Table`/`IntIdTable`/`UUIDTable`) definitions MUST match **Flyway** (`db/migration/V*__*.sql`) or **Liquibase** (`db/changelog/*.{xml,yaml,yml,sql}`) migrations.
- **API Parity:** Spring (`@RestController`, `@RequestMapping`, `@GetMapping`..`@DeleteMapping`), **Quarkus / JAX-RS** (`@Path` + `@GET`..`@DELETE`), **Micronaut** (`@Controller` + `@Get`..`@Delete`), and **Ktor** Kotlin DSL (`routing { route(...) { get/post/... } }`) are extracted and audited for 0 orphan routes; Kotest `*Spec.kt` and `*Test(s).kt` are first-class test indicators.
- **Workspace Hygiene:** `target/` compilation outputs are Level-1 cache while `target/site/jacoco/`, `target/pit-reports/`, `target/karate-reports/`, and `build/reports/` are preserved as Level-2 human reports.
- **SBOM:** `mvn -B -ntp org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom` (run inside `--network none` without `-o` due to Mojo `requiresOnline` metadata) or `gradle cyclonedxBom`.

## 4. 2025–2026 Java / Spring Boot Hardening (`v3.19.0`)
- **Spring Boot Actuator Lockdown (`SEC-07`):** Never expose `management.endpoints.web.exposure.include=*`, `env`, or `heapdump` in production `application*.{yml,yaml,properties}`; restrict to `health,info,prometheus` on an internal management port.
- **Null-Safety, Dependency Verification & Architecture Fitness:** Adopt **JSpecify** (`@NullMarked` / `@Nullable`) enforced at compile time via **NullAway** (Error Prone), commit Gradle **`gradle/verification-metadata.xml`** checksums for supply-chain pinning, and enforce layer boundaries with **ArchUnit** in unit tests.
