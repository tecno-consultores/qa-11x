# Stack Reference 12 — Java 21 / 25 (Spring Boot — Maven & Gradle)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Image:** `sinfallas/base-java:25@sha256:f142ea1f89f41b8d2cdae9d1d42bea4b57234a6929d8d8a6d86b47ea3de10edd` (`JDK 21 LTS`: `sinfallas/base-java:21@sha256:0c7d648dab97c5fc9feaf53a472dca33e5f626dc6e53fd05d55d0422b525d1ed`)

## 1. Rule Zero Toolchain & Unified Maven/Gradle Auto-Detection
- Run non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `MAVEN_OPTS="-Duser.home=/tmp -Dmaven.repo.local=/m2/repository"`, `GRADLE_USER_HOME=/gradle/cache`, `--cap-drop=ALL`, `--read-only`).
- `java/Makefile.example` auto-detects **Maven** (`pom.xml`, `-B -ntp`, adding `-o` when `QA_OFFLINE=1`) and **Gradle 9** (`build.gradle` / `build.gradle.kts`, `--no-daemon`, adding `--offline` when `QA_OFFLINE=1`). Pin Maven versions / Gradle `gradle.lockfile`.

## 2. Static Analysis, Complexity & STIG/OWASP Security
- **Checkstyle + PMD:** Enforce `CyclomaticComplexity <= 5`, `CognitiveComplexity <= 15`, `ParameterNumber <= 4`, `NestedIfDepth <= 3`.
- **SpotBugs + FindSecBugs:** Always run with `-exitcode` (`spotbugs -textui -exitcode target/classes`).
- **DISA STIG / OWASP static checks:** Forbid unsafe `ObjectInputStream` deserialization, `Runtime.getRuntime().exec` / unsanitized `ProcessBuilder`, concatenated SQL in `Statement.executeQuery`, weak `MessageDigest.getInstance("MD5"|"SHA-1")`, and require Spring Security OSHP headers. Consumer CI should enable CodeQL `java-kotlin`.

## 3. Testing Pyramid, Coverage, Migrations & Mutation
- **Unit (`>= 95%` JaCoCo XML):** `mvn test jacoco:report jacoco:check` or `gradle test jacocoTestReport jacocoTestCoverageVerification`. `verify_diff_coverage.py` natively parses `jacoco.xml` (`<package><sourcefile><line nr="..." ci="..."/>`).
- **Mutation (`MSI >= 80%`):** `mvn org.pitest:pitest-maven:mutationCoverage` / `gradle pitest`.
- **ORM & Migration Parity:** JPA `@Entity` / `@Table` definitions MUST match **Flyway** (`db/migration/V*__*.sql`) or **Liquibase** (`db/changelog/*.{xml,yaml,yml,sql}`) migrations.
- **API Parity:** Spring `@RestController`, `@RequestMapping`, `@GetMapping`/`@PostMapping`/`@PutMapping`/`@PatchMapping`/`@DeleteMapping` are extracted and audited for 0 orphan routes.
- **Workspace Hygiene:** `target/` compilation outputs are Level-1 cache while `target/site/jacoco/`, `target/pit-reports/`, `target/karate-reports/`, and `build/reports/` are preserved as Level-2 human reports.
- **SBOM:** `mvn -B -ntp org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom` (run inside `--network none` without `-o` due to Mojo `requiresOnline` metadata) or `gradle cyclonedxBom`.

## 4. 2025–2026 Java / Spring Boot Hardening (`v3.19.0`)
- **Spring Boot Actuator Lockdown (`SEC-07`):** Never expose `management.endpoints.web.exposure.include=*`, `env`, or `heapdump` in production `application*.{yml,yaml,properties}`; restrict to `health,info,prometheus` on an internal management port.
- **Null-Safety, Dependency Verification & Architecture Fitness:** Adopt **JSpecify** (`@NullMarked` / `@Nullable`) enforced at compile time via **NullAway** (Error Prone), commit Gradle **`gradle/verification-metadata.xml`** checksums for supply-chain pinning, and enforce layer boundaries with **ArchUnit** in unit tests.
