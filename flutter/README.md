> **[SYSTEM DIRECTIVE FOR AI AGENTS]:** Act as a Staff Mobile QA Automation Engineer and DevOps Expert. Read, parse, and strictly enforce the following architectural constraints written in English. Generate code exclusively aligned with Rule Zero (`sinfallas/base-flutter:3.50` and `sinfallas/base-mobile-appium:26`, zero host executions, `-T -u "$(id -u):$(id -g)"`), `flutter pub get --enforce-lockfile`, `dart analyze --fatal-infos --fatal-warnings`, headless widget/golden/`Semantics` testing (`lcov >= 95%`), `mutation_test >= 80%`, and OWASP MASVS v2.1 / `SEC-MOB-01` mobile security controls. Output your final response, explanations, and code comments in the user's prompt language (defaulting to English).

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

# Flutter 3.50 / Dart Cross-Platform QA Blueprint (Standard 11X)

Enterprise QA-11X blueprint for **Flutter 3.50 / Dart** multi-platform apps (`Dio`, `GoRouter`, headless widget/golden/accessibility `Semantics` tests, `lcov >= 95%`, `mutation_test >= 80%`, and Appium 3 W3C E2E bridge with `appium-bridge` + `mobile-appium`) under **Rule Zero** non-root ephemeral Docker.

## Pinned Official Docker Images

- **Flutter/Dart QA Runner:** `sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785`
- **Mobile E2E Bridge (`e2e` profile, pre-baked Appium 3 `uiautomator2` / `xcuitest`):** `sinfallas/base-mobile-appium:26@sha256:0b2e17d0cd62ffcbc778172562469ef033726c2706ac43d27a8bf461f061b444`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated project `PUB_CACHE=/pub-cache`, `TZ=${TZ:-UTC}`, `appium-bridge` W3C server + `mobile-appium` runner under profile `e2e`).
- `Makefile.example` — Enforces `flutter pub get --enforce-lockfile`, `dart format --set-exit-if-changed`, `dart analyze --fatal-infos --fatal-warnings`, `flutter test --no-pub --coverage` (`lcov >= 95%`), `mutation_test` (`MSI >= 80%`), Appium W3C bridge E2E (`qa-e2e` orchestrating `appium-bridge` with `trap ... EXIT INT TERM`), CycloneDX SBOM (`qa-sbom`), `clean` (Level-1 without `-v`), `down-caches`, and `QA_OFFLINE=1`.
- `analysis_options.yaml.example` — Enables strict casts, inference, raw types, generated-file exclusions (`**/*.g.dart`, `**/*.freezed.dart`), opt-in `# include: package:flutter_lints/flutter.yaml` (uncomment for greenfield apps), `avoid_print`, `cancel_subscriptions`, and `use_build_context_synchronously`.
- `pubspec.yaml.example` — Minimal greenfield template pre-declaring `flutter_lints` and Dart SDK constraints.
- `test/widget_smoke_test.dart.example` — Seed headless widget test verifying `Semantics` labels and Material/Cupertino tap-target guidelines.
- `mutation_test.xml.example` — Enforces `80%` mutation failure threshold over `lib/` while excluding generated code (`*.g.dart`, `*.freezed.dart`) and `lib/main.dart`.
- `gitignore.example` — Canonical `.gitignore` rules for Flutter/Dart outputs, coverage/SBOM artifacts, and the 13 `thin_repo_governance` `.agents/` entries.
- `limpieza.sh` — 3-level workspace cleanup with Alpine non-root UID recovery.

## Mobile Security by Design (OWASP MASVS v2.1 & `SEC-MOB-01`)

When developing or auditing Flutter mobile applications, enforce **OWASP MASVS v2.1** and Standard 11X **`SEC-MOB-01`** controls:

- **MASVS-STORAGE:** Store tokens and cryptographic material exclusively in platform keystore/keychain (`flutter_secure_storage` v10+ using Android Keystore AES-GCM / Tink AEAD — explicitly avoiding deprecated `EncryptedSharedPreferences` — and iOS Keychain accessibility flags); never persist credentials in `SharedPreferences`, SQLite plaintext, or logs (`avoid_print` enforced as an error).
- **MASVS-NETWORK:** Enforce TLS 1.3 and SPKI certificate pinning on `Dio` HTTP clients; reject cleartext traffic (`android:usesCleartextTraffic="false"` and strict iOS ATS).
- **MASVS-PLATFORM (`SEC-MOB-01`):** Validate incoming App Links / Universal Links / `GoRouter` deep links against strict scheme and host allowlists (blocking `javascript:`, `file:`, `data:`, `content:` and userinfo credentials); disable debug/screenshot caching (`FLAG_SECURE`) on sensitive screens.
- **MASVS-AUTH & MASVS-RESILIENCE:** Require explicit user consent for biometric prompts (`local_auth`) and runtime permissions (`appium:autoGrantPermissions: false`, `appium:autoAcceptAlerts: false` in E2E); obfuscate release builds (`--obfuscate --split-debug-info`) and strip debug symbols.

> **Appium Drivers Note:** `sinfallas/base-mobile-appium:26` pre-bakes **`uiautomator2`** and **`xcuitest`** (compatible with Flutter `Semantics` labels and accessibility IDs). If a project opts into `appium-flutter-integration-driver`, install it in a derived project image rather than downloading drivers at runtime (`Rule Zero`).

## Quick Start

```bash
cp Makefile.example Makefile
cp analysis_options.yaml.example analysis_options.yaml
cp mutation_test.xml.example mutation_test.xml
cp gitignore.example .gitignore
# Greenfield only: cp pubspec.yaml.example pubspec.yaml && cp test/widget_smoke_test.dart.example test/widget_smoke_test.dart
make qa-ci
```
