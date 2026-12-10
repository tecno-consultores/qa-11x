# Stack Reference 14 — Flutter 3.50 / Dart Cross-Platform Apps

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Image:** `sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785`
> **Mobile E2E Bridge:** `sinfallas/base-mobile-appium:26@sha256:0b2e17d0cd62ffcbc778172562469ef033726c2706ac43d27a8bf461f061b444`

## 1. Rule Zero Toolchain & Lockfile Policy
- Run non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `PUB_CACHE=/pub-cache`, `--cap-drop=ALL`, `--read-only`, `--tmpfs /tmp:rw,exec,nosuid,nodev`).
- Enforce `flutter pub get --enforce-lockfile` (`--offline --enforce-lockfile` when `QA_OFFLINE=1`) so `pubspec.lock` is deterministic (`QA-DOCKER-LOCK-01`).

## 2. Static Analysis, Accessibility & Mobile Security
- **Formatting & Analyzer:** `dart format --output=none --set-exit-if-changed .` and `dart analyze --fatal-infos --fatal-warnings` with `strict-casts`, `strict-inference`, `strict-raw-types`.
- **STIG / OWASP Mobile Rules:**
  - Forbid storing tokens, JWTs, or secrets in `SharedPreferences` — require `flutter_secure_storage` (Keychain/Keystore).
  - Forbid TLS verification bypasses (`badCertificateCallback = (...) => true`).
  - Require semantic accessibility wrappers (`Semantics(label: ...)` / `Tooltip`) on interactive widgets.

## 3. Testing Pyramid, Widget Coverage, Mutation & Appium Bridge
- **Unit, Widget, Golden & Accessibility (`lcov >= 95%`):** `flutter test --no-pub --coverage` + `lcov --summary coverage/lcov.info`. Forbid `coverage:ignore-line` / `coverage:ignore-file` evasion (detected by `verify_diff_coverage.py`).
- **Mutation (`MSI >= 80%`):** `mutation_test -o mutation-report mutation_test.xml` (preinstalled wrapper preserves caller `PUB_CACHE=/pub-cache`).
- **Zero-Orphan Widgets & Reverse Specs:** `verify_zero_orphan_vue_components.py` and `analyze_ecosystem_specs` inspect `lib/` widgets, `GoRouter`/`GoRoute` routes, and `Dio`/`http` API clients to verify UI-to-API connectivity.
- **Appium Flutter Integration Driver Bridge:** Use the `e2e` profile (`mobile-appium` service in `flutter/docker-compose.qa.yml`) for real device/emulator W3C acceptance tests alongside `mobile-appium/`.
- **SBOM:** `trivy fs --format cyclonedx --output reports/sbom.cdx.json .` over `pubspec.lock`.

## 4. 2025–2026 Mobile MASVS v2.1 & Store Compliance (`v3.19.0`)
- **Static Mobile Controls (`SEC-MOB-01`):** Forbid `android:usesCleartextTraffic="true"`, iOS `NSAllowsArbitraryLoads <true/>`, Capacitor `cleartext: true`, WebView `setAllowUniversalAccessFromFileURLs(true)` / `setAllowFileAccessFromFileURLs(true)`, and plaintext secrets in `SharedPreferences` / `AsyncStorage` (use `flutter_secure_storage` / Keychain / Android Keystore).
- **Release Hardening & Store Mandates:** Build release binaries with `--obfuscate --split-debug-info=build/symbols`, maintain Apple **`PrivacyInfo.xcprivacy`** required-reason API manifests, and validate **16 KB page-size** native ELF alignment for Android 15+/Google Play compliance.
