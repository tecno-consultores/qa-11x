# Flutter 3.50 / Dart Cross-Platform QA Blueprint (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Enterprise QA-11X blueprint for **Flutter 3.50 / Dart** multi-platform apps (`Dio`, `GoRouter`, headless widget/golden/accessibility `Semantics` tests, `lcov >= 95%`, `mutation_test >= 80%`, and Appium Flutter Integration Driver bridge with `mobile-appium`) under **Rule Zero** non-root ephemeral Docker.

## Pinned Official Docker Images

- **Flutter/Dart QA Runner:** `sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785`
- **Mobile E2E Bridge (`e2e` profile):** `sinfallas/base-mobile-appium:26@sha256:0b2e17d0cd62ffcbc778172562469ef033726c2706ac43d27a8bf461f061b444`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated project `PUB_CACHE=/pub-cache`, `TZ=${TZ:-UTC}`, optional `mobile-appium` E2E bridge).
- `Makefile.example` — Enforces `flutter pub get --enforce-lockfile`, `dart format --set-exit-if-changed`, `dart analyze --fatal-infos --fatal-warnings`, `flutter test --no-pub --coverage` (`lcov >= 95%`), `mutation_test` (`MSI >= 80%`), Appium Flutter Integration Driver E2E (`qa-e2e`), CycloneDX SBOM (`qa-sbom`), `clean` (Level-1 without `-v`), `down-caches`, and `QA_OFFLINE=1`.
- `analysis_options.yaml.example` — Enables strict casts, inference, raw types, `avoid_print`, `cancel_subscriptions`, and `use_build_context_synchronously`.
- `mutation_test.xml.example` — Enforces `80%` mutation failure threshold over `lib/`.
- `gitignore.example` — Canonical `.gitignore` rules for Flutter/Dart outputs, coverage/SBOM artifacts, and the 13 `thin_repo_governance` `.agents/` entries.
- `limpieza.sh` — 3-level workspace cleanup with Alpine non-root UID recovery.

## Quick Start

```bash
cp Makefile.example Makefile
cp analysis_options.yaml.example analysis_options.yaml
cp mutation_test.xml.example mutation_test.xml
cp gitignore.example .gitignore
make qa-ci
```
