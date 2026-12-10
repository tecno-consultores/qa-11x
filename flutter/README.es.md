# Blueprint QA Flutter 3.50 / Dart Multiplataforma (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantilla corporativa QA-11X para aplicaciones **Flutter 3.50 / Dart** (`Dio`, `GoRouter`, pruebas headless de widgets/golden/accesibilidad `Semantics`, `lcov >= 95%`, `mutation_test >= 80%` y puente Appium Flutter Integration Driver con `mobile-appium`) bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **Runner QA Flutter/Dart:** `sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785`
- **Puente Móvil E2E (perfil `e2e`):** `sinfallas/base-mobile-appium:26@sha256:0b2e17d0cd62ffcbc778172562469ef033726c2706ac43d27a8bf461f061b444`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, caché `PUB_CACHE=/pub-cache` aislada por proyecto, `TZ=${TZ:-UTC}`, puente opcional `mobile-appium`).
- `Makefile.example` — Exige `flutter pub get --enforce-lockfile`, `dart format --set-exit-if-changed`, `dart analyze --fatal-infos --fatal-warnings`, `flutter test --no-pub --coverage` (`lcov >= 95%`), `mutation_test` (`MSI >= 80%`), puente Appium Flutter Integration Driver (`qa-e2e`), SBOM CycloneDX (`qa-sbom`), `clean` (Nivel 1 sin `-v`), `down-caches` y `QA_OFFLINE=1`.
- `analysis_options.yaml.example` — Activa `strict-casts`, `strict-inference`, `strict-raw-types`, `avoid_print`, `cancel_subscriptions` y `use_build_context_synchronously`.
- `mutation_test.xml.example` — Exige umbral mínimo de mutación del `80%` sobre `lib/`.
- `gitignore.example` — Reglas canónicas `.gitignore` para artefactos Flutter/Dart, cobertura/SBOM y las 13 entradas `.agents/` de `thin_repo_governance`.
- `limpieza.sh` — Limpieza en 3 niveles con recuperación de UID mediante Alpine efímero.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp analysis_options.yaml.example analysis_options.yaml
cp mutation_test.xml.example mutation_test.xml
cp gitignore.example .gitignore
make qa-ci
```
