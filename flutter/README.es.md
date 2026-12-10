> **[DIRECTIVA DE SISTEMA PARA AGENTES DE IA]:** Actúa como un Ingeniero Staff de Automatización QA Móvil y Experto DevOps. Lee, analiza y aplica estrictamente las siguientes restricciones arquitectónicas redactadas en español. Genera código alineado exclusivamente con Regla Cero (`sinfallas/base-flutter:3.50` y `sinfallas/base-mobile-appium:26`, cero ejecuciones en host, `-T -u "$(id -u):$(id -g)"`), `flutter pub get --enforce-lockfile`, `dart analyze --fatal-infos --fatal-warnings`, pruebas headless de widgets/golden/`Semantics` (`lcov >= 95%`), `mutation_test >= 80%` y controles de seguridad móvil OWASP MASVS v2.1 / `SEC-MOB-01`. Emite tu respuesta final, explicaciones y comentarios de código en el idioma del prompt del usuario (por defecto español).

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

# Blueprint QA Flutter 3.50 / Dart Multiplataforma (Estándar 11X)

Plantilla corporativa QA-11X para aplicaciones **Flutter 3.50 / Dart** (`Dio`, `GoRouter`, pruebas headless de widgets/golden/accesibilidad `Semantics`, `lcov >= 95%`, `mutation_test >= 80%` y puente Appium 3 W3C con `appium-bridge` + `mobile-appium`) bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **Runner QA Flutter/Dart:** `sinfallas/base-flutter:3.50@sha256:5372025650d3328ecc34e8fe6390244411fe30c63e5db8a681513ebff90e7785`
- **Puente Móvil E2E (perfil `e2e`, drivers Appium 3 `uiautomator2` / `xcuitest` prehorneados):** `sinfallas/base-mobile-appium:26@sha256:0b2e17d0cd62ffcbc778172562469ef033726c2706ac43d27a8bf461f061b444`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, caché `PUB_CACHE=/pub-cache` aislada por proyecto, `TZ=${TZ:-UTC}`, servidor W3C `appium-bridge` + corredor `mobile-appium` bajo el perfil `e2e`).
- `Makefile.example` — Exige `flutter pub get --enforce-lockfile`, `dart format --set-exit-if-changed`, `dart analyze --fatal-infos --fatal-warnings`, `flutter test --no-pub --coverage` (`lcov >= 95%`), `mutation_test` (`MSI >= 80%`), puente Appium W3C E2E (`qa-e2e` orquestando `appium-bridge` con `trap ... EXIT INT TERM`), SBOM CycloneDX (`qa-sbom`), `clean` (Nivel 1 sin `-v`), `down-caches` y `QA_OFFLINE=1`.
- `analysis_options.yaml.example` — Activa `strict-casts`, `strict-inference`, `strict-raw-types`, exclusiones de código generado (`**/*.g.dart`, `**/*.freezed.dart`), opt-in `# include: package:flutter_lints/flutter.yaml` (descomentar en proyectos greenfield), `avoid_print`, `cancel_subscriptions` y `use_build_context_synchronously`.
- `pubspec.yaml.example` — Plantilla mínima greenfield que predeclara `flutter_lints` y restricciones del SDK Dart.
- `test/widget_smoke_test.dart.example` — Prueba semilla headless de widgets verificando etiquetas `Semantics` y guías de áreas táctiles Material/Cupertino.
- `mutation_test.xml.example` — Exige umbral mínimo de mutación del `80%` sobre `lib/` excluyendo código generado (`*.g.dart`, `*.freezed.dart`) y `lib/main.dart`.
- `gitignore.example` — Reglas canónicas `.gitignore` para artefactos Flutter/Dart, cobertura/SBOM y las 13 entradas `.agents/` de `thin_repo_governance`.
- `limpieza.sh` — Limpieza en 3 niveles con recuperación de UID mediante Alpine efímero.

## Seguridad Móvil por Diseño (OWASP MASVS v2.1 & `SEC-MOB-01`)

Al desarrollar o auditar aplicaciones móviles Flutter, aplica los controles de **OWASP MASVS v2.1** y **`SEC-MOB-01`** del Estándar 11X:

- **MASVS-STORAGE:** Almacena tokens y material criptográfico exclusivamente en el almacén seguro del sistema (`flutter_secure_storage` v10+ con Android Keystore AES-GCM / Tink AEAD — evitando el obsoleto `EncryptedSharedPreferences` — y atributos de accesibilidad de iOS Keychain); nunca persistas credenciales en `SharedPreferences`, SQLite en texto plano ni logs (`avoid_print` forzado como error).
- **MASVS-NETWORK:** Exige TLS 1.3 y certificate pinning SPKI en clientes HTTP `Dio`; bloquea tráfico en claro (`android:usesCleartextTraffic="false"` y ATS estricto en iOS).
- **MASVS-PLATFORM (`SEC-MOB-01`):** Valida App Links / Universal Links / deep links en `GoRouter` contra listas blancas estrictas de esquemas y hosts (bloqueando `javascript:`, `file:`, `data:`, `content:` y credenciales userinfo); desactiva capturas de pantalla (`FLAG_SECURE`) en vistas sensibles.
- **MASVS-AUTH y MASVS-RESILIENCE:** Exige consentimiento explícito en prompts biométricos (`local_auth`) y permisos en runtime (`appium:autoGrantPermissions: false`, `appium:autoAcceptAlerts: false` en E2E); ofusca compilaciones release (`--obfuscate --split-debug-info`) y remueve símbolos de depuración.

> **Nota sobre Drivers Appium:** `sinfallas/base-mobile-appium:26` prehornea **`uiautomator2`** y **`xcuitest`** (compatibles con etiquetas `Semantics` y accessibility IDs de Flutter). Si un proyecto requiere `appium-flutter-integration-driver`, instálalo en una imagen derivada del proyecto en lugar de descargarlo en tiempo de ejecución (`Regla Cero`).

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp analysis_options.yaml.example analysis_options.yaml
cp mutation_test.xml.example mutation_test.xml
cp gitignore.example .gitignore
# Solo greenfield: cp pubspec.yaml.example pubspec.yaml && cp test/widget_smoke_test.dart.example test/widget_smoke_test.dart
make qa-ci
```
