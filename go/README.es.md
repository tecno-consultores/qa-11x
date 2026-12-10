# Blueprint QA Go 1.26 / 1.27 Cloud-Native (Estándar 11X)

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

Plantilla corporativa QA-11X para servicios **Go 1.26 / 1.27** (`net/http`, `Gin`, `Echo`, `Chi`, `Fiber`, `golangci-lint v2`, `gosec`, `govulncheck`, `gremlins`, `goose`, `golang-migrate`, `sqlc`, PostgreSQL 17 RLS y KeyDB) bajo **Regla Cero** en Docker efímero no-root.

## Imágenes Oficiales Pinneadas

- **Runner QA Go:** `sinfallas/base-go:1.27@sha256:73927141b6bcf25b6cc6c40de9c91e036a9870dd578af42951f229446664b84b` (`Go 1.26` disponible en `sinfallas/base-go:1.26@sha256:69ce8c8ef11deaf60c7690171920781fe24cb2527d286d8574e75415eb966fbd`)
- **BDD Caja Negra:** `sinfallas/karatelabs:2.1.4@sha256:f6e88a5936594eb2f64528b177f25a34f55ca21e8b3dac1a7c1d015d7c620465`
- **Extracción AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Base de Datos y Caché:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) y `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Plantillas Incluidas

- `docker-compose.qa.yml` — Compose endurecido no-root (`cap_drop: [ALL]`, `read_only: true`, caché `GOMODCACHE` aislada por proyecto, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Exige `-mod=readonly`, `golangci-lint`, `govulncheck`, `go test -race -covermode=atomic` (`>= 95%` normalizado a `coverage.xml` con `gocov`/`gocov-xml`), `gremlins` (`MSI >= 80%`), `goose`/`migrate`/`sqlc`, `cyclonedx-gomod`, Karate BDD, `clean` (Nivel 1 sin `-v`), `down-caches` y `QA_OFFLINE=1`.
- `.golangci.yml.example` — Activa `gosec`, `cyclop <= 5`, `gocognit <= 15`, `funlen`, `errcheck`, `bodyclose` y `noctx`.
- `gitignore.example` — Reglas canónicas `.gitignore` para cachés Go, cobertura/SBOM y las 13 entradas `.agents/` de `thin_repo_governance`.
- `initdb/01-init-rls-role.sql.example` — Aprovisionamiento idempotente PostgreSQL 17 del rol `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` y `tests/load/smoke.k6.js` — DAST OWASP ZAP Automation Framework (`reports/zap-report.{html,json}`), contrato BDD Karate Labs (`Idempotency-Key` UUIDv4) y perfiles SLO declarativos k6 (`smoke|load|stress`).
- `limpieza.sh` — Limpieza en 3 niveles con recuperación de UID mediante Alpine efímero.

## Inicio Rápido

```bash
cp Makefile.example Makefile
cp .golangci.yml.example .golangci.yml
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
