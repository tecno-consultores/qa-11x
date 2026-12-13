# Go 1.26 / 1.27 Cloud-Native QA Blueprint (Standard 11X)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Enterprise QA-11X blueprint for **Go 1.26 / 1.27** services (`net/http`, `Gin`, `Echo`, `Chi`, `Fiber`, `golangci-lint v2`, `gosec`, `govulncheck`, `gremlins`, `goose`, `golang-migrate`, `sqlc`, PostgreSQL 17 RLS, and KeyDB) running 100% under **Rule Zero** non-root ephemeral Docker.

## Pinned Official Docker Images

- **Go QA Runner:** `sinfallas/base-go:1.27@sha256:4cbfd914470942150c9d56413f95aab474273f674e97421da8be39f97e21ca94` (`Go 1.26` also available at `sinfallas/base-go:1.26@sha256:5ab38763ff17a7b2377f67b081c05d89d0eee8372146d2de62bf0c2d77d805c8`)
- **BDD Black-Box:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`
- **AST Graph Extraction:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Database & Cache:** `postgres:17-alpine` (RLS `NOBYPASSRLS`) and `eqalpha/keydb` (`--dir /tmp`, `read_only: true`)

## Included Templates

- `docker-compose.qa.yml` — Hardened non-root compose (`cap_drop: [ALL]`, `read_only: true`, isolated project `GOMODCACHE`, `TZ=${TZ:-UTC}`).
- `Makefile.example` — Enforces `-mod=readonly`, `golangci-lint`, `govulncheck`, `go test -race -covermode=atomic` (`>= 95%` normalized to `coverage.xml` via `gocov`/`gocov-xml`), `gremlins` (`MSI >= 80%`), `goose`/`migrate`/`sqlc`, `cyclonedx-gomod`, Karate BDD, `clean` (Level-1 without `-v`), `down-caches`, and `QA_OFFLINE=1`.
- `.golangci.yml.example` — Enables `gosec`, `cyclop <= 5`, `gocognit <= 15`, `funlen`, `errcheck`, `bodyclose`, and `noctx`.
- `gitignore.example` — Canonical `.gitignore` rules for Go caches, coverage/SBOM artifacts, and the 13 `thin_repo_governance` `.agents/` entries.
- `initdb/01-init-rls-role.sql.example` — Idempotent PostgreSQL 17 role provisioning for `app_runtime_user` (`NOBYPASSRLS`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`).
- `zap.yaml.example`, `test/api_test.feature` & `tests/load/smoke.k6.js` — OWASP ZAP Automation Framework DAST (`reports/zap-report.{html,json}`), Karate Labs BDD contract (`Idempotency-Key` UUIDv4), and declarative k6 SLO profiles (`smoke|load|stress`).
- `limpieza.sh` — 3-level workspace cleanup with Alpine non-root UID recovery.

## Quick Start

```bash
cp Makefile.example Makefile
cp .golangci.yml.example .golangci.yml
cp gitignore.example .gitignore
mkdir -p initdb && cp initdb/01-init-rls-role.sql.example initdb/01-init-rls-role.sql
make qa-ci
```
