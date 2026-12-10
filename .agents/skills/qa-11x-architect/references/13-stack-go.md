# Stack Reference 13 — Go 1.26 / 1.27 Cloud-Native Services

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).
> **Pinned Base Image:** `sinfallas/base-go:1.27@sha256:73927141b6bcf25b6cc6c40de9c91e036a9870dd578af42951f229446664b84b` (`Go 1.26`: `sinfallas/base-go:1.26@sha256:69ce8c8ef11deaf60c7690171920781fe24cb2527d286d8574e75415eb966fbd`)

## 1. Rule Zero Toolchain & Reproducible Builds
- Run non-root (`-u "$(id -u):$(id -g)"`, `HOME=/tmp`, `GOMODCACHE=/go/pkg/mod`, `GOCACHE=/tmp/go-build`, `GOLANGCI_LINT_CACHE=/tmp/golangci-cache`, `GOTOOLCHAIN=local`, `--cap-drop=ALL`, `--read-only`).
- Always enforce `-mod=readonly` (`go vet -mod=readonly ./...`, `go test -mod=readonly -race ...`, `golangci-lint run --modules-download-mode=readonly`) so `go.mod`/`go.sum` cannot drift silently (`QA-DOCKER-LOCK-01`).

## 2. Static Analysis, Complexity & STIG/OWASP Security
- **`golangci-lint v2`:** Enable `gosec`, `cyclop` (`max-complexity: 5`), `gocognit` (`min-complexity: 15`), `funlen`, `errcheck`, `govet`, `staticcheck`, `bodyclose`, `noctx`.
- **Vulnerability Audit:** `govulncheck ./...` (skipped only when `QA_OFFLINE=1` with cached DB). Consumer CI should enable CodeQL `go`.
- **STIG / OWASP checks:** Forbid `exec.Command("sh", "-c", ...)`, SQL string interpolation via `fmt.Sprintf` in `db.Query`/`Exec`, `crypto/md5` / `crypto/sha1`, and `tls.Config{InsecureSkipVerify: true}`.

## 3. Testing Pyramid, Coverage, Migrations & Mutation
- **Unit & Race (`>= 95%`):** `go test -mod=readonly -race -covermode=atomic -coverprofile=coverage/coverage.out ./...`, normalized to Cobertura (`gocov convert | gocov-xml > coverage.xml`) and LCOV (`gcov2lcov`). `verify_diff_coverage.py` also natively parses Go `coverprofile` (`file.go:start.col,end.col numStmt count`).
- **Mutation (`MSI >= 80%`):** `gremlins unleash --threshold-efficacy 80 --workers 1 ./...`.
- **API Parity:** Routes in `net/http` (`HandleFunc`/`Handle`, Go 1.22+ `"GET /path"`), **Gin**, **Echo**, **Chi**, and **Fiber** are extracted and audited for 0 orphan endpoints.
- **ORM / Migration Parity:** `golang-migrate` (`migrations/*.up.sql`), `goose`, and `sqlc` (`sqlc.yaml` + schema/queries) tables are cross-checked against domain structs/queries.
- **SBOM:** `cyclonedx-gomod mod -json -licenses -output reports/sbom.cdx.json`.

## 4. 2025–2026 Go Hardening (`v3.19.0`)
- **Anti-Slowloris HTTP Server (`SEC-07`):** Never call `http.ListenAndServe` or `http.ListenAndServeTLS` directly in production; always construct `&http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}`.
- **Modern Stdlib Hardening (Go 1.24–1.27):** Confine file access against symlink traversal using `os.Root` (`os.OpenRoot`), enable native FIPS 140-3 crypto via `crypto/fips140` (`GODEBUG=fips140=only`), and test concurrent timeouts/timers deterministically with `testing/synctest` (zero `time.Sleep` flakiness).
