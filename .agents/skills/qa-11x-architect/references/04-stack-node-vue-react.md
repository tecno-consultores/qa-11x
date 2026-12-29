# 🌐 Node.js, Vue 3 & React Stack Reference (Standard 11X)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).

This reference provides technical rules, testing conventions, and ephemeral Docker commands for Node.js backends (`Express.js`, `Fastify`, `NestJS`, `Koa`, `Hono HTTP/OpenAPI`; `Prisma`, `Drizzle ORM`, `TypeORM` Gate 7 migration parity) and modern frontend / full-stack web applications (`Vue 3`, `Nuxt 3–4 / Nitro`, `React 19+`, `Next.js App Router/RSC`, `Astro`, `Remix / React Router v7`, `TanStack Start`, `Angular`, and `SvelteKit`) on `sinfallas/base-node-ionic:26`.

---

## 1. Zero-Trust Package Governance & Docker Runtime

1. **Mandatory `.npmrc` Hardening:**  
   Every JavaScript/TypeScript project MUST include a `.npmrc` preventing arbitrary lifecycle execution:
   ```ini
   ignore-scripts=true
   engine-strict=true
   fund=false
   audit=false
   ```
2. **Ephemeral Docker & Host UID (`UID 10001` Guardrail):** Run builds, lint, and tests inside `sinfallas/base-node-ionic:26` (`22|24|26|latest`) with a persistent `pnpm-store` volume (`Rule Zero`):
   - Pass `-u "$(id -u):$(id -g)"` (`user: "${QA_UID:-1000}:${QA_GID:-1000}"`) so host/CI mounts (`1000`/`1001`/`501`) avoid `ERR_PNPM_PACKAGE_MANAGER_CREATE_SLOT_DIR` (`os error 13`).
   - Declare `pnpm-store-init` (`user: "0:0"`, `command: ["chmod", "-R", "a+rwX", "/pnpm"]`) with `depends_on: { pnpm-store-init: { condition: service_completed_successfully } }`, `HOME: /tmp`, and `pnpm_config_store_dir: /pnpm/store`.
   - Wrap `os.homedir()` in `try/catch` preferring `process.env.HOME || process.env.USERPROFILE` and falling back to `os.tmpdir()` under arbitrary UIDs (`ENOENT`).
3. **Node 26 + pnpm 12 `allowBuilds`, ESLint 10 Flat Config, Vitest 4 & `vue-tsc`:**
   - With `.npmrc` `ignore-scripts=true` (`SEC-09`), omit `"pnpm"` from `package.json` (`ERR_PNPM_IGNORED_BUILDS`) and declare `pnpm-workspace.yaml` as a **boolean map** (`Record<string, boolean>`, NEVER a YAML list `- pkg`):
     ```yaml
     allowBuilds:
       esbuild: true
       playwright: true
       '@playwright/test': true
       vue-demi: false
     ```
   - Standardize on **ESLint 10 Flat Config (`eslint.config.mjs`)** (`eslint@^10.16.0`, `@eslint/js@^10.0.1`, `eslint-plugin-security@^4.2.1`, `eslint-plugin-sonarjs@^4.2.3`, `typescript-eslint@^8.74.0`, `@typescript-eslint/no-floating-promises`, `@typescript-eslint/no-misused-promises`; `react-frontend` retains `eslint@^9.39.5` until `eslint-plugin-react` & `eslint-plugin-jsx-a11y` declare ESLint 10 peers), ignoring `["dist/", "dist-ssr/", "coverage/", "playwright-report/", "lhci-reports/", "target/", "graphify-out/", ".stryker-tmp/**"]`. Pin `"vue-tsc": "^2.2.12"` (`TS 5.8+`, `Vite 6.4.6+`). *(ESLint `8.57.x` legacy `.eslintrc.json` remains audited by `SEC-09`.)*
   - Under **Vitest 4 (`vitest@^4.1.12`, `@vitest/coverage-v8@^4.1.12`)**, `coverage.all` was removed: ALWAYS declare explicit `coverage.include` (`src/**/*.{ts,tsx,vue,js,jsx}`) in `vitest.config.ts` so untested source files are never silently omitted from the `>=95%` threshold.

---

## 2. Testing Pyramid & Tool Boundaries

Flow: `ESLint + SonarJS + vue-tsc/tsc` -> `Vitest (.unit.ts >= 95%)` -> `Stryker (MSI >= 80%)` -> `Playwright + @axe-core` -> `Karate HTTP/Edge/OSHP`.

- **Unit Tests:** `src/**/*.unit.{ts,tsx}` (Vitest + `@vitest/coverage-v8`, `--max-warnings 0`, hermetic `globalThis.fetch` mocks, zero Playwright/network).
- **E2E / A11y:** `e2e/**/*.e2e.ts` in Playwright (`mcr.microsoft.com/playwright:v1.65.2-noble`) + `@axe-core/playwright` (DOM, Anti-JSDOM geometry, WCAG 2.2 AA, Reflow 200%, VRT, `qps-ploc`/RTL `QA-UI-I18N-01`, `resilience.e2e.ts`).
- **UI BDD:** `test/ui_business_flow.feature` in `sinfallas/karatelabs:2.1.4` (no Chromium) certifying `http://ui-prod:8080`, SPA/SSG routes, OSHP headers, and XML/SEO (`* string xmlText = response`).
- **Zero-Orphan & Anti-Silo UI Invariants (`Rule Zero`):**
  1. Every `.vue`, `.tsx`, `.jsx`, `.svelte`, and Angular `*.component.ts` (including Next.js App Router `app/**/page.tsx`, SvelteKit `src/routes/**/+page.svelte`, and Nuxt root `pages/`/`components/`; framework shells `layout.tsx`/`loading.tsx`/`error.tsx`/`not-found.tsx`/`+layout.svelte`/`+error.svelte`/`app.vue`/`error.vue`/`layouts/*.vue` exempt) needs a dedicated unit spec (`verify_zero_orphan_vue_components.py` / `certify_11x_gate`). Verify API route parity — including Express.js, Fastify (`register(plugin, { prefix })`, inline `register`, `export const autoPrefix`, `FastifyInstance`, multiline `fastify.route({ method, url })`, `@fastify/helmet` OSHP, `@fastify/swagger` fallback, `preHandler`/`onRequest` guards; excludes dynamic non-literal prefixes and test `fastify.inject(...)`), NestJS (`setGlobalPrefix`, `@Controller({ path, version })`, `@Version`), Koa (`@koa/router`), Hono HTTP/OpenAPI (`app.route`, `app.basePath`, `app.openapi(createRoute(...))`, excluding Hono RPC `hc<AppType>()`), Nuxt Nitro (`server/api/**`, `server/routes/**`, `$fetch`/`useFetch`/`useLazyFetch`), Next.js `app/**/route.ts`, SvelteKit `src/routes/**/+server.ts`, and Angular `HttpClient` (`http.get<T>` / `httpClient.get<T>`) — via `verify_no_orphan_api_endpoints.py` (`_api_parity_web_frameworks.py`). Under `QA-SSR-HYDRATION-01`, avoid pre-hydration client branching or unguarded browser globals in Vue/Nuxt (`pages/**/*.vue` without `onMounted`/`import.meta.client`), JSX ternaries, and Svelte `{#if}` (`svelte.config.*` / `next.config.*` / `nuxt.config.*` / `@angular/ssr`); exclude `.nuxt` from AST/clean hygiene and detect `NUXT_PUBLIC_*` secret leaks in Vibe-Rescue.
  2. **3-Phase Temporal UI:** Test `starts_at`/`ends_at` across `Programada` ($t < t_0$), `En Curso`/`Activa` ($t_0 \le t \le t_1$), and `Cancelada`/`Expirada` ($t > t_1$).
  3. **Semantic Badges & Anti-UUID:** Assert `actor_username`/`resource_display_name` never match raw UUID v4; map event categories explicitly (`CAÍDA`, `MANTENIMIENTO`, `RESPALDO`, `SEGURIDAD`, `OPERACIÓN`) without catch-all `else return 'MAINTENANCE'`.
  4. **Dual Refresh & Batch Status:** Pair `setInterval` (`clearInterval` on unmount) + WebSocket with **`[ 🔄 Refrescar ]`** (`?refresh=true`). Never infer success from `HTTP 200 OK` alone on `POST .../execute`; inspect per-item `results[].status`.

---

## 3. Refactoring UI Synergy (WCAG 2.2 AA & CLS = 0)

1. ONE Primary button per panel (`bg-indigo-600 text-white font-medium`); muted secondary/tertiary actions.
2. Calculate explicit OKLCH/hex colors clearing `4.5:1` / `3:1` contrast (never `text-white/40`).
3. Apply `tabular-nums` (`font-feature-settings: "tnum"`) on counters, metrics, and tables (`CLS = 0`).
4. Fix overflow with `min-w-0`/wrapping across `375x667`, `768x1024`, `1440x900` (never mask bugs with `overflow-x: hidden`); pair `focus-visible` rings (no bare `outline: none`).

---

## 4. Configuration Blueprints

### `vitest.config.ts`
```typescript
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./vitest.setup.ts'],
    include: ['src/**/*.unit.ts', 'src/**/*.unit.tsx'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.{ts,tsx,vue,js,jsx}'],
      reporter: ['text', 'json', 'html', 'lcov'],
      thresholds: {
        lines: 95,
        functions: 95,
        branches: 95,
        statements: 95,
      },
    },
  },
});
```

### `vitest.setup.ts` (Node v26+ `localStorage` Polyfill)
Node v26 exposes an experimental `globalThis.localStorage` lacking `.clear()` without `--localstorage-file`. Register an in-memory `Storage` fallback when missing:
```typescript
function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() { return store.size; },
    clear() { store.clear(); },
    getItem(k) { return store.get(k) ?? null; },
    key(i) { return Array.from(store.keys())[i] ?? null; },
    removeItem(k) { store.delete(k); },
    setItem(k, v) { store.set(k, String(v)); },
  };
}

if (typeof globalThis.localStorage?.clear !== 'function') {
  Object.defineProperty(globalThis, 'localStorage', {
    value: createMemoryStorage(),
    configurable: true,
    writable: true,
  });
}
```

### `Makefile` Targets (Frontend & Node.js — Non-Root `ui-e2e`, `QA-PLAYWRIGHT-PIN-01` & Post-Deploy PSI)
Pin exact `@playwright/test`/`playwright` (`"1.65.2"`) matching `mcr.microsoft.com/playwright:vX.Y.Z-noble` (`QA-PLAYWRIGHT-PIN-01`). Run containers non-root (`$(QA_UID):$(QA_GID)`, `HOME=/tmp`) preferring local `./node_modules/.bin/{playwright,lhci}`:
```makefile
.PHONY: build-ui qa-lint qa-unit qa-orphans qa-mutation qa-bdd qa-e2e qa-perf qa-psi qa-all clean-cache clean qa-clean

PROJECT_DIR ?= $(CURDIR)
PYTHON_QA_IMAGE = sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
export QA_UID QA_GID

build-ui:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c "pnpm install --frozen-lockfile --prefer-offline --silent && pnpm --silent run build"

qa-lint:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c "pnpm install --frozen-lockfile --prefer-offline --silent && pnpm run audit:deps && pnpm run type-check && pnpm run format:check && pnpm lint"

qa-unit:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c "pnpm install --frozen-lockfile --prefer-offline --silent && pnpm run test:coverage"

qa-orphans:
	@if [ -f .agents/scripts/verify_zero_orphan_vue_components.py ]; then \
		docker run --rm --network none --restart=no --security-opt=no-new-privileges:true -u "$(QA_UID):$(QA_GID)" -e HOME=/tmp -v "$(PROJECT_DIR):/app:ro" -w /app $(PYTHON_QA_IMAGE) python3 .agents/scripts/verify_zero_orphan_vue_components.py; \
	else \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-frontend node -e "const fs=require('fs'),p=require('path');const walk=d=>fs.existsSync(d)?fs.readdirSync(d,{withFileTypes:true}).flatMap(e=>e.isDirectory()?walk(p.join(d,e.name)):[p.join(d,e.name)]):[];const tests=walk('src').concat(walk('tests')).filter(f=>/\.(unit|spec|test)\.(ts|tsx|js|jsx)$$|\.(test)\.(vue|tsx)$$/.test(f));const comps=walk('src/components').concat(walk('src/views')).filter(f=>/\.(vue|tsx)$$/.test(f)&&!/\.(unit|spec|test)\./.test(f));const m=comps.filter(c=>{const b=p.basename(c).replace(/\.(vue|tsx)$$/,'');return !tests.some(t=>p.basename(t).startsWith(b+'.'));});if(m.length){console.error('Orphan UI components:',m);process.exit(1)}"; \
	fi

qa-mutation:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" qa-frontend bash -c 'mkdir -p /tmp/qa-bin && printf "#!/bin/sh\nexit 0\n" >/tmp/qa-bin/ps && chmod +x /tmp/qa-bin/ps && pnpm install --frozen-lockfile --prefer-offline --silent && PATH="/tmp/qa-bin:$$PATH" pnpm run mutate'

qa-bdd: build-ui
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 ui-prod && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T karatelabs mvn -B clean test'

qa-e2e: build-ui
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 ui-prod && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" -e HOME=/tmp ui-e2e bash -c "if [ -x ./node_modules/.bin/playwright ]; then ./node_modules/.bin/playwright test; elif command -v pnpm >/dev/null 2>&1; then pnpm install --frozen-lockfile --prefer-offline --silent && pnpm exec playwright test; else corepack pnpm install --frozen-lockfile --prefer-offline --silent && corepack pnpm exec playwright test; fi"'

qa-perf: build-ui
	bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml up -d --wait --wait-timeout 60 ui-prod && \
		docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml run --rm -T -u "$(QA_UID):$(QA_GID)" -e HOME=/tmp ui-e2e bash -c "export CHROME_PATH=\$$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome 2>/dev/null | head -n 1) && if [ -x ./node_modules/.bin/lhci ]; then ./node_modules/.bin/lhci autorun --config=lighthouserc.cjs; elif command -v pnpm >/dev/null 2>&1; then pnpm install --frozen-lockfile --prefer-offline --silent && pnpm run test:perf; else corepack pnpm install --frozen-lockfile --prefer-offline --silent && corepack pnpm run test:perf; fi"'

qa-psi:
	@target_url="$${PSI_URL:-$(URL)}"; \
	if [ -z "$$target_url" ]; then echo "⚠️ [SKIPPED] Define URL=https://domain.example (or PSI_URL)."; exit 0; fi; \
	./scripts/auditar-pagespeed.sh --url "$$target_url" --strategy "$(or $(STRATEGY),both)" $(if $(MIN_PERF),--min-performance "$(MIN_PERF)",) --output "psi-reports/psi-report.json"

qa-all: qa-lint qa-orphans qa-unit qa-mutation qa-perf qa-e2e qa-bdd

clean-cache:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true

down-caches:
	docker compose --project-directory "$(PROJECT_DIR)" -f docker-compose.qa.yml down -v --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	./limpieza.sh

qa-clean: clean
```

> **Stryker & Node Hardening (`QA-STRYKER-CFG-01`, `zap.yaml`):** Always configure `"ignoreStatic": true`, `"concurrency": 4` (`<= 4`), and `pnpm_config_manage_package_manager_versions=false` in Node containers alongside the non-root `/tmp/qa-bin/ps` shim; `node-backend/` includes `zap.yaml.example`, `qa-bdd`, `qa-chaos`, and `qa-observability`.

---

## 5. UI Acceptance BDD: Karate Labs (`test/ui_business_flow.feature`)

Because `sinfallas/karatelabs:2.1.4` ships without Chrome/Chromium, Karate focuses on HTTP/Nginx delivery, OWASP OSHP headers, SPA/SSG routes, and XML/SEO safety, while Playwright (`ui-e2e`) certifies DOM/WCAG 2.1 AA:

```gherkin
Feature: HTTP Edge, OWASP OSHP Headers & SSG/SEO Contract (Karate 1.5.2)

  Background:
    * def envBaseUrl = java.lang.System.getenv('UI_BASE_URL')
    * def baseUrl = karate.properties['UI_BASE_URL'] || envBaseUrl || 'http://ui-prod:8080'
    * url baseUrl

  Scenario: Root HTML delivery and OWASP OSHP headers on internal Nginx
    Given path '/'
    When method get
    Then status 200
    And match header Content-Type contains 'text/html'
    And match header X-Frame-Options == 'DENY'
    And match header X-Content-Type-Options == 'nosniff'
    And match header Referrer-Policy == 'strict-origin-when-cross-origin'
    And match header Content-Security-Policy contains "default-src 'self'"

  Scenario: Safe string assertion for SSG /sitemap.xml without XML namespace failures
    Given path '/sitemap.xml'
    When method get
    Then status 200
    * string xmlText = response
    * def ct = responseHeaders['Content-Type'] ? responseHeaders['Content-Type'][0] : ''
    * assert ct.contains('xml') ? xmlText.contains('<urlset') : xmlText.toLowerCase().contains('<html')
```

---

## 6. Hardened Static/SSG Deployment: Wrangler v4 (Cloudflare Pages) on `read_only: true` (`QA-DOCKER-TTY-01` & `QA-GIT-GATE-01`)

Deterministic non-interactive Cloudflare Pages deployments under `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and `CI: 'true'` prevent three chained runtime failures observed with Wrangler v4:
1. **`NoDefaultValueProvided` (`process.stdin.isTTY === true` + `CI: 'true'`):** `docker compose run --rm` without `-T` allocates a pseudo-TTY that triggers interactive prompts (`select2`) and aborts in CI. Always pass `-T` and create missing Pages projects idempotently before deploying.
2. **`ENOENT`/`EROFS` on `/app/.wrangler/cache` (`saveToConfigCache`):** Pre-create `/app/.wrangler` in `Dockerfile.deploy` and mount it as `tmpfs` with `noexec,nosuid,nodev`.
3. **Silent Pages-to-Workers delegation (`maybeDelegatePagesToWorkers`):** When AI coding-agent environment variables are present, pass `--force` on `wrangler pages project create` and `wrangler pages deploy`.

1. **`Dockerfile.deploy` (pre-create `tmpfs` mount point on read-only rootfs):**
   ```dockerfile
   USER root
   RUN mkdir -p /app/.wrangler \
       && chown -R appuser:appgroup /app /pnpm
   USER appuser
   ```

2. **`docker-compose.deploy.yml` (`noexec` `tmpfs`, Fail-Secure env validation, resilient JSON check, `--force`):**
   ```yaml
   services:
     deploy:
       read_only: true
       cap_drop:
         - ALL
       security_opt:
         - no-new-privileges:true
       tmpfs:
         - /tmp:size=64M,mode=1777,noexec,nosuid,nodev
         - /app/.wrangler:size=32M,mode=1777,noexec,nosuid,nodev
       environment:
         HOME: /tmp
         WRANGLER_SEND_METRICS: 'false'
         CI: 'true'
       entrypoint: ["sh", "-c"]
       command:
         - |
           set -eu
           : "$${CF_PAGES_PROJECT:?CF_PAGES_PROJECT is required}"
           : "$${CLOUDFLARE_API_TOKEN:?CLOUDFLARE_API_TOKEN is required}"
           PROJECT="$${CF_PAGES_PROJECT}"
           BRANCH="$${CF_PAGES_PRODUCTION_BRANCH:-main}"
           PROJECTS_JSON="$$(wrangler pages project list --json)"
           status=0
           printf '%s' "$$PROJECTS_JSON" | node -e 'const fs=require("fs"),p=process.argv[1],d=JSON.parse(fs.readFileSync(0,"utf8"));if(!Array.isArray(d))process.exit(2);process.exit(d.some(x=>(x["Project Name"]??x.name)===p)?0:1)' "$$PROJECT" || status=$$?
           if [ "$$status" -eq 1 ]; then
             wrangler pages project create "$$PROJECT" --production-branch="$$BRANCH" --force
           elif [ "$$status" -ne 0 ]; then
             exit "$$status"
           fi
           wrangler pages deploy /app/dist \
             --project-name="$$PROJECT" \
             --branch="$$BRANCH" \
             --commit-dirty=true \
             --force
   ```

3. **`deploy.sh` (serialized build, dual-compose cleanup, bounded `docker run`, disable pseudo-TTY; `QA-DOCKER-TTY-01`, `QA-DOCKER-LOOP-01` & `QA-GIT-GATE-01`):**
   ```bash
   export COMPOSE_PARALLEL_LIMIT=1
   LOCK_FILE="${XDG_RUNTIME_DIR:-/tmp}/qa-11x-docker.lock"
   exec 9>"${LOCK_FILE}"
   flock -x 9

   BUILD_CID="pages-build-$$"
   cleanup() {
     docker rm -f "${BUILD_CID}" >/dev/null 2>&1 || true
     docker compose -f docker-compose.deploy.yml down --remove-orphans >/dev/null 2>&1 || true
     docker compose -f docker-compose.qa.yml --profile "*" down --remove-orphans >/dev/null 2>&1 || true
   }
   trap cleanup EXIT INT TERM

   for svc in preview qa-gate deploy; do
     docker compose -f docker-compose.deploy.yml build "${svc}"
   done
   docker compose -f docker-compose.deploy.yml up -d --wait --wait-timeout 60 preview
   docker compose -f docker-compose.deploy.yml run --rm -T -u "$(id -u):$(id -g)" qa-gate
   docker compose -f docker-compose.deploy.yml down --remove-orphans
   # Requires explicit human operator confirmation or GO Release Gate (QA-GIT-GATE-01)
   docker compose -f docker-compose.deploy.yml run --rm -T --no-deps -u "$(id -u):$(id -g)" deploy
   ```

### 6.1. Multi-Format Favicon Suite, PWA Manifest & Edge `_headers` Hygiene (`UI-11X-03`)
Frontend SPAs/SSGs MUST ship cross-browser icon assets and explicitly detach inherited Edge headers instead of relying on `.webp` shortcuts or additive `/*` rules:
1. **Multi-Resolution Icon Suite (`Rule Zero` Chromium + ICO):**
   - Generate PNG rasters from brand SVG inside `mcr.microsoft.com/playwright` (`deviceScaleFactor: 1`) and pack `public/favicon.ico` via Python `PIL`/`struct` with `16x16`, `32x32`, and `48x48` PNG-encoded frames (satisfies browsers and Google Search `>= 48px` requirement).
   - Ship `public/favicons/favicon.svg`, `32x32` and `48x48` RGBA PNGs, and opaque RGB (no alpha transparency, 80% safe-zone centered) `apple-touch-icon.png` (`180x180`), `icon-192.png` (`192x192`), and `icon-512.png` (`512x512`).
2. **HTML & Web App Manifest Parity (`index.html` & `site.webmanifest`):**
   - Never point `rel="apple-touch-icon"` to `.webp`/`.svg` (Safari/iOS ignores it). Use `<link rel="icon" href="/favicon.ico" sizes="48x48" />`, `<link rel="icon" type="image/svg+xml" href="/favicons/favicon.svg" />`, `48x48`/`32x32` PNG `<link rel="icon">`, and `<link rel="apple-touch-icon" sizes="180x180" href="/favicons/apple-touch-icon.png" />`.
   - In `site.webmanifest`, declare `192x192` and `512x512` opaque PNG icons with separate `"purpose": "any"` and `"purpose": "maskable"` entries (never combined `"any maskable"`).
3. **Cloudflare Pages `_headers`, `_routes.json` & Nginx `CORP` Parity:**
   - When `/*` defines `Cache-Control`, `X-Robots-Tag`, `Cross-Origin-Resource-Policy`, `Content-Security-Policy`, `X-Frame-Options`, or `Referrer-Policy`, sub-path overrides in `public/_headers` MUST detach them first (`! Cache-Control`, `! X-Robots-Tag`, `! Cross-Origin-Resource-Policy`) before setting new values, and emit `Cross-Origin-Resource-Policy: cross-origin` on `/favicon.ico`, `/favicons/*`, `/brand/*`, and `/og/*` (keeping `X-Robots-Tag: noindex, nofollow` on private backoffice SPAs and `index, follow` only on public SSG sites).
   - Mirror `Cross-Origin-Resource-Policy "same-origin"` at `server`/`/index.html` and `"cross-origin"` in `location ~* \.(?:ico|svg|png|webmanifest)$` in `nginx/default.conf`.
   - In `_routes.json`, exclude exact `"/favicon.ico"` when `include` has `"/*"`; never use invalid suffix globs (`/*.ico`, `/*.png`).
4. **Edge Cache Poisoning & SPA Asset MIME Collision Prevention (`UI-11X-03` + `scripts/audit-edge.sh.example`):**
   - **Never allow `/* /index.html 200` in `_redirects` to swallow `/assets/*`:** Missing hashed Vite/Webpack bundles returning `200 OK` (`Content-Type: text/html`) are blocked by `X-Content-Type-Options: nosniff`, leaving an unstyled HTML shell. Place an explicit `/assets/*` guard before `/* /index.html 200` (e.g., `/assets/* /404.html 404` or `/assets/* /assets/:splat 200` + `public/assets/404.html`) and certify HTTP `404` on `/assets/nonexistent-bundle-probe.js` in Karate `ui_business_flow.feature` (mirroring Nginx `try_files $uri =404;`).
   - **Never set positive `max-age` without `no-cache`/`no-store` on HTML entrypoints (`/`, `/index.html`, `/*.html`):** Stale cached HTML references deleted asset hashes after deploy. Enforce `Cache-Control: public, max-age=0, must-revalidate` (or `no-cache, no-store, must-revalidate`) on HTML and reserve `public, max-age=31536000, immutable` strictly for `/assets/*`.
   - **Post-Deploy CDN Purge & Live Edge Audit (`Rule Zero`):** Hydrate `scripts/audit-edge.sh.example` -> `scripts/audit-edge.sh` and run it in ephemeral Docker after deploy (`--purge-cloudflare-cache` via env `CLOUDFLARE_ZONE_ID` + `CLOUDFLARE_API_TOKEN`, never argv) to verify live `Cache-Control`, `<script type="module">` JS MIME (`javascript`, never `text/html`), `/assets/*` `404` probe, and OSHP/HSTS headers.
5. **Next.js RSC / Server Actions (`SEC-RSC-01`), `CVE-2025-29927`, SSR Shared State & 24h Cooldown (`v3.19.0`):**
   - **Next.js Middleware Bypass (`CVE-2025-29927`):** Strip untrusted inbound `x-middleware-subrequest` headers at reverse-proxy/edge (Nginx/Cloudflare) and enforce authorization in a server-side Data Access Layer (DAL), never relying solely on `middleware.ts`.
   - **Server Actions (`'use server'`, `SEC-RSC-01`):** Validate every exported Server Action payload with `Zod`/`Valibot`/`ArkType` (`parse`/`safeParse`) and verify session/RBAC (`auth()`/`verifySession`/`getServerSession`/`getUser`/`requireRole`/`cookies()`); only pre-auth actions (`login*`/`register*`/`signUp*`) may omit session checks while still validating input schemas.
   - **SSR Shared State (`QA-SSR-HYDRATION-01`):** Never export module-level `ref()`/`reactive()` singletons outside `defineStore()`/`useState()` in SSR apps (Nuxt/Vue/VitePress) to prevent cross-request user data leakage.
   - **Supply Chain Cooldown (`pnpm` 10+/12+):** Configure `minimumReleaseAge: 1440` (24h) and `minimumReleaseAgeExclude: ["@sinfallas/*"]` in `pnpm-workspace.yaml`.
   - **OWASP ASVS 5.0 Browser Defenses:** Enforce universal `Sec-Fetch-Site` + CSRF tokens on mutations, support Passkeys/WebAuthn for ASVS L3, and adopt CSP `require-trusted-types-for 'script'` (recommended, non-blocking in `SEC-08`).

### Native `<dialog>` Async `close` Invariant (`QA-DIALOG-ASYNC-CLOSE-01`)
In Chromium and the HTML Living Standard, `Escape` or `dialog.close()` clears `[open]` (`dialog.open === false`) synchronously but queues the `close` event asynchronously, whereas naive JSDOM mocks dispatch `close` synchronously and hide race conditions:
- Derive open/closed guards from the real DOM property (`dialog.open`), never solely from a Vue/React boolean ref updated in `@close`/`onClose`.
- Synchronize reactive state immediately inside explicit `close()` helpers without waiting exclusively for the queued `close` event.
- Guard `@close`/`onClose` handlers with `if (dialog?.open) return;` so stale queued `close` events arriving after a rapid `Escape` -> reopen (`showModal()`) cycle never tear down freshly mounted content.
- In unit tests mocking `HTMLDialogElement.prototype.close`, assert both the intermediate state (`open = false` before `Event('close')` fires) and a stale `close` event firing while `open === true`.
