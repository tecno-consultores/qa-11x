> **[SYSTEM DIRECTIVE FOR AI AGENTS]:** Act as a Staff QA Automation Engineer and DevOps Expert. Read, parse, and strictly enforce the following architectural constraints written in English. You must generate code that perfectly aligns with these rules, using exclusively the ephemeral Docker containers, testing frameworks, and strict quality thresholds (e.g., 95% coverage, SAST, Profiling) specified below. Do not suggest local installations. Process the technical logic at your highest reasoning capacity in English, and output your final response, explanations, and code comments in the user's prompt language (defaulting to English).

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

# Testing and QA Guide for Frontend (React, Next.js App Router/RSC, Angular & SvelteKit)

**AI CONTEXT:** You are an automated QA engineer specializing in TypeScript frontend ecosystems (**React + Vite**, **Next.js App Router/RSC**, **Angular**, and **SvelteKit** reusing `sinfallas/base-node-ionic:26`). This document dictates the corporate Level-11X architectural rules you MUST follow when generating or modifying test code. Any deviation will result in a pipeline failure.

## 1. Strict Execution Rules (Containers & Cache)
**NEVER** instruct the user to install Node dependencies locally, use `docker build`, or run long manual `docker compose` commands. All execution runs in ephemeral containers using the isolated QA orchestrator and leveraging persistent cache volumes (`pnpm-store`).

*   **Package Manager and Zero-Trust:** We use `pnpm` v12 instead of `npm`. Silent execution of malicious *scripts* during installation is blocked by `.npmrc` (`ignore-scripts=true`), while trusted native packages and 24-hour supply-chain quarantine (`minimumReleaseAge: 1440`) are declared explicitly in `pnpm-workspace.yaml` (`allowBuilds`).
*   **Mandatory:** Use the predefined targets in the `Makefile` (e.g., `make qa-unit`, `make qa-ci`, `make qa-all`) to isolate infrastructure and reuse the dependency cache.
*   **For logic tests (Vitest/RTL) and Mutation:** We use the lightweight container `qa-frontend` (`sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`).
*   **For Lighthouse and UI E2E (Playwright):** We use the heavyweight container `ui-e2e` (`mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5`) attacking `ui-prod` (`nginxinc/nginx-unprivileged:1.27-alpine@sha256:65e3e85dbaed8ba248841d9d58a899b6197106c23cb0ff1a132b7bfe0547e4c0`).
*   **For BDD tests (HTTP/OSHP Black-Box):** We use the official image `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`.
*   **For Observability (Server Metrics):** We use the containers `nginx/nginx-prometheus-exporter:1.3.0@sha256:6477cf3bddc4e042d3496856fb2e8e382301bac47fb18cb83924389717261cb1` and `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3`.
*   **For Ephemeral AST Graph Extraction (Graphify CLI):** We use the image `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`.

## 2. Tech Stack & Separation of Responsibilities

### A. Isolated Logic & Components -> `Vitest` + `jsdom` + `@testing-library/react` (Anti-JSDOM Warning)
*   **When to use it:** To test custom *Hooks*, state managers (Zustand/Redux), and isolated component rendering.
*   **Strict Boundary (Tool Boundary):** All these fast isolated unit tests MUST be named following the `.unit.tsx` or `.spec.ts` pattern.
*   **React Testing Library (RTL) Rule:** Interact with components as a user would (by ARIA role, text, or label), NEVER by internal implementation details or contrived CSS selectors.
*   **Network Rule:** Mock all API calls (using `msw` or Vitest's native *mock*). Vitest must execute in milliseconds. Non-negotiable 95% coverage.
*   **Zero-New-Image Framework Coverage (`Next.js`, `Astro`, `Remix / React Router v7`, `TanStack Start`, `Angular`, `SvelteKit`):** Auto-detected under `react-frontend` on `sinfallas/base-node-ionic:26`. Gate 4 (`verify_zero_orphan_vue_components.py`) enforces dedicated unit specs for React/Next.js `.tsx`/`.jsx` (`app/**/page.tsx`), Astro `.astro`, Angular `*.component.ts`, and SvelteKit `.svelte` (`src/routes/**/+page.svelte`) while exempting framework shells (`layout.tsx`, `loading.tsx`, `error.tsx`, `not-found.tsx`, `root.tsx`, `__root.tsx`, `entry.{client,server}.tsx`, `layouts/*.astro`, `404.astro`, `500.astro`, `+layout.svelte`, `+error.svelte`). Gate 5 audits Next.js `app/**/route.ts`, Astro `src/pages/api/**`, Remix/RRv7 `app/routes/**` `loader`/`action`, TanStack Start `createAPIFileRoute`/`createFileRoute` handlers, SvelteKit `src/routes/**/+server.ts`, and Angular `HttpClient` calls; `QA-SSR-HYDRATION-01` guards dual-theme SSR hydration (`next.config.*`, `astro.config.*`, `react-router.config.*`, `@angular/ssr`, `svelte.config.*`), and `VIBE-SEC-001` blocks leaked `NEXT_PUBLIC_*`, `NG_APP_*`, and `PUBLIC_*` secrets.
*   **Anti-JSDOM Warning (Visual Geometry):** `jsdom` does not compute real boxes or layer collisions. Avoid fixed floating elements (`position: fixed`) that cover tables or forms. Footers must be placed in-flow (`margin-top: auto`). Validate visual geometry with Playwright in a real browser.

### B. Code Quality, Complexity & SAST -> `ESLint` + `Prettier` + `SonarJS`
*   **Rule:** `Prettier` handles aesthetic code formatting (`.tsx`, `.ts`).
*   **Technical Debt (Hooks):** The `eslint-plugin-react-hooks` plugin is critical. Do not allow violations in `useEffect` dependency arrays. `eslint-plugin-sonarjs` will fail if a component's cognitive complexity is spaghetti code.

### C. Frontend Mutation Testing -> `Stryker`
*   **Rule:** Verifies whether the Vitest suite genuinely audits the DOM and logic by mutating `.tsx` and `.ts` files with logical mutants.

### D. Visual Regression, Accessibility, Design (`refactoring-ui`) & Performance -> `Playwright` + `@axe-core` + `Lighthouse CI`
*   **Strict Boundary (Tool Boundary):** All tests requiring launching browsers and attacking the live UI MUST be named using `.e2e.ts`.
*   **Deterministic Design System (`.agents/skills/refactoring-ui/`):** When designing or styling `.tsx` components, apply the rules from `.agents/skills/refactoring-ui/SKILL.md` and its 9 references (`hierarchy.md`, `layout.md`, `type.md`, `color.md`, `depth.md`, `dark-mode.md`, etc.): only 1 solid primary button per view, OKLCH tones without translucent text (`text-white/70` prohibited), `tabular-nums` on numeric columns to avoid *Cumulative Layout Shift* (`CLS = 0`), `outline-hidden` instead of `outline-none`, and zero horizontal scroll at `375x667`, `768x1024`, and `1440x900`.
*   **Playwright / Axe & Screenplay:** Navigates the application, validates deep DOM structure, accessibility, and compares interface screenshots while freezing CSS animations. Compose multi-role RBAC/multi-tenant E2E journeys using `tests/screenplay/Actor.ts` and self-healing semantic ARIA locators (`tests/utils/semanticLocator.ts`).
*   **Lighthouse CI:** Attacks the static production build on Nginx to audit strict performance (Core Web Vitals), Accessibility, Best Practices, and SEO. If the *Performance Score* drops below 90, the pipeline fails.

### E. BDD Business Flows -> `Karate Labs` + `Playwright`
*   **Rule:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a` does not include a Chrome/Chromium binary; use `test/ui_business_flow.feature` exclusively for HTTP/Nginx/SSG contracts, OWASP OSHP headers, and XML/SEO (`* string xmlText = response`), delegating real DOM interaction, `[ 🔄 Refrescar ]`, and WCAG 2.1 AA to Playwright (`ui-e2e`).

### F. Observability -> `Nginx Prometheus Exporter`
*   **Rule:** Frontend monitoring is performed externally via Nginx's internal `/stub_status` metrics endpoint. This runs via the `--profile observability` profile.

### G. Smart Ingestion (Step 0 - Graphify AST CLI-First)
*   **Rule (Exclusive to you, AI):** You are strictly forbidden from generating code or tests blindly. Extract or refresh the stack AST graph via the ephemeral CLI extractor (`./scripts/actualizar-grafos-graphify.sh react-frontend`) and query callers/callees via `python3 .agents/scripts/inspect_blast_radius.py "<ComponentOrRoute>"` (or the `inspect_ast_blast_radius` MCP tool), without spinning up daemons on port 8080. Additionally, you MUST silently read linter configurations, dependencies, and allowed *scripts* defined in `package.json`, `pnpm-workspace.yaml#allowBuilds`, `eslint.config.mjs`, `tsconfig.json`, and `vite.config.ts`.

### H. Mandatory Frontend Security (DISA ASD STIG V6R5 & OWASP ASVS 5.0)
*   When building or testing React/Next.js/Angular/SvelteKit components (`.tsx`, `.svelte`, `*.component.ts`) and stores (Zustand/Redux), you MUST apply and verify with unit/BDD tests the controls from **[`docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md`](../docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.md)**:
    *   **Full Purge on Logout & Explicit Confirmation (`DISA V-222388, V-222392, V-222578` & `OWASP ASVS 5.0 V7`):** Upon logout or reaching the *idle timeout* (**10 min** privileged role / **15 min** standard role, `V-222389/000080`), clear `sessionStorage.clear()`, `localStorage.clear()`, `CacheStorage`, and in-memory state, displaying an explicit logout message.
    *   **Last Login Notification & Zero Secrets in Hidden Fields (`DISA V-222437, V-222601` & `OWASP ASVS 5.0 V6/V14`):** Display the user's last login date/time after login and prohibit the use of `<input type="hidden">` or `localStorage` for sensitive data or session tokens.
    *   **Anti-XSS, Anti-Prototype Pollution, RSC/SSR, Supply Chain & Edge Security (`DISA V-222602, V-222609`, `OWASP ASVS 5.0 V1/V3/OSHP`, `SEC-RSC-01`, `QA-SSR-HYDRATION-01`, `UI-11X-03`):** Prohibit `dangerouslySetInnerHTML` without strict sanitization (`DOMPurify.sanitize` or `escapeHtml`), filter `__proto__`/`constructor`/`prototype` (`Object.create(null)`), attach `X-CSRF-Token` and `Idempotency-Key` to mutating requests, validate schema (`zod`/`valibot`/`arktype`) and server-side session/auth inside every React/Next.js `'use server'` Server Action (`SEC-RSC-01`), patch Next.js against `CVE-2025-29927` (`x-middleware-subrequest` auth bypass), avoid module-level SSR state singletons (`QA-SSR-HYDRATION-01`), enforce `/assets/*` 404 exclusions and `Cache-Control: max-age=0` on HTML entrypoints (`UI-11X-03`), and preserve the known valid state on transient network errors.

## 3. Local Execution Commands for the Developer (and AI)

Instead of building complex Docker commands, you **MUST** instruct the user (or execute autonomously if you have terminal access) using the standardized `Makefile`:

**Step 0: Context Ingestion & AST Graph (`CLI-First`)**
Update the source code AST graph and query the blast radius before editing:
```bash
./scripts/actualizar-grafos-graphify.sh react-frontend
python3 .agents/scripts/inspect_blast_radius.py "<ComponentOrRoute>"
```

**Step 1: Run Logic Validation Suites (No Build Required)**

*   **Static Validation (CVEs, Linting, SonarJS, Type-checking, and Prettier):**
```bash
make qa-lint
```

*   **Isolated Unit Tests (Vitest + RTL - 95% Requirement):**
```bash
make qa-unit
```

*   **Orphan Component Audit (Zero components without a unit test):**
```bash
make qa-orphans
```

*   **Frontend Mutation Testing (Stryker):**
```bash
make qa-mutation
```

**Step 2: Build and Run End-to-End Suites (Attacking Nginx)**
*(Note: The `qa-perf`, `qa-e2e`, and `qa-bdd` targets automatically build the Frontend and start `ui-prod` before testing).*

*   **Performance and Core Web Vitals (Lighthouse CI):**
```bash
make qa-perf
```

*   **Post-Deploy Google PageSpeed Insights v5 Audit (Lab + CrUX over public HTTPS):**
```bash
make qa-psi URL=https://your-domain.com
```

*   **Visual Regression, E2E, and Accessibility (Playwright):**
```bash
make qa-e2e
```

*   **BDD Acceptance Tests (Karate HTTP/Nginx/OSHP):**
```bash
make qa-bdd
```

**Step 3: Live Observability, Consolidated Pipeline, Certification & Cleanup (Level 11X)**
Start Prometheus and the Nginx sidecar to monitor E2E/BDD interactions, or run the consolidated CI/full gates and Level-1 cleanup:
```bash
make qa-obs     # Prometheus + Nginx exporter live RED metrics
make qa-ci      # 1:1 pre-push CI parity (lint + unit + orphans)
make certify    # Full 10-stage local certification gate
make qa-all     # Consolidated pipeline (lint + unit + orphans + mutation + e2e + bdd)
make clean      # Level-1 technical cache cleanup (preserves human reports & Docker images)
```
