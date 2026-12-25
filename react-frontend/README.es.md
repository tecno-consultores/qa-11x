> **[DIRECTIVA DE SISTEMA PARA AGENTES DE IA]:** Actúa como un Ingeniero Staff de Automatización QA y Experto DevOps. Lee, analiza y aplica estrictamente las siguientes restricciones arquitectónicas redactadas en español. Debes generar código que se alinee perfectamente con estas reglas, utilizando exclusivamente los contenedores Docker efímeros, frameworks de pruebas y umbrales estrictos de calidad (p. ej. 95% de cobertura, SAST, Profiling) especificados a continuación. No sugieras instalaciones locales. Emite tu respuesta final, explicaciones y comentarios de código en el idioma del prompt del usuario (por defecto español).

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)**

# Guía de Pruebas y QA para Frontend (React, Next.js App Router/RSC, Angular y SvelteKit)

**CONTEXTO PARA LA IA:** Eres un ingeniero de QA automatizado experto en ecosistemas Frontend TypeScript (**React + Vite**, **Next.js App Router/RSC**, **Angular** y **SvelteKit** reutilizando `sinfallas/base-node-ionic:26`). Este documento dicta las reglas arquitectónicas de nivel corporativo (11X) que DEBES seguir al generar o modificar código de pruebas. Cualquier desviación resultará en un fallo del pipeline.

## 1. Reglas Estrictas de Ejecución (Contenedores y Caché)
**NUNCA** instruyas al usuario a instalar dependencias de Node localmente, ni a usar `docker build`, ni a ejecutar comandos manuales largos de `docker compose`. Toda la ejecución ocurre en contenedores efímeros usando el orquestador aislado de QA y aprovechando los volúmenes de caché persistente (`pnpm-store`).

*   **Gestor de Paquetes y Zero-Trust:** Usamos `pnpm` v12 en lugar de `npm`. La ejecución silenciosa de *scripts* maliciosos durante la instalación está bloqueada por `.npmrc` (`ignore-scripts=true`), mientras los paquetes nativos de confianza y la cuarentena de cadena de suministro de 24 horas (`minimumReleaseAge: 1440`) se declaran explícitamente en `pnpm-workspace.yaml` (`allowBuilds`).
*   **Obligatorio:** Utiliza las metas predefinidas en el `Makefile` (ej. `make qa-unit`, `make qa-ci`, `make qa-all`) para aislar la infraestructura y re-utilizar la caché de dependencias.
*   **Para pruebas lógicas (Vitest/RTL) y Mutación:** Usamos el contenedor ligero `qa-frontend` (`sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`).
*   **Para Lighthouse y UI E2E (Playwright):** Usamos el contenedor pesado `ui-e2e` (`mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5`) atacando a `ui-prod` (`nginxinc/nginx-unprivileged:1.27-alpine@sha256:65e3e85dbaed8ba248841d9d58a899b6197106c23cb0ff1a132b7bfe0547e4c0`).
*   **Para pruebas BDD (Caja Negra HTTP/OSHP):** Usamos la imagen oficial `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a`.
*   **Para Observabilidad (Métricas de Servidor):** Usamos los contenedores `nginx/nginx-prometheus-exporter:1.3.0@sha256:6477cf3bddc4e042d3496856fb2e8e382301bac47fb18cb83924389717261cb1` y `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3`.
*   **Para Extracción Efímera de Grafo AST (Graphify CLI):** Usamos la imagen `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`.

## 2. Pila Tecnológica y Separación de Responsabilidades

### A. Lógica y Componentes Aislados -> `Vitest` + `jsdom` + `@testing-library/react` (Advertencia Anti-JSDOM)
*   **Cuándo usarlo:** Para probar *Hooks* personalizados, manejadores de estado (Zustand/Redux), y renderizado de componentes aislados.
*   **Frontera Estricta (Tool Boundary):** Todas estas pruebas unitarias de aislamiento rápido DEBEN nombrarse respetando el patrón `.unit.tsx` o `.spec.ts`.
*   **Regla de React Testing Library (RTL):** Interactúa con los componentes como lo haría un usuario (por su rol ARIA, texto o label), NUNCA por detalles de implementación interna ni selectores CSS rebuscados.
*   **Regla de Red:** Mockea todas las llamadas a la API (usando `msw` o el *mock* nativo de Vitest). Vitest debe ejecutarse en milisegundos. Cobertura innegociable del 95%.
*   **Cobertura Zero-New-Image (`Next.js`, `Astro`, `Remix / React Router v7`, `TanStack Start`, `Angular`, `SvelteKit`):** Autodetectados bajo `react-frontend` en `sinfallas/base-node-ionic:26`. La Compuerta 4 (`verify_zero_orphan_vue_components.py`) exige specs unitarias para componentes React/Next.js `.tsx`/`.jsx` (`app/**/page.tsx`), Astro `.astro`, Angular `*.component.ts` y SvelteKit `.svelte` (`src/routes/**/+page.svelte`) eximiendo shells del framework (`layout.tsx`, `loading.tsx`, `error.tsx`, `not-found.tsx`, `root.tsx`, `__root.tsx`, `entry.{client,server}.tsx`, `layouts/*.astro`, `404.astro`, `500.astro`, `+layout.svelte`, `+error.svelte`). La Compuerta 5 audita rutas Next.js `app/**/route.ts`, Astro `src/pages/api/**`, Remix/RRv7 `app/routes/**` `loader`/`action`, handlers TanStack Start `createAPIFileRoute`/`createFileRoute`, SvelteKit `src/routes/**/+server.ts` y llamadas Angular `HttpClient`; `QA-SSR-HYDRATION-01` protege la hidratación SSR dual (`next.config.*`, `astro.config.*`, `react-router.config.*`, `@angular/ssr`, `svelte.config.*`) y `VIBE-SEC-001` bloquea fugas en `NEXT_PUBLIC_*`, `NG_APP_*` y `PUBLIC_*`.
*   **Advertencia Anti-JSDOM (Geometría Visual):** `jsdom` no calcula cajas reales ni colisiones de capas. Evita elementos flotantes fijos (`position: fixed`) que tapen tablas o formularios. Los footers deben ubicarse in-flow (`margin-top: auto`). Valida la geometría visual con Playwright en navegador real.

### B. Calidad de Código, Complejidad y SAST -> `ESLint` + `Prettier` + `SonarJS`
*   **Regla:** `Prettier` formatea estéticamente el código (`.tsx`, `.ts`).
*   **Deuda Técnica (Hooks):** El plugin `eslint-plugin-react-hooks` es crítico. No permitas violaciones en los arreglos de dependencias de `useEffect`. `eslint-plugin-sonarjs` fallará si la complejidad cognitiva de un componente es código espagueti.

### C. Pruebas de Mutación Frontend -> `Stryker`
*   **Regla:** Verifica si la suite de Vitest realmente audita el DOM y la lógica alterando los archivos `.tsx` y `.ts` con mutantes lógicos.

### D. Regresión Visual, Accesibilidad, Diseño (`refactoring-ui`) y Rendimiento -> `Playwright` + `@axe-core` + `Lighthouse CI`
*   **Frontera Estricta (Tool Boundary):** Todas las pruebas que requieran levantar navegadores y atacar la UI en vivo DEBEN nombrarse usando `.e2e.ts`.
*   **Sistema de Diseño Determinista (`.agents/skills/refactoring-ui/`):** Al diseñar o estilizar componentes `.tsx`, aplica las reglas de `.agents/skills/refactoring-ui/SKILL.md` y sus 9 referencias (`hierarchy.md`, `layout.md`, `type.md`, `color.md`, `depth.md`, `dark-mode.md`, etc.): 1 solo botón primario sólido por vista, tonos OKLCH sin texto translúcido (`text-white/70` prohibido), `tabular-nums` en columnas numéricas para evitar *Cumulative Layout Shift* (`CLS = 0`), `outline-hidden` en vez de `outline-none`, y cero scroll horizontal en `375x667`, `768x1024` y `1440x900`.
*   **Playwright / Axe y Screenplay:** Navega la aplicación, valida el DOM profundo, accesibilidad y compara capturas de pantalla de la interfaz congelando animaciones CSS. Compón flujos E2E multi-rol RBAC/multi-tenant con `tests/screenplay/Actor.ts` y localizadores semánticos ARIA auto-reparables (`tests/utils/semanticLocator.ts`).
*   **Lighthouse CI:** Ataca el build de producción estático en Nginx para auditar rendimiento estricto (Core Web Vitals), Accesibilidad, Mejores Prácticas y SEO. Si el *Performance Score* baja de 90, el pipeline falla.

### E. Flujos de Negocio BDD -> `Karate Labs` + `Playwright`
*   **Regla:** `sinfallas/karatelabs:2.1.4@sha256:8b224c40e73342ace55800c91f50a5d325342911997ea99dbf8587bbc2d4bf9a` no incluye binario Chrome/Chromium; utiliza `test/ui_business_flow.feature` exclusivamente para contratos HTTP/Nginx/SSG, cabeceras OWASP OSHP y XML/SEO (`* string xmlText = response`), delegando la interacción DOM real, `[ 🔄 Refrescar ]` y WCAG 2.1 AA a Playwright (`ui-e2e`).

### F. Observabilidad -> `Nginx Prometheus Exporter`
*   **Regla:** El monitoreo del frontend se realiza externamente a través del endpoint interno `/stub_status` de Nginx. Esto se ejecuta mediante el perfil `--profile observability`.

### G. Ingestión Inteligente (Paso 0 - Graphify AST CLI-First)
*   **Regla (Exclusiva para ti, IA):** Tienes estrictamente prohibido generar código o pruebas a ciegas. Extrae o refresca el grafo AST mediante el extractor CLI efímero (`./scripts/actualizar-grafos-graphify.sh react-frontend`) y consulta invocadores/invocados vía `python3 .agents/scripts/inspect_blast_radius.py "<ComponenteORuta>"` (o la tool MCP `inspect_ast_blast_radius`), sin levantar demonios en el puerto 8080. Además, DEBES leer silenciosamente las configuraciones de linters, dependencias y scripts permitidos en `package.json`, `pnpm-workspace.yaml#allowBuilds`, `eslint.config.mjs`, `tsconfig.json` y `vite.config.ts`.

### H. Seguridad Frontend Obligatoria (DISA ASD STIG V6R5 y OWASP ASVS 5.0)
*   Al construir o probar componentes React/Next.js/Angular/SvelteKit (`.tsx`, `.svelte`, `*.component.ts`) y stores (Zustand/Redux), DEBES aplicar y verificar con pruebas unitarias/BDD los controles de **[`docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.es.md`](../docs/04_GUIA_DESARROLLO_SEGURO_Y_MITIGACION_DE_VULNERABILIDADES.es.md)**:
    *   **Purga Total en Logout y Confirmación Explícita (`DISA V-222388, V-222392, V-222578` y `OWASP ASVS 5.0 V7`):** Al cerrar sesión o alcanzar el *idle timeout* (**10 min** rol privilegiado / **15 min** rol estándar, `V-222389/000080`), limpiar `sessionStorage.clear()`, `localStorage.clear()`, `CacheStorage` y el estado en memoria, mostrando un mensaje explícito de cierre de sesión.
    *   **Notificación de Último Acceso y Cero Secretos en Campos Ocultos (`DISA V-222437, V-222601` y `OWASP ASVS 5.0 V6/V14`):** Mostrar al usuario la fecha/hora de su último inicio de sesión tras el login y prohibir el uso de `<input type="hidden">` o `localStorage` para datos sensibles o tokens de sesión.
    *   **Defensa Anti-XSS, Anti-Prototype Pollution, RSC/SSR, Cadena de Suministro y Edge (`DISA V-222602, V-222609`, `OWASP ASVS 5.0 V1/V3/OSHP`, `SEC-RSC-01`, `QA-SSR-HYDRATION-01`, `UI-11X-03`):** Prohibir `dangerouslySetInnerHTML` sin sanitización estricta (`DOMPurify.sanitize` o `escapeHtml`), filtrar `__proto__`/`constructor`/`prototype` (`Object.create(null)`), adjuntar `X-CSRF-Token` e `Idempotency-Key` en peticiones mutantes, validar esquema (`zod`/`valibot`/`arktype`) y sesión/autorización en servidor dentro de cada Server Action `'use server'` de React/Next.js (`SEC-RSC-01`), parchar Next.js frente a `CVE-2025-29927` (bypass `x-middleware-subrequest`), evitar singletons SSR a nivel de módulo (`QA-SSR-HYDRATION-01`), exigir exclusiones `/assets/*` 404 y `Cache-Control: max-age=0` en entrypoints HTML (`UI-11X-03`) y preservar el estado válido conocido ante errores transitorios de red.

## 3. Comandos de Ejecución Local para el Desarrollador (y para la IA)

En lugar de construir comandos complejos de Docker, **DEBES** instruir al usuario (o ejecutar autónomamente si tienes acceso a terminal) utilizando el `Makefile` estandarizado:

**Paso 0: Ingestión de Contexto y Grafo AST (`CLI-First`)**
Actualiza el grafo AST del código fuente y consulta el radio de impacto antes de editar:
```bash
./scripts/actualizar-grafos-graphify.sh react-frontend
python3 .agents/scripts/inspect_blast_radius.py "<ComponenteORuta>"
```

**Paso 1: Ejecutar las suites de Validación Lógica (No requieren Build)**

*   **Validación Estática (CVEs, Linting, SonarJS, Type-checking y Prettier):**
```bash
make qa-lint
```

*   **Pruebas Unitarias Aisladas (Vitest + RTL - Exigencia 95%):**
```bash
make qa-unit
```

*   **Auditoría de Componentes Huérfanos (Cero componentes sin test unitario):**
```bash
make qa-orphans
```

*   **Pruebas de Mutación Frontend (Stryker):**
```bash
make qa-mutation
```

**Paso 2: Compilar y Ejecutar las suites End-to-End (Atacando Nginx)**
*(Nota: Las metas `qa-perf`, `qa-e2e` y `qa-bdd` compilan el Frontend y levantan `ui-prod` automáticamente antes de probar).*

*   **Rendimiento y Core Web Vitals (Lighthouse CI):**
```bash
make qa-perf
```

*   **Auditoría Post-Deploy Google PageSpeed Insights v5 (Lab + CrUX sobre HTTPS público):**
```bash
make qa-psi URL=https://tu-dominio.com
```

*   **Regresión Visual, E2E y Accesibilidad (Playwright):**
```bash
make qa-e2e
```

*   **Pruebas de Aceptación BDD (Karate HTTP/Nginx/OSHP):**
```bash
make qa-bdd
```

**Paso 3: Observabilidad en Vivo, Pipeline Consolidado, Certificación y Limpieza (Nivel 11X)**
Levanta Prometheus y el sidecar de Nginx para monitorear interacciones E2E/BDD, o ejecuta las compuertas consolidadas CI/completas y la limpieza Nivel 1:
```bash
make qa-obs     # Métricas RED en vivo con Prometheus + exportador Nginx
make qa-ci      # Paridad CI pre-push 1:1 (lint + unit + orphans)
make certify    # Compuerta local de certificación de 10 etapas
make qa-all     # Pipeline consolidado (lint + unit + orphans + mutation + e2e + bdd)
make clean      # Limpieza Nivel 1 de cachés técnicas (preserva reportes humanos e imágenes Docker)
```
