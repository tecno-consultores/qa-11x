// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runQuickstart } from '../src/cli/quickstart.js';
import { runAnalyzeEcosystemSpecs } from '../src/tools/analyzeEcosystemSpecs.js';
import { auditVibePrototype } from '../src/tools/auditVibePrototype.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import {
  extractKoaHonoRoutesFromFiles,
  extractNestJsRoutesFromFiles,
  extractNuxtNitroRoutesFromFiles,
  hasNuxtConfigInDir,
  isKoaOrHonoPrefixedCode,
  isNuxtLayoutVueFile,
  isNuxtNitroRouteFile,
} from '../src/tools/certifyWebFrameworksParity.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import { CANONICAL_IGNORED_DIRS } from '../src/utils/ignoredDirs.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Hito 39: Node.js (NestJS, Koa, Hono HTTP/OpenAPI) & Nuxt 3-4 / Nitro', () => {
  it('detects koa, hono, nuxt.config.ts, .nuxt hygiene, nuxi typecheck, and NUXT_PUBLIC_ quickstart', async () => {
    expect(CANONICAL_IGNORED_DIRS.has('.nuxt')).toBe(true);

    const koaProj = makeTempDir('qa11x-h39-koa-');
    writeTree(koaProj, {
      'package.json': JSON.stringify({
        name: 'koa-api',
        dependencies: { koa: '^2.15.0', '@koa/router': '^13.0.0', 'koa2-swagger-ui': '^5.11.0' },
      }),
    });
    const koaCfg = await inspectProjectConfig(koaProj);
    expect(koaCfg.detected_stacks).toContain('node-backend');

    const honoNuxtProj = makeTempDir('qa11x-h39-hono-nuxt-');
    writeTree(honoNuxtProj, {
      'package.json': JSON.stringify({
        name: 'hono-nuxt-app',
        scripts: { check: 'nuxi typecheck' },
        dependencies: { hono: '^4.7.0' },
      }),
      'nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      '.env': 'NUXT_PUBLIC_SECRET_KEY=exposed_demo_value\n',
      'pages/index.vue': '<script setup lang="ts">\nconst u = process.env.NUXT_PUBLIC_API_URL;\n</script>\n',
    });
    const hnCfg = await inspectProjectConfig(honoNuxtProj);
    expect(hnCfg.detected_stacks).toContain('node-backend');
    expect(hnCfg.detected_stacks).toContain('vue3');
    expect(hasNuxtConfigInDir(honoNuxtProj)).toBe(true);

    const qs = await runQuickstart({ projectPath: honoNuxtProj, dryRun: true, ci: 'none' });
    expect(qs.detectedStacks).toContain('vue3');
    expect(qs.detectedStacks).toContain('node-backend');
    expect(qs.vibePrototypeDetected).toBe(true);
    expect(qs.vibeMarkers.some((m) => m.includes('NUXT_PUBLIC_SECRET_KEY'))).toBe(true);

    const nuxtOnlyProj = makeTempDir('qa11x-h39-nuxt-only-');
    writeTree(nuxtOnlyProj, { 'nuxt.config.mjs': 'export default {};\n' });
    const qsNuxtOnly = await runQuickstart({ projectPath: nuxtOnlyProj, dryRun: true, ci: 'none' });
    expect(qsNuxtOnly.detectedStacks).toContain('vue3');

    const pyramid = await auditTestPyramidGaps(honoNuxtProj);
    const typingLayer = pyramid.layers_audit.find((l) => l.layer_number === 2);
    expect(typingLayer?.detected_evidence.some((e) => e.includes('typecheck'))).toBe(true);
  });

  it('extracts NestJS, Koa, Hono HTTP/OpenAPI, and Nuxt Nitro routes with Gate 4 & Gate 5 parity', async () => {
    expect(isNuxtLayoutVueFile('/app/layouts/default.vue')).toBe(true);
    expect(isNuxtLayoutVueFile('/app/pages/index.vue')).toBe(false);
    expect(isKoaOrHonoPrefixedCode('app.basePath("/api")')).toBe(true);
    expect(isNuxtNitroRouteFile('/app/server/api/users.get.ts')).toBe(true);
    expect(isNuxtNitroRouteFile('/app/server/routes/healthz.ts')).toBe(true);
    expect(extractNestJsRoutesFromFiles('/tmp', [])).toEqual([]);
    expect(extractKoaHonoRoutesFromFiles('/tmp', [])).toEqual([]);
    expect(extractNuxtNitroRoutesFromFiles('/tmp', ['/tmp/server/api/missing.ts'])).toEqual([]);

    const proj = makeTempDir('qa11x-h39-parity-');
    writeTree(proj, {
      'package.json': JSON.stringify({
        name: 'poly-node-nuxt',
        dependencies: { nuxt: '^3.16.0', hono: '^4.7.0', '@nestjs/common': '^11.0.0' },
      }),
      'nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      'app.vue': '<template><NuxtPage /></template>\n',
      'error.vue': '<template><div>Err</div></template>\n',
      'layouts/default.vue': '<template><slot /></template>\n',
      'node-backend/src/main.ts': [
        "app.setGlobalPrefix('api');",
        "import { ordersApp as oa } from './orders';",
        "import ext from 'hono';",
        "import missing from './missing';",
        "app.route('/api/v1/orders', oa);",
        'const localSub = new Hono();',
        "app.route('/api/v1/local', localSub);",
        "localSub.get('/ping', (c) => c.text('ok'));",
      ].join('\n'),
      'node-backend/src/users.controller.ts': [
        "@Controller({ path: 'users', version: '1' })",
        'export class UsersController {',
        "  @Get(':id')",
        '  show() { return {}; }',
        "  @Version(['2'])",
        '  @UseGuards(AuthGuard)',
        "  @Post('create')",
        '  create() { return {}; }',
        "  @Get('v3')",
        "  @Version('3')",
        '  v3() { return {}; }',
        '}',
        '@Controller()',
        'export class HealthController {',
        "  @Get('health-nest')",
        '  health() { return {}; }',
        '}',
        "@Controller('plain')",
        'export class PlainController {',
        "  @Delete('item')",
        '  del() { return {}; }',
        '}',
      ].join('\n'),
      'node-backend/src/koa_routes.ts': [
        "import Router from '@koa/router';",
        "const kr = new Router({ prefix: '/api/v1/koa' });",
        "kr.get('/items', listKoa).post('/items', createKoa);",
        'const kr2 = new KoaRouter();',
        "kr2.prefix('/api/v1/koa2');",
        "kr2.put('/sync', syncKoa);",
        "kr2.get('not-a-path', ignored);",
      ].join('\n'),
      'node-backend/src/orders.ts': [
        "import { OpenAPIHono, createRoute } from '@hono/zod-openapi';",
        'export const ordersApp = new OpenAPIHono();',
        "const base = ordersApp.basePath('/api/v1/hono');",
        "const listRoute = createRoute({ method: 'get', path: '/catalog' });",
        'base.openapi(listRoute, (c) => c.json([]));',
        "base.openapi(createRoute({ method: 'post', path: '/buy' }), (c) => c.json({}));",
        'base.openapi(unknownRouteRef, (c) => c.json({}));',
        'base.openapi(createRoute(), (c) => c.json({}));',
        "ordersApp.get('/list', (c) => c.json([]));",
        "app.basePath('/api/v1/inline').get('/fast', (c) => c.text('fast'));",
      ].join('\n'),
      'server/api/tasks/index.get.ts': 'export default defineEventHandler(() => []);\n',
      'server/api/tasks/[id].post.ts': 'export default eventHandler(() => ({ ok: true }));\n',
      'server/api/files/[...slug].ts': 'export default defineEventHandler(() => ({ wild: true }));\n',
      'server/api/helper.ts': 'export const helper = 1;\n',
      'server/routes/healthz.ts': "export default defineEventHandler(() => 'ok');\n",
      'pages/Dashboard.vue': [
        '<script setup lang="ts">',
        "await $fetch('/api/v1/users/42');",
        "await $fetch('/api/v2/users/create', { method: 'POST' });",
        "await $fetch('/api/v3/users/v3');",
        "await useFetch('/api/health-nest');",
        "await $fetch('/api/plain/item', { method: 'DELETE' });",
        "await useLazyFetch('/api/v1/koa/items');",
        "await $fetch('/api/v1/koa/items', { method: 'POST' });",
        "await $fetch('/api/v1/koa2/sync', { method: 'PUT' });",
        "await $fetch('/api/v1/local/ping');",
        "await $fetch('/api/v1/orders/list');",
        "await $fetch('/api/v1/hono/catalog');",
        "await $fetch('/api/v1/hono/buy', { method: 'POST' });",
        "await $fetch('/api/v1/inline/fast');",
        "await useFetch('/api/tasks');",
        "await $fetch('/api/tasks/9', { method: 'POST' });",
        "await $fetch('/api/files/a/b/c.pdf', { method: 'PATCH' });",
        "await $fetch('/healthz');",
        '</script>',
        '<template><SharedCard /></template>',
      ].join('\n'),
      'components/SharedCard.vue': '<template><section /></template>\n',
      'tests/Dashboard.unit.ts': [
        "import Dashboard from '../pages/Dashboard.vue';",
        "import SharedCard from '../components/SharedCard.vue';",
        'void Dashboard;',
        'void SharedCard;',
      ].join('\n'),
      'CHANGELOG.md': '# Changelog\n## [1.0.0] - 2026-01-01\n',
    });

    const gatePass = await certify11xGate(proj);
    expect(gatePass.checks.zero_orphan_ui_components).toBe(true);
    expect(gatePass.checks.zero_orphan_api_endpoints).toBe(true);

    // Negative test: orphan Nitro endpoint + orphan root Nuxt component
    writeTree(proj, {
      'server/api/orphan.delete.ts': 'export default defineEventHandler(() => ({ del: true }));\n',
      'components/UnusedAlert.vue': '<template><div /></template>\n',
    });
    const gateFail = await certify11xGate(proj);
    expect(gateFail.checks.zero_orphan_ui_components).toBe(false);
    expect(gateFail.checks.zero_orphan_api_endpoints).toBe(false);

    // Subfolder frontend/ with Nuxt config + unclosed delimiter fallback coverage
    const subNuxt = makeTempDir('qa11x-h39-subnuxt-');
    writeTree(subNuxt, {
      'package.json': JSON.stringify({ name: 'sub-nuxt', dependencies: { nuxt: '^3.16.0' } }),
      'frontend/nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      'frontend/pages/Home.vue': '<script setup lang="ts">\nawait $fetch("/api/hi");\n</script>\n',
      'frontend/server/api/hi.get.ts': 'export default defineEventHandler(() => "hi");\n',
      'frontend/tests/Home.unit.ts': "import Home from '../pages/Home.vue';\nvoid Home;\n",
      'unclosed.ts': "const broken = new Router({ prefix: '/x';\n",
    });
    const subGate = await certify11xGate(subNuxt);
    expect(subGate.checks.zero_orphan_api_endpoints).toBe(true);
    expect(subGate.checks.zero_orphan_ui_components).toBe(true);
    expect(extractKoaHonoRoutesFromFiles(subNuxt, [path.join(subNuxt, 'unclosed.ts')])).toEqual([]);
  });

  it('extracts NestJS/Koa/Hono/Nitro endpoints in analyze_ecosystem_specs and test-pyramid inventory', async () => {
    const ws = makeTempDir('qa11x-h39-eco-');
    writeTree(ws, {
      'api-koa/package.json': JSON.stringify({
        name: 'api-koa',
        dependencies: { koa: '^2.15.0', 'koa2-swagger-ui': '^5.11.0' },
      }),
      'api-koa/src/routes/catalog.ts': [
        "import Router from '@koa/router';",
        "import { koaSwagger } from 'koa2-swagger-ui';",
        'void koaSwagger;',
        "const router = new Router({ prefix: '/api/v1/koa' });",
        "router.get('/items', listItems).post('/items', createItem);",
        'const r2 = new KoaRouter();',
        "r2.prefix('/api/v1/koa2');",
        "r2.delete('/items/:id', delItem);",
      ].join('\n'),
      'api-hono/package.json': JSON.stringify({
        name: 'api-hono',
        dependencies: { hono: '^4.7.0', '@hono/zod-openapi': '^0.18.0' },
      }),
      'api-hono/src/routes/orders.ts': [
        "import { OpenAPIHono, createRoute } from '@hono/zod-openapi';",
        'const app = new OpenAPIHono();',
        "const v1 = app.basePath('/api/v1/hono');",
        "const getOrder = createRoute({ method: 'get', path: '/orders' });",
        'v1.openapi(getOrder, (c) => c.json([]));',
        "v1.openapi(createRoute({ method: 'post', path: '/orders' }), (c) => c.json({}));",
      ].join('\n'),
      'api-nest/package.json': JSON.stringify({
        name: 'api-nest',
        dependencies: { '@nestjs/common': '^11.0.0' },
      }),
      'api-nest/src/main.ts': "app.setGlobalPrefix('api');\n",
      'api-nest/src/controllers/billing.controller.ts': [
        "@Controller({ path: 'billing', version: '1' })",
        'export class BillingController {',
        "  @Get('invoices')",
        '  list() { return []; }',
        "  @Version('2')",
        "  @Post('pay')",
        '  pay() { return {}; }',
        '}',
        '@Controller()',
        'export class RootNestController {',
        "  @Get('ping-root')",
        '  ping() { return {}; }',
        '}',
      ].join('\n'),
      'api-nest/src/controllers/plain.controller.ts': [
        "@Controller('/direct')",
        'export class DirectController {',
        "  @Get('ok')",
        '  ok() { return {}; }',
        '}',
      ].join('\n'),
      'api-nest/src/controllers/veronly.controller.ts': [
        "@Controller({ version: '3' })",
        'export class VerOnlyController {',
        "  @Get('ver')",
        '  ver() { return {}; }',
        '}',
      ].join('\n'),
      'web-nuxt/package.json': JSON.stringify({
        name: 'web-nuxt',
        dependencies: { nuxt: '^3.16.0' },
      }),
      'web-nuxt/nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      'web-nuxt/app/layouts/default.vue': '<template><slot /></template>\n',
      'web-nuxt/server/api/index.get.ts': 'export default defineEventHandler(() => ({ root: true }));\n',
      'web-nuxt/server/api/ping.get.ts': 'export default defineEventHandler(() => ({ ok: true }));\n',
      'web-nuxt/server/api/items/[id].post.ts': 'export default defineEventHandler(() => ({ id: 1 }));\n',
      'web-nuxt/server/routes/status.ts': "export default eventHandler(() => 'up');\n",
      'web-nuxt/src/routes/not_nitro.ts': 'export const h = defineEventHandler(() => 1);\n',
      'api-koa/src/routes/pref.ts': [
        'const r2 = new KoaRouter();',
        "r2.prefix('/api/v1/koa2');",
        "r2.delete('/items/:id', delItem);",
      ].join('\n'),
      'api-hono/src/routes/bp.ts': [
        'const router = app.basePath("/api/v1/bp");',
        "router.get('/check', fn);",
        "const bad = createRoute({ method: 'get' });",
      ].join('\n'),
    });

    const specs = await runAnalyzeEcosystemSpecs({
      workspaceRoot: ws,
      outputDir: 'analysis-out',
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    expect(specs.status).toBe('PASSED');
    const inv = JSON.parse(
      fs.readFileSync(path.join(ws, specs.inventory_path), 'utf8')
    ) as {
      projects: Array<{
        name: string;
        slug: string;
        api_docs: { status: string; runtime_frameworks: string[] };
        endpoints: Array<{ method: string; path: string; framework: string }>;
      }>;
    };
    const koaProj = inv.projects.find((p) => p.slug === 'api-koa');
    expect(koaProj?.api_docs.status).toBe('runtime_swagger');
    expect(koaProj?.endpoints.some((e) => e.path === '/api/v1/koa/items' && e.method === 'POST')).toBe(true);

    const honoProj = inv.projects.find((p) => p.slug === 'api-hono');
    expect(honoProj?.endpoints.some((e) => e.path === '/api/v1/hono/orders' && e.method === 'GET')).toBe(true);
    expect(honoProj?.endpoints.some((e) => e.path === '/api/v1/hono/orders' && e.method === 'POST')).toBe(true);

    const nestProj = inv.projects.find((p) => p.slug === 'api-nest');
    expect(nestProj?.endpoints.some((e) => e.path === '/api/v1/billing/invoices')).toBe(true);
    expect(nestProj?.endpoints.some((e) => e.path === '/api/v2/billing/pay')).toBe(true);

    const nuxtProj = inv.projects.find((p) => p.slug === 'web-nuxt');
    expect(nuxtProj?.endpoints.some((e) => e.path === '/api/ping' && e.method === 'GET')).toBe(true);
    expect(nuxtProj?.endpoints.some((e) => e.path === '/status' && e.framework === 'nuxt-nitro')).toBe(true);

    const pyramidNuxt = await auditTestPyramidGaps(path.join(ws, 'web-nuxt'));
    expect(pyramidNuxt.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/ping')).toBe(true);
    expect(pyramidNuxt.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/status')).toBe(true);
    expect(
      pyramidNuxt.missing_test_inventory.orphan_source_files.some((o) => o.source_file.includes('layouts/default.vue'))
    ).toBe(false);

    const pyramidNest = await auditTestPyramidGaps(path.join(ws, 'api-nest'));
    expect(
      pyramidNest.missing_test_inventory.untested_api_endpoints.some((e) => e.path.includes('/v1/billing/invoices'))
    ).toBe(true);

    const pyramidKoa = await auditTestPyramidGaps(path.join(ws, 'api-koa'));
    expect(pyramidKoa.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/v1/koa/items')).toBe(
      true
    );

    const pyramidHono = await auditTestPyramidGaps(path.join(ws, 'api-hono'));
    expect(pyramidHono.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/v1/hono/orders')).toBe(
      true
    );
    expect(pyramidHono.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/v1/bp/check')).toBe(
      true
    );
  });

  it('audits Vibe-Rescue (NUXT_PUBLIC_SECRET & NestJS @Post) and Nuxt SSR QA-SSR-HYDRATION-01', async () => {
    const vibeDir = makeTempDir('qa11x-h39-vibe-');
    writeTree(vibeDir, {
      'tests/ok.unit.ts': 'export const ok = true;\n',
      'pages/index.vue': '<script setup lang="ts">\nconst s = process.env.NUXT_PUBLIC_SECRET_KEY;\n</script>\n',
      'src/orders.controller.ts': '@Controller("orders")\nexport class OrdersC {\n  @Post("pay")\n  pay() { return {}; }\n}\n',
    });
    const vibeRep = auditVibePrototype({ targetDir: vibeDir }, { workspaceRoot: vibeDir });
    expect(vibeRep.findings.some((f) => f.ruleId === 'VIBE-SEC-001' && f.message.includes('NUXT_PUBLIC_SECRET_KEY'))).toBe(true);
    expect(vibeRep.findings.some((f) => f.ruleId === 'VIBE-TYPE-003' && f.file === 'src/orders.controller.ts')).toBe(true);

    const ssrDir = makeTempDir('qa11x-h39-ssr-');
    writeTree(ssrDir, {
      'package.json': JSON.stringify({ name: 'nuxt-ssr', dependencies: { nuxt: '^3.16.0' } }),
      'nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      'pages/unsafe.vue': [
        '<script setup lang="ts">',
        'const token = localStorage.getItem("jwt");',
        '</script>',
        '<template><div>{{ token }}</div></template>',
      ].join('\n'),
      'pages/safe-mounted.vue': [
        '<script setup lang="ts">',
        'import { onMounted } from "vue";',
        'onMounted(() => { localStorage.getItem("jwt"); });',
        '</script>',
      ].join('\n'),
      'pages/safe-client.vue': [
        '<script setup lang="ts">',
        'if (import.meta.client) { window.scrollTo(0, 0); }',
        '</script>',
      ].join('\n'),
    });
    const secRep = await auditSecurityStigOwasp(ssrDir);
    const ssrHits = secRep.findings.filter((f) => f.rule_id === 'QA-SSR-HYDRATION-01');
    expect(ssrHits.some((f) => f.file === 'pages/unsafe.vue')).toBe(true);
    expect(ssrHits.some((f) => f.file === 'pages/safe-mounted.vue')).toBe(false);
    expect(ssrHits.some((f) => f.file === 'pages/safe-client.vue')).toBe(false);
  });

  it('bounds resolveFetchVerb to balanced parens (M2), supports useLazyFetch + generics (M3), and extracts arbitrary Koa/Hono receivers (M4)', async () => {
    const ws = makeTempDir('qa11x-m234-');
    writeTree(ws, {
      'api-hono/package.json': JSON.stringify({ name: 'api-hono', dependencies: { hono: '^4.6.0' } }),
      'api-hono/src/routes.ts': [
        "import { Hono } from 'hono';",
        'const app = new Hono();',
        "const v1 = app.basePath('/api/v1/hono');",
        "v1.get('/tags', (c) => c.json([]));",
        "v1.post('/pay', (c) => c.json({ ok: true }));",
        "v1.delete('/items/:id', (c) => c.json({ ok: true }));",
        "const api = new Hono();",
        "api.get('/api/v1/lazy', (c) => c.json({ ok: true }));",
        "api.get('/api/v1/typed', (c) => c.json({ ok: true }));",
        "api.put('/api/v1/reqcfg', (c) => c.json({ ok: true }));",
        "api.patch('/api/v1/unclosed', (c) => c.json({ ok: true }));",
        'const cacheMap = new Map<string, string>();',
        "cacheMap.get('/api/v1/not-a-route');",
      ].join('\n'),
      'api-koa/package.json': JSON.stringify({ name: 'api-koa', dependencies: { koa: '^2.15.0', '@koa/router': '^13.0.0' } }),
      'api-koa/src/items.ts': [
        "import Router from '@koa/router';",
        "const kr = new Router({ prefix: '/api/v1/koa' });",
        "kr.get('/catalog', (ctx) => { ctx.body = []; });",
      ].join('\n'),
      'web-nuxt/package.json': JSON.stringify({ name: 'web-nuxt', dependencies: { nuxt: '^3.16.0' } }),
      'web-nuxt/nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      'web-nuxt/pages/dashboard.vue': [
        '<script setup lang="ts">',
        "await useFetch('/api/v1/hono/tags');",
        "await $fetch('/api/v1/hono/pay', { method: 'POST' });",
        "await $fetch('/api/v1/hono/items/42', {",
        "  headers: { 'X-Note': 'safe \\')\\' literal' },",
        "  method: 'DELETE',",
        '});',
        "await useLazyFetch('/api/v1/lazy');",
        "await useFetch<{ id: string }>('/api/v1/typed');",
        "await useFetch('/api/v1/koa/catalog');",
        'await axios.request({',
        "  url: '/api/v1/reqcfg',",
        "  method: 'PUT',",
        '});',
        "await fetch('/api/v1/unclosed', { method: 'PATCH'",
        '</script>',
      ].join('\n'),
    });

    const specs = await runAnalyzeEcosystemSpecs({
      workspaceRoot: ws,
      outputDir: 'analysis-out',
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    expect(specs.status).toBe('PASSED');
    const inv = JSON.parse(fs.readFileSync(path.join(ws, specs.inventory_path), 'utf8')) as {
      projects: Array<{
        slug: string;
        endpoints: Array<{ method: string; path: string }>;
        consumer_calls: Array<{ method: string; normalized_path: string }>;
      }>;
      inconsistencies: Array<{ category: string; description: string }>;
    };

    const hono = inv.projects.find((p) => p.slug === 'api-hono');
    expect(hono?.endpoints.some((e) => e.method === 'GET' && e.path === '/api/v1/hono/tags')).toBe(true);
    expect(hono?.endpoints.some((e) => e.path.includes('not-a-route'))).toBe(false);

    const koa = inv.projects.find((p) => p.slug === 'api-koa');
    expect(koa?.endpoints.some((e) => e.method === 'GET' && e.path === '/api/v1/koa/catalog')).toBe(true);

    const nuxt = inv.projects.find((p) => p.slug === 'web-nuxt');
    expect(nuxt?.consumer_calls.some((c) => c.method === 'GET' && c.normalized_path === '/api/v1/hono/tags')).toBe(true);
    expect(nuxt?.consumer_calls.some((c) => c.method === 'POST' && c.normalized_path === '/api/v1/hono/pay')).toBe(true);
    expect(nuxt?.consumer_calls.some((c) => c.method === 'DELETE' && c.normalized_path === '/api/v1/hono/items/42')).toBe(true);
    expect(nuxt?.consumer_calls.some((c) => c.method === 'GET' && c.normalized_path === '/api/v1/lazy')).toBe(true);
    expect(nuxt?.consumer_calls.some((c) => c.method === 'GET' && c.normalized_path === '/api/v1/typed')).toBe(true);
    expect(nuxt?.consumer_calls.some((c) => c.method === 'PUT' && c.normalized_path === '/api/v1/reqcfg')).toBe(true);

    expect(specs.integration_summary.broken_calls_count).toBe(0);
    expect(specs.integration_summary.orphan_endpoints_count).toBe(0);
  });
});
