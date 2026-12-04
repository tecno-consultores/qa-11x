// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { renderSubcommandHelpText } from '../src/cli/commandCatalog.js';
import { runQuickstart } from '../src/cli/quickstart.js';
import { runAnalyzeEcosystemSpecs } from '../src/tools/analyzeEcosystemSpecs.js';
import { auditVibePrototype } from '../src/tools/auditVibePrototype.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import {
  extractFastifyRoutesFromFiles,
  extractFastifyRoutesWithHandled,
  isFastifyCode,
} from '../src/tools/certifyFastifyParity.js';
import { isKoaOrHonoPrefixedCode } from '../src/tools/certifyWebFrameworksParity.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeTree(baseDir: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(baseDir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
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

describe('Fastify First-Class Parity (Zero-New-Image) & CLI Help Examples', () => {
  it('detects Fastify stack in inspect_project_config & quickstart and disambiguates .route( vs Hono', async () => {
    const proj = makeTempDir('qa11x-fastify-detect-');
    writeTree(proj, {
      'package.json': JSON.stringify({
        name: 'fastify-api',
        dependencies: { fastify: '^5.1.0', '@fastify/helmet': '^13.0.0' },
      }),
      'src/server.ts': [
        "import Fastify from 'fastify';",
        'const app = Fastify();',
        "app.route({ method: 'GET', url: '/api/v1/ping', handler: async () => ({ ok: true }) });",
      ].join('\n'),
    });

    const cfg = await inspectProjectConfig(proj);
    expect(cfg.detected_stacks).toContain('node-backend');

    const qs = await runQuickstart({ projectPath: proj, dryRun: true, ci: 'none' });
    expect(qs.detectedStacks).toContain('node-backend');

    const fastifyCode = fs.readFileSync(path.join(proj, 'src/server.ts'), 'utf8');
    expect(isFastifyCode(fastifyCode)).toBe(true);
    expect(isKoaOrHonoPrefixedCode(fastifyCode)).toBe(false);
    expect(isKoaOrHonoPrefixedCode("app.route('/api/v1', subApp);")).toBe(true);
  });

  it('extracts cross-file register prefixes (multi-hop), autoPrefix, inline register, FastifyInstance, TS generics, wildcards, and multiline .route({...}) while ignoring .inject(', async () => {
    const proj = makeTempDir('qa11x-fastify-gate5-');
    writeTree(proj, {
      'package.json': JSON.stringify({ name: 'fastify-app', dependencies: { fastify: '^5.1.0' } }),
      'node-backend/src/server.ts': [
        "import Fastify from 'fastify';",
        "import ordersPlugin from './plugins/orders.js';",
        "import { autoPlugin as aliasedAuto, unusedHelper } from './plugins/auto.js';",
        'const srv = Fastify({ logger: true });',
        "srv.register(ordersPlugin, { prefix: '/api/v1' });",
        'srv.register(aliasedAuto);',
        'srv.register(async function namedInline(scoped) {',
        "  scoped.get('/inline-items', async () => []);",
        "  scoped.get('/files/*', async () => 'bin');",
        '  scoped.register(async (inner) => {',
        "    inner.post<{ Body: { id: string } }>('/nested', async () => ({ ok: true }));",
        "  }, { prefix: '/deep' });",
        "}, { prefix: '/api/v1/catalog' });",
        'srv.route({',
        "  method: ['GET', 'POST', 'HEAD'],",
        "  url: '/api/v1/orders/:id',",
        '  handler: async () => ({ ok: true }),',
        '});',
        "srv.route({ method: 'OPTIONS', url: '/api/v1/ignored-verb' });",
        "srv.route({ method: 'GET', url: 'relative-ignored' });",
        "unknownObj.route({ method: 'GET', url: '/api/v1/not-fastify-recv' });",
        "unknownObj.get('/api/v1/not-fastify-shorthand', () => null);",
        "srv.get('relative-shorthand', async () => null);",
        "srv.route({ method: 'DELETE', url: '/api/v1/legacy', handler: async () => ({}) }); // api-parity-ignore",
      ].join('\n'),
      'node-backend/src/plugins/orders.ts': [
        "import type { FastifyInstance } from 'fastify';",
        "import billingPlugin from './billing.js';",
        'export default async function ordersPlugin(instance: FastifyInstance) {',
        "  instance.get('/orders', async () => []);",
        "  instance.register(billingPlugin, { prefix: '/billing' });",
        '}',
      ].join('\n'),
      'node-backend/src/plugins/billing.js': [
        'export default async function billingPlugin(f) {',
        "  f.post('/charge', async () => ({ ok: true }));",
        '}',
      ].join('\n'),
      'node-backend/src/plugins/auto.ts': [
        "import type { FastifyInstance } from 'fastify';",
        "export const autoPrefix = '/api/v1/auto';",
        'export async function autoPlugin(fastify: FastifyInstance) {',
        "  fastify.get('/status', async () => ({ ok: true }));",
        "  fastify.get('*', async () => ({ ok: true }));",
        '}',
      ].join('\n'),
      'node-backend/tests/orders.unit.ts': [
        "import Fastify from 'fastify';",
        'const app = Fastify();',
        "await app.inject({ method: 'DELETE', url: '/api/v1/never-a-provider' });",
      ].join('\n'),
      'react-frontend/src/App.tsx': [
        'export async function load() {',
        "  await fetch('/api/v1/orders');",
        "  await fetch('/api/v1/billing/charge', { method: 'POST' });",
        "  await fetch('/api/v1/auto/status');",
        "  await fetch('/api/v1/auto/any/sub');",
        "  await fetch('/api/v1/catalog/inline-items');",
        "  await fetch('/api/v1/catalog/files/a/b.png');",
        "  await fetch('/api/v1/catalog/deep/nested', { method: 'POST' });",
        "  await fetch('/api/v1/orders/42');",
        "  await fetch('/api/v1/orders/42', { method: 'POST' });",
        '}',
      ].join('\n'),
    });

    const backendFiles = [
      path.join(proj, 'node-backend/src/server.ts'),
      path.join(proj, 'node-backend/src/plugins/orders.ts'),
      path.join(proj, 'node-backend/src/plugins/billing.js'),
      path.join(proj, 'node-backend/src/plugins/auto.ts'),
    ];
    const { routes, handledRelFiles } = extractFastifyRoutesWithHandled(proj, backendFiles);
    expect(handledRelFiles.has('node-backend/src/plugins/billing.js')).toBe(true);
    expect(routes.some((r) => r.verb === 'GET' && r.path === '/api/v1/orders')).toBe(true);
    expect(routes.some((r) => r.verb === 'POST' && r.path === '/api/v1/billing/charge')).toBe(true);
    expect(routes.some((r) => r.verb === 'GET' && r.path === '/api/v1/auto/status')).toBe(true);
    expect(routes.some((r) => r.verb === 'GET' && r.path === '/api/v1/catalog/inline-items')).toBe(true);
    expect(routes.some((r) => r.verb === 'POST' && r.path === '/api/v1/catalog/deep/nested')).toBe(true);
    expect(routes.some((r) => r.verb === 'GET' && r.path === '/api/v1/orders/:id')).toBe(true);
    expect(routes.some((r) => r.verb === 'POST' && r.path === '/api/v1/orders/:id')).toBe(true);
    expect(routes.some((r) => r.verb === 'HEAD')).toBe(false);
    expect(routes.some((r) => r.path.includes('never-a-provider'))).toBe(false);

    // Empty / non-node file / cyclic mount edge cases
    expect(extractFastifyRoutesFromFiles(proj, [path.join(proj, 'README.md')])).toEqual([]);
    expect(extractFastifyRoutesFromFiles(proj, [path.join(proj, 'missing.ts')])).toEqual([]);
    const cycDir = makeTempDir('qa11x-fastify-cyc-');
    writeTree(cycDir, {
      'src/a.ts': "import type { FastifyInstance } from 'fastify';\nimport b from './b.js';\nexport default async function a(f: FastifyInstance) { f.register(b, { prefix: '/b' }); f.get('/a-ep', async () => 1); }\n",
      'src/b.ts': "import type { FastifyInstance } from 'fastify';\nimport a from './a.js';\nexport default async function b(f: FastifyInstance) { f.register(a, { prefix: '/a' }); f.get('/b-ep', async () => 2); }\n",
    });
    const cycRoutes = extractFastifyRoutesFromFiles(cycDir, [
      path.join(cycDir, 'src/a.ts'),
      path.join(cycDir, 'src/b.ts'),
    ]);
    expect(cycRoutes.some((r) => r.path.endsWith('/a-ep'))).toBe(true);
    expect(cycRoutes.some((r) => r.path.endsWith('/b-ep'))).toBe(true);

    const gatePass = await certify11xGate(proj, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(gatePass.checks.zero_orphan_api_endpoints).toBe(true);

    // Negative test: add an orphan Fastify route (outside 2-line api-parity-ignore window) -> Gate 5 must FAIL
    fs.appendFileSync(
      path.join(proj, 'node-backend/src/server.ts'),
      "\n\n\nsrv.get('/api/v1/unconsumed', async () => ({}));\n",
      'utf8'
    );
    const gateFail = await certify11xGate(proj, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(gateFail.checks.zero_orphan_api_endpoints).toBe(false);
  });

  it('extracts Fastify endpoints, framework=fastify, @fastify/swagger fallback, preHandler/onRequest guards, and pyramid gaps without .inject BDD exemption', async () => {
    const ws = makeTempDir('qa11x-fastify-eco-');
    writeTree(ws, {
      'api-fastify/package.json': JSON.stringify({
        name: 'api-fastify',
        dependencies: { fastify: '^5.1.0' },
      }),
      'api-fastify/src/server.ts': [
        "import Fastify from 'fastify';",
        "import fastifySwagger from '@fastify/swagger';",
        "import ordersPlugin from './plugins/orders.js';",
        "import { helperPlugin as helperAliased } from './plugins/helper.js';",
        'const fastify = Fastify();',
        'fastify.register(fastifySwagger, {});',
        "fastify.register(ordersPlugin, { prefix: '/api/v1' });",
        "fastify.register(helperAliased, { prefix: '/api/v1/helper' });",
        'fastify.register(async function inlineNamed(inst) {',
        "  inst.get('/inline', { onRequest: verifyJwt }, async () => ({ ok: true }));",
        "}, { prefix: '/api/v1/scoped' });",
        "fastify.post<{ Body: { sku: string } }>('/api/v1/typed-create', async () => ({ ok: true }));",
        'fastify.route({',
        "  method: ['GET', 'POST'],",
        "  url: '/api/v1/invoices/:id',",
        '  preHandler: [authenticate, requireAdmin],',
        '  handler: async () => ({ ok: true }),',
        '});',
        "fastify.route({ method: 'PATCH', url: '/api/v1/single-patch', handler: async () => ({}) });",
        "fastify.route({ method: 'OPTIONS', url: '/api/v1/skip-options', handler: async () => ({}) });",
        "unknownObj.route({ method: 'GET', url: '/api/v1/ignore-unknown' });",
        "fastify.route({ method: 'GET', url: 'relative-ignore' });",
      ].join('\n'),
      'api-fastify/src/plugins/helper.ts': [
        "export const autoPrefix = '/sub';",
        'export async function helperPlugin(h) {',
        "  h.get('/ping', async () => ({ ok: true }));",
        '}',
      ].join('\n'),
      'api-fastify/src/plugins/orders.ts': [
        "import type { FastifyInstance } from 'fastify';",
        'export default async function ordersPlugin(fastify: FastifyInstance) {',
        "  fastify.get('/orders', { preHandler: authenticate }, async () => []);",
        '}',
      ].join('\n'),
      'api-fastify/tests/orders.unit.ts': [
        "import Fastify from 'fastify';",
        'const app = Fastify();',
        "await app.inject({ method: 'GET', url: '/api/v1/orders' });",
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
        api_docs: { status: string; runtime_frameworks: string[] };
        endpoints: Array<{
          method: string;
          path: string;
          framework: string;
          access_policy?: { auth_required?: boolean };
        }>;
      }>;
    };
    const fastifyProj = inv.projects.find((p) => p.slug === 'api-fastify');
    expect(fastifyProj?.api_docs.status).toBe('runtime_swagger');
    expect(fastifyProj?.api_docs.runtime_frameworks).toContain('@fastify/swagger');

    const ordersEp = fastifyProj?.endpoints.find((e) => e.path === '/api/v1/orders' && e.method === 'GET');
    expect(ordersEp?.framework).toBe('fastify');
    expect(ordersEp?.access_policy?.auth_required).toBe(true);

    const inlineEp = fastifyProj?.endpoints.find((e) => e.path === '/api/v1/scoped/inline');
    expect(inlineEp?.framework).toBe('fastify');
    expect(inlineEp?.access_policy?.auth_required).toBe(true);

    const invoicePost = fastifyProj?.endpoints.find((e) => e.path === '/api/v1/invoices/:id' && e.method === 'POST');
    expect(invoicePost?.framework).toBe('fastify');
    expect(invoicePost?.access_policy?.auth_required).toBe(true);
    expect(fastifyProj?.endpoints.some((e) => e.path === '/api/v1/typed-create' && e.method === 'POST')).toBe(true);
    expect(fastifyProj?.endpoints.some((e) => e.path === '/api/v1/single-patch' && e.method === 'PATCH')).toBe(true);
    expect(fastifyProj?.endpoints.some((e) => e.path === '/api/v1/helper/sub/ping')).toBe(true);
    expect(fastifyProj?.endpoints.some((e) => e.path.includes('ignore-unknown'))).toBe(false);

    // Pyramid: fastify.inject in unit test must NOT exempt endpoints from Karate BDD .feature coverage
    const pyramid = await auditTestPyramidGaps(path.join(ws, 'api-fastify'));
    expect(pyramid.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/v1/orders')).toBe(true);
    expect(pyramid.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/v1/invoices/:id')).toBe(true);
    // Cover api-parity-ignore skip branch in inventory.ts
    writeTree(ws, {
      'api-fastify/src/ignored.ts': [
        "import type { FastifyInstance } from 'fastify';",
        'export async function ign(f: FastifyInstance) {',
        "  f.get('/api/v1/ignored-inv', async () => 1); // api-parity-ignore",
        '}',
      ].join('\n'),
    });
    const pyramid2 = await auditTestPyramidGaps(path.join(ws, 'api-fastify'));
    expect(pyramid2.missing_test_inventory.untested_api_endpoints.some((e) => e.path === '/api/v1/ignored-inv')).toBe(false);
  });

  it('recognizes @fastify/helmet, helmet(), and secureHeaders() in SEC-08 while rejecting contentSecurityPolicy: false', async () => {
    const okFastify = makeTempDir('qa11x-sec08-fastify-ok-');
    writeTree(okFastify, {
      'src/server.ts': [
        "import Fastify from 'fastify';",
        "import helmet from '@fastify/helmet';",
        'const app = Fastify();',
        'app.register(helmet);',
      ].join('\n'),
    });
    const okRes = await auditSecurityStigOwasp(okFastify);
    expect(okRes.findings.some((f) => f.rule_id === 'SEC-08')).toBe(false);

    const okHono = makeTempDir('qa11x-sec08-hono-ok-');
    writeTree(okHono, {
      'src/server.ts': [
        "import { Hono } from 'hono';",
        "import { secureHeaders } from 'hono/secure-headers';",
        'const app = new Hono();',
        'app.use("*", secureHeaders());',
      ].join('\n'),
    });
    const okHonoRes = await auditSecurityStigOwasp(okHono);
    expect(okHonoRes.findings.some((f) => f.rule_id === 'SEC-08')).toBe(false);

    const badCsp = makeTempDir('qa11x-sec08-fastify-bad-');
    writeTree(badCsp, {
      'src/server.ts': [
        "import Fastify from 'fastify';",
        "import fastifyHelmet from '@fastify/helmet';",
        'const app = Fastify();',
        'app.register(fastifyHelmet, { contentSecurityPolicy: false });',
      ].join('\n'),
    });
    const badRes = await auditSecurityStigOwasp(badCsp);
    expect(badRes.findings.some((f) => f.rule_id === 'SEC-08')).toBe(true);
  });

  it('flags Fastify mutating shorthand and multiline .route({ method: POST }) in auditVibePrototype (VIBE-TYPE-003)', () => {
    const vibeDir = makeTempDir('qa11x-fastify-vibe-');
    writeTree(vibeDir, {
      'tests/ok.unit.ts': 'export const ok = true;\n',
      'src/shorthand.ts': [
        "import type { FastifyInstance } from 'fastify';",
        'export async function routes(instance: FastifyInstance) {',
        "  instance.post<{ Body: { amt: number } }>('/pay', async () => ({ ok: true }));",
        '}',
      ].join('\n'),
      'src/declarative.ts': [
        "import Fastify from 'fastify';",
        'const fastify = Fastify();',
        'fastify.route({',
        "  method: 'POST',",
        "  url: '/charge',",
        '  handler: async () => ({ ok: true }),',
        '});',
      ].join('\n'),
      'src/compliant.ts': [
        "import Fastify from 'fastify';",
        'const fastify = Fastify();',
        "fastify.post('/safe', async (req) => ({ key: req.headers['idempotency-key'] }));",
      ].join('\n'),
    });

    const rep = auditVibePrototype({ targetDir: vibeDir }, { workspaceRoot: vibeDir });
    const typeFindings = rep.findings.filter((f) => f.ruleId === 'VIBE-TYPE-003');
    expect(typeFindings.some((f) => f.file === 'src/shorthand.ts' && f.line === 3)).toBe(true);
    expect(typeFindings.some((f) => f.file === 'src/declarative.ts' && f.line === 3)).toBe(true);
    expect(typeFindings.some((f) => f.file === 'src/compliant.ts')).toBe(false);
  });

  it('renders bilingual CLI Examples in subcommand help for upgrade and reconcile-agents', () => {
    const upEn = renderSubcommandHelpText('upgrade', 'en');
    const upEs = renderSubcommandHelpText('upgrade', 'es');
    expect(upEn).toContain('Examples:');
    expect(upEn).toContain('--reconcile --include-scripts --init-agents');
    expect(upEs).toContain('Ejemplos:');
    expect(upEs).toContain('--dir /ruta/al/repo');

    const recEn = renderSubcommandHelpText('reconcile-agents', 'en');
    const recEs = renderSubcommandHelpText('reconcile-agents', 'es');
    expect(recEn).toContain('Examples:');
    expect(recEn).toContain('--scan-workspaces ~/repos --apply --prune-bridges');
    expect(recEs).toContain('Ejemplos:');
    expect(recEs).toContain('--prune-bridges');
  });
});
