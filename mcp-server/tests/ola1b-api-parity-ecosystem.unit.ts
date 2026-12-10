// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runAnalyzeEcosystemSpecs } from '../src/tools/analyzeEcosystemSpecs.js';
import { extractFastifyRoutesFromFiles } from '../src/tools/certifyFastifyParity.js';
import {
  extractDotnetRoutes,
  extractFullstackJsFileRoutes,
  extractJavaSpringRoutes,
  extractRustRoutes,
} from '../src/tools/certifyFrameworkParity.js';
import {
  extractKoaHonoRoutesFromFiles,
  isFlaskPythonCode,
  isKoaOrHonoPrefixedCode,
} from '../src/tools/certifyWebFrameworksParity.js';
import { extractAsyncAndExternalArtifacts } from '../src/tools/ecosystem-specs/asyncAndExternalExtractor.js';
import { extractProjectConsumerArtifacts } from '../src/tools/ecosystem-specs/consumerExtractor.js';
import { correlateEcosystemContracts } from '../src/tools/ecosystem-specs/contractCorrelator.js';
import { correlateSharedIntegrations } from '../src/tools/ecosystem-specs/crossRepoImpactGraph.js';
import { discoverEcosystemProjects } from '../src/tools/ecosystem-specs/projectDiscovery.js';
import { extractProjectProviderArtifacts } from '../src/tools/ecosystem-specs/providerExtractor.js';
import type { DiscoveredProject, ProjectAnalysisRecord } from '../src/tools/ecosystem-specs/types.js';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';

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

describe('Ola 1B R-018: API Parity & Multi-Framework Extractors (TS)', () => {
  it('does not hijack FastAPI files or Express router.route() chains as Flask/Hono', () => {
    const fastApiWithCommentAndMethod = [
      'from fastapi import APIRouter',
      '# helper note mentioning .route( pattern',
      'router = APIRouter(prefix="/api/v1")',
      '@router.get("/orders")',
      'async def list_orders():',
      '    return []',
    ].join('\n');
    expect(isFlaskPythonCode(fastApiWithCommentAndMethod)).toBe(false);

    const expressRouteChain = [
      "import express from 'express';",
      'const router = express.Router();',
      "router.route('/api/v1/users').get(listUsers).post(createUser);",
      'export default router;',
    ].join('\n');
    expect(isKoaOrHonoPrefixedCode(expressRouteChain)).toBe(false);
    expect(isKoaOrHonoPrefixedCode("app.route('/api/v1', subApp);")).toBe(true);
  });

  it('propagates outerPrefix to Hono OpenAPI routes and parses multiline Koa/Hono chains', () => {
    const root = makeTempDir('qa11x-r018-hono-');
    writeTree(root, {
      'src/app.ts': [
        "import { OpenAPIHono } from '@hono/zod-openapi';",
        "import { ordersApp } from './orders';",
        'const app = new OpenAPIHono();',
        "app.route('/api/v1', ordersApp);",
        'export default app;',
      ].join('\n'),
      'src/orders.ts': [
        "import { OpenAPIHono, createRoute } from '@hono/zod-openapi';",
        'export const ordersApp = new OpenAPIHono();',
        "const listOrders = createRoute({ method: 'get', path: '/orders', responses: {} });",
        'ordersApp.openapi(listOrders, (c) => c.json([]));',
        'ordersApp',
        "  .get('/orders/:id', (c) => c.json({}))",
        "  .post('/orders', (c) => c.json({}));",
      ].join('\n'),
    });
    const routes = extractKoaHonoRoutesFromFiles(root, [
      path.join(root, 'src/app.ts'),
      path.join(root, 'src/orders.ts'),
    ]);
    const sigs = routes.map((r) => `${r.verb} ${r.path}`);
    expect(sigs).toContain('GET /api/v1/orders');
    expect(sigs).toContain('GET /api/v1/orders/:id');
    expect(sigs).toContain('POST /api/v1/orders');
  });

  it('propagates Fastify multi-hop prefixes through empty-prefix intermediate plugin and typed inline params', () => {
    const root = makeTempDir('qa11x-r018-fastify-');
    writeTree(root, {
      'src/app.ts': [
        "import Fastify from 'fastify';",
        "import middlePlugin from './middle';",
        'const app = Fastify();',
        'app.register(middlePlugin);',
        'app.register(async (instance: FastifyInstance, opts: { prefix?: string }) => {',
        "  instance.get('/typed-inline', async () => ({ ok: true }));",
        "}, { prefix: '/api/v2' });",
      ].join('\n'),
      'src/middle.ts': [
        "import leafPlugin from './leaf';",
        'export default async function middlePlugin(fastify: FastifyInstance) {',
        "  fastify.register(leafPlugin, { prefix: '/api/v1' });",
        '}',
      ].join('\n'),
      'src/leaf.ts': [
        'export default async function leafPlugin(fastify: FastifyInstance) {',
        "  fastify.get('/items', async () => []);",
        '}',
      ].join('\n'),
    });
    const files = [
      path.join(root, 'src/app.ts'),
      path.join(root, 'src/middle.ts'),
      path.join(root, 'src/leaf.ts'),
    ];
    const routes = extractFastifyRoutesFromFiles(root, files);
    const sigs = routes.map((r) => `${r.verb} ${r.path}`);
    expect(sigs).toContain('GET /api/v1/items');
    expect(sigs).toContain('GET /api/v2/typed-inline');

    const project: DiscoveredProject = {
      slug: 'fastify-api',
      name: 'fastify-api',
      relativePath: '.',
      absPath: root,
      role: 'api',
      stacks: ['node-backend'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const prov = extractProjectProviderArtifacts(project);
    const provSigs = prov.endpoints.map((e) => `${e.method} ${e.normalized_path}`);
    expect(provSigs).toContain('GET /api/v2/typed-inline');
  });

  it('handles Spring produces/method-RequestMapping, ASP.NET ~/ override, Next lastIndexOf app, and Rust scoped .nest', () => {
    const javaCode = [
      '@RestController',
      '@RequestMapping(produces = "application/json", value = {"/api/v1/orders"})',
      'public class OrdersController {',
      '  @GetMapping(produces = "application/json", path = "/{id}")',
      '  public String getOne() { return ""; }',
      '  @RequestMapping(value = "/archive", method = RequestMethod.POST)',
      '  public String archive() { return ""; }',
      '}',
    ].join('\n');
    const javaRoutes = extractJavaSpringRoutes(javaCode, 'OrdersController.java').map(
      (r) => `${r.verb} ${r.path}`
    );
    expect(javaRoutes).toContain('GET /api/v1/orders/{id}');
    expect(javaRoutes).toContain('POST /api/v1/orders/archive');
    expect(javaRoutes.some((s) => s.includes('application/json'))).toBe(false);

    const csCode = [
      '[Route("api/[controller]")]',
      'public class OrdersController {',
      '  [HttpGet("~/health")]',
      '  public string Health() => "ok";',
      '  [HttpGet("{id}")]',
      '  public string GetById() => "ok";',
      '}',
    ].join('\n');
    const csRoutes = extractDotnetRoutes(csCode, 'OrdersController.cs').map(
      (r) => `${r.verb} ${r.path}`
    );
    expect(csRoutes).toContain('GET /health');
    expect(csRoutes).toContain('GET /api/orders/{id}');

    const nextRoutes = extractFullstackJsFileRoutes(
      'export async function GET() { return Response.json([]); }',
      'app/frontend/src/app/api/orders/route.ts'
    );
    expect(nextRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(['GET /api/orders']);

    const rustCode = [
      'pub fn router() -> Router {',
      '  Router::new()',
      '    .route("/health", get(health))',
      '    .nest("/api/v1", Router::new().route("/orders", get(list_orders).post(create_order)))',
      '}',
    ].join('\n');
    const rustRoutes = extractRustRoutes(rustCode, 'src/main.rs').map(
      (r) => `${r.verb} ${r.path}`
    );
    expect(rustRoutes).toContain('GET /health');
    expect(rustRoutes).toContain('GET /api/v1/orders');
    expect(rustRoutes).toContain('POST /api/v1/orders');
    expect(rustRoutes).not.toContain('GET /api/v1/health');
  });

  it('resets OpenAPI YAML section after schemas:, parses Django non-GET verbs, nested useFetch<T>, and polyglot SQL_SCAN_EXTS', () => {
    const root = makeTempDir('qa11x-r018-provider-');
    writeTree(root, {
      'api/openapi.yaml': [
        'openapi: 3.1.0',
        'paths:',
        '  /api/v1/items:',
        '    get:',
        '      summary: list',
        'components:',
        '  schemas:',
        '    OrderDto:',
        '      type: object',
        '  securitySchemes:',
        '    BearerAuth:',
        '      type: http',
      ].join('\n'),
      'api/views.py': [
        'from rest_framework.decorators import api_view',
        '@api_view(["POST"])',
        'def create_order(request):',
        '    return None',
      ].join('\n'),
      'api/urls.py': [
        'from django.urls import path',
        'from . import views',
        'urlpatterns = [path("api/v1/orders/", views.create_order)]',
      ].join('\n'),
      'web/src/components/OrderCard.tsx': [
        'export function OrderCard() {',
        "  const { data } = useFetch<ApiResponse<Order[]>>('/api/v1/orders');",
        '  return null;',
        '}',
      ].join('\n'),
      'java-svc/src/Repo.java': [
        '@RestController',
        '@RequestMapping(produces = "application/json", value = {"/api/v1/java"})',
        'public class Repo {',
        '  @RequestMapping(value = "/archive", method = {RequestMethod.POST, RequestMethod.PUT})',
        '  public String archive() { return "SELECT * FROM shared_orders WHERE id = 1"; }',
        '}',
      ].join('\n'),
      'go-svc/repo.go': 'const q = "SELECT id FROM shared_orders"\n',
    });

    const apiProj: DiscoveredProject = {
      slug: 'api',
      name: 'api',
      relativePath: 'api',
      absPath: path.join(root, 'api'),
      role: 'api',
      stacks: ['python'],
      manifestFiles: ['openapi.yaml'],
      hasOpenApi: true,
    };
    const prov = extractProjectProviderArtifacts(apiProj);
    expect(prov.models.map((m) => m.name)).toContain('OrderDto');
    expect(prov.models.map((m) => m.name)).not.toContain('BearerAuth');
    expect(prov.endpoints.map((e) => `${e.method} ${e.normalized_path}`)).toContain(
      'POST /api/v1/orders'
    );

    const webProj: DiscoveredProject = {
      slug: 'web',
      name: 'web',
      relativePath: 'web',
      absPath: path.join(root, 'web'),
      role: 'web',
      stacks: ['react-frontend'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const cons = extractProjectConsumerArtifacts(webProj, []);
    expect(cons.consumerCalls.map((c) => `${c.method} ${c.normalized_path}`)).toContain(
      'GET /api/v1/orders'
    );
    expect(cons.uiViews.some((v) => v.file.endsWith('OrderCard.tsx'))).toBe(true);

    const javaProj: DiscoveredProject = {
      slug: 'java-svc',
      name: 'java-svc',
      relativePath: 'java-svc',
      absPath: path.join(root, 'java-svc'),
      role: 'api',
      stacks: ['java'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const javaProv = extractProjectProviderArtifacts(javaProj);
    const javaSigs = javaProv.endpoints.map((e) => `${e.method} ${e.normalized_path}`);
    expect(javaSigs).toContain('POST /api/v1/java/archive');
    expect(javaSigs).toContain('PUT /api/v1/java/archive');

    const makeRec = (slug: string, rel: string, table?: string): ProjectAnalysisRecord => ({
      slug,
      name: slug,
      relative_path: rel,
      role: 'api',
      stacks: [slug === 'java-svc' ? 'java' : 'go'],
      manifest_files: [],
      api_docs: { status: 'none', static_spec_files: [], runtime_frameworks: [], evidence: [] },
      graph: {
        status: 'SKIPPED_BUILD_DISABLED',
        graph_dir_rel: '',
        graph_json_rel: '',
        graph_report_rel: '',
        graph_exists: false,
        report_exists: false,
        nodes_count: 0,
        links_count: 0,
        communities_count: 0,
        communities: [],
        cycles: [],
        file_cycles: [],
        god_modules: [],
        top_hub_nodes: [],
      },
      api_base_prefixes: [],
      endpoints: [],
      models: table
        ? [{ project_slug: slug, name: 'SharedOrder', kind: 'jpa-entity', file: 'src/Repo.java', line: 1, table_name: table }]
        : [],
      enums: [],
      consumer_calls: [],
      ui_views: [],
      env_vars: [],
      realtime_channels: [],
      async_jobs: [],
      external_integrations: [],
    });
    const shared = correlateSharedIntegrations(root, [
      makeRec('java-svc', 'java-svc', 'shared_orders'),
      makeRec('go-svc', 'go-svc'),
    ]);
    expect(shared.some((e) => e.kind === 'SHARED_TABLE' && e.resource_name === 'shared_orders')).toBe(
      true
    );
  });
});

describe('Ola 1B R-022: Ecosystem Specs Exhaustive, FastAPI WS Prefix, Deduplicated Drift & Stack Parity', () => {
  it('propagates FastAPI include_router prefixes onto @router.websocket() routes', () => {
    const root = makeTempDir('qa11x-r022-ws-');
    writeTree(root, {
      'src/main.py': [
        'from fastapi import FastAPI',
        'from .ws_orders import ws_router',
        'app = FastAPI()',
        'app.include_router(ws_router, prefix="/api/v1")',
      ].join('\n'),
      'src/ws_orders.py': [
        'from fastapi import APIRouter',
        'ws_router = APIRouter(prefix="/realtime")',
        '@ws_router.websocket("/orders")',
        'async def orders_ws(ws):',
        '    await ws.accept()',
      ].join('\n'),
    });
    const proj: DiscoveredProject = {
      slug: 'api',
      name: 'api',
      relativePath: '.',
      absPath: root,
      role: 'api',
      stacks: ['fastapi'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const res = extractAsyncAndExternalArtifacts(proj, []);
    expect(res.realtimeChannels.some((r) => r.channel_or_path === '/api/v1/realtime/orders')).toBe(
      true
    );
  });

  it('deduplicates BASE_URL_DRIFT without alphabetical bias and excludes OpenAPI-only routes from ORPHAN_PROVIDER_ENDPOINT', () => {
    const emptyGraph: ProjectAnalysisRecord['graph'] = {
      status: 'SKIPPED_BUILD_DISABLED',
      graph_dir_rel: '',
      graph_json_rel: '',
      graph_report_rel: '',
      graph_exists: false,
      report_exists: false,
      nodes_count: 0,
      links_count: 0,
      communities_count: 0,
      communities: [],
      cycles: [],
      file_cycles: [],
      god_modules: [],
      top_hub_nodes: [],
    };
    const apiDocs: ProjectAnalysisRecord['api_docs'] = {
      status: 'static_spec',
      static_spec_files: ['openapi.yaml'],
      runtime_frameworks: [],
      evidence: [],
    };
    const api: ProjectAnalysisRecord = {
      slug: 'backend',
      name: 'backend',
      relative_path: 'backend',
      role: 'api',
      stacks: ['fastapi'],
      manifest_files: ['openapi.yaml'],
      api_docs: apiDocs,
      graph: emptyGraph,
      api_base_prefixes: [],
      endpoints: [
        {
          project_slug: 'backend',
          method: 'GET',
          path: '/api/v1/tickets',
          normalized_path: '/api/v1/tickets',
          framework: 'fastapi',
          source_kind: 'code',
          file: 'src/main.py',
          line: 10,
        },
        {
          project_slug: 'backend',
          method: 'GET',
          path: '/api/v1/tickets/export',
          normalized_path: '/api/v1/tickets/export',
          framework: 'openapi',
          source_kind: 'openapi',
          file: 'openapi.yaml',
          line: 12,
        },
      ],
      models: [],
      enums: [],
      consumer_calls: [],
      ui_views: [],
      env_vars: [
        {
          project_slug: 'backend',
          key: 'PORT',
          source: 'env_file',
          env_file_kind: 'runtime',
          category: 'port_or_host',
          sanitized_sample: '8000',
          file: '.env',
          line: 1,
        },
      ],
      realtime_channels: [],
      async_jobs: [],
      external_integrations: [],
    };
    const adminWeb: ProjectAnalysisRecord = {
      ...api,
      slug: 'admin-web',
      name: 'admin-web',
      relative_path: 'admin-web',
      role: 'web',
      stacks: ['react-frontend'],
      endpoints: [],
      consumer_calls: [
        {
          project_slug: 'admin-web',
          channel: 'web',
          method: 'GET',
          raw_url: '/api/v1/tickets',
          normalized_path: '/api/v1/tickets',
          client_kind: 'fetch',
          is_external: false,
          file: 'src/App.tsx',
          line: 5,
        },
      ],
      env_vars: [
        {
          project_slug: 'admin-web',
          key: 'VITE_API_URL',
          source: 'env_file',
          env_file_kind: 'runtime',
          category: 'url_or_endpoint',
          sanitized_sample: 'http://localhost:8000/api/v1',
          file: '.env',
          line: 1,
        },
      ],
    };
    const mobileApp: ProjectAnalysisRecord = {
      ...adminWeb,
      slug: 'mobile-app',
      name: 'mobile-app',
      relative_path: 'mobile-app',
      role: 'mobile',
      stacks: ['flutter'],
      env_vars: [
        {
          project_slug: 'mobile-app',
          key: 'API_BASE_URL',
          source: 'env_file',
          env_file_kind: 'runtime',
          category: 'url_or_endpoint',
          sanitized_sample: 'http://localhost:9999/api/v1',
          file: '.env',
          line: 1,
        },
      ],
    };
    const corr = correlateEcosystemContracts([adminWeb, api, mobileApp], 100, true);
    const drifts = corr.findings.ENV_CONFIG_DRIFT.filter((f) => f.kind === 'BASE_URL_DRIFT');
    expect(drifts).toHaveLength(1);
    expect(drifts[0]?.project_slug).toBe('mobile-app');
    expect(
      corr.findings.ORPHAN_PROVIDER_ENDPOINT.some(
        (f) => f.normalized_path === '/api/v1/tickets/export'
      )
    ).toBe(false);
  });

  it('computes has_error_handling in Dart consumers and differentiates detailLevel exhaustive vs deep', async () => {
    const ws = makeTempDir('qa11x-r022-exhaustive-');
    const nodes: Array<{ id: string; label: string; source_file: string; community: number }> = [];
    const links: Array<{ source: string; target: string; source_file: string }> = [];
    for (let i = 0; i < 12; i += 1) {
      nodes.push({
        id: `n${i}`,
        label: `fn${i}`,
        source_file: `src/mod${i}.ts`,
        community: 0,
      });
    }
    for (let i = 0; i < 8; i += 1) {
      for (let j = 0; j < 5; j += 1) {
        if (i !== j) {
          links.push({ source: `n${i}`, target: `n${j}`, source_file: `src/mod${i}.ts` });
        }
      }
    }
    writeTree(ws, {
      'flutter-app/pubspec.yaml': 'name: demo\ndependencies:\n  flutter:\n    sdk: flutter\n',
      'flutter-app/lib/orders_repo.dart': [
        'Future<void> loadOrders() async {',
        '  try {',
        "    await dio.get('/api/v1/orders');",
        '  } catch (e) {',
        '    rethrow;',
        '  }',
        '}',
        'Future<void> createOrder() async {',
        "  await dio.post('/api/v1/orders');",
        '}',
      ].join('\n'),
      'node-api/package.json': JSON.stringify({ name: 'node-api', dependencies: { express: '^4.19.0' } }),
      'node-api/src/mod0.ts': 'export const x = 1;\n',
      'out-deep/.graphs/node-api/graph.json': JSON.stringify({ nodes, links }),
      'out-exh/.graphs/node-api/graph.json': JSON.stringify({ nodes, links }),
    });

    const flutterProj: DiscoveredProject = {
      slug: 'flutter-app',
      name: 'flutter-app',
      relativePath: 'flutter-app',
      absPath: path.join(ws, 'flutter-app'),
      role: 'mobile',
      stacks: ['flutter'],
      manifestFiles: ['pubspec.yaml'],
      hasOpenApi: false,
    };
    const flutterCons = extractProjectConsumerArtifacts(flutterProj, []);
    const getCall = flutterCons.consumerCalls.find((c) => c.method === 'GET');
    const postCall = flutterCons.consumerCalls.find((c) => c.method === 'POST');
    expect(getCall?.has_error_handling).toBe(true);
    expect(postCall?.has_error_handling).toBe(false);

    const deepRes = await runAnalyzeEcosystemSpecs({
      workspaceRoot: ws,
      outputDir: 'out-deep',
      buildGraphs: false,
      detailLevel: 'deep',
      generateSkeletons: false,
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    const exhRes = await runAnalyzeEcosystemSpecs({
      workspaceRoot: ws,
      outputDir: 'out-exh',
      buildGraphs: false,
      detailLevel: 'exhaustive',
      generateSkeletons: false,
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    const deepInv = JSON.parse(
      fs.readFileSync(path.join(ws, deepRes.inventory_path), 'utf8')
    ) as { projects: ProjectAnalysisRecord[] };
    const exhInv = JSON.parse(
      fs.readFileSync(path.join(ws, exhRes.inventory_path), 'utf8')
    ) as { projects: ProjectAnalysisRecord[] };
    const deepNode = deepInv.projects.find((p) => p.slug === 'node-api');
    const exhNode = exhInv.projects.find((p) => p.slug === 'node-api');
    expect(deepNode?.graph.top_hub_nodes.length).toBeLessThanOrEqual(5);
    expect((exhNode?.graph.top_hub_nodes.length ?? 0)).toBeGreaterThan(5);
    expect(deepNode?.graph.communities[0]?.top_files.length).toBeLessThanOrEqual(3);
    expect((exhNode?.graph.communities[0]?.top_files.length ?? 0)).toBeGreaterThan(3);
  });

  it('unifies stack detection between projectDiscovery and inspectProjectConfig for react-native, fullstack dirs, and stdlib Go HTTP', async () => {
    const ws = makeTempDir('qa11x-r022-stacks-');
    writeTree(ws, {
      'rn-app/package.json': JSON.stringify({
        name: 'rn-app',
        dependencies: { react: '^19.0.0', 'react-native': '^0.76.0' },
      }),
      'next-app/package.json': JSON.stringify({
        name: 'next-app',
        dependencies: { next: '^15.0.0', react: '^19.0.0' },
      }),
      'next-app/app/api/orders/route.ts': 'export async function GET() { return new Response("ok"); }\n',
      'go-std-api/go.mod': 'module example.com/stdapi\n\ngo 1.24\n',
      'go-std-api/main.go': [
        'package main',
        'import "net/http"',
        'func main() {',
        '  http.HandleFunc("GET /api/v1/orders", nil)',
        '  _ = http.ListenAndServe(":8080", nil)',
        '}',
      ].join('\n'),
    });

    const discovered = discoverEcosystemProjects(ws, path.join(ws, 'analisis'));
    const rnDisc = discovered.find((p) => p.slug === 'rn-app');
    const rnInsp = await inspectProjectConfig(path.join(ws, 'rn-app'));
    expect(rnDisc?.stacks).toContain('mobile-appium');
    expect(rnInsp.detected_stacks).toContain('mobile-appium');

    const nextDisc = discovered.find((p) => p.slug === 'next-app');
    const nextInsp = await inspectProjectConfig(path.join(ws, 'next-app'));
    expect(nextDisc?.stacks).toContain('node-backend');
    expect(nextInsp.detected_stacks).toContain('node-backend');

    const goDisc = discovered.find((p) => p.slug === 'go-std-api');
    expect(goDisc?.stacks).toContain('go');
    expect(goDisc?.role).toBe('api');
  });
});
