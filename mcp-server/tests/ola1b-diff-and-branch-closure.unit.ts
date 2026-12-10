// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import type { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { normalizeEnvLangInput, parseJsonOrJsonc } from '../src/cli/cliArgHelpers.js';
import { runMcpConfigCli } from '../src/cli/mcp-config.js';
import { runUninstallCli } from '../src/cli/uninstall.js';
import { parseJunitXmlReport } from '../src/integrations/tms/inventoryAndJunit.js';
import { syncGlobalAgentConnectors } from '../src/services/agents-connector.js';
import { auditVibePrototype } from '../src/tools/auditVibePrototype.js';
import { extractFastifyRoutesWithHandled } from '../src/tools/certifyFastifyParity.js';
import {
  extractDotnetRoutes,
  extractFlutterHttpCalls,
  extractFullstackJsFileRoutes,
  extractJavaSpringRoutes,
  extractPhpRoutesEnhanced,
  extractRustRoutes,
  extractSymfonyYamlRoutes,
  isMultiFrameworkUiComponent,
  stripJsCommentsPreserveLines,
  stripPhpCommentsPreserveLines,
} from '../src/tools/certifyFrameworkParity.js';
import { cleanWorkspace11x } from '../src/tools/clean-workspace.js';
import { traceEcosystemFunctionalFlows } from '../src/tools/ecosystem-specs/astFlowTracer.js';
import { extractProjectConsumerArtifacts } from '../src/tools/ecosystem-specs/consumerExtractor.js';
import { correlateEcosystemContracts } from '../src/tools/ecosystem-specs/contractCorrelator.js';
import {
  extractProjectProviderArtifacts,
  normalizeEndpointPath,
} from '../src/tools/ecosystem-specs/providerExtractor.js';
import { extractSchemasAndEnums } from '../src/tools/ecosystem-specs/schemaAndEnumExtractor.js';
import type {
  DiscoveredProject,
  IntegrationEdge,
  ProjectAnalysisRecord,
} from '../src/tools/ecosystem-specs/types.js';
import { harvestCoverageReports } from '../src/tools/ephemeral-runner/coverageHarvest.js';
import { evaluateReleaseReadiness } from '../src/tools/evaluateReleaseGate.js';
import { auditSecurityStigOwasp, loadCachedFileLines } from '../src/tools/security-auditor.js';
import {
  auditTestPyramidGaps,
  findOrphanSourceFiles,
  findUntestedApiEndpoints,
  findUntestedUiViews,
} from '../src/tools/test-pyramid-auditor.js';
import { detectCompanionMcps } from '../src/utils/companionMcpDetector.js';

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

describe('Ola 1B Diff & Branch Coverage Closure — CLI, Config, Connector, JUnit & Companions', () => {
  it('covers normalizeEnvLangInput, parseJsonOrJsonc escapes/slashes/unterminated, and non-record companion JSON', () => {
    expect(normalizeEnvLangInput('   ')).toBeUndefined();
    expect(normalizeEnvLangInput('auto')).toBe('auto');
    expect(parseJsonOrJsonc('{"a":"x\\"y","b":1,}')).toEqual({ a: 'x"y', b: 1 });
    expect(() => parseJsonOrJsonc('{"a":"unterminated')).toThrow();
    expect(() => parseJsonOrJsonc('{"a": 1 / 2}')).toThrow();
    expect(parseJsonOrJsonc('{"a":1}/* unclosed')).toEqual({ a: 1 });

    const home = makeTempDir('qa11x-comp-arr-');
    writeTree(home, { '.cursor/mcp.json': '["not-an-object"]\n' });
    const comp = detectCompanionMcps(home, 'linux');
    expect(comp.detected_any).toBe(false);
  });

  it('covers Goose indented/non-colon lines, OpenCode legacy mcp.servers migration/uninstall, orphan connector markers & JUnit numeric entities', () => {
    const home = makeTempDir('qa11x-goose-opencode-');
    writeTree(home, {
      '.config/goose/config.yaml': [
        'GOOSE_MODEL: gpt-5',
        '  indented_line: true',
        'extensions_extra: value',
        'extensions: {} # comment',
      ].join('\n'),
      '.config/opencode/opencode.json': JSON.stringify(
        {
          mcp: {
            servers: {
              'qa-11x': { type: 'local', command: ['npx', '-y', '@sinfallas/mcp-qa-11x@3.19.0'] },
            },
          },
        },
        null,
        2
      ),
    });

    const gooseRes = runMcpConfigCli(['--install', '--client', 'goose'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(gooseRes.exitCode).toBe(0);
    const cfgRes = runMcpConfigCli(['--install', '--client', 'opencode'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(cfgRes.exitCode).toBe(0);
    const updatedOpenCode = JSON.parse(
      fs.readFileSync(path.join(home, '.config/opencode/opencode.json'), 'utf8')
    ) as { mcp: Record<string, unknown> };
    expect(updatedOpenCode.mcp.servers).toBeUndefined();
    expect(updatedOpenCode.mcp['qa-11x']).toBeDefined();

    // Seed OpenCode legacy mcp.servers with qa-11x + sibling server, and Goose with indented lines -> uninstall preserves sibling
    writeTree(home, {
      '.config/opencode/opencode.json': JSON.stringify(
        {
          mcp: {
            servers: {
              'qa-11x': { type: 'local', command: ['npx'] },
              other: { type: 'local', command: ['node'] },
            },
          },
        },
        null,
        2
      ),
    });
    const unRes = runUninstallCli(['--scope', 'global', '--no-backup'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(unRes.exitCode).toBe(0);
    const afterUn = JSON.parse(
      fs.readFileSync(path.join(home, '.config/opencode/opencode.json'), 'utf8')
    ) as { mcp: { servers?: Record<string, unknown> } };
    expect(afterUn.mcp.servers?.other).toBeDefined();
    expect(afterUn.mcp.servers?.['qa-11x']).toBeUndefined();

    // Orphan start marker only in global connector -> emptyDocument fallback
    const connHome = makeTempDir('qa11x-orphan-conn-');
    writeTree(connHome, {
      '.claude/CLAUDE.md': '<!-- QA_11X_MCP_CONNECTOR_START -->\n',
    });
    const syncRes = syncGlobalAgentConnectors(connHome);
    expect(syncRes.some((r) => r.updated)).toBe(true);

    // JUnit out-of-range & surrogate numeric entities preserve original entity text safely
    const junit = parseJunitXmlReport(
      '<testsuite tests="1"><testcase name="bad &#x110000; &#0; &#xD800; &#65; ok"/></testsuite>',
      {}
    );
    expect(junit.cases[0]?.name).toContain('&#x110000;');
    expect(junit.cases[0]?.name).toContain('A');
  });
});

describe('Ola 1B Diff & Branch Coverage Closure — Security, Vibe, Pyramid, Coverage & Release Gate', () => {
  it('covers SARIF outside-root guard, line-0 workflow uses, SSR early-return/inline-close, RUN env, npx -p=, vibe edges, and release gate enforce=false', async () => {
    const dir = makeTempDir('qa11x-sec-diff-cov-');
    writeTree(dir, {
      '.github/workflows/bare.yml': 'uses: actions/checkout@v4\n',
      'package.json': JSON.stringify({ name: 'demo', dependencies: { nuxt: '3.15.0' } }),
      'Dockerfile': 'FROM node:22-alpine@sha256:abc\nRUN env CI=true pnpm install\nUSER 1000\n',
      '.mcp.json': JSON.stringify({
        mcpServers: { bad: { command: 'npx', args: ['-p=evil-pkg', 'evil-pkg'] } },
      }),
      'nuxt.config.ts': 'export default defineNuxtConfig({});\n',
      'src/pages/Safe.vue': [
        '<script setup>',
        'if (!import.meta.client) return;',
        'window.scrollTo(0, 0);',
        '</script>',
      ].join('\n'),
      'src/pages/InlineClose.vue': [
        '<script setup>',
        'const x = 1;',
        'window.location.reload()</script>',
      ].join('\n'),
      'reports/ext.sarif': JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'trivy' } },
            results: [
              {
                ruleId: 'EXT-OUTSIDE',
                level: 'error',
                message: { text: 'outside' },
                locations: [{ physicalLocation: { artifactLocation: { uri: '../outside.ts' }, region: { startLine: 1 } } }],
              },
            ],
          },
        ],
      }),
      'sql/views.sql': [
        '-- qa-11x-ignore: VIBE-SEC-004: short',
        'CREATE VIEW v_short AS SELECT 1;',
      ].join('\n'),
      'src/types/webhook.d.ts': 'export interface StripeWebhookEvent { id: string; }\n',
      'src/db/session.ts': "export const setTenant = () => 'SET LOCAL app.current_tenant_id = $1';\n",
      'src/actions/malformed.ts': [
        "'use server';",
        'export async function declOnly(x: string): Promise<void>;',
        'export async function unterminatedStr(x = "abc',
      ].join('\n'),
      'src/actions/comment_inline.tsx': [
        'export function EmptyInline() {',
        '  async function realInline() {',
        "    'use server';",
        '    return 1;',
        '  }',
        '  return realInline;',
        '}',
        'async function unclosedInline() {',
        '  // only comment without closing brace',
      ].join('\n'),
      'TestResults/empty-guid/.keep': '',
    });

    expect(loadCachedFileLines(dir, '../outside.ts', new Map())).toEqual([]);

    const secRes = await auditSecurityStigOwasp(dir, { ingestExternalSarif: true });
    expect(secRes.findings.some((f) => f.rule_id === 'QA-DOCKER-LOCK-01')).toBe(true);
    expect(secRes.findings.some((f) => f.rule_id === 'SEC-17')).toBe(true);
    expect(secRes.findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01' && f.file.endsWith('InlineClose.vue'))).toBe(true);
    expect(secRes.findings.some((f) => f.rule_id === 'QA-SSR-HYDRATION-01' && f.file.endsWith('Safe.vue'))).toBe(false);

    const vibeRes = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: dir });
    expect(vibeRes.findings.some((f) => f.file.endsWith('views.sql'))).toBe(true);
    expect(vibeRes.findings.some((f) => f.file.endsWith('webhook.d.ts'))).toBe(false);

    const harvested = harvestCoverageReports(dir);
    expect(harvested).toEqual([]);

    const gateRes = evaluateReleaseReadiness({
      workspaceRoot: dir,
      enforce: false,
      junitXmlContent: '<testsuite tests="1"><testcase name="ok"/></testsuite>',
    });
    expect(gateRes.dryRun).toBe(true);
  });

  it('covers Karate headerless .feature, delimited view token retry, ORM parity missing migrations, and comment strippers', async () => {
    const dir = makeTempDir('qa11x-pyr-edges-');
    writeTree(dir, {
      'pyproject.toml': '[tool.pytest.ini_options]\naddopts = "--cov-fail-under=95"\n',
      'src/models.py': 'class Account(Base):\n    __tablename__ = "accounts"\n',
      '.agents/scripts/verify_alembic_orm_parity.py': '# parity script\n',
      'src/api/routes.py': '@app.get("/api/v1/orders")\ndef list_orders():\n    return []\n',
      'test/orders.feature': "Given path '/api/v1/orders'\nWhen method get\nThen status 200\n",
      'src/views/OrdersDashboard.vue': '<template><main>ok</main></template>\n',
      'tests/OrdersDashboard.unit.ts': "import OrdersDashboard from '../src/views/OrdersDashboard.vue';\nvoid OrdersDashboard;\n",
      'test/ui_business.feature': 'Feature: UI\nScenario: myordersdashboard and OrdersDashboard\n',
      'e2e/orders.e2e.ts': "test('myordersdashboard then OrdersDashboard renders', async () => {});\n",
    });

    const files = [
      'pyproject.toml',
      'src/models.py',
      '.agents/scripts/verify_alembic_orm_parity.py',
      'src/api/routes.py',
      'test/orders.feature',
      'src/views/OrdersDashboard.vue',
      'tests/OrdersDashboard.unit.ts',
      'test/ui_business.feature',
      'e2e/orders.e2e.ts',
    ];
    expect(findUntestedApiEndpoints(dir, files)).toEqual([]);
    expect(findUntestedUiViews(dir, files)).toEqual([]);

    const pyr = await auditTestPyramidGaps(dir);
    const l4 = pyr.layers_audit.find((l) => l.layer_number === 4);
    expect(l4?.status).toBe('PARTIAL');

    // Inventory branches: NestJS object @Controller (version + no-version), Koa/Hono prefixes, Karate Outline/Template/host-only url, Python corpus import & mcp-server scope
    const invDir = makeTempDir('qa11x-inv-branches-');
    writeTree(invDir, {
      'src/orders.controller.ts': "@Controller({ path: 'orders', version: 'v2' })\nclass C {\n  @Get('')\n  list() {}\n  @Post('/create')\n  create() {}\n}\n",
      'src/plain.controller.ts': "@Controller({ path: 'plain' })\nclass P {\n  @Get('/')\n  get() {}\n}\n",
      'src/koa.ts': "const r = router.prefix('/koa');\nr.get('/ping', fn);\n",
      'src/hono.ts': "const h = app.basePath('/hono');\nh.get('/ok', fn);\n",
      'test/api.feature': [
        'Feature: API',
        'Background:',
        "  * url 'http://localhost:8080'",
        'Scenario without colon ignored',
        'Scenario Outline: create',
        "  Given path '/v2/orders/create'",
        '  When method post',
        'Scenario Template: list',
        "  Given url 'http://localhost:8080/v2/orders'",
        '  When method get',
        'Scenario: plain and koa and hono',
        "  Given path '/plain'",
        "  And path '/koa/ping'",
        "  And path '/hono/ok'",
        '  When method get',
      ].join('\n'),
      'mcp-server/example/src/demo.ts': 'export const d = 1;\n',
      'mcp-server/src/util.ts': 'export const u = 1;\n',
      'tests/root.unit.ts': "import { u } from '../mcp-server/src/util';\nvoid u;\n",
      'src/py_helper.py': 'def helper(): return 1\n',
      'tests/test_py_group.py': 'from src.py_helper import helper\nassert helper() == 1\n',
    });
    const invFiles = [
      'src/orders.controller.ts',
      'src/plain.controller.ts',
      'src/koa.ts',
      'src/hono.ts',
      'test/api.feature',
      'mcp-server/example/src/demo.ts',
      'mcp-server/src/util.ts',
      'tests/root.unit.ts',
      'src/py_helper.py',
      'tests/test_py_group.py',
    ];
    expect(findUntestedApiEndpoints(invDir, invFiles)).toEqual([]);
    const invOrphans = findOrphanSourceFiles(invDir, invFiles, ['node-backend', 'python']);
    expect(invOrphans.some((o) => o.source_file === 'src/py_helper.py')).toBe(false);
    expect(invOrphans.some((o) => o.source_file === 'mcp-server/example/src/demo.ts')).toBe(true);

    // Comment strippers & UI component classifier branches in certifyFrameworkParity.ts
    expect(stripPhpCommentsPreserveLines("<?php /* unclosed\n$a = 'x\\'y'; // c\n# hash\n")).toContain('<?php');
    expect(stripJsCommentsPreserveLines('<!-- unclosed\n/* blk */ const s = `a`; // ln\n')).toBeDefined();
    expect(isMultiFrameworkUiComponent('Card.svelte')).toBe(true);
    expect(isMultiFrameworkUiComponent('App.component.ts')).toBe(true);
    expect(isMultiFrameworkUiComponent('useAuth.ts')).toBe(false);
    expect(isMultiFrameworkUiComponent('types.d.ts')).toBe(false);
  });
});

describe('Ola 1B Diff & Branch Coverage Closure — Ecosystem Extractors & Correlator', () => {
  it('covers Django CBV verbs, Flask add_url_rule, FastAPI add_api_route, Python relative imports, unclosed useFetch generic, schema/enum extractors, and multi-consumer drift anchor', () => {
    const root = makeTempDir('qa11x-eco-branch-');
    writeTree(root, {
      'py-api/app/main.py': [
        'from .routers import items as items_mod',
        'from .routers.legacy import bp as legacy_bp',
        'app.include_router(items_mod.router, prefix="/api/v1")',
        'app.register_blueprint(legacy_bp, url_prefix="/legacy")',
        'app.add_api_route("/api/v1/health", health, methods=["GET", "POST"])',
        'app.add_url_rule("/legacy/ping", "ping")',
        'urlpatterns = [path("cbv/", include("app.cbv_urls"))]',
      ].join('\n'),
      'py-api/app/routers/items.py': [
        'from enum import StrEnum',
        'from pydantic import BaseModel, Field',
        'class OrderStatus(StrEnum):',
        '    # comment',
        '    OPEN = "open"',
        '    CLOSED = "closed"',
        'class OrderModel(BaseModel):',
        '    __tablename__ = "orders"',
        '    id: int = Field(...)',
        '    note: Optional[str] = None',
        '    tag: str = Field(default="x")',
        '    code: str = mapped_column(String)',
        '    owner = relationship("User")',
        '@router.get("/items")',
        'def list_items(): return []',
      ].join('\n'),
      'py-api/app/routers/legacy.py': '@bp.route("/old", methods=["DELETE"])\ndef old(): return ""\n',
      'py-api/app/cbv_urls.py': [
        'from django.urls import path',
        'from . import views',
        'urlpatterns = [path("orders/", views.OrderView.as_view())]',
      ].join('\n'),
      'py-api/app/views.py': [
        'class OrderView(APIView):',
        '    def post(self, request):',
        '        return None',
        '    async def delete(self, request):',
        '        return None',
      ].join('\n'),
      'php-api/app/Models/Invoice.php': [
        '<?php',
        'enum InvoiceState: string {',
        "    case DRAFT = 'draft';",
        "    case PAID = 'paid';",
        '}',
        'class Invoice extends Model {',
        "    protected $table = 'invoices';",
        "    protected $fillable = ['id', 'amount'];",
        '    public function owner() { return $this->belongsTo(User::class); }',
        '}',
      ].join('\n'),
      'web-a/src/api.ts': [
        'export enum ThemeMode {',
        '  LIGHT = "light",',
        '  DARK,',
        '}',
        'export type RoleKind = "admin" | "viewer";',
        "export const broken = () => useFetch<BrokenGeneric('/api/v1/broken');",
      ].join('\n'),
    });

    const pyProj: DiscoveredProject = {
      slug: 'py-api',
      name: 'py-api',
      relativePath: 'py-api',
      absPath: path.join(root, 'py-api'),
      role: 'api',
      stacks: ['fastapi', 'python'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const pyProv = extractProjectProviderArtifacts(pyProj);
    const pySigs = pyProv.endpoints.map((e) => `${e.method} ${e.normalized_path}`);
    expect(pySigs).toContain('POST /cbv/orders');
    expect(pySigs).toContain('DELETE /cbv/orders');
    expect(pySigs).toContain('GET /api/v1/health');
    expect(pySigs).toContain('GET /legacy/ping');
    const pySchemas = extractSchemasAndEnums(pyProj, pyProv.models);
    expect(pySchemas.enums.some((e) => e.name === 'OrderStatus')).toBe(true);

    const phpProj: DiscoveredProject = {
      slug: 'php-api',
      name: 'php-api',
      relativePath: 'php-api',
      absPath: path.join(root, 'php-api'),
      role: 'api',
      stacks: ['php'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const phpSchemas = extractSchemasAndEnums(phpProj, [
      {
        project_slug: 'php-api',
        name: 'Invoice',
        kind: 'php-model',
        file: 'app/Models/Invoice.php',
        line: 6,
      },
    ]);
    expect(phpSchemas.models.some((m) => m.name === 'Invoice' && m.table_name === 'invoices')).toBe(true);

    const webProj: DiscoveredProject = {
      slug: 'web-a',
      name: 'web-a',
      relativePath: 'web-a',
      absPath: path.join(root, 'web-a'),
      role: 'web',
      stacks: ['react-frontend'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    const webCons = extractProjectConsumerArtifacts(webProj, []);
    expect(webCons.consumerCalls).toEqual([]);
    const webSchemas = extractSchemasAndEnums(webProj, []);
    expect(webSchemas.enums.some((e) => e.name === 'ThemeMode')).toBe(true);

    // Multi-consumer URL conflict with non-localhost URLs triggers pickCrossProjectDriftAnchor
    const makeWebRec = (slug: string, url: string): ProjectAnalysisRecord => ({
      slug,
      name: slug,
      relative_path: slug,
      role: 'web',
      stacks: ['react-frontend'],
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
      models: [],
      enums: [],
      consumer_calls: [],
      ui_views: [],
      env_vars: [
        {
          project_slug: slug,
          key: 'VITE_API_URL',
          source: 'env_file',
          env_file_kind: 'example',
          category: 'url_or_endpoint',
          sanitized_sample: url,
          file: '.env.example',
          line: 1,
        },
      ],
      realtime_channels: [],
      async_jobs: [],
      external_integrations: [],
    });
    const corr = correlateEcosystemContracts(
      [
        makeWebRec('web-a', 'https://api-a.example.com'),
        makeWebRec('web-b', 'https://api-b.example.com'),
        makeWebRec('web-c', 'https://api-a.example.com'),
      ],
      50
    );
    expect(
      corr.findings.ENV_CONFIG_DRIFT.some(
        (d) => d.kind === 'BASE_URL_DRIFT' && d.project_slug === 'web-b'
      )
    ).toBe(true);

    // Deep contract checks: MISSING_ERROR_HANDLING, UNHANDLED_PAGINATION_ENVELOPE, PAYLOAD_SCHEMA_DRIFT
    const apiRec: ProjectAnalysisRecord = {
      ...makeWebRec('api-svc', 'https://api.example.com'),
      role: 'api',
      stacks: ['fastapi'],
      env_vars: [],
      endpoints: [
        {
          project_slug: 'api-svc',
          method: 'POST',
          path: '/api/v1/items',
          normalized_path: '/api/v1/items',
          framework: 'fastapi',
          source_kind: 'code',
          file: 'app/main.py',
          line: 10,
          request_model: 'ItemCreate',
          response_model: 'ItemOut',
        },
        {
          project_slug: 'api-svc',
          method: 'GET',
          path: '/api/v1/items',
          normalized_path: '/api/v1/items',
          framework: 'fastapi',
          source_kind: 'code',
          file: 'app/main.py',
          line: 20,
          query_params: ['page', 'limit'],
        },
      ],
      models: [
        {
          project_slug: 'api-svc',
          name: 'ItemCreate',
          kind: 'python-model',
          file: 'app/schemas.py',
          line: 1,
          fields: [
            { name: 'title', type: 'str', required: true },
            { name: 'sku', type: 'str', required: true },
          ],
        },
        {
          project_slug: 'api-svc',
          name: 'ItemOut',
          kind: 'python-model',
          file: 'app/schemas.py',
          line: 10,
          fields: [{ name: 'id', type: 'int', required: true }],
        },
      ],
    };
    const deepWebRec: ProjectAnalysisRecord = {
      ...makeWebRec('web-deep', 'https://api.example.com'),
      env_vars: [],
      consumer_calls: [
        {
          project_slug: 'web-deep',
          channel: 'web',
          method: 'POST',
          raw_url: '/api/v1/items',
          normalized_path: '/api/v1/items',
          client_kind: 'fetch',
          is_external: false,
          file: 'src/items.ts',
          line: 5,
          request_type_arg: 'ItemCreate',
          response_type_arg: 'ItemOut',
          has_error_handling: false,
        },
        {
          project_slug: 'web-deep',
          channel: 'web',
          method: 'GET',
          raw_url: '/api/v1/items',
          normalized_path: '/api/v1/items',
          client_kind: 'fetch',
          is_external: false,
          file: 'src/items.ts',
          line: 12,
          reads_pagination_envelope: false,
        },
      ],
      models: [
        {
          project_slug: 'web-deep',
          name: 'ItemCreate',
          kind: 'ts-type-or-schema',
          file: 'src/types.ts',
          line: 1,
          fields: [{ name: 'title', type: 'string', required: true }],
        },
        {
          project_slug: 'web-deep',
          name: 'ItemOut',
          kind: 'ts-type-or-schema',
          file: 'src/types.ts',
          line: 5,
          fields: [{ name: 'id', type: 'string', required: true }],
        },
      ],
    };
    const deepCorr = correlateEcosystemContracts([apiRec, deepWebRec], 50, true);
    expect(
      deepCorr.findings.UNHANDLED_PAGINATION_OR_ERROR_CONTRACT.some(
        (f) => f.kind === 'MISSING_ERROR_HANDLING'
      )
    ).toBe(true);
    expect(
      deepCorr.findings.UNHANDLED_PAGINATION_OR_ERROR_CONTRACT.some(
        (f) => f.kind === 'UNHANDLED_PAGINATION_ENVELOPE'
      )
    ).toBe(true);
    expect(deepCorr.findings.PAYLOAD_SCHEMA_DRIFT.length).toBeGreaterThan(0);

    // Actix Rust attributes & Flutter Dio HTTP call extraction branches
    const actix = extractRustRoutes('#[post("/api/v1/actix")]\nasync fn create() {}', 'src/actix.rs');
    expect(actix).toHaveLength(1);
    const flutterCalls = extractFlutterHttpCalls(
      [
        "await dio.get('/api/v1/orders');",
        "await client.post('api/v1/orders');",
        "await _dio.delete('/health');",
        "await dio.get('/static/page');",
        'dio.get;',
      ].join('\n'),
      'lib/api.dart'
    );
    expect(flutterCalls.map((c) => `${c.verb} ${c.url}`)).toEqual([
      'GET /api/v1/orders',
      'POST /api/v1/orders',
      'DELETE /health',
    ]);
  });

  it('covers PHP Laravel/Symfony route branches, TS/Python/PHP schema extractors, and endpoint normalizer', () => {
    const phpRoutes = extractPhpRoutesEnhanced(
      [
        '<?php',
        "Route::prefix('v1')->group(function () {",
        "  Route::match(['get', 'post'], '/ping', fn() => 'ok');",
        "  Route::match(['bad'], '/fallback', fn() => 'ok');",
        "  Route::any('/any', fn() => 'ok');",
        "  Route::apiResource('items', ItemCtrl::class)->only(['index', 'store']);",
        "  Route::apiResources(['tags' => TagCtrl::class]);",
        '});',
        "#[Route(path: ['en' => '/en/orders'], methods: 'GET|POST')]",
        'final readonly class OrdersCtrl {',
        "  #[Route('/{id}', methods: ['PATCH'])]",
        '  public function patch() {}',
        "  #[Route('/empty', methods: [])]",
        '  public function empty() {}',
        "  #[Route('/str-bad', methods: 'BAD')]",
        '  public function bad() {}',
        '}',
        "#[Route('/invoke')]",
        'class InvokableCtrl { public function __invoke() {} }',
        "#[OtherAttr('/skip')]",
        'class Skip {}',
        "#[Route('/standalone')]",
        'function standaloneFn() {}',
      ].join('\n'),
      'routes/api.php'
    );
    expect(phpRoutes.some((r) => r.path.includes('/v1/ping') && r.verb === 'POST')).toBe(true);
    expect(phpRoutes.some((r) => r.path.includes('/en/orders/{id}') && r.verb === 'PATCH')).toBe(true);
    expect(phpRoutes.some((r) => r.path === '/invoke')).toBe(true);

    const yamlRoutes = extractSymfonyYamlRoutes(
      [
        'ignored_no_ctrl:',
        '  path: /api/v1/orphan',
        'non_api:',
        '  path: /home',
        '  controller: HomeCtrl',
        'bad_method:',
        '  path: /api/v1/fallback',
        '  controller: FbCtrl',
        '  methods: BAD',
        'empty_val:',
        '  path:',
        '  controller: EmptyCtrl',
        'good_route:',
        '  path: /api/v1/yaml',
        '  controller: YamlCtrl',
        '  methods: [POST, DELETE]',
      ].join('\n'),
      'config/routes.yaml'
    );
    expect(yamlRoutes.some((r) => r.path === '/api/v1/yaml' && r.verb === 'DELETE')).toBe(true);
    expect(yamlRoutes.some((r) => r.path === '/api/v1/fallback' && r.verb === 'GET')).toBe(true);

    const svelteRoutes = extractFullstackJsFileRoutes(
      [
        'export const fallback = () => new Response("ok");',
        'export const GET = () => new Response("ok");',
        'export { handler as POST, type OnlyType, DELETE, alt: PATCH } from "./h";',
        'export { GET };',
        'export { unclosed',
      ].join('\n'),
      'src/routes/(group)/[[opt]]/[...slug]/+server.ts'
    );
    expect(svelteRoutes.some((r) => r.verb === '*')).toBe(true);
    expect(svelteRoutes.some((r) => r.verb === 'POST')).toBe(true);
    expect(svelteRoutes.some((r) => r.verb === 'PATCH')).toBe(true);
    expect(extractFullstackJsFileRoutes('export function GET() {}', 'src/app/route.ts')[0]?.path).toBe('/');
    expect(extractFullstackJsFileRoutes('export function GET() {}', 'src/routes/+server.ts')[0]?.path).toBe('/');
    expect(extractFullstackJsFileRoutes('export function GET() {}', 'src/other/route.ts')).toEqual([]);

    expect(normalizeEndpointPath('')).toBe('/');
    expect(normalizeEndpointPath('///')).toBe('/');
    expect(normalizeEndpointPath('users/:id/<int:pk>/{slug}')).toBe('/users/{param}/{param}/{param}');

    const root = makeTempDir('qa11x-schema-branches-');
    writeTree(root, {
      'svc/app/models.py': [
        'from enum import Enum',
        'class EmptyEnum(Enum):',
        '    pass',
        'class RichModel(Base):',
        '    """docstring"""',
        '    __tablename__ = "rich_models"',
        '    model_config = {}',
        '    user_id: int = Column(ForeignKey("users.id"))',
        '    items: list[Item] = relationship("Item")',
        '    def helper(self): return 1',
      ].join('\n'),
      'svc/app/main.py': [
        'from .pkg import router',
        'app.add_api_route("/no-methods", fn)',
        'app.add_url_rule(dynamic_path, "dyn")',
        '@app.get("/dup")',
        'def d1(): return 1',
        '@app.get("/dup")',
        'def d2(): return 2',
      ].join('\n'),
      'svc/app/pkg/__init__.py': '@router.get("/pkg-ok")\ndef ok(): return 1\n',
      'svc/src/types.ts': [
        'export interface UserDto {',
        '  readonly id: string;',
        '  note?: string;',
        '  constructor();',
        '}',
        'export const UserSchema = z.object({',
        '  id: z.string(),',
        '  opt: z.string().optional(),',
        '  notAField',
        '});',
        'export enum EdgeEnum {',
        '',
        '  123 = "bad",',
        '  EMPTY = "",',
        '  VALID = "v"',
        '}',
      ].join('\n'),
      'svc/app/Rel.php': [
        '<?php',
        'enum EmptyPhp {',
        '  // no cases',
        '}',
        'class Rel extends Model {',
        '  public function items() { return $this->hasMany(Item::class); }',
        '  public function tags() { return $this->belongsToMany(Tag::class); }',
        '}',
      ].join('\n'),
      'svc/src/empty.ts': 'export enum EmptyTs {\n}\nexport type SingleUnion = "only";\n',
      'svc/prisma/schema.prisma': [
        'model Order {',
        '  // comment line',
        '  @@map("orders")',
        '  id Int @id',
        '  note String?',
        '  user User @relation(fields: [userId], references: [id])',
        '  items Item[] @relation("order_items")',
        '}',
        'enum OrderState {',
        '  OPEN',
        '  CLOSED',
        '}',
        'enum EmptyPrismaEnum {',
        '  // empty',
        '}',
      ].join('\n'),
    });

    const svcProj: DiscoveredProject = {
      slug: 'svc',
      name: 'svc',
      relativePath: 'svc',
      absPath: path.join(root, 'svc'),
      role: 'api',
      stacks: ['fastapi', 'node-backend', 'php'],
      manifestFiles: [],
      hasOpenApi: false,
    };
    extractProjectProviderArtifacts(svcProj);
    const enriched = extractSchemasAndEnums(svcProj, [
      { project_slug: 'svc', name: 'RichModel', kind: 'python-model', file: 'app/models.py', line: 4 },
      { project_slug: 'svc', name: 'UserDto', kind: 'ts-type-or-schema', file: 'src/types.ts', line: 1 },
      { project_slug: 'svc', name: 'UserSchema', kind: 'ts-type-or-schema', file: 'src/types.ts', line: 6 },
      { project_slug: 'svc', name: 'Rel', kind: 'php-model', file: 'app/Rel.php', line: 5 },
      { project_slug: 'svc', name: 'UnknownKind', kind: 'other', file: 'app/models.py', line: 1 },
    ]);
    expect(enriched.models.some((m) => m.name === 'RichModel' && m.table_name === 'rich_models')).toBe(true);
    expect(enriched.models.some((m) => m.name === 'UserSchema' && (m.fields?.length ?? 0) >= 2)).toBe(true);
    expect(enriched.models.some((m) => m.name === 'Rel' && (m.relations?.length ?? 0) === 2)).toBe(true);
  });

  it('closes per-file diff branches across mcp-config, uninstall, fastify, polyglot, clean-workspace, astFlowTracer, coverageHarvest & inventory', async () => {
    // 1. mcp-config Goose (section followed by top-level key + empty line inside existing qa-11x block) & uninstall edge branches
    const home = makeTempDir('qa11x-goose-diff-');
    writeTree(home, {
      '.config/goose/config.yaml': [
        'extensions: { }',
        '  qa-11x:',
        '    enabled: true',
        '',
        '    timeout: 300',
        'TAIL_SETTING: keep_me',
      ].join('\n'),
      '.config/opencode/opencode.json': JSON.stringify({ mcp: 'not-an-object' }),
    });
    expect(runMcpConfigCli(['--install', '--client', 'goose'], { homeDir: home, platform: 'linux' }).exitCode).toBe(0);

    writeTree(home, {
      '.config/goose/config.yaml': ['extensions: # comment', 'extensions: inline_val'].join('\n'),
      '.config/opencode/opencode.json': JSON.stringify({
        mcp: { servers: { only_other: { type: 'local' } } },
      }),
    });
    expect(runUninstallCli(['--scope', 'global', '--no-backup'], { homeDir: home, platform: 'linux' }).exitCode).toBe(0);
    writeTree(home, {
      '.config/opencode/opencode.json': JSON.stringify({ mcp: 'scalar' }),
    });
    expect(runUninstallCli(['--scope', 'global', '--no-backup'], { homeDir: home, platform: 'linux' }).exitCode).toBe(0);

    // 2. certifyFastifyParity: inline plugin with typed parameter list
    const fastifyDir = makeTempDir('qa11x-fastify-bare-');
    writeTree(fastifyDir, {
      'src/server.ts': "import Fastify from 'fastify';\nconst app = Fastify();\napp.register(async (srv) => { srv.get('/api/v1/bare', fn); });\n",
    });
    const fastifyRes = extractFastifyRoutesWithHandled(fastifyDir, [path.join(fastifyDir, 'src/server.ts')]);
    expect(fastifyRes.routes.some((r) => r.path === '/api/v1/bare')).toBe(true);

    // 3. certifyFrameworkParity: C# /abs, Java spaced/unterminated/no-class/no-verb, Rust dual nest
    expect(
      extractDotnetRoutes('[Route("api/v1")] class C { [HttpGet("/abs-root")] public void A() {} }', 'C.cs')
        .map((r) => r.path)
    ).toContain('/abs-root');
    const javaNoClass = extractJavaSpringRoutes(
      [
        '@RequestMapping ( value = "/noclass", method = RequestMethod.GET )',
        '@GetMapping',
        '@GetMapping({"/arr"})',
        '@GetMapping(value = CONST_PATH)',
        '@GetMapping("unterminated',
        '@RequestMapping("/no-verb")',
      ].join('\n'),
      'NoClass.java'
    );
    expect(javaNoClass.some((r) => r.path.includes('/noclass'))).toBe(true);
    expect(javaNoClass.some((r) => r.path.includes('/arr'))).toBe(true);
    const rustDual = extractRustRoutes(
      'Router::new().nest("/a", Router::new().nest("/b", Router::new().route("/x", get(h))))',
      'src/lib.rs'
    );
    expect(rustDual.some((r) => r.path === '/a/b/x')).toBe(true);

    // 4. clean-workspace: container & network lines with empty name + blank line
    const cleanDir = makeTempDir('qa11x-clean-br-');
    const mockExec = ((_bin: string, args: readonly string[]) => {
      if (args[0] === 'ps') return `\ncid1||exited|${cleanDir}|p1\n`;
      if (args[0] === 'network' && args[1] === 'ls') return `\nnet1||p1|${cleanDir}\n`;
      return '';
    }) as unknown as typeof execFileSync;
    const clRes = await cleanWorkspace11x(cleanDir, true, false, { execFileSyncFn: mockExec });
    expect(clRes.found_containers?.[0]).toBe('cid1(cid1)');
    expect(clRes.found_networks?.[0]).toBe('net1(net1)');

    // 5. astFlowTracer: BFS maxHops + maxFlows truncation (26+ edges)
    const traceWs = makeTempDir('qa11x-trace-br-');
    writeTree(traceWs, {
      'web/.graphs/graph.json': JSON.stringify({
        nodes: [
          { id: 'n0', source_file: 'src/f0.ts' },
          { id: 'n1', source_file: 'src/f1.ts' },
          { id: 'n2', source_file: 'src/f2.ts' },
          { id: 'n3', source_file: 'src/f3.ts' },
          { id: 'n4', source_file: 'src/f4.ts' },
        ],
        links: [
          { source: 'n1', target: 'n0' },
          { source: 'n2', target: 'n1' },
          { source: 'n3', target: 'n2' },
          { source: 'n4', target: 'n3' },
        ],
      }),
    });
    const baseRec = (slug: string, role: 'web' | 'api'): ProjectAnalysisRecord => ({
      slug,
      name: slug,
      relative_path: slug,
      role,
      stacks: [role === 'web' ? 'react-frontend' : 'fastapi'],
      manifest_files: [],
      api_docs: { status: 'none', static_spec_files: [], runtime_frameworks: [], evidence: [] },
      graph: {
        status: role === 'web' ? 'BUILT' : 'SKIPPED_BUILD_DISABLED',
        graph_dir_rel: `${slug}/.graphs`,
        graph_json_rel: `${slug}/.graphs/graph.json`,
        graph_report_rel: '',
        graph_exists: role === 'web',
        report_exists: false,
        nodes_count: 5,
        links_count: 4,
        communities_count: 0,
        communities: [],
        cycles: [],
        file_cycles: [],
        god_modules: [],
        top_hub_nodes: [],
      },
      api_base_prefixes: [],
      endpoints: [],
      models: [],
      enums: [],
      consumer_calls: [],
      ui_views: [],
      env_vars: [],
      realtime_channels: [],
      async_jobs: [],
      external_integrations: [],
    });
    const manyEdges: IntegrationEdge[] = Array.from({ length: 52 }, (_, idx) => ({
      consumer_slug: 'web',
      consumer_channel: 'web',
      provider_slug: 'api',
      method: 'GET',
      normalized_path: `/api/v1/e${idx}`,
      consumer_location: 'web/src/f0.ts:L1',
      provider_location: 'api/app.py:L1',
    }));
    const flows = traceEcosystemFunctionalFlows(
      traceWs,
      [baseRec('web', 'web'), baseRec('api', 'api')],
      manyEdges,
      'deep'
    );
    expect(flows).toHaveLength(50);

    // 6. consumerExtractor, dotnetExtractor, polyglotExtractors & contractCorrelator edges
    const ecoDir = makeTempDir('qa11x-eco-br2-');
    writeTree(ecoDir, {
      'web/src/spaced.ts': [
        "export const a = () => useFetch <Resp> ('/api/v1/spaced');",
        'export const b = (u: string) => useFetch<Resp>(u);',
      ].join('\n'),
      'dotnet/Controllers/OrdersController.cs': [
        '[Route("api/[controller]")]',
        'public class OrdersController {',
        '  [HttpGet("~/root-override")]',
        '  public IActionResult Root() => Ok();',
        '}',
      ].join('\n'),
      'java/Ctrl.java': [
        '@RestController',
        '@RequestMapping("/api/v1")',
        '@RequestMapping("/ignored-second")',
        'public class Ctrl {',
        '  @GetMapping(123)',
        '  public void a() {}',
        '  @GetMapping("unterminated)',
        '  public void b() {}',
        '}',
      ].join('\n'),
    });
    const wCons = extractProjectConsumerArtifacts(
      { slug: 'web', name: 'web', relativePath: 'web', absPath: path.join(ecoDir, 'web'), role: 'web', stacks: ['react-frontend'], manifestFiles: [], hasOpenApi: false },
      []
    );
    expect(wCons.consumerCalls.some((c) => c.normalized_path === '/api/v1/spaced')).toBe(true);
    const dnProv = extractProjectProviderArtifacts({
      slug: 'dotnet', name: 'dotnet', relativePath: 'dotnet', absPath: path.join(ecoDir, 'dotnet'),
      role: 'api', stacks: ['dotnet'], manifestFiles: [], hasOpenApi: false,
    });
    expect(dnProv.endpoints.some((e) => e.normalized_path === '/root-override')).toBe(true);
    extractProjectProviderArtifacts({
      slug: 'java', name: 'java', relativePath: 'java', absPath: path.join(ecoDir, 'java'),
      role: 'api', stacks: ['java'], manifestFiles: [], hasOpenApi: false,
    });

    const apiPortRec: ProjectAnalysisRecord = {
      ...baseRec('api', 'api'),
      env_vars: [
        { project_slug: 'api', key: 'PORT', source: 'env_file', env_file_kind: 'example', category: 'port_or_host', sanitized_sample: '8000', file: '.env.example', line: 1 },
      ],
    };
    const webTie1: ProjectAnalysisRecord = {
      ...baseRec('web-1', 'web'),
      env_vars: [
        { project_slug: 'web-1', key: 'VITE_API_URL_B', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:9999', file: '.env.example', line: 1 },
        { project_slug: 'web-1', key: 'VITE_API_URL_A', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:9999', file: '.env.example', line: 2 },
      ],
    };
    const webTie2: ProjectAnalysisRecord = {
      ...baseRec('web-2', 'web'),
      env_vars: [
        { project_slug: 'web-2', key: 'VITE_API_URL_A', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:8000', file: '.env.example', line: 1 },
      ],
    };
    const portCorr = correlateEcosystemContracts([apiPortRec, webTie1, webTie2], 50, false);
    expect(portCorr.findings.ENV_CONFIG_DRIFT.some((d) => d.kind === 'BASE_URL_DRIFT')).toBe(true);
    const singleMismatch = correlateEcosystemContracts([apiPortRec, webTie1], 50, false);
    expect(singleMismatch.findings.ENV_CONFIG_DRIFT.some((d) => d.kind === 'BASE_URL_DRIFT')).toBe(true);
    const tieConsumers: ProjectAnalysisRecord[] = [
      {
        ...baseRec('web-a', 'web'),
        env_vars: [
          { project_slug: 'web-a', key: 'VITE_API_URL', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:9001', file: '.env.example', line: 1 },
          { project_slug: 'web-a', key: 'VITE_API_URL', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:9002', file: '.env.local', line: 1 },
          { project_slug: 'web-a', key: 'VITE_API_BASE', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:9001', file: '.env.example', line: 2 },
        ],
      },
      {
        ...baseRec('web-b', 'web'),
        env_vars: [
          { project_slug: 'web-b', key: 'VITE_API_URL', source: 'env_file', env_file_kind: 'example', category: 'url_or_endpoint', sanitized_sample: 'http://localhost:9002', file: '.env.example', line: 1 },
        ],
      },
    ];
    const conflictCorr = correlateEcosystemContracts(tieConsumers, 50, false);
    expect(conflictCorr.findings.ENV_CONFIG_DRIFT.some((d) => d.kind === 'BASE_URL_DRIFT')).toBe(true);

    // 7. coverageHarvest: nested subDir TestResults with distinct + tied mtimes
    const covDir = makeTempDir('qa11x-cov-sub-');
    writeTree(covDir, {
      'backend/TestResults/guid-1/coverage.cobertura.xml': '<coverage line-rate="1"/>\n',
      'backend/TestResults/guid-2/coverage.cobertura.xml': '<coverage line-rate="1"/>\n',
      'backend/TestResults/guid-3/coverage.cobertura.xml': '<coverage line-rate="1"/>\n',
    });
    const tOld = new Date(1700000000000);
    const tNew = new Date(1700000060000);
    fs.utimesSync(path.join(covDir, 'backend/TestResults/guid-1/coverage.cobertura.xml'), tOld, tOld);
    fs.utimesSync(path.join(covDir, 'backend/TestResults/guid-3/coverage.cobertura.xml'), tOld, tOld);
    fs.utimesSync(path.join(covDir, 'backend/TestResults/guid-2/coverage.cobertura.xml'), tNew, tNew);
    const harv = harvestCoverageReports(covDir);
    expect(harv.some((f) => f.includes('backend-dotnet'))).toBe(true);

    // 8. inventory: comment-only .feature, token at index 0, and nested package UI scope
    const inv2 = makeTempDir('qa11x-inv-br2-');
    writeTree(inv2, {
      'test/empty.feature': '# only comments\n',
      'apps/src/views/OrdersDashboard.vue': '<template>ok</template>\n',
      'apps/tests/grouped.unit.ts': "OrdersDashboard\nimport OrdersDashboard from '../src/views/OrdersDashboard.vue';\n",
      'test/ui.feature': 'Feature: UI\nScenario: OrdersDashboard\n',
      'e2e/o.e2e.ts': 'OrdersDashboard\n',
    });
    const inv2Files = [
      'test/empty.feature',
      'apps/src/views/OrdersDashboard.vue',
      'apps/tests/grouped.unit.ts',
      'test/ui.feature',
      'e2e/o.e2e.ts',
    ];
    expect(findUntestedApiEndpoints(inv2, inv2Files)).toEqual([]);
    expect(findUntestedUiViews(inv2, inv2Files)).toEqual([]);
  });
});
