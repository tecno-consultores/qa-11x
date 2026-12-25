// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectProjectConfig } from '../src/tools/inspect-project.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { evaluatePolyglotOrmParity } from '../src/tools/certifyPolyglotOrmParity.js';
import { extractFullstackJsFileRoutes, extractJavaSpringRoutes } from '../src/tools/certifyFrameworkParity.js';
import {
  extractLitestarRoutesFromFiles,
  isLitestarPythonCode,
  normalizeLitestarRoutePath,
} from '../src/tools/certifyLitestarParity.js';
import {
  isAstroApiRouteFile,
  isAstroLayoutFile,
  resolveAstroApiUrlPath,
  resolveRemixResourceUrlPath,
} from '../src/tools/certifyModernJsParity.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { auditTestPyramidGaps } from '../src/tools/test-pyramid-auditor.js';
import { runAnalyzeEcosystemSpecs } from '../src/tools/analyzeEcosystemSpecs.js';
import { checkBlazorRazorOrphans, checkOrphanUiComponents } from '../src/tools/certify/uiOrphans.js';
import { checkZeroOrphanApiEndpoints } from '../src/tools/certify/apiOrphans.js';

const tmpDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Wave 6 — Level-1 Frameworks & First-Class Kotlin JVM', () => {
  it('REQ-001: detects Astro config, extracts src/pages/api/** routes, checks .astro UI orphans, and audits ecosystem specs', async () => {
    const root = mkTmp('qa11x-astro-');
    writeTree(root, {
      'package.json': JSON.stringify({
        name: 'astro-app',
        dependencies: { astro: '^5.0.0' },
        scripts: { typecheck: 'astro check' },
      }),
      'astro.config.mjs': 'export default { output: "server" };\n',
      'src/layouts/BaseLayout.astro': '<html><slot /></html>\n',
      'src/pages/404.astro': '<h1>Not Found</h1>\n',
      'src/pages/index.astro': '---\nconst res = await fetch("/api/users/42");\n---\n<h1>Home</h1>\n',
      'src/pages/api/users/[id].ts': 'export const GET = async () => new Response("ok");\nexport async function DELETE() { return new Response("gone"); }\n',
      'src/pages/api/docs/[...slug].ts': 'export const ALL = async () => new Response("all"); // api-parity-ignore\n',
      'tests/index.unit.ts': 'import Index from "../src/pages/index.astro";\nexport { Index };\n',
    });

    const inspect = await inspectProjectConfig(root);
    expect(inspect.detected_stacks).toContain('react-frontend');
    expect(inspect.detected_stacks).toContain('node-backend');

    const extracted = extractFullstackJsFileRoutes(
      'export const GET = async () => new Response("ok");\nexport const ALL = async () => new Response("all");\n',
      'src/pages/api/users/[id].ts'
    );
    expect(extracted.map((r) => `${r.verb} ${r.path}`)).toEqual(['GET /api/users/{id}', '* /api/users/{id}']);

    const uiOutcome = checkOrphanUiComponents(root);
    expect(uiOutcome.status).toBe('PASSED');

    const apiOutcome = checkZeroOrphanApiEndpoints(root);
    expect(apiOutcome.status).toBe('FAILED');
    expect(apiOutcome.blockers.some((b) => b.includes('[DELETE] /api/users/{id}'))).toBe(true);

    const ws = mkTmp('qa11x-astro-ws-');
    writeTree(ws, {
      'web/package.json': JSON.stringify({ name: 'web', dependencies: { astro: '^5.0.0' } }),
      'web/astro.config.mjs': 'export default {};\n',
      'web/src/pages/dashboard.astro': '---\nconst r = await fetch("/api/users/1");\n---\n<div>Dashboard</div>\n',
      'web/src/pages/api/users/[id].ts': 'export const GET = async () => new Response("ok");\n',
    });
    const eco = await runAnalyzeEcosystemSpecs({
      workspaceRoot: ws,
      buildGraphs: false,
      generateSkeletons: false,
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    expect(eco.projects_summary[0]?.stacks).toContain('react-frontend');
    expect(eco.projects_summary[0]?.endpoints_count).toBeGreaterThanOrEqual(1);
  });

  it('REQ-002: detects Remix / React Router v7 resource routes and TanStack Start API routes while ignoring HTML pages and shells', async () => {
    const root = mkTmp('qa11x-remix-tanstack-');
    writeTree(root, {
      'package.json': JSON.stringify({
        name: 'modern-react',
        dependencies: { '@react-router/node': '^7.0.0', '@tanstack/react-start': '^1.0.0' },
      }),
      'react-router.config.ts': 'export default { ssr: true };\n',
      'app/root.tsx': 'export default function Root() { return null; }\n',
      'app/entry.client.tsx': 'export {};\n',
      'app/entry.server.tsx': 'export {};\n',
      'app/routes/api.orders.$id.ts': 'export async function loader() { return null; }\nexport async function action() { return null; }\n',
      'app/routes/api.page-only.tsx': 'export async function loader() { return null; }\nexport default function Page() { return null; }\n',
      'src/routes/__root.tsx': 'export default function Root() { return null; }\n',
      'src/routes/api/items.$itemId.ts': [
        'import { createAPIFileRoute } from "@tanstack/react-start/api";',
        'export const APIRoute = createAPIFileRoute("/api/items/$itemId")({',
        '  GET: async () => new Response("ok"),',
        '  POST: async () => new Response("created"),',
        '});',
      ].join('\n'),
      'src/routes/api/v2.ts': [
        'import { createFileRoute } from "@tanstack/react-router";',
        'export const Route = createFileRoute("/api/v2/health")({',
        '  server: { handlers: { GET: async () => new Response("ok") } },',
        '});',
      ].join('\n'),
      'src/components/OrderList.tsx': [
        'export function OrderList() {',
        '  void fetch("/api/orders/7");',
        '  void fetch("/api/orders/7", { method: "POST" });',
        '  void fetch("/api/items/9");',
        '  void fetch("/api/items/9", { method: "POST" });',
        '  void fetch("/api/v2/health");',
        '  return null;',
        '}',
      ].join('\n'),
      'tests/OrderList.unit.tsx': 'import { OrderList } from "../src/components/OrderList"; export { OrderList };\n',
      'tests/api.page-only.unit.tsx': 'import Page from "../app/routes/api.page-only"; export { Page };\n',
    });

    const inspect = await inspectProjectConfig(root);
    expect(inspect.detected_stacks).toContain('react-frontend');

    const uiOutcome = checkOrphanUiComponents(root);
    expect(uiOutcome.status).toBe('PASSED');

    const apiOutcome = checkZeroOrphanApiEndpoints(root);
    expect(apiOutcome.status).toBe('PASSED');
  });

  it('REQ-003: validates Drizzle ORM and TypeORM parity (nominal PASS and degraded orphan FAIL ignoring down())', () => {
    const nominal = mkTmp('qa11x-drizzle-typeorm-ok-');
    writeTree(nominal, {
      'drizzle.config.ts': 'export default { out: "./db/drizzle-migs", schema: "./src/db/schema.ts" };\n',
      'src/db/schema.ts': [
        'import { pgTable, pgSchema, serial } from "drizzle-orm/pg-core";',
        'export const users = pgTable("users", { id: serial("id") });',
        'export const audit = pgSchema("sec").table("audit_events", { id: serial("id") });',
      ].join('\n'),
      'db/drizzle-migs/0001_init.sql': 'CREATE TABLE users (id int);\nCREATE TABLE sec.audit_events (id int);\n',
      'src/entities/Invoice.entity.ts': [
        'import { Entity } from "typeorm";',
        '@Entity({ name: "invoices" })',
        'export class InvoiceEntity {}',
        '@Entity()',
        'export class PaymentOrder {}',
      ].join('\n'),
      'src/migrations/1700000000001-Init.ts': [
        'import { MigrationInterface, QueryRunner, Table } from "typeorm";',
        'export class Init1700000000001 implements MigrationInterface {',
        '  async up(queryRunner: QueryRunner): Promise<void> {',
        '    await queryRunner.createTable(new Table({ name: "invoices" }));',
        '    await queryRunner.query(`CREATE TABLE payment_order (id int)`);',
        '  }',
        '  async down(queryRunner: QueryRunner): Promise<void> {',
        '    await queryRunner.dropTable("invoices");',
        '    await queryRunner.query(`DROP TABLE payment_order`);',
        '  }',
        '}',
      ].join('\n'),
    });

    const okRes = evaluatePolyglotOrmParity(nominal);
    expect(okRes.detected).toBe(true);
    expect(okRes.blockers).toEqual([]);

    const degraded = mkTmp('qa11x-drizzle-typeorm-bad-');
    writeTree(degraded, {
      'src/db/schema.ts': 'import { pgTable } from "drizzle-orm/pg-core"; export const ghosts = pgTable("ghost_table", {});\n',
      'drizzle/0001.sql': 'CREATE TABLE other_table (id int);\n',
      'src/entities/Orphan.entity.ts': 'import { Entity } from "typeorm";\n@Entity("orphan_items")\nexport class OrphanItem {}\n',
      'src/migrations/001.ts': 'export class M implements MigrationInterface { async up(q) { await q.query("CREATE TABLE something_else (id int)"); } }\n',
    });

    const badRes = evaluatePolyglotOrmParity(degraded);
    expect(badRes.detected).toBe(true);
    expect(badRes.blockers.some((b) => b.includes('Drizzle ORM') && b.includes('ghost_table'))).toBe(true);
    expect(badRes.blockers.some((b) => b.includes('TypeORM') && b.includes('orphan_items'))).toBe(true);
  });

  it('REQ-004: detects Litestar async Python stack and extracts decorators, Controllers, and nested Routers', async () => {
    const root = mkTmp('qa11x-litestar-');
    writeTree(root, {
      'pyproject.toml': '[project]\nname = "ls-api"\ndependencies = ["litestar>=2.14"]\n[tool.mypy]\nstrict = true\n',
      'src/handlers.py': [
        'from litestar import Controller, Router, get, post, route, HttpMethod',
        '@get("/ping")',
        'async def ping() -> dict: return {"ok": True}',
        'class UsersController(Controller):',
        '    path = "/users"',
        '    @get("/{user_id:uuid}")',
        '    async def get_user(self, user_id: str) -> dict: return {}',
        '    @route("/batch", http_method=[HttpMethod.POST, "DELETE"])',
        '    async def batch(self) -> dict: return {}',
        'v1_router = Router(path="/api/v1", route_handlers=[UsersController, ping])',
      ].join('\n'),
      'frontend/src/api.ts': [
        'export const f = () => {',
        '  void fetch("/api/v1/ping");',
        '  void fetch("/api/v1/users/abc");',
        '  void fetch("/api/v1/users/batch", { method: "POST" });',
        '  void fetch("/api/v1/users/batch", { method: "DELETE" });',
        '};',
      ].join('\n'),
    });

    const inspect = await inspectProjectConfig(root);
    expect(inspect.detected_stacks).toContain('fastapi');
    expect(isLitestarPythonCode('from litestar import get')).toBe(true);
    expect(normalizeLitestarRoutePath('/users/{user_id:uuid}/{rest:path}')).toBe('/users/{user_id}/{rest:path}');

    const routes = extractLitestarRoutesFromFiles(root, [path.join(root, 'src/handlers.py')]);
    expect(routes.map((r) => `${r.verb} ${r.path}`).sort((a, b) => a.localeCompare(b))).toEqual([
      'DELETE /api/v1/users/batch',
      'GET /api/v1/ping',
      'GET /api/v1/users/{user_id}',
      'POST /api/v1/users/batch',
    ]);

    const parity = checkZeroOrphanApiEndpoints(root);
    expect(parity.status).toBe('PASSED');
  });

  it('REQ-005: extracts Blazor/Razor @page views, @code HttpClient parity, and checks bUnit UI orphans', async () => {
    const ws = mkTmp('qa11x-blazor-ws-');
    writeTree(ws, {
      'web/WebApp.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'web/Controllers/OrdersController.cs': [
        '[Route("api/[controller]")]',
        'public class OrdersController {',
        '  [HttpGet] public string List() => "ok";',
        '  [HttpPost] public string Create() => "ok";',
        '  [HttpPut] public string Replace() => "ok";',
        '  [HttpPatch] public string Patch() => "ok";',
        '  [HttpDelete] public string Remove() => "ok";',
        '}',
      ].join('\n'),
      'web/Pages/_Imports.razor': '@using System.Net.Http\n',
      'web/Pages/Orders.razor': [
        '@page "/orders"',
        '@page "/my-orders"',
        '<h1>Orders</h1>',
        '@code {',
        '  async Task Load() {',
        '    await Http.GetFromJsonAsync<string[]>("/api/orders");',
        '    await Http.PostAsJsonAsync("/api/orders", new {});',
        '    await Http.PutAsJsonAsync("/api/orders", new {});',
        '    await Http.PatchAsJsonAsync("/api/orders", new {});',
        '    await Http.DeleteAsync("/api/orders");',
        '    await Http.GetAsync(dynamicUrl);',
        '  }',
        '}',
      ].join('\n'),
      'web/Components/Badge.razor': '<span>Badge</span>\n',
      'web/Tests/OrdersTests.cs': 'public class OrdersTests { void T() { RenderComponent<Orders>(); RenderComponent<Badge>(); } }\n',
    });

    const webRoot = path.join(ws, 'web');
    expect(checkBlazorRazorOrphans(webRoot)).toEqual([]);
    expect(checkZeroOrphanApiEndpoints(webRoot).status).toBe('PASSED');

    const eco = await runAnalyzeEcosystemSpecs({
      workspaceRoot: ws,
      buildGraphs: false,
      generateSkeletons: false,
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    expect(eco.projects_summary[0]?.role).toBe('mixed');
    expect(eco.projects_summary[0]?.ui_views_count).toBeGreaterThanOrEqual(2);
    expect(eco.projects_summary[0]?.consumer_calls_count).toBeGreaterThanOrEqual(1);

    // Degraded: add orphan .razor component without bUnit test
    writeTree(webRoot, { 'Components/UnboundCard.razor': '<div>Orphan</div>\n' });
    const orphans = checkBlazorRazorOrphans(webRoot);
    expect(orphans?.some((b) => b.includes('UnboundCard.razor'))).toBe(true);
  });

  it('REQ-006 REQ-007: extracts Quarkus/JAX-RS, Micronaut, and Ktor routes, plus first-class Kotlin JVM Detekt/Exposed/DTO/SEC-03', async () => {
    const root = mkTmp('qa11x-jvm-kotlin-');
    writeTree(root, {
      'build.gradle.kts': [
        'plugins { kotlin("jvm") version "2.1.0"; id("io.gitlab.arturbosch.detekt") }',
        'dependencies { implementation("io.ktor:ktor-server-core:3.0.0"); implementation("io.ktor:ktor-server-openapi:3.0.0") }',
        'kotlin { compilerOptions { allWarningsAsErrors.set(true) } }',
      ].join('\n'),
      'detekt.yml': 'complexity:\n  CyclomaticComplexMethod:\n    threshold: 5\n  CognitiveComplexMethod:\n    threshold: 15\n',
      'src/main/kotlin/QuarkusResource.java': [
        '@Path("/api/quarkus")',
        'public class QuarkusResource {',
        '  @GET @Path("/items") public String list() { return ""; }',
        '  @POST public String create() { return ""; }',
        '}',
      ].join('\n'),
      'src/main/kotlin/MicronautCtrl.kt': [
        'import io.micronaut.http.annotation.*',
        '@Controller("/api/micro")',
        'class MicronautCtrl {',
        '  @Get("/ping") fun ping() = "pong"',
        '  @Delete("/{id}") fun del(id: String) = Unit',
        '}',
      ].join('\n'),
      'src/main/kotlin/KtorRoutes.kt': [
        'import io.ktor.server.routing.*',
        'fun Application.module() {',
        '  routing {',
        '    route("/api/ktor") {',
        '      get("/users") { }',
        '      route("/orders") { post { } }',
        '    }',
        '  }',
        '}',
      ].join('\n'),
      'src/main/kotlin/Models.kt': [
        'import org.jetbrains.exposed.dao.id.IntIdTable',
        'object Customers : IntIdTable("customers")',
        'data class CustomerDto(val id: String, val nickname: String? = null)',
        'enum class CustomerStatus { ACTIVE, SUSPENDED }',
      ].join('\n'),
      'src/main/resources/db/migration/V1__init.sql': 'CREATE TABLE customers (id int);\n',
      'src/main/kotlin/UnsafeRepo.kt': 'fun bad(stmt: Statement, id: String) = stmt.executeQuery("SELECT * FROM customers WHERE id = $id")\n',
      'src/test/kotlin/ModelsSpec.kt': 'class ModelsSpec {}\n',
    });

    const qRoutes = extractJavaSpringRoutes(
      fs.readFileSync(path.join(root, 'src/main/kotlin/QuarkusResource.java'), 'utf8'),
      'src/main/kotlin/QuarkusResource.java'
    );
    expect(qRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(['GET /api/quarkus/items', 'POST /api/quarkus']);

    const mRoutes = extractJavaSpringRoutes(
      fs.readFileSync(path.join(root, 'src/main/kotlin/MicronautCtrl.kt'), 'utf8'),
      'src/main/kotlin/MicronautCtrl.kt'
    );
    expect(mRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(['GET /api/micro/ping', 'DELETE /api/micro/{id}']);

    const kRoutes = extractJavaSpringRoutes(
      fs.readFileSync(path.join(root, 'src/main/kotlin/KtorRoutes.kt'), 'utf8'),
      'src/main/kotlin/KtorRoutes.kt'
    );
    expect(kRoutes.map((r) => `${r.verb} ${r.path}`)).toEqual(['GET /api/ktor/users', 'POST /api/ktor/orders']);

    const orm = evaluatePolyglotOrmParity(root);
    expect(orm.detected).toBe(true);
    expect(orm.blockers).toEqual([]);

    const sec = await auditSecurityStigOwasp(root);
    expect(sec.findings.some((f) => f.rule_id === 'SEC-03' && f.file.endsWith('UnsafeRepo.kt'))).toBe(true);

    const pyr = await auditTestPyramidGaps(root);
    expect(pyr.detected_stacks).toContain('java');
    const l01 = pyr.layers_audit.find((l) => l.layer_id === 'L01_STATIC_SAST_IAC');
    const l02 = pyr.layers_audit.find((l) => l.layer_id === 'L02_STRICT_TYPING_COMPLEXITY');
    expect(l01?.detected_evidence.some((e) => e.includes('Detekt'))).toBe(true);
    expect(l02?.detected_evidence.some((e) => e.includes('Kotlin Detekt'))).toBe(true);

    // Ensure certify11xGate integrates cleanly without crashing
    const gate = await certify11xGate(root, { requireLintEvidence: false, requireUnitEvidence: false });
    expect(gate.checks.orm_alembic_parity).toBe(true);
  });

  it('REQ-001 REQ-002 REQ-003 REQ-004 REQ-006 REQ-007: covers edge branches across Litestar, Node ORMs, Modern JS, JVM routes, and Kotlin ecosystem specs', async () => {
    // Modern JS helpers edge cases
    expect(isAstroLayoutFile('src/layouts/Main.astro')).toBe(true);
    expect(isAstroLayoutFile('src/pages/index.astro')).toBe(false);
    expect(isAstroApiRouteFile('src/pages/api/index.ts')).toBe(true);
    expect(isAstroApiRouteFile('src/pages/api/users.unit.ts')).toBe(false);
    expect(resolveAstroApiUrlPath('src/pages/api/index.ts')).toBe('/api');
    expect(resolveAstroApiUrlPath('src/pages/api/docs/[...slug].ts')).toBe('/api/docs/{slug:path}');
    expect(resolveAstroApiUrlPath('src/components/Foo.ts')).toBeNull();
    expect(resolveRemixResourceUrlPath('app/routes/api.$.ts')).toBe('/api/{splat:path}');
    expect(resolveRemixResourceUrlPath('app/routes/_layout.dashboard.tsx')).toBeNull();

    const tsEdge = extractFullstackJsFileRoutes(
      [
        'export const R1 = createAPIFileRoute("/api/files/$")({ const s = "a \\"b\\" {}"; GET() {}, GET() {} });',
        'export const R2 = createFileRoute("/api/nohandlers")({ component: () => null });',
        'export const R3 = createAPIFileRoute("/dashboard")({ GET: () => null });',
        'export const R4 = createAPIFileRoute("/api/unclosed")({ POST() {}',
      ].join('\n'),
      'src/routes/api/edge.ts'
    );
    expect(tsEdge.map((r) => `${r.verb} ${r.path}`)).toContain('GET /api/files/{splat:path}');
    const astroDup = extractFullstackJsFileRoutes(
      'export const GET = () => {};\nexport function GET() {}\n',
      'src/pages/api/dup.ts'
    );
    expect(astroDup).toHaveLength(1);
    const remixActionOnly = extractFullstackJsFileRoutes(
      'export const action = async () => null;\n',
      'app/routes/api.submit.ts'
    );
    expect(remixActionOnly.map((r) => `${r.verb} ${r.path}`)).toEqual(['POST|PUT|PATCH|DELETE /api/submit']);

    // Litestar edge cases: list paths, keyword paths, single/string http_method, Litestar(path=...), aliases, comments with quotes
    const lsRoot = mkTmp('qa11x-litestar-edge-');
    writeTree(lsRoot, {
      'src/handlers.py': [
        'from litestar import Controller, Litestar, Router, get, route, HttpMethod',
        'from other import Helper as LocalHelper # trailing comment',
        'MSG = "hash # inside \\"quoted\\" string"',
        'class NoPathCtrl(Controller):',
        '    path_helper()',
        '    path_other = "/ignored"',
        '    path = 123',
        '    @get(sync_to_thread=False, path="/kw2")',
        '    async def kw2(self) -> dict: return {}',
        '    @get(sync_to_thread=False)',
        '    async def no_kw(self) -> dict: return {}',
        'class TypedCtrl(Controller):',
        '    path: str = "/typed"',
        '    @get(["/a", "/b"])',
        '    async def ab(self) -> dict: return {}',
        '    @get([])',
        '    async def empty_list(self) -> dict: return {}',
        '    @route(path="/kw", http_method=HttpMethod.PUT)',
        '    async def kw_put(self) -> dict: return {}',
        '    @route("/str-verb", http_method="PATCH")',
        '    async def str_patch(self) -> dict: return {}',
        '    @route("/fallback-verb")',
        '    async def fb(self) -> dict: return {}',
        '    @route("/invalid-verb", http_method=["OPTIONS"])',
        '    async def inv_verb(self) -> dict: return {}',
        '    @get()',
        '    async def empty_path(self) -> dict: return {}',
        '    @get("/unclosed"',
        'sub_r = Router(path="/sub", route_handlers=[TypedCtrl, 123])',
        'empty_r = Router(path="/empty")',
        'app = Litestar(path="/v2", route_handlers=[sub_r, NoPathCtrl])',
        'plain_app = Litestar(route_handlers=[NoPathCtrl])',
      ].join('\n'),
      'src/plain.py': 'x = 1\n',
    });
    const lsRoutes = extractLitestarRoutesFromFiles(lsRoot, [
      path.join(lsRoot, 'src/handlers.py'),
      path.join(lsRoot, 'src/plain.py'),
      path.join(lsRoot, 'src/not_python.ts'),
      path.join(lsRoot, 'src/does_not_exist.py'),
    ]);
    const lsSet = new Set(lsRoutes.map((r) => `${r.verb} ${r.path}`));
    expect(lsSet.has('GET /v2/sub/typed/a')).toBe(true);
    expect(lsSet.has('GET /v2/sub/typed/b')).toBe(true);
    expect(lsSet.has('PUT /v2/sub/typed/kw')).toBe(true);
    expect(lsSet.has('PATCH /v2/sub/typed/str-verb')).toBe(true);
    expect(lsSet.has('GET /v2/sub/typed/fallback-verb')).toBe(true);
    expect(lsSet.has('GET /v2/sub/typed/invalid-verb')).toBe(true);
    expect(lsSet.has('GET /v2/sub/typed')).toBe(true);
    expect(lsSet.has('GET /v2/kw2')).toBe(true);

    // Node ORM edge cases: TypeORM dropTable + renameTable + migrations/ without MigrationInterface, Drizzle .down.sql + mysql/sqlite, Exposed implicit name
    const ormRoot = mkTmp('qa11x-orm-edge-');
    writeTree(ormRoot, {
      'drizzle.config.ts': 'export default { schema: "./src/schema.ts" };\n',
      'sub/drizzle.config.js': 'export default { out: "../../../outside" };\n',
      'src/schema.ts': [
        'import { mysqlTable, sqliteTable } from "drizzle-orm/mysql-core";',
        'export const t1 = mysqlTable("logs", {});',
        'export const t2 = sqliteTable("prefs", {});',
      ].join('\n'),
      'drizzle/0001_up.sql': 'CREATE TABLE logs (id int); CREATE TABLE prefs (id int);\n',
      'drizzle/0001_down.down.sql': 'DROP TABLE logs;\n',
      'src/entities/NonTypeOrm.ts': '@Entity("ignored_non_typeorm")\nexport class Ignored {}\n',
      'src/entities/NoClass.ts': 'import { Entity } from "typeorm";\n@Entity()\nconst x = 1;\n',
      'src/entities/E.ts': 'import { Entity } from "typeorm";\n@Entity("renamed_orders")\nexport class E {}\n',
      'src/migrations/empty.ts': '',
      'src/migrations/001_init.ts': [
        'export class M1 {',
        '  async up(queryRunner) {',
        '    await queryRunner.createTable(new Table({ name: "temp_tbl" }));',
        '    await queryRunner.createTable(new Table({ name: "old_orders" }));',
        '  }',
        '}',
      ].join('\n'),
      'src/migrations/002_rename.ts': [
        'export class M2 {',
        '  async up(queryRunner) {',
        '    await queryRunner.dropTable("temp_tbl");',
        '    await queryRunner.renameTable("old_orders", "renamed_orders");',
        '  }',
        '}',
      ].join('\n'),
      'src/main/kotlin/ImplicitTable.kt': 'import org.jetbrains.exposed.sql.Table\nobject AuditLogs : Table()\nobject RawNoParen : Table\n',
      'src/main/resources/db/migration/V1__audit.sql': 'CREATE TABLE audit_logs (id int); CREATE TABLE raw_no_paren (id int);\n',
    });
    const ormRes = evaluatePolyglotOrmParity(ormRoot);
    expect(ormRes.detected).toBe(true);
    expect(ormRes.blockers).toEqual([]);

    // JVM routes edge cases: JAX-RS @Path before @GET with value="...", Micronaut uri="..." & bare @Get, Ktor escaped quotes & bare get outside route
    const jaxBefore = extractJavaSpringRoutes(
      [
        '@Path(value = "/api/v1")',
        'class Res {',
        '  @Path("/before")',
        '  @GET',
        '  public String getBefore() { return ""; }',
        '  @POST',
        '  public String postBare();',
        '}',
      ].join('\n'),
      'src/Res.java'
    );
    expect(jaxBefore.map((r) => `${r.verb} ${r.path}`)).toEqual(['GET /api/v1/before', 'POST /api/v1']);

    const microUri = extractJavaSpringRoutes(
      'import io.micronaut.http.annotation.*;\n@Controller(uri = "/api/m2")\nclass M2 { @Post(uri = "/add") fun add() = Unit\n @Get fun root() = Unit\n @Put(produces = "text/plain") fun bare() = Unit }\n',
      'src/M2.kt'
    );
    expect(microUri.map((r) => `${r.verb} ${r.path}`)).toEqual([
      'POST /api/m2/add',
      'GET /api/m2',
      'PUT /api/m2',
    ]);

    const ktorStr = extractJavaSpringRoutes(
      'import io.ktor.server.routing.*\nfun r() { routing { get {} ; route("/api/s") { val x = "a \\"b\\" { }"; get("/ok") {} } ; route("/api/unclosed") { get("/u") {}',
      'src/K.kt'
    );
    expect(ktorStr.map((r) => `${r.verb} ${r.path}`)).toContain('GET /api/s/ok');

    // Ecosystem specs for Kotlin JVM (Quarkus/Micronaut/Ktor + Kotlin data/sealed/enum classes + JVM OpenAPI detection)
    const jvmWs = mkTmp('qa11x-jvm-eco-');
    writeTree(jvmWs, {
      'svc/build.gradle.kts': 'plugins { kotlin("jvm") }\ndependencies { implementation("io.ktor:ktor-server-core:3.0.0"); implementation("io.ktor:ktor-server-openapi:3.0.0") }\n',
      'svc/src/main/kotlin/Routes.kt': [
        'import io.ktor.server.routing.*',
        'data class OrderDto(val id: String, val note: String? = null)',
        'sealed class OrderEvent',
        'enum class OrderState { NEW, DONE }',
        'fun r() { routing { route("/api/orders") { get("/all") {} } } }',
      ].join('\n'),
    });
    const eco = await runAnalyzeEcosystemSpecs({
      workspaceRoot: jvmWs,
      buildGraphs: false,
      generateSkeletons: false,
      generateOpenApi: 'auto',
      generateImpactExplorer: false,
    });
    expect(eco.projects_summary[0]?.endpoints_count).toBeGreaterThanOrEqual(1);
    expect(eco.projects_summary[0]?.models_count).toBeGreaterThanOrEqual(2);
    expect(eco.projects_summary[0]?.enums_count).toBeGreaterThanOrEqual(1);

    // Ecosystem specs for Litestar + Remix/RRv7 + TanStack Start + Astro ALL
    const polyWs = mkTmp('qa11x-poly-eco-');
    writeTree(polyWs, {
      'api/pyproject.toml': '[project]\nname = "ls"\ndependencies = ["litestar>=2.14"]\n',
      'api/src/app.py': 'from litestar import get\n@get("/api/v1/items")\nasync def list_items() -> list: return []\n',
      'web/package.json': JSON.stringify({
        name: 'web',
        dependencies: { '@react-router/node': '^7.0.0', '@tanstack/react-start': '^1.0.0', astro: '^5.0.0' },
      }),
      'web/app/routes/dashboard.tsx': 'export default function Dash() { void fetch("/api/v1/items"); return null; }\n',
      'web/app/routes/api.orders.ts': 'export const loader = async () => null;\nexport const action = async () => null;\n',
      'web/src/routes/__root.tsx': 'export default function Root() { return null; }\n',
      'web/src/routes/api/health.ts': 'export const R = createAPIFileRoute("/api/health")({ GET: () => null });\n',
      'web/src/pages/api/all.ts': 'export const ALL = () => new Response("ok");\n',
    });
    const polyEco = await runAnalyzeEcosystemSpecs({
      workspaceRoot: polyWs,
      buildGraphs: false,
      generateSkeletons: false,
      generateOpenApi: 'never',
      generateImpactExplorer: false,
    });
    expect(polyEco.projects_summary).toHaveLength(2);
    expect(polyEco.projects_summary.every((p) => p.endpoints_count >= 1)).toBe(true);
  });
});
