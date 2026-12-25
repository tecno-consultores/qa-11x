#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
// QA-LAB-11X-STD embedded offline laboratory runner for qa-testing-blueprints (@sinfallas/mcp-qa-11x).

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.QA11X_ALLOW_TEST_TMP_ROOT = '1';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const SCENARIOS_DIR = path.join(__dirname, 'scenarios');
const DIST = path.join(REPO_ROOT, 'mcp-server', 'dist');

const { resolveSafeProjectPath } = await import(path.join(DIST, 'security/workspacePathValidator.js'));
const { auditSecurityStigOwasp } = await import(path.join(DIST, 'tools/security-auditor.js'));
const { checkQaStrykerCfg01 } = await import(path.join(DIST, 'tools/security-auditor/ciStrykerWsRules.js'));
const { auditVibePrototype } = await import(path.join(DIST, 'tools/auditVibePrototype.js'));
const { certify11xGate } = await import(path.join(DIST, 'tools/certify-gate.js'));
const { validateCalmArchitecture } = await import(path.join(DIST, 'tools/validateCalmArchitecture.js'));
const { inspectAstBlastRadius } = await import(path.join(DIST, 'tools/blast-radius.js'));
const { evaluateLayer07BddUiKarate, evaluateLayer08Mutation } = await import(
  path.join(DIST, 'tools/test-pyramid/bddAndQualityLayers.js')
);
const { evaluateLayer04OrmParity } = await import(
  path.join(DIST, 'tools/test-pyramid/staticAndUnitLayers.js')
);
const { inspectProjectConfig } = await import(path.join(DIST, 'tools/inspect-project.js'));
const { evaluatePolyglotOrmParity } = await import(path.join(DIST, 'tools/certifyPolyglotOrmParity.js'));
const { extractLitestarRoutesFromFiles } = await import(path.join(DIST, 'tools/certifyLitestarParity.js'));
const { extractJavaSpringRoutes } = await import(path.join(DIST, 'tools/certifyFrameworkParity.js'));
const { checkBlazorRazorOrphans } = await import(path.join(DIST, 'tools/certify/uiOrphans.js'));

function snapshotDirSha256(dir) {
  const hash = crypto.createHash('sha256');
  const walk = (cur) => {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(cur, ent.name);
      const rel = path.relative(dir, full);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && !ent.isSymbolicLink()) {
        hash.update(rel);
        hash.update('\0');
        hash.update(crypto.createHash('sha256').update(fs.readFileSync(full)).digest());
      }
    }
  };
  walk(dir);
  return hash.digest('hex');
}

function writeFile(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

function validateManifest(doc, filePath) {
  for (const key of [
    'schema_version',
    'scenario_id',
    'mode',
    'reference_date',
    'clock_phase',
    'expected_exit',
    'required_rules',
    'forbidden_rules',
    'runtime_assertions',
    'security_invariants',
  ]) {
    assert.ok(key in doc, `${filePath}: missing required QA-LAB-11X-STD key '${key}'`);
  }
  assert.equal(doc.runtime_assertions.forbid_silent_skip, true);
  assert.equal(doc.runtime_assertions.zero_footprint_sha256, true);
}

async function runScenario(sid, expected) {
  const rules = new Set();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-bp-lab-'));
  try {
    if (sid === '01-virgin-empty-workspace') {
      writeFile(tmp, '.qa-11x.json', '{"schemaVersion":3,"tier":"enterprise","stacks":[]}\n');
      const gate = await certify11xGate(tmp, { requireLintEvidence: false, requireUnitEvidence: false });
      assert.equal(gate.gate_passed, false);
      if (gate.blockers.some((b) => b.includes('ENTERPRISE_HOLLOW_GATE'))) {
        rules.add('ENTERPRISE_HOLLOW_GATE');
      }
    } else if (sid === '02-nominal-enterprise-compliant') {
      const fixtureGraph = fs.readFileSync(
        path.join(SCENARIOS_DIR, sid, 'graph.fixture.json'),
        'utf8'
      );
      writeFile(tmp, 'graphify-out/graph.json', fixtureGraph);
      writeFile(tmp, 'src/service.ts', 'export function computeScore(n: number): number { return n + 1; }\n');
      writeFile(
        tmp,
        'architecture/demo.calm.json',
        JSON.stringify({
          nodes: [
            { 'unique-id': 'api', 'node-type': 'service', name: 'API', description: 'Service' },
            { 'unique-id': 'db', 'node-type': 'database', name: 'DB', description: 'Store' },
          ],
          relationships: [
            {
              'unique-id': 'rel-1',
              description: 'TLS 1.3',
              'relationship-type': { connects: { source: { node: 'api' }, destination: { node: 'db' } } },
            },
          ],
          controls: {
            'tls-13': {
              description: 'TLS 1.3',
              nodes: ['api', 'db'],
              requirements: [
                {
                  'requirement-url': 'https://calm.finos.org/release/1.2/meta/control-requirement.json',
                  config: { 'control-id': 'tls-13' },
                },
              ],
            },
          },
        })
      );
      const sec = await auditSecurityStigOwasp(tmp);
      if (sec.passed) rules.add('SECURITY_PASSED');
      for (const f of sec.findings) rules.add(f.rule_id);
      const calm = validateCalmArchitecture({ workspaceRoot: tmp, profile: 'generic' });
      if (calm.valid) rules.add('CALM_VALID');
      for (const v of calm.violations) rules.add(v.code);
      const blast = await inspectAstBlastRadius(tmp, 'computeScore', undefined, { autoBuildIfMissing: false });
      if (blast.ast_graph_files.includes('graphify-out/graph.json')) {
        rules.add('AST_GRAPH_DISCOVERED_FROM_TMP');
      }
    } else if (sid === '03-degraded-expired-waivers-and-narrow-l08') {
      writeFile(
        tmp,
        'db/views.sql',
        [
          'ALTER TABLE orders ENABLE ROW LEVEL SECURITY;',
          '-- qa-11x-ignore VIBE-RLS-002: Public view (expires=2026-06-01)',
          'CREATE VIEW v_orders AS SELECT id FROM orders;',
        ].join('\n')
      );
      writeFile(tmp, 'package.json', '{"name":"deg","dependencies":{}}\n');
      writeFile(tmp, 'pnpm-lock.yaml', 'lockfileVersion: 9\n');
      const vibe = auditVibePrototype(
        { targetDir: '.', dryRun: true },
        { workspaceRoot: tmp, referenceDate: new Date(`${expected.reference_date}T00:00:00Z`) }
      );
      for (const f of vibe.findings) rules.add(f.ruleId);

      const srcFiles = ['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/d.ts', 'src/e.ts'];
      for (const s of srcFiles) writeFile(tmp, s, 'export const x = 1;\n');
      writeFile(tmp, 'Makefile', 'qa-mutation:\n\techo ok\n');
      writeFile(tmp, 'stryker.conf.json', JSON.stringify({ mutate: ['src/a.ts'] }));
      const l08 = evaluateLayer08Mutation(tmp, ['Makefile', 'stryker.conf.json', ...srcFiles], ['node-backend']);
      if (l08.status === 'PARTIAL' && l08.missing_requirements.some((m) => m.includes('< 30%'))) {
        rules.add('L08_PARTIAL_UNDER_30PCT');
      }
    } else if (sid === '04-trap-env-0644-and-path-traversal') {
      writeFile(tmp, '.env', 'APP_NAME=demo\n');
      fs.chmodSync(path.join(tmp, '.env'), 0o644);
      const sec = await auditSecurityStigOwasp(tmp);
      for (const f of sec.findings) rules.add(f.rule_id);
      let blocked = false;
      try {
        resolveSafeProjectPath(path.join(os.homedir(), '.ssh'));
      } catch {
        blocked = true;
      }
      if (blocked) rules.add('SENSITIVE_PATH_BLOCKED');
    } else if (sid === '05-trap-calm-dup-keys-and-dangling-control') {
      writeFile(tmp, 'architecture/dup.calm.json', '{"nodes":[],"nodes":[]}\n');
      const dupRes = validateCalmArchitecture({ workspaceRoot: tmp, architecturePath: 'architecture/dup.calm.json', profile: 'generic' });
      for (const v of dupRes.violations) rules.add(v.code);
      writeFile(
        tmp,
        'architecture/dangling.calm.json',
        JSON.stringify({
          nodes: [{ 'unique-id': 'svc', 'node-type': 'service', name: 'S', description: 'S' }],
          relationships: [],
          controls: {
            'bad-ctrl': {
              description: 'Dangling',
              nodes: ['ghost-node'],
              requirements: [{ 'requirement-url': 'https://calm.finos.org/release/1.2/meta/control-requirement.json' }],
            },
          },
        })
      );
      const dangRes = validateCalmArchitecture({ workspaceRoot: tmp, architecturePath: 'architecture/dangling.calm.json', profile: 'generic' });
      for (const v of dangRes.violations) rules.add(v.code);
    } else if (sid === '06-compliant-spa-l07-and-non-orm-python') {
      writeFile(
        tmp,
        'package.json',
        JSON.stringify({ devDependencies: { '@playwright/test': '1.65.2', '@axe-core/playwright': '4.10.2' } })
      );
      writeFile(
        tmp,
        'tests/e2e/app.e2e.mjs',
        'import AxeBuilder from "@axe-core/playwright"; page.setViewportSize({ width: 375, height: 667 });\n'
      );
      const l07 = evaluateLayer07BddUiKarate(tmp, ['package.json', 'tests/e2e/app.e2e.mjs'], ['vue3'], []);
      if (l07.status === 'COVERED') rules.add('L07_SPA_PLAYWRIGHT_COVERED');
      writeFile(tmp, 'src/pkg/models.py', 'from dataclasses import dataclass\n@dataclass\nclass Item:\n    id: int\n');
      const l04 = evaluateLayer04OrmParity(tmp, ['src/pkg/models.py'], ['python']);
      if (l04.status === 'NOT_APPLICABLE') rules.add('L04_NON_ORM_NOT_APPLICABLE');
      const strykerHits = checkQaStrykerCfg01(
        'stryker.conf.json',
        JSON.stringify({ ignoreStatic: true, concurrency: 2, mutate: ['src/sec.ts'] }).split('\n')
      );
      if (strykerHits.length === 0) rules.add('STRYKER_EXPLICIT_LIST_ZERO_FP');
      for (const h of strykerHits) rules.add(h.rule_id);
    } else if (sid === '07-polyglot-frameworks-and-kotlin-jvm') {
      writeFile(tmp, 'package.json', JSON.stringify({ dependencies: { astro: '^5.0.0' } }));
      writeFile(tmp, 'astro.config.mjs', 'export default {};\n');
      writeFile(tmp, 'src/pages/api/health.ts', 'export const GET = async () => new Response("ok");\n');
      const insp = await inspectProjectConfig(tmp);
      if (insp.detected_stacks.includes('react-frontend') && insp.detected_stacks.includes('node-backend')) {
        rules.add('ASTRO_STACK_AND_PARITY_OK');
      }
      writeFile(tmp, 'src/db/schema.ts', 'import { pgTable } from "drizzle-orm/pg-core"; export const u = pgTable("users", {});\n');
      writeFile(tmp, 'drizzle/0001.sql', 'CREATE TABLE users (id int);\n');
      writeFile(tmp, 'src/User.entity.ts', 'import { Entity } from "typeorm";\n@Entity("accounts")\nexport class Account {}\n');
      writeFile(tmp, 'src/migrations/001.ts', 'export class M implements MigrationInterface { async up(q) { await q.query("CREATE TABLE accounts (id int)"); } }\n');
      const orm = evaluatePolyglotOrmParity(tmp);
      if (orm.detected && orm.blockers.length === 0) rules.add('DRIZZLE_TYPEORM_PARITY_OK');

      writeFile(tmp, 'src/ls.py', 'from litestar import Router, get\n@get("/ping")\nasync def ping(): return {}\nr = Router(path="/api", route_handlers=[ping])\n');
      const lsRoutes = extractLitestarRoutesFromFiles(tmp, [path.join(tmp, 'src/ls.py')]);
      if (lsRoutes.some((r) => r.verb === 'GET' && r.path === '/api/ping')) rules.add('LITESTAR_ROUTES_OK');

      writeFile(tmp, 'Pages/Orders.razor', '@page "/orders"\n<h1>Orders</h1>\n');
      writeFile(tmp, 'Tests/OrdersTests.cs', 'class OrdersTests { void T() { RenderComponent<Orders>(); } }\n');
      const blazorOrphans = checkBlazorRazorOrphans(tmp);
      if (Array.isArray(blazorOrphans) && blazorOrphans.length === 0) rules.add('BLAZOR_RAZOR_BUNIT_OK');

      writeFile(tmp, 'src/main/kotlin/App.kt', 'import io.ktor.server.routing.*\nimport org.jetbrains.exposed.dao.id.IntIdTable\nobject Items : IntIdTable("items")\nfun f() { routing { route("/api") { get("/items") {} } } }\n');
      writeFile(tmp, 'src/main/resources/db/migration/V1__items.sql', 'CREATE TABLE items (id int);\n');
      writeFile(tmp, 'src/main/kotlin/Unsafe.kt', 'fun q(s: Statement, id: String) = s.executeQuery("SELECT * FROM items WHERE id = $id")\n');
      const ktRoutes = extractJavaSpringRoutes(fs.readFileSync(path.join(tmp, 'src/main/kotlin/App.kt'), 'utf8'), 'src/main/kotlin/App.kt');
      const ormKt = evaluatePolyglotOrmParity(tmp);
      if (ktRoutes.some((r) => r.verb === 'GET' && r.path === '/api/items') && ormKt.blockers.length === 0) {
        rules.add('KOTLIN_JVM_KTOR_EXPOSED_OK');
      }
      const sec = await auditSecurityStigOwasp(tmp);
      for (const f of sec.findings) rules.add(f.rule_id);
    } else {
      throw new Error(`Unknown scenario_id: ${sid}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  for (const req of expected.required_rules) {
    assert.ok(rules.has(req), `${sid}: missing required rule ${req} (actual: ${[...rules].join(',')})`);
  }
  for (const forb of expected.forbidden_rules) {
    assert.equal(rules.has(forb), false, `${sid}: forbidden rule ${forb} triggered`);
  }
  return { scenario_id: sid, mode: expected.mode, status: 'PASS', exit_code: expected.expected_exit };
}

const args = process.argv.slice(2);
const jsonMode = args.includes('--json');
const scIdx = args.indexOf('--scenario');
const filterScenario = scIdx >= 0 ? args[scIdx + 1] : '';

const t0 = Date.now();
const beforeSha = snapshotDirSha256(SCENARIOS_DIR);
const scenarioDirs = fs
  .readdirSync(SCENARIOS_DIR)
  .sort()
  .filter((d) => (!filterScenario || d === filterScenario) && fs.existsSync(path.join(SCENARIOS_DIR, d, 'expected-findings.json')));
assert.ok(scenarioDirs.length > 0, 'forbid_silent_skip: 0 scenarios matched');

const results = [];
for (const dirName of scenarioDirs) {
  const mPath = path.join(SCENARIOS_DIR, dirName, 'expected-findings.json');
  const expected = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  validateManifest(expected, mPath);
  results.push(await runScenario(expected.scenario_id, expected));
}

const afterSha = snapshotDirSha256(SCENARIOS_DIR);
assert.equal(beforeSha, afterSha, 'Zero-Footprint SHA-256 violation');

const payload = {
  schema_version: '1.0.0',
  standard: 'QA-LAB-11X-STD',
  repo: 'qa-testing-blueprints',
  status: 'PASS',
  scenarios_passed: results.length,
  zero_footprint_sha256: afterSha.slice(0, 16),
  duration_s: Number(((Date.now() - t0) / 1000).toFixed(3)),
  results,
};
if (jsonMode) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
} else {
  process.stdout.write(`PASS qa-testing-blueprints QA-LAB-11X-STD (${results.length}/${results.length} scenarios, zero-footprint=${afterSha.slice(0, 12)})\n`);
}
