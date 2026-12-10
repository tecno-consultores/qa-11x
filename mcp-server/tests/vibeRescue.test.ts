// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { afterEach, describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { STACK_REGISTRY } from '../src/utils/stackRegistry.js';
import {
  AUDIT_VIBE_PROTOTYPE_TOOL,
  DEFAULT_MAX_LINES,
  REDACTION_MARKER,
  RLS_TEMPLATE_REL_PATH,
  VIBE_RULE_ARCH,
  VIBE_RULE_QA,
  VIBE_RULE_RLS,
  VIBE_RULE_SEC,
  VIBE_RULE_TYPE,
  VIBE_VERDICT_READY,
  VIBE_VERDICT_RESCUE,
  auditVibePrototype,
  handleAuditVibePrototype,
  redactVibeSecrets,
} from '../src/tools/auditVibePrototype.js';
import {
  MOBILE_APPIUM_README_URI,
  StackBlueprintResolutionError,
  V2_STACK_BLUEPRINTS,
  VIBE_RESCUE_README_REL_PATH,
  VIBE_RESCUE_README_URI,
  VIBE_RESCUE_RESOURCE,
  VIBE_RESCUE_STACK_ID,
  readStackBlueprintResource,
  readVibeRescueBlueprint,
} from '../src/resources/stackBlueprints.js';

const MCP_ROOT = path.resolve(import.meta.dirname, '..');
const REPO_PARENT = path.dirname(MCP_ROOT);
const MOUNTED_VIBE_README = '/vibe-rescue/README.md';

function resolveRealWorkspaceRoot(): string | undefined {
  if (fs.existsSync(path.join(REPO_PARENT, VIBE_RESCUE_README_REL_PATH))) {
    return REPO_PARENT;
  }
  if (fs.existsSync(MOUNTED_VIBE_README)) {
    return '/';
  }
  return undefined;
}

const REAL_WORKSPACE_ROOT = resolveRealWorkspaceRoot();

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function buildSyntheticToken(): string {
  return ['sk', '-proj-', 'x'.repeat(24)].join('');
}

function buildToxicPrototype(rootDir: string, rawToken: string): void {
  fs.mkdirSync(path.join(rootDir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(rootDir, 'sql'), { recursive: true });

  fs.writeFileSync(
    path.join(rootDir, '.env'),
    [
      '# config generada por prototype',
      `VITE_SUPABASE_SERVICE_ROLE_KEY=${rawToken}`,
      `OPENAI_API_KEY=${rawToken}`,
      'EMPTY_VAR=',
      'SAFE_VAR=example_placeholder',
      `export API_SECRET="sec_${'y'.repeat(20)}"`,
      'MALFORMED_LINE_WITHOUT_EQUALS',
    ].join('\n'),
    'utf8',
  );
  fs.writeFileSync(
    path.join(rootDir, '.env.staging'),
    'DATABASE_URL=postgres://user:pass@localhost:5432/app\n',
    'utf8',
  );

  const paddingLines = Array.from({ length: 515 }, (_, idx) => `const pad${idx} = ${idx};`);
  fs.writeFileSync(
    path.join(rootDir, 'src', 'client.tsx'),
    [
      '// @ts-ignore',
      `const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY || '${rawToken}';`,
      'const client: any = supabaseAdmin;',
      'await page.waitForTimeout(1000);',
      ...paddingLines,
    ].join('\n'),
    'utf8',
  );

  fs.writeFileSync(
    path.join(rootDir, 'src', 'api.ts'),
    [
      "app.post('/items', async (req, res) => {",
      '  return res.json(req.body);',
      '});',
    ].join('\n'),
    'utf8',
  );

  fs.writeFileSync(
    path.join(rootDir, 'sql', '01_init.sql'),
    [
      '-- USING (true) en comentario ignorado',
      '/* WITH CHECK (true) en bloque ignorado */',
      'CREATE POLICY p ON items USING (true);',
      'ALTER ROLE app_vibe WITH BYPASSRLS;',
      'CREATE TABLE orders (id UUID PRIMARY KEY);',
    ].join('\n'),
    'utf8',
  );

  fs.writeFileSync(
    path.join(rootDir, 'tsconfig.json'),
    JSON.stringify({ compilerOptions: { strict: false } }, null, 2),
    'utf8',
  );

  fs.writeFileSync(
    path.join(rootDir, 'Dockerfile'),
    'FROM node:22-alpine:latest\nUSER root\nCMD ["node", "index.js"]\n',
    'utf8',
  );
}

function buildCleanEnterpriseProject(rootDir: string, rawToken: string): void {
  fs.mkdirSync(path.join(rootDir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(rootDir, 'sql'), { recursive: true });
  fs.mkdirSync(path.join(rootDir, 'tests'), { recursive: true });

  fs.writeFileSync(path.join(rootDir, '.gitignore'), '.env\nnode_modules\n', 'utf8');
  fs.writeFileSync(
    path.join(rootDir, '.env'),
    `OPENAI_API_KEY=${rawToken}\nLOG_LEVEL=info\n`,
    'utf8',
  );
  fs.writeFileSync(path.join(rootDir, '.env.example'), 'OPENAI_API_KEY=<EXAMPLE_REDACTED>\n', 'utf8');
  fs.writeFileSync(
    path.join(rootDir, 'sql', 'schema.sql'),
    [
      'CREATE TABLE IF NOT EXISTS items (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);',
      'ALTER TABLE items ENABLE ROW LEVEL SECURITY;',
      'ALTER TABLE items FORCE ROW LEVEL SECURITY;',
      'CREATE POLICY items_iso ON items FOR ALL',
      "  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)",
      "  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);",
    ].join('\n'),
    'utf8',
  );
  fs.writeFileSync(
    path.join(rootDir, 'tsconfig.json'),
    JSON.stringify({ compilerOptions: { strict: true } }, null, 2),
    'utf8',
  );
  fs.writeFileSync(
    path.join(rootDir, 'src', 'routes.ts'),
    [
      "app.post('/items', (req) => {",
      "  const key = req.headers['Idempotency-Key'];",
      '  return { key };',
      '});',
    ].join('\n'),
    'utf8',
  );
  fs.writeFileSync(
    path.join(rootDir, 'Dockerfile'),
    'FROM node:22-alpine@sha256:abcdef0123456789\nUSER 1001\nCMD ["node", "dist/index.js"]\n',
    'utf8',
  );
  fs.writeFileSync(
    path.join(rootDir, 'tests', 'app.test.ts'),
    'export const ok = true;\n',
    'utf8',
  );
}

afterEach(() => {
  delete process.env.QA_BLUEPRINTS_LOCAL_PATH;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('auditVibePrototype MCP tool (T4.5)', () => {
  it('expone descriptor AUDIT_VIBE_PROTOTYPE_TOOL y redacta credenciales en memoria', () => {
    expect(AUDIT_VIBE_PROTOTYPE_TOOL.name).toBe('audit_vibe_prototype');
    expect(AUDIT_VIBE_PROTOTYPE_TOOL.description?.length).toBeGreaterThan(20);
    expect(DEFAULT_MAX_LINES).toBe(500);

    const token = buildSyntheticToken(); // qa-secret-fixture-ok
    const ghToken = ['ghp', '_', 'a'.repeat(24)].join('');
    const redacted = redactVibeSecrets(`Bearer ${token} ${ghToken} API_KEY=${token}`);
    expect(redacted).not.toContain(token);
    expect(redacted).not.toContain(ghToken);
    expect(redacted).toContain(REDACTION_MARKER);
  });

  it('detecta las 5 reglas en prototipo toxico, redacta secretos y responde Fail-Verbose', () => {
    const ws = makeTempDir('qa11x-vibe-toxic-');
    const outsideFile = path.join(makeTempDir('qa11x-vibe-ext-'), 'outside.txt');
    fs.writeFileSync(outsideFile, 'ignored symlink', 'utf8');
    const rawToken = buildSyntheticToken(); // qa-secret-fixture-ok
    buildToxicPrototype(ws, rawToken);
    fs.symlinkSync(outsideFile, path.join(ws, 'dangling-link.txt'));

    const result = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: ws });
    expect(result.hasSecurityOrInputError).toBe(false);
    expect(result.dryRun).toBe(true);
    expect(result.verdict).toBe(VIBE_VERDICT_RESCUE);
    expect(result.score).toBe(0);
    expect(result.rlsTemplate).toBe(RLS_TEMPLATE_REL_PATH);
    expect(result.writtenFiles).toEqual([]);

    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    expect(ruleIds.has(VIBE_RULE_SEC)).toBe(true);
    expect(ruleIds.has(VIBE_RULE_RLS)).toBe(true);
    expect(ruleIds.has(VIBE_RULE_TYPE)).toBe(true);
    expect(ruleIds.has(VIBE_RULE_ARCH)).toBe(true);
    expect(ruleIds.has(VIBE_RULE_QA)).toBe(true);

    expect(result.summary).not.toContain(rawToken);
    expect(result.summary).toContain(REDACTION_MARKER);
    expect(result.summary).toContain(RLS_TEMPLATE_REL_PATH);
    expect(result.summary).toContain('Not checked:');
    expect(result.notChecked.some((n) => n.includes('dryRun=true'))).toBe(true);
    expect(result.notChecked.some((n) => n.includes('symbolic link(s) skipped'))).toBe(true);
    for (const finding of result.findings) {
      expect(finding.message).not.toContain(rawToken);
      expect(finding.minimalFix).toBeTruthy();
      expect(finding.skipImpact).toBeTruthy();
    }

    const enforced = handleAuditVibePrototype(
      { targetDir: '.', enforce: true },
      { workspaceRoot: ws },
    );
    expect(enforced.isError).toBe(true);
    expect(enforced.content[0]?.type).toBe('text');

    const nonEnforced = handleAuditVibePrototype(
      { targetDir: '.', enforce: false },
      { workspaceRoot: ws },
    );
    expect(nonEnforced.isError).toBe(false);
  });

  it('respeta dryRun=true y en dryRun=false emite bundle sin sobrescribir archivos existentes', () => {
    const ws = makeTempDir('qa11x-vibe-emit-');
    const rawToken = buildSyntheticToken(); // qa-secret-fixture-ok
    buildToxicPrototype(ws, rawToken);

    const dryRes = auditVibePrototype(
      { targetDir: '.', dryRun: true, remediationSubdir: 'qa11x-rescue' },
      { workspaceRoot: ws },
    );
    expect(dryRes.writtenFiles).toEqual([]);
    expect(fs.existsSync(path.join(ws, 'qa11x-rescue'))).toBe(false);

    const writeRes = auditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'qa11x-rescue' },
      { workspaceRoot: ws },
    );
    expect(writeRes.writtenFiles).toHaveLength(3);
    expect(writeRes.skippedExistingFiles).toEqual([]);

    const rlsPath = path.join(ws, 'qa11x-rescue', 'rls_hardening.sql');
    const envExPath = path.join(ws, 'qa11x-rescue', '.env.example');
    const planPath = path.join(ws, 'qa11x-rescue', 'RESCUE_PLAN.md');
    expect(fs.readFileSync(rlsPath, 'utf8')).toContain('FORCE ROW LEVEL SECURITY');
    const envContent = fs.readFileSync(envExPath, 'utf8');
    expect(envContent).toContain('VITE_SUPABASE_SERVICE_ROLE_KEY=<CHANGE_ME_IN_VAULT>');
    expect(envContent).not.toContain(rawToken);
    const planContent = fs.readFileSync(planPath, 'utf8');
    expect(planContent).toContain('RESCUE_REQUIRED');
    expect(planContent).toContain('**Ubicación:**');
    expect(planContent).toContain('**Problema concreto:**');
    expect(planContent).toContain('**Fix mínimo:**');
    expect(planContent).toContain('**Si se omite:**');
    expect(planContent).toContain('## Not checked:');
    expect(planContent).not.toContain(rawToken);

    fs.writeFileSync(planPath, 'CUSTOM_PRESERVED_PLAN\n', 'utf8');
    const secondRun = auditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'qa11x-rescue' },
      { workspaceRoot: ws },
    );
    expect(secondRun.writtenFiles).toEqual([]);
    expect(secondRun.skippedExistingFiles).toHaveLength(3);
    expect(secondRun.summary).toContain('Preservados sin sobrescribir');
    expect(fs.readFileSync(planPath, 'utf8')).toBe('CUSTOM_PRESERVED_PLAN\n');

    // Rechaza symlink en destino existente durante escritura no destructiva
    const externalDecoy = path.join(makeTempDir('qa11x-vibe-decoy-'), 'target.md');
    fs.writeFileSync(externalDecoy, 'outside\n', 'utf8');
    fs.unlinkSync(planPath);
    fs.symlinkSync(externalDecoy, planPath);
    const symDestRes = auditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'qa11x-rescue' },
      { workspaceRoot: ws },
    );
    expect(symDestRes.hasSecurityOrInputError).toBe(true);
    expect(symDestRes.summary).toMatch(/Symlink rechazado/);

    // Rechaza symlink en directorio ancestro cuando la hoja destino no existe aún (sym_dir/escaped_rescue)
    const outsideDir = makeTempDir('qa11x-vibe-outside-');
    fs.symlinkSync(outsideDir, path.join(ws, 'sym_dir'));
    const ancestorEsc = auditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'sym_dir/escaped_rescue' },
      { workspaceRoot: ws },
    );
    expect(ancestorEsc.hasSecurityOrInputError).toBe(true);
    expect(ancestorEsc.summary).toContain('Symlink en remediationSubdir');
    expect(fs.existsSync(path.join(outsideDir, 'escaped_rescue'))).toBe(false);
    const ancestorEscCall = handleAuditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'sym_dir/escaped_rescue' },
      { workspaceRoot: ws },
    );
    expect(ancestorEscCall.isError).toBe(true);
  });

  it('emite Pass-Quiet de 1 linea en proyecto endurecido y fallback embebido en bundle limpio', () => {
    const ws = makeTempDir('qa11x-vibe-clean-');
    const rawToken = buildSyntheticToken(); // qa-secret-fixture-ok
    buildCleanEnterpriseProject(ws, rawToken);

    const cleanRes = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: ws });
    expect(cleanRes.hasSecurityOrInputError).toBe(false);
    expect(cleanRes.verdict).toBe(VIBE_VERDICT_READY);
    expect(cleanRes.score).toBe(100);
    expect(cleanRes.counts).toEqual({ critical: 0, high: 0, medium: 0 });
    expect(cleanRes.summary.trim().split('\n')).toHaveLength(1);
    expect(cleanRes.summary).toContain('ENTERPRISE_READY');

    const callClean = handleAuditVibePrototype(
      { targetDir: '.', enforce: true },
      { workspaceRoot: ws },
    );
    expect(callClean.isError).toBe(false);

    const minimalWs = makeTempDir('qa11x-vibe-minimal-');
    fs.mkdirSync(path.join(minimalWs, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(minimalWs, 'tests', 'ok.test.ts'), 'export const x = 1;\n', 'utf8');
    const fallbackOut = auditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'rescue-out' },
      { workspaceRoot: minimalWs, templatePath: path.join(minimalWs, 'missing.sql') },
    );
    expect(fallbackOut.verdict).toBe(VIBE_VERDICT_READY);
    expect(fallbackOut.writtenFiles).toHaveLength(3);
    expect(fs.readFileSync(path.join(minimalWs, 'rescue-out', '.env.example'), 'utf8')).toContain(
      'AUDIT_HMAC_KEY=<CHANGE_ME_IN_VAULT>',
    );
    expect(fs.readFileSync(path.join(minimalWs, 'rescue-out', 'RESCUE_PLAN.md'), 'utf8')).toContain(
      'Sin hallazgos críticos ni altos',
    );
    expect(fallbackOut.notChecked.some((n) => n.includes('no .sql migration files'))).toBe(true);

    // Verifica conteo determinístico de directorios ignorados y archivos no escaneables en notChecked
    const covStatsWs = makeTempDir('qa11x-vibe-notchecked-');
    fs.mkdirSync(path.join(covStatsWs, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(path.join(covStatsWs, 'node_modules', 'pkg', 'index.js'), 'export {};\n', 'utf8');
    fs.writeFileSync(path.join(covStatsWs, 'logo.png'), 'binary-png', 'utf8');
    fs.mkdirSync(path.join(covStatsWs, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(covStatsWs, 'tests', 'app.test.ts'), 'export const a = 1;\n', 'utf8');
    const covStatsRes = auditVibePrototype({ targetDir: '.', dryRun: true }, { workspaceRoot: covStatsWs });
    expect(covStatsRes.notChecked.some((n) => n.includes('ignored directory subtree'))).toBe(true);
    expect(covStatsRes.notChecked.some((n) => n.includes('non-code/binary file(s)'))).toBe(true);
  });

  it('rechaza Path Traversal, symlinks externos, subdirectorios invalidos y maxLines invalido', () => {
    const ws = makeTempDir('qa11x-vibe-guard-');
    const outsideDir = makeTempDir('qa11x-vibe-outside-');
    fs.symlinkSync(outsideDir, path.join(ws, 'escape-dir'));
    fs.symlinkSync(outsideDir, path.join(ws, 'escape-sub'));

    const invalidCases = [
      { targetDir: '../../etc/passwd' },
      { targetDir: '%2e%2e/etc' },
      { targetDir: 'bad\0path' },
      { targetDir: 'escape-dir' },
      { targetDir: 'missing-dir' },
      { targetDir: '.', remediationSubdir: '../escape' },
      { targetDir: '.', remediationSubdir: '/tmp/abs-escape' },
      { targetDir: '.', remediationSubdir: '.' },
      { targetDir: '.', remediationSubdir: 'escape-sub' },
      { targetDir: '.', maxLines: 0 },
    ];

    for (const args of invalidCases) {
      const res = auditVibePrototype(args, { workspaceRoot: ws });
      expect(res.hasSecurityOrInputError).toBe(true);
      expect(res.verdict).toBe(VIBE_VERDICT_RESCUE);
      const callRes = handleAuditVibePrototype(args, { workspaceRoot: ws });
      expect(callRes.isError).toBe(true);
    }

    const badWs = auditVibePrototype(
      { targetDir: '.' },
      { workspaceRoot: path.join(ws, 'missing-workspace') },
    );
    expect(badWs.hasSecurityOrInputError).toBe(true);

    const noUserDockerDir = makeTempDir('qa11x-vibe-nouser-');
    fs.mkdirSync(path.join(noUserDockerDir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(noUserDockerDir, 'tests', 'x.test.ts'), 'export const a = 1;\n');
    fs.writeFileSync(path.join(noUserDockerDir, 'Dockerfile'), 'FROM node:22-alpine\n');
    const dockerRes = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: noUserDockerDir });
    expect(dockerRes.findings.some((f) => f.ruleId === VIBE_RULE_QA)).toBe(true);

    const parityWs = makeTempDir('qa11x-vibe-parity-');
    fs.mkdirSync(path.join(parityWs, 'tests'), { recursive: true });
    fs.mkdirSync(path.join(parityWs, 'sub'), { recursive: true });
    fs.mkdirSync(path.join(parityWs, 'sql'), { recursive: true });
    fs.writeFileSync(path.join(parityWs, 'tests', '.gitkeep'), '', 'utf8');
    fs.writeFileSync(path.join(parityWs, '.gitignore'), '/.env*\n!/.env.local\n', 'utf8');
    const sampleEnvVal = ['exposed', '_if_root_01'].join('');
    fs.writeFileSync(path.join(parityWs, '.env'), `API_KEY=${sampleEnvVal}\n`, 'utf8');
    fs.writeFileSync(
      path.join(parityWs, '.env.local'),
      `API_KEY=${['exposed', '_negated_local_01'].join('')}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(parityWs, 'sub', '.env'),
      `API_KEY=${['exposed', '_sub_env_01'].join('')}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(parityWs, 'sql', 'neg.sql'),
      [
        'CREATE TABLE t_neg (id UUID PRIMARY KEY);',
        'ALTER TABLE t_neg ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE t_neg FORCE ROW LEVEL SECURITY;',
        'ALTER TABLE t_neg NO FORCE ROW LEVEL SECURITY;',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(parityWs, 'Dockerfile'),
      'FROM ubuntu AS builder\nUSER root\nFROM builder\nUSER 1001\n',
      'utf8',
    );
    const parityRes = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: parityWs });
    const parityFiles = new Set(parityRes.findings.map((f) => f.file));
    expect(parityFiles.has('.env.local')).toBe(true);
    expect(parityFiles.has('sub/.env')).toBe(true);
    expect(parityFiles.has('.env')).toBe(false);
    expect(parityFiles.has('sql/neg.sql')).toBe(true);
    expect(parityRes.findings.some((f) => f.message.includes('Cero archivos de prueba'))).toBe(true);
    expect(parityRes.findings.some((f) => f.file === 'Dockerfile' && f.line === 1)).toBe(true);
  });
});

describe('stackBlueprints MCP resource blueprint://vibe-rescue/readme (T4.5)', () => {
  it('registra vibe-rescue junto a mobile-appium y resuelve vibe-rescue/README.md real', () => {
    expect(VIBE_RESCUE_STACK_ID).toBe('vibe-rescue');
    expect(VIBE_RESCUE_RESOURCE.uri).toBe(VIBE_RESCUE_README_URI);
    expect(V2_STACK_BLUEPRINTS['vibe-rescue']?.readmeRelPath).toBe(VIBE_RESCUE_README_REL_PATH);

    const uris = Object.values(V2_STACK_BLUEPRINTS).map((entry) => entry.resource.uri);
    expect(uris).toContain(MOBILE_APPIUM_README_URI);
    expect(uris).toContain(VIBE_RESCUE_README_URI);

    const byHelper = readVibeRescueBlueprint(REAL_WORKSPACE_ROOT);
    expect(byHelper.uri).toBe('blueprint://vibe-rescue/readme');
    expect(byHelper.stack).toBe('vibe-rescue');
    if (REAL_WORKSPACE_ROOT) {
      expect(byHelper.source).toBe('workspace');
      expect(byHelper.text).toContain('VIBE-SEC-001');
      expect(byHelper.text).toContain('rls_hardening.sql');
    }

    const syntheticWs = makeTempDir('qa11x-vibe-ws-');
    const readmeTarget = path.join(syntheticWs, VIBE_RESCUE_README_REL_PATH);
    fs.mkdirSync(path.dirname(readmeTarget), { recursive: true });
    fs.writeFileSync(readmeTarget, '# Vibe Rescue Synthetic Workspace\n', 'utf8');
    process.env.QA_BLUEPRINTS_LOCAL_PATH = syntheticWs;
    const fromEnv = readStackBlueprintResource('vibe-rescue');
    expect(fromEnv.source).toBe('workspace');
    expect(fromEnv.text).toContain('Vibe Rescue Synthetic Workspace');
    delete process.env.QA_BLUEPRINTS_LOCAL_PATH;

    const emptyWs = makeTempDir('qa11x-vibe-empty-');
    const fallback = readVibeRescueBlueprint(emptyWs);
    expect(fallback.source).toBe('embedded-fallback');
    expect(fallback.text).toContain('VIBE-RLS-002');

    const outside = path.join(makeTempDir('qa11x-vibe-leak-'), 'secret.md');
    fs.writeFileSync(outside, 'LEAKED_SECRET_DOC', 'utf8');
    const symlinkWs = makeTempDir('qa11x-vibe-sym-');
    fs.mkdirSync(path.join(symlinkWs, 'vibe-rescue'), { recursive: true });
    fs.symlinkSync(outside, path.join(symlinkWs, VIBE_RESCUE_README_REL_PATH));
    const blocked = readVibeRescueBlueprint(symlinkWs);
    expect(blocked.source).toBe('embedded-fallback');
    expect(blocked.text).not.toContain('LEAKED_SECRET_DOC');

    expect(() => readStackBlueprintResource('blueprint://vibe-rescue/bad')).toThrow(
      StackBlueprintResolutionError,
    );
  });
});

describe('auditVibePrototype branch coverage & Docker/SQL/gitignore edge cases', () => {
  it('cubre wildcards .env.*/ *.env, comentarios SQL multilinea, NO FORCE/DISABLE y Dockerfile multi-stage', () => {
    const ws = makeTempDir('qa11x-vibe-branches-');
    fs.mkdirSync(path.join(ws, 'sub'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'tests'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'sql'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'tests', '.gitkeep'), '', 'utf8');
    fs.writeFileSync(
      path.join(ws, 'tests', 'sample.test.ts'),
      'export const ok = true;\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, '.gitignore'),
      '.env.*\n*.env\n!/sub/.env.local\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, '.env'),
      `ROOT_API_KEY=${['ignored_by', '_star_env_rule_123'].join('')}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, '.env.production'),
      `API_KEY=${['ignored_by', '_dot_env_star_rule_123'].join('')}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'sub', '.env.local'),
      `SECRET_TOKEN=${['exposed_negated', '_star_env_rule_123'].join('')}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'Dockerfile.prod'),
      [
        'FROM --platform=linux/amd64 node:22-alpine AS builder',
        'FROM scratch',
        'FROM builder',
        'FROM alpine',
        'USER node',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'sql', 'edge.sql'),
      [
        '/* comentario',
        'multilinea */',
        'CREATE UNLOGGED TABLE IF NOT EXISTS public."audit_tbl" (id UUID PRIMARY KEY);',
        'ALTER TABLE ONLY IF EXISTS public."audit_tbl"',
        '  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY,',
        '  NO FORCE ROW LEVEL SECURITY, DISABLE ROW LEVEL SECURITY;',
      ].join('\n'),
      'utf8',
    );

    const res = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: ws });
    expect(res.hasSecurityOrInputError).toBe(false);
    expect(res.findings.some((f) => f.file === '.env')).toBe(false);
    expect(res.findings.some((f) => f.file === '.env.production')).toBe(false);
    expect(res.findings.some((f) => f.file === 'sub/.env.local')).toBe(true);
    expect(res.findings.some((f) => f.file === 'Dockerfile.prod' && f.line === 4)).toBe(true);
    expect(res.findings.some((f) => f.file === 'sql/edge.sql' && f.line === 3)).toBe(true);

    const invalidMax = auditVibePrototype({ targetDir: '.', maxLines: 0 }, { workspaceRoot: ws });
    expect(invalidMax.hasSecurityOrInputError).toBe(true);

    const defaultCall = auditVibePrototype(undefined, { workspaceRoot: ws });
    expect(defaultCall.hasSecurityOrInputError).toBe(false);
  });

  it('detecta secretos cliente NG_APP_* (Angular), PUBLIC_* (SvelteKit) y supabaseAdmin en .svelte', () => {
    const ws = makeTempDir('qa11x-vibe-ng-svelte-');
    fs.mkdirSync(path.join(ws, 'src', 'routes'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'tests', 'app.spec.ts'), 'export const ok = 1;\n', 'utf8');
    fs.writeFileSync(
      path.join(ws, 'src', 'env.ts'),
      'export const ngKey = process.env.NG_APP_STRIPE_SECRET_KEY;\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'src', 'routes', '+page.svelte'),
      '<script>\n  const key = import.meta.env.PUBLIC_SUPABASE_SERVICE_ROLE;\n  supabaseAdmin.from("tenants");\n</script>\n',
      'utf8',
    );

    const res = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: ws });
    expect(res.hasSecurityOrInputError).toBe(false);
    expect(res.verdict).toBe(VIBE_VERDICT_RESCUE);
    expect(
      res.findings.some(
        (f) => f.ruleId === VIBE_RULE_SEC && f.file === 'src/env.ts' && f.message.includes('NG_APP_STRIPE_SECRET_KEY'),
      ),
    ).toBe(true);
    expect(
      res.findings.some(
        (f) =>
          f.ruleId === VIBE_RULE_SEC &&
          f.file === 'src/routes/+page.svelte' &&
          f.message.includes('PUBLIC_SUPABASE_SERVICE_ROLE'),
      ),
    ).toBe(true);
    expect(
      res.findings.some(
        (f) => f.ruleId === VIBE_RULE_RLS && f.file === 'src/routes/+page.svelte',
      ),
    ).toBe(true);
  });

  it('detecta supabaseAdmin/service_role en Angular *.component.ts y Svelte 5 *.svelte.ts, mutaciones SvelteKit export const POST y paridad stackRegistry', () => {
    const ws = makeTempDir('qa11x-vibe-ng-svelte-runes-');
    fs.mkdirSync(path.join(ws, 'src', 'app', 'users'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src', 'lib'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src', 'routes', 'api', 'orders'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'tests', 'app.spec.ts'), 'export const ok = 1;\n', 'utf8');
    fs.writeFileSync(
      path.join(ws, 'src', 'app', 'users', 'users.component.ts'),
      'export class UsersComponent { run() { return supabaseAdmin.from("users"); } }\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'src', 'lib', 'session.svelte.ts'),
      'export const key = "service_role";\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'src', 'routes', 'api', 'orders', '+server.ts'),
      'export const POST: RequestHandler = async ({ request }) => new Response(request.url);\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'src', 'lib', 'methods.ts'),
      'export const POST = "POST";\n',
      'utf8',
    );

    const res = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: ws });
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_RLS && f.file === 'src/app/users/users.component.ts')).toBe(
      true,
    );
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_RLS && f.file === 'src/lib/session.svelte.ts')).toBe(true);
    expect(
      res.findings.some((f) => f.ruleId === VIBE_RULE_TYPE && f.file === 'src/routes/api/orders/+server.ts'),
    ).toBe(true);
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_TYPE && f.file === 'src/lib/methods.ts')).toBe(false);
    expect(STACK_REGISTRY['vibe-rescue'].sourceExtensions).toContain('.svelte');
    expect(STACK_REGISTRY['vibe-rescue'].sourceExtensions).toContain('.php');
  });

  it('resuelve templates/rls_hardening.sql en raíz de repo consumidor bootstrappeado (B-034)', () => {
    const ws = makeTempDir('qa11x-vibe-consumer-root-');
    fs.mkdirSync(path.join(ws, 'templates'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src'), { recursive: true });
    const customMarker = '-- CUSTOM_CONSUMER_RLS_TEMPLATE_11X\n';
    fs.writeFileSync(
      path.join(ws, 'templates', 'rls_hardening.sql'),
      `${customMarker}ALTER TABLE demo ENABLE ROW LEVEL SECURITY;\n`,
      'utf8',
    );
    fs.writeFileSync(path.join(ws, 'src', 'bad.ts'), 'export const x: any = 1;\n', 'utf8');

    const res = auditVibePrototype({ targetDir: '.', dryRun: false }, { workspaceRoot: ws });
    expect(res.hasSecurityOrInputError).toBe(false);
    const copiedRls = fs.readFileSync(path.join(ws, 'qa11x-rescue', 'rls_hardening.sql'), 'utf8');
    expect(copiedRls).toContain(customMarker);
  });

  it('R-013/RX-03/B-029/B-036: handles destructured Server Actions, strict view ignore, global SQL RLS, single-pass SQL comments, JWT/sk_live_ in .env, constant-time HMAC, UI webhook anti-FP, monorepo lockfiles, Fastify method arrays, and safe emit catch', () => {
    const ws = makeTempDir('qa11x-vibe-1b1b-');
    fs.mkdirSync(path.join(ws, 'sql'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src', 'actions'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src', 'components'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src', 'webhooks'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'src', 'routes'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'packages', 'web'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(ws, 'tests', 'ok.unit.ts'), 'export const ok = true;\n', 'utf8');

    // 1. Cross-file SQL RLS + single-pass comment stripper (-- /* ... -- */) + bare qa-11x-ignore view rejection
    fs.writeFileSync(
      path.join(ws, 'sql', '001_tables.sql'),
      [
        'CREATE TABLE invoices (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);',
        '-- /* trap line comment opening block',
        'CREATE TABLE sneaky_unprotected (id UUID PRIMARY KEY);',
        '-- */ trap line comment closing block',
        '-- qa-11x-ignore',
        'CREATE VIEW v_bare_ignore AS SELECT id FROM invoices;',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'sql', '002_rls.sql'),
      [
        'ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE invoices FORCE ROW LEVEL SECURITY;',
      ].join('\n'),
      'utf8',
    );

    // 2. Destructured Server Action with inline types + ArkType (should PASS!) + export default unsafe action (should FAIL!)
    fs.writeFileSync(
      path.join(ws, 'src', 'actions', 'destructured_ok.ts'),
      [
        "'use server';",
        "import { type } from 'arktype';",
        'const UpdateSchema = type({ id: "string", amount: "number" });',
        'export async function updateOrder({ id, amount }: { id: string; amount: number }): Promise<{ ok: boolean }> {',
        '  const session = await verifySession();',
        '  const parsed = UpdateSchema({ id, amount });',
        '  if (parsed instanceof type.errors) throw new Error("400");',
        '  return { ok: Boolean(session) };',
        '}',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'src', 'actions', 'default_unsafe.ts'),
      [
        "'use server';",
        'export default async function (input: { id: string }) {',
        '  const c = cookies();',
        '  return { c, id: input.id };',
        '}',
      ].join('\n'),
      'utf8',
    );

    // 3. UI component with "webhook" in path (anti-FP!) vs server webhook using === instead of timingSafeEqual (FAIL!)
    fs.writeFileSync(
      path.join(ws, 'src', 'components', 'WebhookBadge.ts'),
      'export function renderWebhookBadge(status: string): string { return `Webhook: ${status}`; }\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'src', 'webhooks', 'non_constant.ts'),
      [
        "import { createHmac } from 'node:crypto';",
        "app.post('/api/webhooks/stripe', async (req, res) => {",
        "  const key = req.headers['Idempotency-Key'];",
        "  const expected = createHmac('sha256', secret).update(raw).digest('hex');",
        "  if (expected !== req.headers['stripe-signature']) return res.status(401).end();",
        '  return res.json({ ok: true, key });',
        '});',
      ].join('\n'),
      'utf8',
    );

    // 4. Fastify method array ['GET', 'POST'] without Idempotency-Key
    fs.writeFileSync(
      path.join(ws, 'src', 'routes', 'fastify_arr.ts'),
      [
        'fastify.route({',
        "  method: ['GET', 'POST'],",
        "  url: '/orders',",
        '  handler: async () => ({ ok: true }),',
        '});',
      ].join('\n'),
      'utf8',
    );

    // 5. Untracked .env with non-sensitive key name holding JWT + sk_live_ literal
    const jwtTok = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'signature_value_12345'].join('.');
    const stripeLive = ['sk_live', '1234567890abcdef123456'].join('_');
    fs.writeFileSync(
      path.join(ws, '.env'),
      `CUSTOM_DATA=${jwtTok}\nSTRIPE_VAL=${stripeLive}\n`,
      'utf8',
    );

    // 6. Monorepo package.json: peerDependencies "*" allowed, optionalDependencies "*" flagged, subpackage missing lockfile flagged
    fs.writeFileSync(
      path.join(ws, 'package.json'),
      JSON.stringify({
        name: 'root-monorepo',
        peerDependencies: { react: '*' },
        optionalDependencies: { badopt: 'latest' },
      }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(ws, 'packages', 'web', 'package.json'),
      JSON.stringify({ name: 'web-pkg', dependencies: { badsub: '*' } }),
      'utf8',
    );

    const res = auditVibePrototype({ targetDir: '.' }, { workspaceRoot: ws });
    // Global SQL RLS: invoices protected in 002_rls.sql -> NO finding; sneaky_unprotected caught; v_bare_ignore caught!
    expect(res.findings.some((f) => f.message.includes("CREATE TABLE 'invoices'"))).toBe(false);
    expect(res.findings.some((f) => f.message.includes("CREATE TABLE 'sneaky_unprotected'"))).toBe(true);
    expect(res.findings.some((f) => f.message.includes("CREATE VIEW 'v_bare_ignore'"))).toBe(true);

    // Server actions: destructured_ok -> 0 findings; default_unsafe -> flagged!
    expect(res.findings.some((f) => f.file.endsWith('destructured_ok.ts'))).toBe(false);
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_TYPE && f.file.endsWith('default_unsafe.ts'))).toBe(true);

    // Webhooks: WebhookBadge UI -> 0 findings; non_constant createHmac !== -> VIBE-SEC-001!
    expect(res.findings.some((f) => f.file.endsWith('WebhookBadge.ts'))).toBe(false);
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_SEC && f.file.endsWith('non_constant.ts'))).toBe(true);

    // Fastify method array -> VIBE-TYPE-003!
    expect(res.findings.some((f) => f.ruleId === VIBE_RULE_TYPE && f.file.endsWith('fastify_arr.ts'))).toBe(true);

    // .env literal JWT + sk_live_ -> VIBE-SEC-001!
    expect(res.findings.filter((f) => f.ruleId === VIBE_RULE_SEC && f.file === '.env').length).toBeGreaterThanOrEqual(2);

    // Monorepo package.json: peerDependencies react "*" NOT flagged; optionalDependencies badopt + packages/web badsub flagged!
    expect(res.findings.some((f) => f.message.includes("'react'"))).toBe(false);
    expect(res.findings.some((f) => f.message.includes("'badopt'"))).toBe(true);
    expect(res.findings.some((f) => f.file === 'packages/web/package.json' && f.message.includes("'badsub'"))).toBe(true);

    // emitRemediationBundle symlink destination returns hasSecurityOrInputError instead of throwing uncaught!
    const symWs = makeTempDir('qa11x-vibe-emit-sym-');
    fs.mkdirSync(path.join(symWs, 'out'), { recursive: true });
    const outsideTarget = path.join(ws, 'outside_rls.sql');
    fs.writeFileSync(outsideTarget, '-- outside\n', 'utf8');
    fs.symlinkSync(outsideTarget, path.join(symWs, 'out', 'rls_hardening.sql'));
    const symRes = auditVibePrototype(
      { targetDir: '.', dryRun: false, remediationSubdir: 'out' },
      { workspaceRoot: symWs },
    );
    expect(symRes.hasSecurityOrInputError).toBe(true);
  });
});
