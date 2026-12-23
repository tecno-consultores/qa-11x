// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_AGENT_NAME,
  DEFAULT_AGENT_VERSION,
  deriveStandardVersion,
} from '../src/a2a/agentCard.js';
import { findMissingCanonicalGitignoreEntries } from '../src/services/qa11xConfig.js';
import { auditVibePrototype } from '../src/tools/auditVibePrototype.js';
import { inspectAstBlastRadius } from '../src/tools/blast-radius.js';
import { certify11xGate } from '../src/tools/certify-gate.js';
import { isCandidateOperationalScriptPath } from '../src/tools/certifyExecModeParity.js';
import { evaluateBrowserTestingReadiness } from '../src/tools/inspect-project.js';
import { auditSecurityStigOwasp } from '../src/tools/security-auditor.js';
import { checkQaStrykerCfg01 } from '../src/tools/security-auditor/ciStrykerWsRules.js';
import { findAstGraphFilesRecursive } from '../src/tools/standardReadiness.js';
import {
  evaluateLayer07BddUiKarate,
  evaluateLayer08Mutation,
} from '../src/tools/test-pyramid/bddAndQualityLayers.js';
import { evaluateLayer04OrmParity } from '../src/tools/test-pyramid/staticAndUnitLayers.js';
import { validateCalmArchitecture } from '../src/tools/validateCalmArchitecture.js';

const createdDirs: string[] = [];

function mkTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  createdDirs.push(dir);
  return dir;
}

function writeFile(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Ola 2A MCP Auditors & AST Engines Hardening (CON-06,07,09,20,22,25,26,31)', () => {
  it('CON-07: excludes scenarios/ and tests/lab/ from AST graph discovery, blast radius, and root security scans', async () => {
    const proj = mkTmp('qa-con07-');
    writeFile(proj, 'graphify-out/graph.json', '{"nodes":[],"links":[]}\n');
    writeFile(proj, 'scenarios/01-trap/graphify-out/graph.json', '{"nodes":[],"links":[]}\n');
    writeFile(proj, 'tests/lab/fixtures/nominal/graphify-out/graph.json', '{"nodes":[],"links":[]}\n');
    const fakeGhTok = ['ghp', '123456789012345678901234567890123456'].join('_');
    writeFile(proj, 'scenarios/01-trap/leak.ts', `export const k = "${fakeGhTok}";\n`);
    writeFile(proj, 'tests/lab/mutants/leak.ts', `export const k = "${fakeGhTok}";\n`);
    writeFile(proj, 'src/clean.ts', 'export const ok = 1;\n');

    expect(findAstGraphFilesRecursive(proj)).toEqual(['graphify-out/graph.json']);

    const blast = await inspectAstBlastRadius(proj, 'ok', undefined, { autoBuildIfMissing: false });
    expect(blast.ast_graph_files).toEqual(['graphify-out/graph.json']);

    const rootAudit = await auditSecurityStigOwasp(proj);
    expect(rootAudit.findings.some((f) => f.file.startsWith('scenarios/') || f.file.startsWith('tests/lab/'))).toBe(
      false
    );

    // Direct scan on a single scenario root still inspects it
    const directAudit = await auditSecurityStigOwasp(path.join(proj, 'scenarios', '01-trap'));
    expect(directAudit.findings.some((f) => f.file === 'leak.ts')).toBe(true);
  });

  it('CON-09: auto-discovers architecture/*.calm.json, rejects duplicate JSON keys, and flags unreferenced/dangling controls', () => {
    const proj = mkTmp('qa-con09-');
    const validModel = {
      nodes: [
        { 'unique-id': 'svc-a', 'node-type': 'service', name: 'A', description: 'Service A' },
        { 'unique-id': 'db-b', 'node-type': 'database', name: 'B', description: 'DB B' },
      ],
      relationships: [
        {
          'unique-id': 'rel-a-b',
          description: 'TLS link',
          'relationship-type': { connects: { source: { node: 'svc-a' }, destination: { node: 'db-b' } } },
        },
      ],
      controls: {
        'tls-ctrl': {
          description: 'TLS 1.3',
          nodes: ['svc-a', 'db-b'],
          requirements: [
            {
              'requirement-url': 'https://calm.finos.org/release/1.2/meta/control-requirement.json',
              config: { 'control-id': 'tls-ctrl' },
            },
          ],
        },
      },
    };
    writeFile(proj, 'architecture/my-service.calm.json', JSON.stringify(validModel));
    const okRes = validateCalmArchitecture({ workspaceRoot: proj });
    expect(okRes.valid).toBe(true);
    expect(okRes.architecturePath).toBe('architecture/my-service.calm.json');

    // Duplicate JSON keys rejected (QA-JSON-DUP-01)
    writeFile(proj, 'architecture/dup.calm.json', '{"nodes":[],"nodes":[]}\n');
    const dupRes = validateCalmArchitecture({
      workspaceRoot: proj,
      architecturePath: 'architecture/dup.calm.json',
    });
    expect(dupRes.valid).toBe(false);
    expect(dupRes.violations[0]?.code).toBe('INVALID_JSON');
    expect(dupRes.violations[0]?.message).toContain('QA-JSON-DUP-01');

    // Dangling target + unreferenced control
    const badCtrlModel = {
      ...validModel,
      controls: {
        'orphan-ctrl': {
          description: 'Unbound control',
          nodes: ['ghost-node'],
          requirements: [
            {
              'requirement-url': 'https://calm.finos.org/release/1.2/meta/control-requirement.json',
              config: { 'control-id': 'orphan-ctrl' },
            },
          ],
        },
      },
    };
    writeFile(proj, 'architecture/bad-ctrl.calm.json', JSON.stringify(badCtrlModel));
    const badRes = validateCalmArchitecture({
      workspaceRoot: proj,
      architecturePath: 'architecture/bad-ctrl.calm.json',
    });
    expect(badRes.valid).toBe(false);
    expect(badRes.violations.some((v) => v.code === 'DANGLING_CONTROL_TARGET')).toBe(true);
    expect(badRes.violations.some((v) => v.code === 'UNREFERENCED_CONTROL')).toBe(true);
  });

  it('CON-20 & CON-25: covers operational .mjs/.js scripts in harness/benchmarks/scripts and accepts root-anchored gitignore', () => {
    expect(isCandidateOperationalScriptPath('harness/run-lab.sh')).toBe(true);
    expect(isCandidateOperationalScriptPath('harness/verify-cli.mjs')).toBe(true);
    expect(isCandidateOperationalScriptPath('benchmarks/agentic/run.mjs')).toBe(true);
    expect(isCandidateOperationalScriptPath('scripts/helper.mjs')).toBe(true);
    expect(isCandidateOperationalScriptPath('harness/_internal.mjs')).toBe(false);
    expect(isCandidateOperationalScriptPath('tests/foo.sh')).toBe(false);

    const missing = findMissingCanonicalGitignoreEntries(
      [
        '/.agents/ACTIVE_TASK.md',
        '/.agents/.qa-evidence.json',
        '/.agents/.qa-11x-version',
        '/.agents/.cache/',
        '/.agents/backups/',
        '/.agents/proposals/',
        '/.agents/artifacts/',
        '/.agents/tmp/',
        '/.agents/mcp_config.json',
        '/graphify-out/',
        '*.11x-backup',
        '*.11x-incoming',
        '.agents/**/*.bak',
      ].join('\n')
    );
    expect(missing).toEqual([]);
  });

  it('CON-22: propagates referenceDate in auditVibePrototype and avoids FP on synthetic *.example webhook URLs', () => {
    const proj = mkTmp('qa-con22-');
    writeFile(
      proj,
      'db/views.sql',
      [
        'ALTER TABLE orders ENABLE ROW LEVEL SECURITY;',
        '-- qa-11x-ignore VIBE-RLS-002: Public catalog view (expires=2026-06-01)',
        'CREATE VIEW v_public_orders AS SELECT id FROM orders;',
      ].join('\n')
    );
    writeFile(proj, 'src/probe.ts', 'export const url = "https://hooks.example/webhooks/demo";\n');
    writeFile(proj, 'tests/probe.test.ts', 'export const t = true;\n');
    writeFile(proj, 'package.json', '{"name":"demo","dependencies":{}}\n');
    writeFile(proj, 'pnpm-lock.yaml', 'lockfileVersion: 9\n');

    const beforeExpiry = auditVibePrototype(
      { targetDir: '.', dryRun: true },
      { workspaceRoot: proj, referenceDate: new Date('2026-05-01T00:00:00Z') }
    );
    expect(beforeExpiry.findings.some((f) => f.ruleId === 'VIBE-RLS-002')).toBe(false);
    expect(beforeExpiry.findings.some((f) => f.message.includes('webhook'))).toBe(false);

    const afterExpiry = auditVibePrototype(
      { targetDir: '.', dryRun: true },
      { workspaceRoot: proj, referenceDate: new Date('2026-07-01T00:00:00Z') }
    );
    expect(afterExpiry.findings.some((f) => f.ruleId === 'VIBE-RLS-002')).toBe(true);
  });

  it('CON-06, CON-26, Decision A4 & CON-31: blocks hollow enterprise gate, fixes L04/L07/e2e.mjs/Stryker FP, and checks agent-card export', async () => {
    const hollow = mkTmp('qa-con06-');
    writeFile(hollow, '.qa-11x.json', '{"schemaVersion":3,"tier":"enterprise","stacks":[]}\n');
    const gate = await certify11xGate(hollow, {
      requireLintEvidence: false,
      requireUnitEvidence: false,
    });
    expect(gate.gate_passed).toBe(false);
    expect(gate.blockers.some((b) => b.includes('ENTERPRISE_HOLLOW_GATE'))).toBe(true);

    const spaProj = mkTmp('qa-con26-spa-');
    writeFile(
      spaProj,
      'package.json',
      JSON.stringify({
        name: 'spa',
        devDependencies: { '@playwright/test': '1.65.2', '@axe-core/playwright': '4.10.2' },
      })
    );
    writeFile(
      spaProj,
      'tests/e2e/leaderboard.e2e.mjs',
      'import AxeBuilder from "@axe-core/playwright"; page.setViewportSize({ width: 375, height: 667 });\n'
    );
    const readiness = evaluateBrowserTestingReadiness(
      spaProj,
      ['package.json', 'tests/e2e/leaderboard.e2e.mjs'],
      ['vue3'],
      spaProj
    );
    expect(readiness.e2e_spec_present).toBe(true);

    const l07 = evaluateLayer07BddUiKarate(
      spaProj,
      ['package.json', 'tests/e2e/leaderboard.e2e.mjs'],
      ['vue3'],
      []
    );
    expect(l07.status).toBe('COVERED');

    // L04: plain dataclass models.py should NOT trigger ORM parity; SQLAlchemy models.py SHOULD
    const plainPy = mkTmp('qa-con26-py-');
    writeFile(plainPy, 'src/pkg/models.py', 'from dataclasses import dataclass\n@dataclass\nclass Item:\n    name: str\n');
    expect(evaluateLayer04OrmParity(plainPy, ['src/pkg/models.py'], ['python']).status).toBe(
      'NOT_APPLICABLE'
    );

    const ormPy = mkTmp('qa-con26-orm-');
    writeFile(ormPy, 'src/pkg/models.py', 'from sqlalchemy.orm import DeclarativeBase\nclass Base(DeclarativeBase): pass\n');
    expect(evaluateLayer04OrmParity(ormPy, ['src/pkg/models.py'], ['python']).status).toBe('MISSING');

    // Stryker explicit non-test list does NOT trigger QA-STRYKER-CFG-01 FP
    const strykerJson = JSON.stringify({
      ignoreStatic: true,
      concurrency: 2,
      mutate: ['src/security.ts', 'src/validator.ts'],
    });
    expect(checkQaStrykerCfg01('stryker.conf.json', strykerJson.split('\n'))).toEqual([]);

    // CON-31: ./agent-card module contract smoke
    expect(DEFAULT_AGENT_NAME).toBe('qa-11x-mcp-agent');
    expect(DEFAULT_AGENT_VERSION).toMatch(/^\d+\.\d+\.\d+/);
    expect(deriveStandardVersion('3.24.0')).toBe('QA-11X v3.24');
  });

  it('CON-03: marks L08_MUTATION_TESTING as PARTIAL when mutation scope covers < 30% of production source files', () => {
    const narrowProj = mkTmp('qa-con03-narrow-');
    const srcFiles = ['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/d.ts', 'src/e.ts'];
    for (const rel of srcFiles) {
      writeFile(narrowProj, rel, 'export const v = 1;\n');
    }
    writeFile(narrowProj, 'Makefile', 'qa-mutation:\n\techo ok\n');
    writeFile(
      narrowProj,
      'stryker.conf.json',
      JSON.stringify({ mutate: ['src/a.ts'] })
    );
    const narrowAudit = evaluateLayer08Mutation(
      narrowProj,
      ['Makefile', 'stryker.conf.json', ...srcFiles],
      ['node-backend']
    );
    expect(narrowAudit.status).toBe('PARTIAL');
    expect(narrowAudit.missing_requirements.some((m) => m.includes('< 30%'))).toBe(true);

    writeFile(
      narrowProj,
      'stryker.conf.json',
      JSON.stringify({ mutate: ['src/**/*.ts'] })
    );
    const wideAudit = evaluateLayer08Mutation(
      narrowProj,
      ['Makefile', 'stryker.conf.json', ...srcFiles],
      ['node-backend']
    );
    expect(wideAudit.status).toBe('COVERED');
  });

  it('CON-03: covers mutmut TOML scopes, nested configs, malformed stryker, and glob/exclusion branches', () => {
    const pyProj = mkTmp('qa-con03-mutmut-');
    const pyFiles = [
      'backend/src/__init__.py',
      'backend/src/a.py',
      'backend/src/b.py',
      'backend/src/c.py',
      'backend/src/d.py',
      'backend/src/e.py',
      'backend/src/a.test.ts',
      'backend/README.md',
      'backend/src/data.json',
    ];
    for (const rel of pyFiles) {
      writeFile(pyProj, rel, '# stub\n');
    }
    writeFile(pyProj, 'Makefile', 'qa-mutation:\n\techo ok\n');
    writeFile(
      pyProj,
      'backend/pyproject.toml',
      [
        '[tool.mutmut]',
        'paths_to_mutate = ["src/a.py", \'src/b.py\']',
        'source_paths = ["src/c.py"]',
        'do_not_mutate = ["src/a.py", "src/b.py"]',
      ].join('\n')
    );
    const mutNarrow = evaluateLayer08Mutation(
      pyProj,
      ['Makefile', 'backend/pyproject.toml', ...pyFiles],
      ['python']
    );
    expect(mutNarrow.status).toBe('PARTIAL');

    // Wildcard without extension + trailing slash + non-matching prefix
    writeFile(
      pyProj,
      'backend/pyproject.toml',
      '[tool.mutmut]\npaths_to_mutate = ["other/*", "src/"]\ndo_not_mutate = ["unclosed\n'
    );
    const mutWide = evaluateLayer08Mutation(
      pyProj,
      ['Makefile', 'backend/pyproject.toml', ...pyFiles],
      ['python']
    );
    expect(mutWide.status).toBe('COVERED');

    // Wildcard without extension that matches prefix
    writeFile(
      pyProj,
      'backend/pyproject.toml',
      '[tool.mutmut]\npaths_to_mutate = ["src/*"]\nsource_paths = missing_brackets\n'
    );
    const mutStar = evaluateLayer08Mutation(
      pyProj,
      ['Makefile', 'backend/pyproject.toml', ...pyFiles],
      ['python']
    );
    expect(mutStar.status).toBe('COVERED');

    // Malformed & non-array stryker.conf.json gracefully fall back without crashing
    const badStryker = mkTmp('qa-con03-bad-stryker-');
    writeFile(badStryker, 'Makefile', 'qa-mutation:\n\techo ok\n');
    writeFile(badStryker, 'stryker.conf.json', '{not valid json');
    expect(
      evaluateLayer08Mutation(badStryker, ['Makefile', 'stryker.conf.json', 'src/a.ts'], ['node-backend']).status
    ).toBe('COVERED');

    writeFile(badStryker, 'stryker.conf.json', JSON.stringify({ mutate: 'not-an-array' }));
    expect(
      evaluateLayer08Mutation(badStryker, ['Makefile', 'stryker.conf.json', 'src/a.ts'], ['node-backend']).status
    ).toBe('COVERED');
  });
});
